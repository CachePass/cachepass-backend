//! `/api/v1/auth/*` handlers.

use axum::Json;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, header};

use super::dto::{
    ChangePasswordRequest, CsrfResponse, EmailRequest, LoginRequest, LoginResponse, LoginStatus, MessageResponse,
    MfaCodeRequest, MfaSetupResponse, PasswordAndCodeRequest, PasswordRequest, RecoveryCodesResponse, RegisterRequest,
    ResetPasswordRequest, TokenRequest,
};
use super::{mfa, service};
use crate::application::AppState;
use crate::domain::Email;
use crate::errors::{AppError, AppResult, ErrorBody};
use crate::infrastructure::{tokens, totp};
use crate::middleware::auth::{AuthSession, PendingMfaSession};
use crate::middleware::client::ClientInfo;
use crate::middleware::cookies;
use crate::middleware::extract::JsonBody;
use crate::middleware::rate_limit as limits;
use crate::modules::audit::{self, events};
use crate::modules::users::{AccountDto, repository as users, service as account_service};

const ACCEPTED_REGISTER: &str =
    "If the address can be registered, a verification email is on its way. Check your inbox to continue.";
const ACCEPTED_EMAIL: &str = "If an account exists for this address, an email is on its way.";

fn clear_session(state: &AppState) -> HeaderMap {
    let mut headers = HeaderMap::new();
    if let Some(v) = state.cookies.clear(state.cookies.session) {
        headers.append(header::SET_COOKIE, v);
    }
    headers
}

/// Issue a CSRF token (double-submit cookie + response body).
#[utoipa::path(get, path = "/api/v1/auth/csrf", tag = "auth", responses((status = 200, body = CsrfResponse)))]
pub async fn csrf(State(state): State<AppState>) -> AppResult<(HeaderMap, Json<CsrfResponse>)> {
    let token = tokens::generate()?.token;
    let mut headers = HeaderMap::new();
    if let Some(v) = state.cookies.build(
        state.cookies.csrf,
        &token,
        Some(state.config.session_absolute_timeout.as_secs()),
    ) {
        headers.append(header::SET_COOKIE, v);
    }
    Ok((headers, Json(CsrfResponse { token })))
}

/// Create an account and its vault.
#[utoipa::path(post, path = "/api/v1/auth/register", tag = "auth", request_body = RegisterRequest,
    responses((status = 202, body = MessageResponse), (status = 403, body = ErrorBody),
              (status = 422, body = ErrorBody), (status = 429, body = ErrorBody)))]
pub async fn register(
    State(state): State<AppState>,
    client: ClientInfo,
    JsonBody(req): JsonBody<RegisterRequest>,
) -> AppResult<(StatusCode, Json<MessageResponse>)> {
    state.limiter.check(limits::REGISTER_IP, &client.rate_key())?;
    service::register(&state, req, &client).await?;
    Ok((StatusCode::ACCEPTED, Json(MessageResponse::new(ACCEPTED_REGISTER))))
}

/// Sign in with email and account password.
#[utoipa::path(post, path = "/api/v1/auth/login", tag = "auth", request_body = LoginRequest,
    responses((status = 200, body = LoginResponse), (status = 401, body = ErrorBody),
              (status = 403, body = ErrorBody, description = "email_not_verified"), (status = 429, body = ErrorBody)))]
pub async fn login(
    State(state): State<AppState>,
    client: ClientInfo,
    request_headers: HeaderMap,
    JsonBody(req): JsonBody<LoginRequest>,
) -> AppResult<(HeaderMap, Json<LoginResponse>)> {
    state.limiter.check(limits::LOGIN_IP, &client.rate_key())?;
    if let Ok(email) = Email::parse(&req.email) {
        state.limiter.check(limits::LOGIN_EMAIL, email.as_str())?;
    }
    let device_cookie = cookies::get(&request_headers, state.cookies.device);
    let outcome = service::login(&state, &req.email, &req.password, device_cookie, &client).await?;
    let mut headers = HeaderMap::new();
    outcome.cookies.apply(&state, &mut headers);
    Ok((
        headers,
        Json(LoginResponse {
            status: outcome.status,
            account: outcome.account,
        }),
    ))
}

/// Complete sign-in with a TOTP or recovery code.
#[utoipa::path(post, path = "/api/v1/auth/login/mfa", tag = "auth", request_body = MfaCodeRequest,
    responses((status = 200, body = LoginResponse), (status = 401, body = ErrorBody), (status = 429, body = ErrorBody)))]
pub async fn login_mfa(
    State(state): State<AppState>,
    client: ClientInfo,
    pending: PendingMfaSession,
    JsonBody(req): JsonBody<MfaCodeRequest>,
) -> AppResult<(HeaderMap, Json<LoginResponse>)> {
    state.limiter.check(limits::MFA_IP, &client.rate_key())?;
    state.limiter.check(limits::MFA_USER, &pending.user_id.to_string())?;
    let (account, issued) = service::login_mfa(&state, &pending, &req.code, &client).await?;
    let mut headers = HeaderMap::new();
    issued.apply(&state, &mut headers);
    Ok((
        headers,
        Json(LoginResponse {
            status: LoginStatus::Authenticated,
            account: Some(account),
        }),
    ))
}

/// End the current session. Always clears the session cookie.
#[utoipa::path(post, path = "/api/v1/auth/logout", tag = "auth", responses((status = 204)))]
pub async fn logout(
    State(state): State<AppState>,
    client: ClientInfo,
    auth: Result<AuthSession, AppError>,
) -> AppResult<(StatusCode, HeaderMap)> {
    if let Ok(auth) = auth {
        service::logout(&state, &auth, &client).await?;
    }
    Ok((StatusCode::NO_CONTENT, clear_session(&state)))
}

/// End every session of the account.
#[utoipa::path(post, path = "/api/v1/auth/logout-all", tag = "auth",
    responses((status = 204), (status = 401, body = ErrorBody)))]
pub async fn logout_all(
    State(state): State<AppState>,
    client: ClientInfo,
    auth: AuthSession,
) -> AppResult<(StatusCode, HeaderMap)> {
    service::logout_all(&state, &auth, &client).await?;
    Ok((StatusCode::NO_CONTENT, clear_session(&state)))
}

/// Confirm an email address.
#[utoipa::path(post, path = "/api/v1/auth/verify-email", tag = "auth", request_body = TokenRequest,
    responses((status = 200, body = MessageResponse), (status = 400, body = ErrorBody)))]
pub async fn verify_email(
    State(state): State<AppState>,
    client: ClientInfo,
    JsonBody(req): JsonBody<TokenRequest>,
) -> AppResult<Json<MessageResponse>> {
    state.limiter.check(limits::TOKEN_IP, &client.rate_key())?;
    service::verify_email(&state, &req.token, &client).await?;
    Ok(Json(MessageResponse::new(
        "Your email address is verified. You can sign in now.",
    )))
}

/// Re-send the verification email.
#[utoipa::path(post, path = "/api/v1/auth/resend-verification", tag = "auth", request_body = EmailRequest,
    responses((status = 202, body = MessageResponse), (status = 429, body = ErrorBody)))]
pub async fn resend_verification(
    State(state): State<AppState>,
    client: ClientInfo,
    JsonBody(req): JsonBody<EmailRequest>,
) -> AppResult<(StatusCode, Json<MessageResponse>)> {
    state.limiter.check(limits::EMAIL_SEND_IP, &client.rate_key())?;
    if let Ok(email) = Email::parse(&req.email) {
        state.limiter.check(limits::EMAIL_SEND_ADDRESS, email.as_str())?;
    }
    service::resend_verification(&state, &req.email).await?;
    Ok((StatusCode::ACCEPTED, Json(MessageResponse::new(ACCEPTED_EMAIL))))
}

/// Request an account password reset email.
#[utoipa::path(post, path = "/api/v1/auth/forgot-password", tag = "auth", request_body = EmailRequest,
    responses((status = 202, body = MessageResponse), (status = 429, body = ErrorBody)))]
pub async fn forgot_password(
    State(state): State<AppState>,
    client: ClientInfo,
    JsonBody(req): JsonBody<EmailRequest>,
) -> AppResult<(StatusCode, Json<MessageResponse>)> {
    state.limiter.check(limits::EMAIL_SEND_IP, &client.rate_key())?;
    if let Ok(email) = Email::parse(&req.email) {
        state.limiter.check(limits::EMAIL_SEND_ADDRESS, email.as_str())?;
    }
    service::forgot_password(&state, &req.email, &client).await?;
    Ok((StatusCode::ACCEPTED, Json(MessageResponse::new(ACCEPTED_EMAIL))))
}

/// Set a new account password using a reset token. Does not affect the vault.
#[utoipa::path(post, path = "/api/v1/auth/reset-password", tag = "auth", request_body = ResetPasswordRequest,
    responses((status = 200, body = MessageResponse), (status = 400, body = ErrorBody), (status = 422, body = ErrorBody)))]
pub async fn reset_password(
    State(state): State<AppState>,
    client: ClientInfo,
    JsonBody(req): JsonBody<ResetPasswordRequest>,
) -> AppResult<Json<MessageResponse>> {
    state.limiter.check(limits::TOKEN_IP, &client.rate_key())?;
    service::reset_password(&state, &req.token, &req.password, &client).await?;
    Ok(Json(MessageResponse::new(
        "Your account password was reset. Sign in with the new password.",
    )))
}

/// Change the account password (requires the current one).
#[utoipa::path(post, path = "/api/v1/auth/change-password", tag = "auth", request_body = ChangePasswordRequest,
    responses((status = 200, body = MessageResponse), (status = 401, body = ErrorBody), (status = 422, body = ErrorBody)))]
pub async fn change_password(
    State(state): State<AppState>,
    client: ClientInfo,
    auth: AuthSession,
    JsonBody(req): JsonBody<ChangePasswordRequest>,
) -> AppResult<(HeaderMap, Json<MessageResponse>)> {
    let issued = service::change_password(&state, &auth, &req.current_password, &req.new_password, &client).await?;
    let mut headers = HeaderMap::new();
    issued.apply(&state, &mut headers);
    Ok((
        headers,
        Json(MessageResponse::new(
            "Account password changed. Other sessions were signed out.",
        )),
    ))
}

/// The current account.
#[utoipa::path(get, path = "/api/v1/auth/me", tag = "auth",
    responses((status = 200, body = AccountDto), (status = 401, body = ErrorBody)))]
pub async fn me(State(state): State<AppState>, auth: AuthSession) -> AppResult<Json<AccountDto>> {
    Ok(Json(account_service::account(&state, auth.user_id).await?))
}

/// Begin TOTP enrolment (requires the account password).
#[utoipa::path(post, path = "/api/v1/auth/mfa/totp/setup", tag = "mfa", request_body = PasswordRequest,
    responses((status = 200, body = MfaSetupResponse), (status = 401, body = ErrorBody), (status = 409, body = ErrorBody)))]
pub async fn mfa_setup(
    State(state): State<AppState>,
    auth: AuthSession,
    JsonBody(req): JsonBody<PasswordRequest>,
) -> AppResult<Json<MfaSetupResponse>> {
    service::require_password(&state, auth.user_id, &req.password).await?;
    let user = users::find_by_id(&state.db, auth.user_id)
        .await?
        .ok_or(AppError::Unauthorized)?;
    let mut conn = state.db.acquire().await?;
    let secret = mfa::begin_setup(&mut conn, &state, auth.user_id).await?;
    let secret_b32 = totp::base32_encode(&secret);
    Ok(Json(MfaSetupResponse {
        otpauth_uri: mfa::otpauth_uri(&user.email, &secret_b32),
        secret: secret_b32,
    }))
}

/// Confirm TOTP enrolment with a code; returns recovery codes once.
#[utoipa::path(post, path = "/api/v1/auth/mfa/totp/enable", tag = "mfa", request_body = MfaCodeRequest,
    responses((status = 200, body = RecoveryCodesResponse), (status = 401, body = ErrorBody), (status = 409, body = ErrorBody)))]
pub async fn mfa_enable(
    State(state): State<AppState>,
    client: ClientInfo,
    auth: AuthSession,
    JsonBody(req): JsonBody<MfaCodeRequest>,
) -> AppResult<Json<RecoveryCodesResponse>> {
    state.limiter.check(limits::SENSITIVE_USER, &auth.user_id.to_string())?;
    let mut tx = state.db.begin().await?;
    let method = mfa::load(&mut tx, auth.user_id).await?.ok_or(AppError::Conflict {
        code: "mfa_setup_required",
        message: "Start two-factor setup first.",
        current_revision: None,
    })?;
    if method.enabled_at.is_some() {
        return Err(AppError::Conflict {
            code: "mfa_already_enabled",
            message: "Two-factor authentication is already enabled.",
            current_revision: None,
        });
    }
    if mfa::verify_and_consume(&mut tx, &state, auth.user_id, &method, &req.code, false)
        .await?
        .is_none()
    {
        return Err(AppError::InvalidCredentials);
    }
    let (codes, hashes) = mfa::generate_recovery_codes()?;
    mfa::enable(&mut tx, auth.user_id, &hashes).await?;
    audit::record(&mut *tx, auth.user_id, events::MFA_ENABLED, &client).await?;
    tx.commit().await?;
    Ok(Json(RecoveryCodesResponse { recovery_codes: codes }))
}

/// Disable TOTP (requires password and a current code).
#[utoipa::path(post, path = "/api/v1/auth/mfa/totp/disable", tag = "mfa", request_body = PasswordAndCodeRequest,
    responses((status = 204), (status = 401, body = ErrorBody)))]
pub async fn mfa_disable(
    State(state): State<AppState>,
    client: ClientInfo,
    auth: AuthSession,
    JsonBody(req): JsonBody<PasswordAndCodeRequest>,
) -> AppResult<StatusCode> {
    service::require_password(&state, auth.user_id, &req.password).await?;
    service::require_mfa_if_enabled(&state, auth.user_id, Some(&req.code), &client).await?;
    let mut tx = state.db.begin().await?;
    mfa::disable(&mut tx, auth.user_id).await?;
    audit::record(&mut *tx, auth.user_id, events::MFA_DISABLED, &client).await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Replace recovery codes (requires password and a current code).
#[utoipa::path(post, path = "/api/v1/auth/mfa/recovery-codes", tag = "mfa", request_body = PasswordAndCodeRequest,
    responses((status = 200, body = RecoveryCodesResponse), (status = 401, body = ErrorBody), (status = 409, body = ErrorBody)))]
pub async fn mfa_recovery_codes(
    State(state): State<AppState>,
    client: ClientInfo,
    auth: AuthSession,
    JsonBody(req): JsonBody<PasswordAndCodeRequest>,
) -> AppResult<Json<RecoveryCodesResponse>> {
    service::require_password(&state, auth.user_id, &req.password).await?;
    let mut conn = state.db.acquire().await?;
    if !mfa::is_enabled(&mut conn, auth.user_id).await? {
        return Err(AppError::Conflict {
            code: "mfa_not_enabled",
            message: "Two-factor authentication is not enabled.",
            current_revision: None,
        });
    }
    drop(conn);
    service::require_mfa_if_enabled(&state, auth.user_id, Some(&req.code), &client).await?;
    let (codes, hashes) = mfa::generate_recovery_codes()?;
    let mut tx = state.db.begin().await?;
    mfa::replace_recovery_codes(&mut tx, auth.user_id, &hashes).await?;
    audit::record(&mut *tx, auth.user_id, events::MFA_RECOVERY_CODES_REGENERATED, &client).await?;
    tx.commit().await?;
    Ok(Json(RecoveryCodesResponse { recovery_codes: codes }))
}
