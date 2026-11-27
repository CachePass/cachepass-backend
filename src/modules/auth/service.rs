//! Authentication business rules. Handlers parse HTTP and apply cookies;
//! everything that decides *what happens* lives here.

use uuid::Uuid;

use super::dto::{LoginStatus, RegisterRequest};
use super::emails;
use super::mfa::{self, AcceptedCode};
use super::tokens::{self as email_tokens, TokenKind};
use crate::application::AppState;
use crate::domain::{AccountPassword, Email};
use crate::errors::{AppError, AppResult};
use crate::middleware::auth::{AuthSession, PendingMfaSession};
use crate::middleware::client::ClientInfo;
use crate::modules::audit::{self, events};
use crate::modules::devices::repository as devices;
use crate::modules::sessions::{self, IssuedCookies, SessionState, repository as session_repo};
use crate::modules::users::{AccountDto, repository as users, service as account_service};
use crate::modules::vault::repository as vaults;

/// Failed MFA attempts allowed per pending login before it is discarded.
pub const MAX_MFA_ATTEMPTS: i32 = 5;

/// Register a user and their vault. Responds identically whether or not the
/// email already exists (no account enumeration).
pub async fn register(state: &AppState, req: RegisterRequest, client: &ClientInfo) -> AppResult<()> {
    if !state.config.registration_enabled {
        return Err(AppError::Forbidden(
            "registration_disabled",
            "Registration is disabled on this server.",
        ));
    }
    let email = Email::parse(&req.email)?;
    AccountPassword::validate("password", &req.password)?;
    let envelope = req.key_envelope.validate()?;

    // Hash before checking existence so both paths cost the same.
    let password_hash = state.hasher.hash(&req.password).await?;
    let user_id = Uuid::new_v4();

    let mut tx = state.db.begin().await?;
    // Check the client-chosen vault id FIRST, so the response to a taken id is
    // the same whether or not the email exists (no enumeration oracle).
    if vaults::get(&mut *tx, req.vault_id).await?.is_some() {
        return Err(vault_id_conflict());
    }
    if !users::insert(&mut *tx, user_id, email.as_str(), &password_hash).await? {
        tx.rollback().await?;
        state
            .mailer
            .send_in_background(emails::already_registered(&state.config.public_url, email.as_str()));
        return Ok(());
    }
    if !vaults::insert(&mut tx, req.vault_id, user_id, &envelope).await? {
        return Err(vault_id_conflict());
    }
    let token = if state.config.require_email_verification {
        Some(email_tokens::issue(&mut tx, TokenKind::EmailVerification, user_id).await?)
    } else {
        users::mark_verified(&mut *tx, user_id).await?;
        None
    };
    audit::record(&mut *tx, user_id, events::ACCOUNT_CREATED, client).await?;
    tx.commit().await?;

    if let Some(token) = token {
        state
            .mailer
            .send_in_background(emails::verification(&state.config.public_url, email.as_str(), &token));
    }
    Ok(())
}

const fn vault_id_conflict() -> AppError {
    AppError::Conflict {
        code: "vault_id_conflict",
        message: "Generate a new vault id and retry.",
        current_revision: None,
    }
}

/// Result of a successful password check.
pub struct LoginOutcome {
    /// Authenticated or MFA required.
    pub status: LoginStatus,
    /// Account when authenticated.
    pub account: Option<AccountDto>,
    /// Cookies to set.
    pub cookies: IssuedCookies,
}

/// Verify email + account password and open a session (or an MFA-pending one).
pub async fn login(
    state: &AppState,
    email: &str,
    password: &str,
    device_cookie: Option<&str>,
    client: &ClientInfo,
) -> AppResult<LoginOutcome> {
    AccountPassword::check_presented(password)?;
    let email = Email::parse(email).map_err(|_| AppError::InvalidCredentials)?;
    let user = users::find_by_email(&state.db, email.as_str()).await?;
    let valid = state
        .hasher
        .verify(password, user.as_ref().map(|u| u.password_hash.as_str()))
        .await?;
    let user = match user {
        Some(user) if valid => user,
        Some(user) => {
            audit::record(&state.db, user.id, events::LOGIN_FAILED, client).await?;
            return Err(AppError::InvalidCredentials);
        }
        None => return Err(AppError::InvalidCredentials),
    };
    if state.config.require_email_verification && user.email_verified_at.is_none() {
        return Err(AppError::Forbidden(
            "email_not_verified",
            "Verify your email address before signing in.",
        ));
    }

    let mut tx = state.db.begin().await?;
    let (device_id, device_token) = devices::resolve_or_create(&mut tx, user.id, device_cookie, client).await?;
    let mfa_enabled = mfa::is_enabled(&mut tx, user.id).await?;
    let session_state = if mfa_enabled {
        SessionState::MfaPending
    } else {
        SessionState::Active
    };
    let session_token = sessions::issue(&mut tx, state, user.id, device_id, session_state, client).await?;
    let event = if mfa_enabled {
        events::LOGIN_MFA_CHALLENGED
    } else {
        events::LOGIN_SUCCEEDED
    };
    audit::record(&mut *tx, user.id, event, client).await?;
    tx.commit().await?;

    let cookies = IssuedCookies {
        session_token: Some(session_token),
        device_token,
    };
    if mfa_enabled {
        return Ok(LoginOutcome {
            status: LoginStatus::MfaRequired,
            account: None,
            cookies,
        });
    }
    let account = account_service::account(state, user.id).await?;
    Ok(LoginOutcome {
        status: LoginStatus::Authenticated,
        account: Some(account),
        cookies,
    })
}

/// Complete an MFA-pending login. The session token is rotated on success.
pub async fn login_mfa(
    state: &AppState,
    pending: &PendingMfaSession,
    code: &str,
    client: &ClientInfo,
) -> AppResult<(AccountDto, IssuedCookies)> {
    // Reserve an attempt atomically BEFORE verifying, so concurrent requests
    // cannot all observe the same counter and exceed the cap.
    let reserved: Option<(i32,)> = sqlx::query_as(
        "UPDATE sessions SET mfa_attempts = mfa_attempts + 1 \
         WHERE id = $1 AND state = 'mfa_pending' AND mfa_attempts < $2 RETURNING mfa_attempts",
    )
    .bind(pending.session_id)
    .bind(MAX_MFA_ATTEMPTS)
    .fetch_optional(&state.db)
    .await?;
    let Some((attempt,)) = reserved else {
        sqlx::query("DELETE FROM sessions WHERE id = $1 AND state = 'mfa_pending'")
            .bind(pending.session_id)
            .execute(&state.db)
            .await?;
        return Err(AppError::Unauthorized);
    };

    let mut tx = state.db.begin().await?;
    let method = mfa::load(&mut tx, pending.user_id)
        .await?
        .filter(|m| m.enabled_at.is_some());
    let Some(method) = method else {
        return Err(AppError::Unauthorized);
    };
    match mfa::verify_and_consume(&mut tx, state, pending.user_id, &method, code, true).await? {
        Some(accepted) => {
            let token = sessions::rotate_to_active(&mut tx, state, pending.session_id).await?;
            if accepted == AcceptedCode::Recovery {
                audit::record(&mut *tx, pending.user_id, events::MFA_RECOVERY_CODE_USED, client).await?;
            }
            audit::record(&mut *tx, pending.user_id, events::LOGIN_SUCCEEDED, client).await?;
            tx.commit().await?;
            let account = account_service::account(state, pending.user_id).await?;
            Ok((
                account,
                IssuedCookies {
                    session_token: Some(token),
                    device_token: None,
                },
            ))
        }
        None => {
            if attempt >= MAX_MFA_ATTEMPTS {
                sqlx::query("DELETE FROM sessions WHERE id = $1")
                    .bind(pending.session_id)
                    .execute(&mut *tx)
                    .await?;
            }
            audit::record(&mut *tx, pending.user_id, events::LOGIN_MFA_FAILED, client).await?;
            tx.commit().await?;
            Err(AppError::InvalidCredentials)
        }
    }
}

/// End the current session.
pub async fn logout(state: &AppState, auth: &AuthSession, client: &ClientInfo) -> AppResult<()> {
    let mut tx = state.db.begin().await?;
    session_repo::delete_owned(&mut *tx, auth.user_id, auth.session_id).await?;
    audit::record(&mut *tx, auth.user_id, events::LOGOUT, client).await?;
    tx.commit().await?;
    Ok(())
}

/// End every session of the user, including the current one.
pub async fn logout_all(state: &AppState, auth: &AuthSession, client: &ClientInfo) -> AppResult<()> {
    let mut tx = state.db.begin().await?;
    session_repo::delete_all(&mut *tx, auth.user_id).await?;
    audit::record(&mut *tx, auth.user_id, events::LOGOUT_ALL, client).await?;
    tx.commit().await?;
    Ok(())
}

/// Redeem an email verification token.
pub async fn verify_email(state: &AppState, token: &str, client: &ClientInfo) -> AppResult<()> {
    let mut tx = state.db.begin().await?;
    let user_id = email_tokens::consume(&mut tx, TokenKind::EmailVerification, token)
        .await?
        .ok_or_else(|| AppError::BadRequest("invalid_token", "The link is invalid or has expired.".into()))?;
    users::mark_verified(&mut *tx, user_id).await?;
    audit::record(&mut *tx, user_id, events::EMAIL_VERIFIED, client).await?;
    tx.commit().await?;
    Ok(())
}

/// Re-send the verification email if the account exists and is unverified.
pub async fn resend_verification(state: &AppState, email: &str) -> AppResult<()> {
    let Ok(email) = Email::parse(email) else { return Ok(()) };
    let Some(user) = users::find_by_email(&state.db, email.as_str()).await? else {
        return Ok(());
    };
    if user.email_verified_at.is_some() || !state.config.require_email_verification {
        return Ok(());
    }
    let mut tx = state.db.begin().await?;
    let token = email_tokens::issue(&mut tx, TokenKind::EmailVerification, user.id).await?;
    tx.commit().await?;
    state
        .mailer
        .send_in_background(emails::verification(&state.config.public_url, &user.email, &token));
    Ok(())
}

/// Send a password reset link if the account exists.
pub async fn forgot_password(state: &AppState, email: &str, client: &ClientInfo) -> AppResult<()> {
    let Ok(email) = Email::parse(email) else { return Ok(()) };
    let Some(user) = users::find_by_email(&state.db, email.as_str()).await? else {
        return Ok(());
    };
    let mut tx = state.db.begin().await?;
    let token = email_tokens::issue(&mut tx, TokenKind::PasswordReset, user.id).await?;
    audit::record(&mut *tx, user.id, events::PASSWORD_RESET_REQUESTED, client).await?;
    tx.commit().await?;
    state
        .mailer
        .send_in_background(emails::password_reset(&state.config.public_url, &user.email, &token));
    Ok(())
}

/// Reset the ACCOUNT password with a token. Revokes all sessions. The vault
/// (protected by the master password) is untouched and stays encrypted.
pub async fn reset_password(state: &AppState, token: &str, password: &str, client: &ClientInfo) -> AppResult<()> {
    AccountPassword::validate("password", password)?;
    let mut tx = state.db.begin().await?;
    // Check the token before spending an Argon2 hash on the request. If hashing
    // fails the transaction rolls back and the token stays valid.
    let user_id = email_tokens::consume(&mut tx, TokenKind::PasswordReset, token)
        .await?
        .ok_or_else(|| AppError::BadRequest("invalid_token", "The link is invalid or has expired.".into()))?;
    let hash = state.hasher.hash(password).await?;
    users::set_password(&mut *tx, user_id, &hash).await?;
    // Possession of the mailbox was just proven.
    users::mark_verified(&mut *tx, user_id).await?;
    session_repo::delete_all(&mut *tx, user_id).await?;
    audit::record(&mut *tx, user_id, events::PASSWORD_RESET, client).await?;
    tx.commit().await?;
    Ok(())
}

/// Verify the caller's account password for a sensitive action.
pub async fn require_password(state: &AppState, user_id: Uuid, password: &str) -> AppResult<()> {
    state
        .limiter
        .check(crate::middleware::rate_limit::SENSITIVE_USER, &user_id.to_string())?;
    AccountPassword::check_presented(password)?;
    let user = users::find_by_id(&state.db, user_id)
        .await?
        .ok_or(AppError::Unauthorized)?;
    if state.hasher.verify(password, Some(&user.password_hash)).await? {
        Ok(())
    } else {
        Err(AppError::InvalidCredentials)
    }
}

/// Change the account password. Other sessions are revoked and the current
/// session token is rotated.
pub async fn change_password(
    state: &AppState,
    auth: &AuthSession,
    current: &str,
    new: &str,
    client: &ClientInfo,
) -> AppResult<IssuedCookies> {
    require_password(state, auth.user_id, current).await?;
    AccountPassword::validate("new_password", new)?;
    if current == new {
        return Err(AppError::field("new_password", "must differ from the current password"));
    }
    let hash = state.hasher.hash(new).await?;
    let mut tx = state.db.begin().await?;
    users::set_password(&mut *tx, auth.user_id, &hash).await?;
    session_repo::delete_others(&mut *tx, auth.user_id, auth.session_id).await?;
    let token = sessions::rotate_to_active(&mut tx, state, auth.session_id).await?;
    audit::record(&mut *tx, auth.user_id, events::PASSWORD_CHANGED, client).await?;
    tx.commit().await?;
    Ok(IssuedCookies {
        session_token: Some(token),
        device_token: None,
    })
}

/// Require a valid MFA code if MFA is enabled (used by account deletion and MFA changes).
pub async fn require_mfa_if_enabled(
    state: &AppState,
    user_id: Uuid,
    code: Option<&str>,
    client: &ClientInfo,
) -> AppResult<()> {
    let mut tx = state.db.begin().await?;
    let Some(method) = mfa::load(&mut tx, user_id).await?.filter(|m| m.enabled_at.is_some()) else {
        return Ok(());
    };
    let code = code.ok_or_else(|| AppError::field("code", "a two-factor code is required"))?;
    let accepted = mfa::verify_and_consume(&mut tx, state, user_id, &method, code, true).await?;
    match accepted {
        Some(kind) => {
            if kind == AcceptedCode::Recovery {
                audit::record(&mut *tx, user_id, events::MFA_RECOVERY_CODE_USED, client).await?;
            }
            tx.commit().await?;
            Ok(())
        }
        None => Err(AppError::InvalidCredentials),
    }
}
