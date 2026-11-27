//! `/api/v1/account`.

use axum::Json;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, header};
use serde::Deserialize;
use utoipa::ToSchema;

use super::{AccountDto, service};
use crate::application::AppState;
use crate::errors::{AppResult, ErrorBody};
use crate::middleware::auth::AuthSession;
use crate::middleware::client::ClientInfo;
use crate::middleware::extract::JsonBody;

/// `PATCH /account` body.
#[derive(Debug, Deserialize, ToSchema)]
pub struct UpdateAccountRequest {
    /// Display name (≤ 100 characters); empty or null clears it.
    pub name: Option<String>,
}

/// `DELETE /account` body.
#[derive(Debug, Deserialize, ToSchema)]
pub struct DeleteAccountRequest {
    /// Current account password.
    pub password: String,
    /// TOTP or recovery code (required when MFA is enabled).
    pub code: Option<String>,
}

/// Get the account.
#[utoipa::path(get, path = "/api/v1/account", tag = "account",
    responses((status = 200, body = AccountDto), (status = 401, body = ErrorBody)))]
pub async fn get(State(state): State<AppState>, auth: AuthSession) -> AppResult<Json<AccountDto>> {
    Ok(Json(service::account(&state, auth.user_id).await?))
}

/// Update profile fields.
#[utoipa::path(patch, path = "/api/v1/account", tag = "account", request_body = UpdateAccountRequest,
    responses((status = 200, body = AccountDto), (status = 422, body = ErrorBody)))]
pub async fn update(
    State(state): State<AppState>,
    auth: AuthSession,
    client: ClientInfo,
    JsonBody(req): JsonBody<UpdateAccountRequest>,
) -> AppResult<Json<AccountDto>> {
    Ok(Json(
        service::update_name(&state, &auth, req.name.as_deref(), &client).await?,
    ))
}

/// Permanently delete the account and vault. Irreversible.
#[utoipa::path(delete, path = "/api/v1/account", tag = "account", request_body = DeleteAccountRequest,
    responses((status = 204), (status = 401, body = ErrorBody), (status = 422, body = ErrorBody)))]
pub async fn delete(
    State(state): State<AppState>,
    auth: AuthSession,
    client: ClientInfo,
    JsonBody(req): JsonBody<DeleteAccountRequest>,
) -> AppResult<(StatusCode, HeaderMap)> {
    service::delete(&state, &auth, &req.password, req.code.as_deref(), &client).await?;
    let mut headers = HeaderMap::new();
    for name in [state.cookies.session, state.cookies.device] {
        if let Some(v) = state.cookies.clear(name) {
            headers.append(header::SET_COOKIE, v);
        }
    }
    Ok((StatusCode::NO_CONTENT, headers))
}
