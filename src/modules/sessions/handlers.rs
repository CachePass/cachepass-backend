//! `/api/v1/sessions`.

use crate::middleware::extract::PathParam;
use axum::Json;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, header};
use chrono::{DateTime, Utc};
use serde::Serialize;
use utoipa::ToSchema;
use uuid::Uuid;

use super::repository;
use crate::application::AppState;
use crate::errors::{AppError, AppResult};
use crate::middleware::auth::AuthSession;
use crate::middleware::client::ClientInfo;
use crate::modules::audit::{self, events};

/// An active login session.
#[derive(Debug, Serialize, ToSchema)]
pub struct SessionDto {
    /// Session id.
    pub id: Uuid,
    /// Device id.
    pub device_id: Option<Uuid>,
    /// Device label.
    pub device_name: Option<String>,
    /// IP address at sign-in.
    pub ip: Option<String>,
    /// User agent at sign-in.
    pub user_agent: Option<String>,
    /// Sign-in time.
    pub created_at: DateTime<Utc>,
    /// Last activity.
    pub last_seen_at: DateTime<Utc>,
    /// Absolute expiry.
    pub expires_at: DateTime<Utc>,
    /// Whether this is the session making the request.
    pub current: bool,
}

/// List active sessions.
#[utoipa::path(get, path = "/api/v1/sessions", tag = "sessions",
    responses((status = 200, body = [SessionDto]), (status = 401, body = crate::errors::ErrorBody)))]
pub async fn list(State(state): State<AppState>, auth: AuthSession) -> AppResult<Json<Vec<SessionDto>>> {
    let rows = repository::list_active(&state.db, auth.user_id).await?;
    Ok(Json(
        rows.into_iter()
            .map(|r| SessionDto {
                current: r.id == auth.session_id,
                id: r.id,
                device_id: r.device_id,
                device_name: r.device_name,
                ip: r.ip,
                user_agent: r.user_agent,
                created_at: r.created_at,
                last_seen_at: r.last_seen_at,
                expires_at: r.expires_at,
            })
            .collect(),
    ))
}

/// Revoke a session.
#[utoipa::path(delete, path = "/api/v1/sessions/{id}", tag = "sessions", params(("id" = Uuid, Path)),
    responses((status = 204), (status = 404, body = crate::errors::ErrorBody)))]
pub async fn delete(
    State(state): State<AppState>,
    auth: AuthSession,
    client: ClientInfo,
    PathParam(id): PathParam<Uuid>,
) -> AppResult<(StatusCode, HeaderMap)> {
    let mut tx = state.db.begin().await?;
    if !repository::delete_owned(&mut *tx, auth.user_id, id).await? {
        return Err(AppError::NotFound);
    }
    audit::record(&mut *tx, auth.user_id, events::SESSION_REVOKED, &client).await?;
    tx.commit().await?;
    let mut headers = HeaderMap::new();
    if id == auth.session_id
        && let Some(v) = state.cookies.clear(state.cookies.session)
    {
        headers.append(header::SET_COOKIE, v);
    }
    Ok((StatusCode::NO_CONTENT, headers))
}
