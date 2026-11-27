//! `/api/v1/devices`.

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

/// A device that has signed in to the account.
#[derive(Debug, Serialize, ToSchema)]
pub struct DeviceDto {
    /// Device id.
    pub id: Uuid,
    /// Label derived from the user agent.
    pub name: String,
    /// Last user agent.
    pub user_agent: Option<String>,
    /// Last IP address.
    pub last_ip: Option<String>,
    /// First sign-in.
    pub created_at: DateTime<Utc>,
    /// Last activity.
    pub last_seen_at: DateTime<Utc>,
    /// Number of active sessions.
    pub active_sessions: i64,
    /// Whether this is the caller's current device.
    pub current: bool,
}

/// List devices.
#[utoipa::path(get, path = "/api/v1/devices", tag = "devices",
    responses((status = 200, body = [DeviceDto]), (status = 401, body = crate::errors::ErrorBody)))]
pub async fn list(State(state): State<AppState>, auth: AuthSession) -> AppResult<Json<Vec<DeviceDto>>> {
    let mut conn = state.db.acquire().await?;
    let rows = repository::list(&mut conn, auth.user_id).await?;
    Ok(Json(
        rows.into_iter()
            .map(|r| DeviceDto {
                current: Some(r.id) == auth.device_id,
                id: r.id,
                name: r.name,
                user_agent: r.user_agent,
                last_ip: r.last_ip,
                created_at: r.created_at,
                last_seen_at: r.last_seen_at,
                active_sessions: r.active_sessions,
            })
            .collect(),
    ))
}

/// Remove a device and revoke all of its sessions.
#[utoipa::path(delete, path = "/api/v1/devices/{id}", tag = "devices", params(("id" = Uuid, Path)),
    responses((status = 204), (status = 404, body = crate::errors::ErrorBody)))]
pub async fn delete(
    State(state): State<AppState>,
    auth: AuthSession,
    client: ClientInfo,
    PathParam(id): PathParam<Uuid>,
) -> AppResult<(StatusCode, HeaderMap)> {
    let mut tx = state.db.begin().await?;
    if !repository::delete(&mut tx, auth.user_id, id).await? {
        return Err(AppError::NotFound);
    }
    audit::record(&mut *tx, auth.user_id, events::DEVICE_REMOVED, &client).await?;
    tx.commit().await?;
    let mut headers = HeaderMap::new();
    if Some(id) == auth.device_id
        && let Some(v) = state.cookies.clear(state.cookies.session)
    {
        headers.append(header::SET_COOKIE, v);
    }
    Ok((StatusCode::NO_CONTENT, headers))
}
