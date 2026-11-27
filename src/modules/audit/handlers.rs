//! `GET /api/v1/audit-logs`.

use crate::middleware::extract::QueryParams;
use axum::Json;
use axum::extract::State;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};

use super::AuditLogEntry;
use crate::application::AppState;
use crate::errors::{AppError, AppResult};
use crate::middleware::auth::AuthSession;

/// Query parameters.
#[derive(Debug, Deserialize, IntoParams)]
pub struct AuditQuery {
    /// Page size (1–100, default 50).
    pub limit: Option<i64>,
    /// Return entries strictly older than this timestamp (cursor).
    pub before: Option<DateTime<Utc>>,
}

/// A page of audit entries, newest first.
#[derive(Debug, Serialize, ToSchema)]
pub struct AuditLogPage {
    /// Entries.
    pub entries: Vec<AuditLogEntry>,
    /// Pass as `before` to fetch the next page; null when exhausted.
    pub next_before: Option<DateTime<Utc>>,
}

/// List the caller's recent security events.
#[utoipa::path(get, path = "/api/v1/audit-logs", tag = "account", params(AuditQuery),
    responses((status = 200, body = AuditLogPage), (status = 401, body = crate::errors::ErrorBody)))]
pub async fn list(
    State(state): State<AppState>,
    auth: AuthSession,
    QueryParams(query): QueryParams<AuditQuery>,
) -> AppResult<Json<AuditLogPage>> {
    let limit = query.limit.unwrap_or(50);
    if !(1..=100).contains(&limit) {
        return Err(AppError::field("limit", "must be between 1 and 100"));
    }
    let entries: Vec<AuditLogEntry> = sqlx::query_as(
        "SELECT id, event, ip, user_agent, created_at FROM audit_logs \
         WHERE user_id = $1 AND ($2::timestamptz IS NULL OR created_at < $2) \
         ORDER BY created_at DESC LIMIT $3",
    )
    .bind(auth.user_id)
    .bind(query.before)
    .bind(limit)
    .fetch_all(&state.db)
    .await?;
    let next_before = if entries.len() == usize::try_from(limit).unwrap_or(0) {
        entries.last().map(|e| e.created_at)
    } else {
        None
    };
    Ok(Json(AuditLogPage { entries, next_before }))
}
