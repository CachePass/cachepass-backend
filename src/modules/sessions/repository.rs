//! SQL for `sessions`.

use chrono::{DateTime, Utc};
use sqlx::PgExecutor;
use uuid::Uuid;

use crate::errors::AppResult;

/// Active session with device label.
#[derive(Debug, sqlx::FromRow)]
pub struct SessionRow {
    /// Id.
    pub id: Uuid,
    /// Device id.
    pub device_id: Option<Uuid>,
    /// Device label.
    pub device_name: Option<String>,
    /// IP at creation.
    pub ip: Option<String>,
    /// User agent at creation.
    pub user_agent: Option<String>,
    /// Created.
    pub created_at: DateTime<Utc>,
    /// Last activity.
    pub last_seen_at: DateTime<Utc>,
    /// Absolute expiry.
    pub expires_at: DateTime<Utc>,
}

/// List a user's active, unexpired sessions.
pub async fn list_active<'e>(exec: impl PgExecutor<'e>, user_id: Uuid) -> AppResult<Vec<SessionRow>> {
    Ok(sqlx::query_as(
        "SELECT s.id, s.device_id, d.name AS device_name, s.ip, s.user_agent, s.created_at, s.last_seen_at, s.expires_at \
         FROM sessions s LEFT JOIN devices d ON d.id = s.device_id \
         WHERE s.user_id = $1 AND s.state = 'active' AND s.expires_at > now() \
         ORDER BY s.last_seen_at DESC",
    )
    .bind(user_id)
    .fetch_all(exec)
    .await?)
}

/// Delete one session owned by `user_id`.
pub async fn delete_owned<'e>(exec: impl PgExecutor<'e>, user_id: Uuid, session_id: Uuid) -> AppResult<bool> {
    let r = sqlx::query("DELETE FROM sessions WHERE id = $1 AND user_id = $2")
        .bind(session_id)
        .bind(user_id)
        .execute(exec)
        .await?;
    Ok(r.rows_affected() == 1)
}

/// Delete every session of a user.
pub async fn delete_all<'e>(exec: impl PgExecutor<'e>, user_id: Uuid) -> AppResult<()> {
    sqlx::query("DELETE FROM sessions WHERE user_id = $1")
        .bind(user_id)
        .execute(exec)
        .await?;
    Ok(())
}

/// Delete every session of a user except `keep`.
pub async fn delete_others<'e>(exec: impl PgExecutor<'e>, user_id: Uuid, keep: Uuid) -> AppResult<()> {
    sqlx::query("DELETE FROM sessions WHERE user_id = $1 AND id <> $2")
        .bind(user_id)
        .bind(keep)
        .execute(exec)
        .await?;
    Ok(())
}
