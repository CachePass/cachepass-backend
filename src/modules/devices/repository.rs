//! SQL for `devices`.

use chrono::{DateTime, Utc};
use sqlx::PgConnection;
use uuid::Uuid;

use crate::errors::AppResult;
use crate::infrastructure::tokens;
use crate::middleware::client::ClientInfo;

/// Resolve the caller's device for `user_id` from the presented device cookie,
/// or create a new device. Returns `(device_id, Some(new_cookie_value))` when a
/// new device cookie must be set.
pub async fn resolve_or_create(
    conn: &mut PgConnection,
    user_id: Uuid,
    presented_token: Option<&str>,
    client: &ClientInfo,
) -> AppResult<(Uuid, Option<String>)> {
    if let Some(token) = presented_token.filter(|t| tokens::looks_valid(t)) {
        let existing: Option<(Uuid,)> = sqlx::query_as(
            "UPDATE devices SET last_seen_at = now(), last_ip = $3, user_agent = $4, name = $5 \
             WHERE user_id = $1 AND token_hash = $2 RETURNING id",
        )
        .bind(user_id)
        .bind(tokens::hash(token).as_slice())
        .bind(client.ip.map(|ip| ip.to_string()))
        .bind(client.user_agent.as_deref())
        .bind(super::label_from_user_agent(client.user_agent.as_deref()))
        .fetch_optional(&mut *conn)
        .await?;
        if let Some((id,)) = existing {
            return Ok((id, None));
        }
    }
    let generated = tokens::generate()?;
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO devices (id, user_id, token_hash, name, user_agent, last_ip) VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(id)
    .bind(user_id)
    .bind(generated.hash.as_slice())
    .bind(super::label_from_user_agent(client.user_agent.as_deref()))
    .bind(client.user_agent.as_deref())
    .bind(client.ip.map(|ip| ip.to_string()))
    .execute(&mut *conn)
    .await?;
    Ok((id, Some(generated.token)))
}

/// Device row with its active session count.
#[derive(Debug, sqlx::FromRow)]
pub struct DeviceRow {
    /// Id.
    pub id: Uuid,
    /// Label.
    pub name: String,
    /// User agent.
    pub user_agent: Option<String>,
    /// Last IP.
    pub last_ip: Option<String>,
    /// First seen.
    pub created_at: DateTime<Utc>,
    /// Last seen.
    pub last_seen_at: DateTime<Utc>,
    /// Active sessions on this device.
    pub active_sessions: i64,
}

/// List a user's devices, most recently used first.
pub async fn list(conn: &mut PgConnection, user_id: Uuid) -> AppResult<Vec<DeviceRow>> {
    Ok(sqlx::query_as(
        "SELECT d.id, d.name, d.user_agent, d.last_ip, d.created_at, d.last_seen_at, \
                COUNT(s.id) FILTER (WHERE s.state = 'active' AND s.expires_at > now()) AS active_sessions \
         FROM devices d LEFT JOIN sessions s ON s.device_id = d.id \
         WHERE d.user_id = $1 GROUP BY d.id ORDER BY d.last_seen_at DESC",
    )
    .bind(user_id)
    .fetch_all(conn)
    .await?)
}

/// Delete a device owned by `user_id` (sessions cascade). Returns whether a row was deleted.
pub async fn delete(conn: &mut PgConnection, user_id: Uuid, device_id: Uuid) -> AppResult<bool> {
    let result = sqlx::query("DELETE FROM devices WHERE id = $1 AND user_id = $2")
        .bind(device_id)
        .bind(user_id)
        .execute(conn)
        .await?;
    Ok(result.rows_affected() == 1)
}
