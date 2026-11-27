//! Session authentication extractors.
//!
//! The authenticated principal (user id, vault id) always comes from the
//! session row looked up by the hashed cookie token — never from the request
//! body or path. Every repository query is scoped by these ids.

use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use uuid::Uuid;

use crate::application::AppState;
use crate::errors::AppError;
use crate::infrastructure::tokens;
use crate::middleware::cookies;

/// How long an MFA-pending login may wait for its code.
pub const MFA_PENDING_TTL_SECS: i64 = 5 * 60;

/// An active, fully authenticated session.
#[derive(Debug, Clone)]
pub struct AuthSession {
    /// Session id.
    pub session_id: Uuid,
    /// Owner.
    pub user_id: Uuid,
    /// The owner's vault.
    pub vault_id: Uuid,
    /// Device the session belongs to.
    pub device_id: Option<Uuid>,
}

/// A login that passed the password check and awaits an MFA code.
#[derive(Debug, Clone)]
pub struct PendingMfaSession {
    /// Session id.
    pub session_id: Uuid,
    /// Owner.
    pub user_id: Uuid,
    /// Failed attempts so far.
    pub mfa_attempts: i32,
}

#[derive(sqlx::FromRow)]
struct SessionRow {
    id: Uuid,
    user_id: Uuid,
    device_id: Option<Uuid>,
    state: String,
    mfa_attempts: i32,
    created_at: DateTime<Utc>,
    last_seen_at: DateTime<Utc>,
    expires_at: DateTime<Utc>,
    vault_id: Uuid,
}

async fn load(parts: &Parts, state: &AppState) -> Result<SessionRow, AppError> {
    let token = cookies::get(&parts.headers, state.cookies.session).ok_or(AppError::Unauthorized)?;
    if !tokens::looks_valid(token) {
        return Err(AppError::Unauthorized);
    }
    let row: Option<SessionRow> = sqlx::query_as(
        "SELECT s.id, s.user_id, s.device_id, s.state, s.mfa_attempts, s.created_at, s.last_seen_at, s.expires_at, \
                v.id AS vault_id \
         FROM sessions s JOIN vaults v ON v.user_id = s.user_id \
         WHERE s.token_hash = $1",
    )
    .bind(tokens::hash(token).as_slice())
    .fetch_optional(&state.db)
    .await?;
    row.ok_or(AppError::Unauthorized)
}

async fn expire(state: &AppState, session_id: Uuid) -> AppError {
    if let Err(err) = sqlx::query("DELETE FROM sessions WHERE id = $1")
        .bind(session_id)
        .execute(&state.db)
        .await
    {
        return err.into();
    }
    AppError::Unauthorized
}

impl FromRequestParts<AppState> for AuthSession {
    type Rejection = AppError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Self::Rejection> {
        if let Some(cached) = parts.extensions.get::<Self>() {
            return Ok(cached.clone());
        }
        let row = load(parts, state).await?;
        if row.state != "active" {
            return Err(AppError::Unauthorized);
        }
        let now = Utc::now();
        let idle = ChronoDuration::from_std(state.config.session_idle_timeout)
            .map_err(|e| AppError::internal("idle timeout", e))?;
        if row.expires_at <= now || row.last_seen_at + idle <= now {
            return Err(expire(state, row.id).await);
        }
        // Touch at most once a minute to limit write load.
        if now - row.last_seen_at > ChronoDuration::seconds(60) {
            sqlx::query("UPDATE sessions SET last_seen_at = now() WHERE id = $1")
                .bind(row.id)
                .execute(&state.db)
                .await?;
            if let Some(device_id) = row.device_id {
                sqlx::query("UPDATE devices SET last_seen_at = now() WHERE id = $1")
                    .bind(device_id)
                    .execute(&state.db)
                    .await?;
            }
        }
        let session = Self {
            session_id: row.id,
            user_id: row.user_id,
            vault_id: row.vault_id,
            device_id: row.device_id,
        };
        parts.extensions.insert(session.clone());
        Ok(session)
    }
}

impl FromRequestParts<AppState> for PendingMfaSession {
    type Rejection = AppError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Self::Rejection> {
        let row = load(parts, state).await?;
        if row.state != "mfa_pending" {
            return Err(AppError::Unauthorized);
        }
        if row.created_at + ChronoDuration::seconds(MFA_PENDING_TTL_SECS) <= Utc::now() {
            return Err(expire(state, row.id).await);
        }
        Ok(Self {
            session_id: row.id,
            user_id: row.user_id,
            mfa_attempts: row.mfa_attempts,
        })
    }
}
