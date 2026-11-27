//! Sessions: issuance, rotation, listing and revocation.

pub mod handlers;
pub mod repository;

use axum::http::{HeaderMap, header};
use chrono::{Duration as ChronoDuration, Utc};
use sqlx::PgConnection;
use uuid::Uuid;

use crate::application::AppState;
use crate::errors::{AppError, AppResult};
use crate::infrastructure::tokens;
use crate::middleware::auth::MFA_PENDING_TTL_SECS;
use crate::middleware::client::ClientInfo;
use crate::middleware::cookies::DEVICE_MAX_AGE_SECS;

/// Session state stored in `sessions.state`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionState {
    /// Fully authenticated.
    Active,
    /// Password verified; waiting for an MFA code.
    MfaPending,
}

impl SessionState {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::MfaPending => "mfa_pending",
        }
    }
}

/// Cookies to set after issuing or rotating a session.
#[derive(Debug, Default)]
pub struct IssuedCookies {
    /// New session token.
    pub session_token: Option<String>,
    /// New device token (first login from this browser for this user).
    pub device_token: Option<String>,
}

impl IssuedCookies {
    /// Append `Set-Cookie` headers.
    pub fn apply(&self, state: &AppState, headers: &mut HeaderMap) {
        let names = &state.cookies;
        if let Some(token) = &self.session_token
            && let Some(v) = names.build(
                names.session,
                token,
                Some(state.config.session_absolute_timeout.as_secs()),
            )
        {
            headers.append(header::SET_COOKIE, v);
        }
        if let Some(token) = &self.device_token
            && let Some(v) = names.build(names.device, token, Some(DEVICE_MAX_AGE_SECS))
        {
            headers.append(header::SET_COOKIE, v);
        }
    }
}

fn expiry(state: &AppState, session_state: SessionState) -> AppResult<chrono::DateTime<Utc>> {
    let lifetime = match session_state {
        SessionState::Active => ChronoDuration::from_std(state.config.session_absolute_timeout)
            .map_err(|e| AppError::internal("session lifetime", e))?,
        SessionState::MfaPending => ChronoDuration::seconds(MFA_PENDING_TTL_SECS),
    };
    Ok(Utc::now() + lifetime)
}

/// Create a session and return its cookie token.
pub async fn issue(
    conn: &mut PgConnection,
    state: &AppState,
    user_id: Uuid,
    device_id: Uuid,
    session_state: SessionState,
    client: &ClientInfo,
) -> AppResult<String> {
    let token = tokens::generate()?;
    sqlx::query(
        "INSERT INTO sessions (id, user_id, device_id, token_hash, state, ip, user_agent, expires_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
    )
    .bind(Uuid::new_v4())
    .bind(user_id)
    .bind(device_id)
    .bind(token.hash.as_slice())
    .bind(session_state.as_str())
    .bind(client.ip.map(|ip| ip.to_string()))
    .bind(client.user_agent.as_deref())
    .bind(expiry(state, session_state)?)
    .execute(conn)
    .await?;
    Ok(token.token)
}

/// Replace a session's token (prevents fixation after privilege changes such
/// as completing MFA or changing the password) and mark it active.
pub async fn rotate_to_active(conn: &mut PgConnection, state: &AppState, session_id: Uuid) -> AppResult<String> {
    let token = tokens::generate()?;
    sqlx::query(
        "UPDATE sessions SET token_hash = $2, state = 'active', mfa_attempts = 0, last_seen_at = now(), \
                expires_at = $3 WHERE id = $1",
    )
    .bind(session_id)
    .bind(token.hash.as_slice())
    .bind(expiry(state, SessionState::Active)?)
    .execute(conn)
    .await?;
    Ok(token.token)
}
