//! Per-user security audit log.

pub mod handlers;

use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::PgExecutor;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::errors::AppResult;
use crate::middleware::client::ClientInfo;

/// Audit event names (stable identifiers shown to users).
pub mod events {
    /// Account registered.
    pub const ACCOUNT_CREATED: &str = "account_created";
    /// Email address verified.
    pub const EMAIL_VERIFIED: &str = "email_verified";
    /// Successful login.
    pub const LOGIN_SUCCEEDED: &str = "login_succeeded";
    /// Wrong password for an existing account.
    pub const LOGIN_FAILED: &str = "login_failed";
    /// Password accepted, MFA code requested.
    pub const LOGIN_MFA_CHALLENGED: &str = "login_mfa_challenged";
    /// Wrong MFA code.
    pub const LOGIN_MFA_FAILED: &str = "login_mfa_failed";
    /// MFA recovery code consumed.
    pub const MFA_RECOVERY_CODE_USED: &str = "mfa_recovery_code_used";
    /// Logout.
    pub const LOGOUT: &str = "logout";
    /// All sessions revoked.
    pub const LOGOUT_ALL: &str = "logout_all";
    /// Account password changed.
    pub const PASSWORD_CHANGED: &str = "password_changed";
    /// Password reset requested.
    pub const PASSWORD_RESET_REQUESTED: &str = "password_reset_requested";
    /// Password reset completed.
    pub const PASSWORD_RESET: &str = "password_reset";
    /// TOTP MFA enabled.
    pub const MFA_ENABLED: &str = "mfa_enabled";
    /// TOTP MFA disabled.
    pub const MFA_DISABLED: &str = "mfa_disabled";
    /// Recovery codes regenerated.
    pub const MFA_RECOVERY_CODES_REGENERATED: &str = "mfa_recovery_codes_regenerated";
    /// Session revoked.
    pub const SESSION_REVOKED: &str = "session_revoked";
    /// Device removed.
    pub const DEVICE_REMOVED: &str = "device_removed";
    /// Vault key envelope replaced (master password change).
    pub const KEY_ENVELOPE_UPDATED: &str = "key_envelope_updated";
    /// Profile updated.
    pub const ACCOUNT_UPDATED: &str = "account_updated";
}

/// Append an event.
pub async fn record<'e>(
    exec: impl PgExecutor<'e>,
    user_id: Uuid,
    event: &'static str,
    client: &ClientInfo,
) -> AppResult<()> {
    sqlx::query("INSERT INTO audit_logs (id, user_id, event, ip, user_agent) VALUES ($1, $2, $3, $4, $5)")
        .bind(Uuid::new_v4())
        .bind(user_id)
        .bind(event)
        .bind(client.ip.map(|ip| ip.to_string()))
        .bind(client.user_agent.as_deref())
        .execute(exec)
        .await?;
    Ok(())
}

/// Audit entry as returned to the account owner.
#[derive(Debug, Serialize, ToSchema, sqlx::FromRow)]
pub struct AuditLogEntry {
    /// Entry id.
    pub id: Uuid,
    /// Event name.
    pub event: String,
    /// Client IP at the time.
    pub ip: Option<String>,
    /// Client user agent at the time.
    pub user_agent: Option<String>,
    /// Timestamp.
    pub created_at: DateTime<Utc>,
}
