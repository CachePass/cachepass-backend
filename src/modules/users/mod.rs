//! Users and the account endpoints (`/api/v1/account`).

pub mod handlers;
pub mod repository;
pub mod service;

use chrono::{DateTime, Utc};
use serde::Serialize;
use utoipa::ToSchema;
use uuid::Uuid;

/// The authenticated account, as returned by `GET /auth/me` and `GET /account`.
#[derive(Debug, Serialize, ToSchema)]
pub struct AccountDto {
    /// User id.
    pub id: Uuid,
    /// Normalised email address.
    pub email: String,
    /// Optional display name.
    pub name: Option<String>,
    /// Whether the email address has been verified.
    pub email_verified: bool,
    /// Whether TOTP MFA is enabled for login.
    pub mfa_enabled: bool,
    /// The user's vault id.
    pub vault_id: Uuid,
    /// Account creation time.
    pub created_at: DateTime<Utc>,
}
