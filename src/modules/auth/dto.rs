//! Auth request/response types.

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use crate::modules::users::AccountDto;
use crate::modules::vault::dto::KeyEnvelopeInput;

/// `GET /auth/csrf` response. Send `token` in the `X-CSRF-Token` header on
/// every POST/PUT/PATCH/DELETE.
#[derive(Debug, Serialize, ToSchema)]
pub struct CsrfResponse {
    /// CSRF token.
    pub token: String,
}

/// `POST /auth/register` body.
#[derive(Debug, Deserialize, ToSchema)]
pub struct RegisterRequest {
    /// Email address (login identifier).
    pub email: String,
    /// Account password (12–256 characters). Must differ from the master
    /// password, which is never sent.
    pub password: String,
    /// Client-generated vault id (bound into the wrapped key's AAD).
    pub vault_id: Uuid,
    /// Vault key wrapped under the master-password-derived KEK.
    pub key_envelope: KeyEnvelopeInput,
}

/// Generic acknowledgement.
#[derive(Debug, Serialize, ToSchema)]
pub struct MessageResponse {
    /// Message for display.
    pub message: String,
}

impl MessageResponse {
    /// Build from a static message.
    pub fn new(message: &str) -> Self {
        Self {
            message: message.to_owned(),
        }
    }
}

/// `POST /auth/login` body.
#[derive(Debug, Deserialize, ToSchema)]
pub struct LoginRequest {
    /// Email address.
    pub email: String,
    /// Account password.
    pub password: String,
}

/// Login outcome.
#[derive(Debug, Serialize, ToSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum LoginStatus {
    /// Session is active.
    Authenticated,
    /// Submit a TOTP or recovery code to `POST /auth/login/mfa`.
    MfaRequired,
}

/// `POST /auth/login` and `POST /auth/login/mfa` response.
#[derive(Debug, Serialize, ToSchema)]
pub struct LoginResponse {
    /// Outcome.
    pub status: LoginStatus,
    /// The account, when authenticated.
    pub account: Option<AccountDto>,
}

/// `POST /auth/login/mfa` body.
#[derive(Debug, Deserialize, ToSchema)]
pub struct MfaCodeRequest {
    /// 6-digit TOTP code or a recovery code.
    pub code: String,
}

/// Body carrying a single-use token from an email link.
#[derive(Debug, Deserialize, ToSchema)]
pub struct TokenRequest {
    /// Token from the link.
    pub token: String,
}

/// Body carrying an email address.
#[derive(Debug, Deserialize, ToSchema)]
pub struct EmailRequest {
    /// Email address.
    pub email: String,
}

/// `POST /auth/reset-password` body.
#[derive(Debug, Deserialize, ToSchema)]
pub struct ResetPasswordRequest {
    /// Token from the reset email.
    pub token: String,
    /// New account password.
    pub password: String,
}

/// `POST /auth/change-password` body.
#[derive(Debug, Deserialize, ToSchema)]
pub struct ChangePasswordRequest {
    /// Current account password.
    pub current_password: String,
    /// New account password.
    pub new_password: String,
}

/// Body for actions that require the account password.
#[derive(Debug, Deserialize, ToSchema)]
pub struct PasswordRequest {
    /// Current account password.
    pub password: String,
}

/// Body for actions that require the account password and an MFA code.
#[derive(Debug, Deserialize, ToSchema)]
pub struct PasswordAndCodeRequest {
    /// Current account password.
    pub password: String,
    /// TOTP or recovery code.
    pub code: String,
}

/// TOTP enrolment data. Shown once; the secret is stored encrypted.
#[derive(Debug, Serialize, ToSchema)]
pub struct MfaSetupResponse {
    /// Base32 secret for manual entry.
    pub secret: String,
    /// `otpauth://` URI for QR codes.
    pub otpauth_uri: String,
}

/// Freshly generated recovery codes. Shown once; stored hashed.
#[derive(Debug, Serialize, ToSchema)]
pub struct RecoveryCodesResponse {
    /// Single-use recovery codes.
    pub recovery_codes: Vec<String>,
}
