//! Application error type and the uniform JSON error envelope:
//!
//! ```json
//! { "error": { "code": "revision_conflict", "message": "…", "current_revision": 7 } }
//! ```
//!
//! Internal errors (database, mail, hashing) are logged server-side with a
//! correlation-free summary and returned to clients as a generic 500. Database
//! messages and stack traces are never exposed.

use axum::Json;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::Serialize;
use utoipa::ToSchema;

/// Error body returned by every failing endpoint.
#[derive(Debug, Serialize, ToSchema)]
pub struct ErrorBody {
    /// Error details.
    pub error: ErrorDetail,
}

/// Error details.
#[derive(Debug, Serialize, ToSchema)]
pub struct ErrorDetail {
    /// Stable machine-readable error code.
    #[schema(example = "validation_failed")]
    pub code: String,
    /// Human-readable message. Never contains secrets or internal details.
    pub message: String,
    /// Field-level validation problems, when applicable.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<FieldError>,
    /// Present on `revision_conflict`: the server's current revision.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub current_revision: Option<i64>,
}

/// A single invalid field.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct FieldError {
    /// Field name (JSON property).
    pub field: String,
    /// Problem description.
    pub message: String,
}

/// All errors a request handler can return.
#[derive(Debug, thiserror::Error)]
pub enum AppError {
    /// 400 — malformed request (unparseable body, bad query string).
    #[error("bad request: {1}")]
    BadRequest(&'static str, String),
    /// 422 — well-formed but semantically invalid input.
    #[error("validation failed")]
    Validation(Vec<FieldError>),
    /// 401 — missing, expired or revoked session.
    #[error("unauthorized")]
    Unauthorized,
    /// 401 — wrong email/password or MFA code.
    #[error("invalid credentials")]
    InvalidCredentials,
    /// 403 — authenticated but not allowed (code explains why).
    #[error("forbidden: {0}")]
    Forbidden(&'static str, &'static str),
    /// 404 — not found or not owned by the caller (indistinguishable on purpose).
    #[error("not found")]
    NotFound,
    /// 409 — state conflict.
    #[error("conflict: {code}")]
    Conflict {
        /// Error code.
        code: &'static str,
        /// Message.
        message: &'static str,
        /// Current revision for optimistic-concurrency conflicts.
        current_revision: Option<i64>,
    },
    /// 413 — payload too large.
    #[error("payload too large")]
    PayloadTooLarge,
    /// 429 — rate limit exceeded.
    #[error("rate limited")]
    RateLimited {
        /// Seconds until the client may retry.
        retry_after_secs: u64,
    },
    /// 503 — temporarily overloaded (e.g. too many concurrent password hashes).
    #[error("busy")]
    Busy,
    /// 500 — unexpected failure. The message is logged, never returned.
    #[error("internal error: {0}")]
    Internal(String),
}

impl AppError {
    /// Shorthand for a single-field validation error.
    pub fn field(field: &str, message: &str) -> Self {
        Self::Validation(vec![FieldError {
            field: field.to_owned(),
            message: message.to_owned(),
        }])
    }

    /// Wrap any displayable internal error.
    pub fn internal(context: &str, err: impl std::fmt::Display) -> Self {
        Self::Internal(format!("{context}: {err}"))
    }

    /// Optimistic-concurrency conflict.
    pub const fn revision_conflict(current_revision: i64) -> Self {
        Self::Conflict {
            code: "revision_conflict",
            message: "The object was modified by another client. Sync and retry.",
            current_revision: Some(current_revision),
        }
    }

    fn parts(&self) -> (StatusCode, &str, String) {
        match self {
            Self::BadRequest(code, msg) => (StatusCode::BAD_REQUEST, code, msg.clone()),
            Self::Validation(_) => (
                StatusCode::UNPROCESSABLE_ENTITY,
                "validation_failed",
                "The request contains invalid fields.".into(),
            ),
            Self::Unauthorized => (
                StatusCode::UNAUTHORIZED,
                "unauthorized",
                "Authentication required.".into(),
            ),
            Self::InvalidCredentials => (
                StatusCode::UNAUTHORIZED,
                "invalid_credentials",
                "The credentials are incorrect.".into(),
            ),
            Self::Forbidden(code, msg) => (StatusCode::FORBIDDEN, code, (*msg).to_owned()),
            Self::NotFound => (StatusCode::NOT_FOUND, "not_found", "The resource was not found.".into()),
            Self::Conflict { code, message, .. } => (StatusCode::CONFLICT, code, (*message).to_owned()),
            Self::PayloadTooLarge => (
                StatusCode::PAYLOAD_TOO_LARGE,
                "payload_too_large",
                "The request body is too large.".into(),
            ),
            Self::RateLimited { .. } => (
                StatusCode::TOO_MANY_REQUESTS,
                "rate_limited",
                "Too many requests. Try again later.".into(),
            ),
            Self::Busy => (
                StatusCode::SERVICE_UNAVAILABLE,
                "server_busy",
                "The server is busy. Try again in a moment.".into(),
            ),
            Self::Internal(_) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_error",
                "An unexpected error occurred.".into(),
            ),
        }
    }
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        if let Self::Internal(detail) = &self {
            tracing::error!(error = %detail, "internal error");
        }
        let (status, code, message) = self.parts();
        let body = ErrorBody {
            error: ErrorDetail {
                code: code.to_owned(),
                message,
                fields: match &self {
                    Self::Validation(fields) => fields.clone(),
                    _ => Vec::new(),
                },
                current_revision: match &self {
                    Self::Conflict { current_revision, .. } => *current_revision,
                    _ => None,
                },
            },
        };
        let mut response = (status, Json(body)).into_response();
        if matches!(self, Self::Busy) {
            response
                .headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from_static("2"));
        }
        if let Self::RateLimited { retry_after_secs } = self
            && let Ok(value) = HeaderValue::from_str(&retry_after_secs.to_string())
        {
            response.headers_mut().insert(header::RETRY_AFTER, value);
        }
        response
    }
}

impl From<sqlx::Error> for AppError {
    fn from(err: sqlx::Error) -> Self {
        Self::internal("database", err)
    }
}

impl From<validator::ValidationErrors> for AppError {
    fn from(errors: validator::ValidationErrors) -> Self {
        let mut fields: Vec<FieldError> = errors
            .field_errors()
            .into_iter()
            .flat_map(|(field, errs)| {
                errs.iter().map(move |e| FieldError {
                    field: field.to_string(),
                    message: e
                        .message
                        .as_ref()
                        .map_or_else(|| "is invalid".to_owned(), ToString::to_string),
                })
            })
            .collect();
        fields.sort_by(|a, b| a.field.cmp(&b.field));
        Self::Validation(fields)
    }
}

/// Handler result alias.
pub type AppResult<T> = Result<T, AppError>;
