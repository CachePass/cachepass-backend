//! CSRF protection for state-changing requests (defence in depth on top of
//! `SameSite=Strict` cookies):
//!
//! 1. `Origin`, when present, must be an allowed origin. Without `Origin`,
//!    `Sec-Fetch-Site` (when present) must be `same-origin` or `none`.
//! 2. `X-CSRF-Token` must equal the CSRF cookie (double submit, compared in
//!    constant time). The token is issued by `GET /api/v1/auth/csrf`.

use axum::extract::{Request, State};
use axum::http::Method;
use axum::middleware::Next;
use axum::response::Response;
use subtle::ConstantTimeEq;

use crate::application::AppState;
use crate::errors::AppError;
use crate::middleware::cookies;

/// Request header carrying the CSRF token.
pub const CSRF_HEADER: &str = "x-csrf-token";

fn is_safe(method: &Method) -> bool {
    matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS)
}

/// Axum middleware enforcing the rules above on unsafe methods.
pub async fn enforce(State(state): State<AppState>, request: Request, next: Next) -> Result<Response, AppError> {
    if is_safe(request.method()) {
        return Ok(next.run(request).await);
    }
    let headers = request.headers();

    if let Some(origin) = headers.get("origin") {
        let origin = origin.to_str().unwrap_or_default();
        if !state.config.allowed_origins.iter().any(|o| o == origin) {
            return Err(AppError::Forbidden(
                "origin_not_allowed",
                "Request origin is not allowed.",
            ));
        }
    } else if let Some(site) = headers.get("sec-fetch-site").and_then(|v| v.to_str().ok())
        && !matches!(site, "same-origin" | "none")
    {
        return Err(AppError::Forbidden(
            "origin_not_allowed",
            "Cross-site requests are not allowed.",
        ));
    }

    let header_token = headers
        .get(CSRF_HEADER)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    let cookie_token = cookies::get(headers, state.cookies.csrf).unwrap_or_default();
    let valid = !header_token.is_empty()
        && header_token.len() == cookie_token.len()
        && bool::from(header_token.as_bytes().ct_eq(cookie_token.as_bytes()));
    if !valid {
        return Err(AppError::Forbidden("csrf_failed", "Missing or invalid CSRF token."));
    }
    Ok(next.run(request).await)
}
