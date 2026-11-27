//! Router assembly and the OpenAPI document.

pub mod health;
pub mod openapi;

use std::time::Duration;

use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::http::{HeaderName, HeaderValue, Method, Request, header};
use axum::middleware::from_fn_with_state;
use axum::routing::{delete, get, post};
use tower_http::cors::{AllowOrigin, CorsLayer};
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::request_id::{MakeRequestUuid, PropagateRequestIdLayer, SetRequestIdLayer};
use tower_http::trace::TraceLayer;

use crate::application::AppState;
use crate::errors::AppError;
use crate::middleware::{csrf, security_headers};
use crate::modules::{audit, auth, devices, folders, sessions, users, vault};

/// Maximum request body size (an item envelope is ≤ 256 KiB ≈ 350 KB base64).
pub const MAX_BODY_BYTES: usize = 1024 * 1024;

fn api_routes() -> Router<AppState> {
    use auth::handlers as a;
    use vault::handlers as v;
    Router::new()
        .route("/auth/csrf", get(a::csrf))
        .route("/auth/register", post(a::register))
        .route("/auth/login", post(a::login))
        .route("/auth/login/mfa", post(a::login_mfa))
        .route("/auth/logout", post(a::logout))
        .route("/auth/logout-all", post(a::logout_all))
        .route("/auth/verify-email", post(a::verify_email))
        .route("/auth/resend-verification", post(a::resend_verification))
        .route("/auth/forgot-password", post(a::forgot_password))
        .route("/auth/reset-password", post(a::reset_password))
        .route("/auth/change-password", post(a::change_password))
        .route("/auth/me", get(a::me))
        .route("/auth/mfa/totp/setup", post(a::mfa_setup))
        .route("/auth/mfa/totp/enable", post(a::mfa_enable))
        .route("/auth/mfa/totp/disable", post(a::mfa_disable))
        .route("/auth/mfa/recovery-codes", post(a::mfa_recovery_codes))
        .route("/vault", get(v::get_vault))
        .route("/vault/key-envelope", get(v::get_key_envelope).put(v::put_key_envelope))
        .route("/vault/sync", get(v::sync))
        .route("/vault/items", get(v::list_items).post(v::create_item))
        .route(
            "/vault/items/{id}",
            get(v::get_item).put(v::update_item).delete(v::delete_item),
        )
        .route("/vault/items/{id}/restore", post(v::restore_item))
        .route("/folders", get(folders::handlers::list).post(folders::handlers::create))
        .route(
            "/folders/{id}",
            axum::routing::put(folders::handlers::update).delete(folders::handlers::delete),
        )
        .route("/devices", get(devices::handlers::list))
        .route("/devices/{id}", delete(devices::handlers::delete))
        .route("/sessions", get(sessions::handlers::list))
        .route("/sessions/{id}", delete(sessions::handlers::delete))
        .route(
            "/account",
            get(users::handlers::get)
                .patch(users::handlers::update)
                .delete(users::handlers::delete),
        )
        .route("/audit-logs", get(audit::handlers::list))
        .route("/openapi.json", get(openapi::serve))
}

fn cors(state: &AppState) -> CorsLayer {
    let origins: Vec<HeaderValue> = state
        .config
        .allowed_origins
        .iter()
        .filter_map(|o| HeaderValue::from_str(o).ok())
        .collect();
    CorsLayer::new()
        .allow_origin(AllowOrigin::list(origins))
        .allow_credentials(true)
        .allow_methods([Method::GET, Method::POST, Method::PUT, Method::PATCH, Method::DELETE])
        .allow_headers([header::CONTENT_TYPE, HeaderName::from_static(csrf::CSRF_HEADER)])
        .max_age(Duration::from_secs(600))
}

async fn not_found() -> AppError {
    AppError::NotFound
}

/// Build the complete application router.
pub fn build(state: AppState) -> Router {
    let request_id = HeaderName::from_static("x-request-id");
    let api = api_routes().layer(from_fn_with_state(state.clone(), csrf::enforce));
    Router::new()
        .nest("/api/v1", api)
        .route("/health/live", get(health::live))
        .route("/health/ready", get(health::ready))
        .fallback(not_found)
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .layer(RequestBodyLimitLayer::new(MAX_BODY_BYTES))
        .layer(from_fn_with_state(state.clone(), security_headers::apply))
        .layer(cors(&state))
        .layer(PropagateRequestIdLayer::new(request_id.clone()))
        // Spans record method, path and request id only — never headers,
        // cookies, query strings or bodies.
        .layer(TraceLayer::new_for_http().make_span_with(|req: &Request<_>| {
            let id = req
                .headers()
                .get("x-request-id")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("-");
            tracing::info_span!("http", method = %req.method(), path = %req.uri().path(), request_id = %id)
        }))
        .layer(SetRequestIdLayer::new(request_id, MakeRequestUuid))
        .with_state(state)
}
