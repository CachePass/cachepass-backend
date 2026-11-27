//! OpenAPI 3.1 document generated from handler annotations.

use axum::Json;
use utoipa::openapi::security::{ApiKey, ApiKeyValue, SecurityScheme};
use utoipa::{Modify, OpenApi};

use crate::modules::{audit, auth, devices, folders, sessions, users, vault};

struct CookieAuth;

impl Modify for CookieAuth {
    fn modify(&self, openapi: &mut utoipa::openapi::OpenApi) {
        let components = openapi.components.get_or_insert_with(Default::default);
        components.add_security_scheme(
            "session_cookie",
            SecurityScheme::ApiKey(ApiKey::Cookie(ApiKeyValue::with_description(
                "__Host-cachepass_session",
                "HttpOnly session cookie set by /auth/login (named cachepass_session when secure cookies are disabled).",
            ))),
        );
        components.add_security_scheme(
            "csrf_token",
            SecurityScheme::ApiKey(ApiKey::Header(ApiKeyValue::with_description(
                "X-CSRF-Token",
                "Required on POST/PUT/PATCH/DELETE. Obtain from GET /auth/csrf.",
            ))),
        );
    }
}

/// The CachePass API description.
#[derive(OpenApi)]
#[openapi(
    info(
        title = "CachePass API",
        description = "Zero-knowledge password manager API. Vault contents are encrypted in the browser; \
                       the server stores and returns opaque ciphertext only. See docs/CRYPTOGRAPHY.md.",
        license(name = "AGPL-3.0-only")
    ),
    modifiers(&CookieAuth),
    security(("session_cookie" = []), ("csrf_token" = [])),
    paths(
        auth::handlers::csrf, auth::handlers::register, auth::handlers::login, auth::handlers::login_mfa,
        auth::handlers::logout, auth::handlers::logout_all, auth::handlers::verify_email,
        auth::handlers::resend_verification, auth::handlers::forgot_password, auth::handlers::reset_password,
        auth::handlers::change_password, auth::handlers::me, auth::handlers::mfa_setup, auth::handlers::mfa_enable,
        auth::handlers::mfa_disable, auth::handlers::mfa_recovery_codes,
        vault::handlers::get_vault, vault::handlers::get_key_envelope, vault::handlers::put_key_envelope,
        vault::handlers::sync, vault::handlers::list_items, vault::handlers::create_item, vault::handlers::get_item,
        vault::handlers::update_item, vault::handlers::delete_item, vault::handlers::restore_item,
        folders::handlers::list, folders::handlers::create, folders::handlers::update, folders::handlers::delete,
        devices::handlers::list, devices::handlers::delete,
        sessions::handlers::list, sessions::handlers::delete,
        users::handlers::get, users::handlers::update, users::handlers::delete,
        audit::handlers::list,
    ),
    tags(
        (name = "auth", description = "Registration, login, sessions, email flows"),
        (name = "mfa", description = "Account TOTP two-factor authentication"),
        (name = "vault", description = "Vault metadata, key envelope and sync"),
        (name = "items", description = "Encrypted vault items"),
        (name = "folders", description = "Encrypted folders"),
        (name = "sessions", description = "Active sessions"),
        (name = "devices", description = "Signed-in devices"),
        (name = "account", description = "Account profile, deletion and audit log"),
    )
)]
pub struct ApiDoc;

/// Pretty-printed OpenAPI JSON (as committed in `openapi.json`).
pub fn json() -> String {
    ApiDoc::openapi()
        .to_pretty_json()
        .unwrap_or_else(|e| format!("{{\"error\":\"{e}\"}}"))
}

/// `GET /api/v1/openapi.json`.
pub async fn serve() -> Json<utoipa::openapi::OpenApi> {
    Json(ApiDoc::openapi())
}
