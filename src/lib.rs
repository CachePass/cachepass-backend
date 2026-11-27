//! CachePass backend: a modular monolith serving the `/api/v1` HTTP API.
//!
//! The server is zero-knowledge with respect to vault contents: it stores
//! client-encrypted envelopes and never receives master passwords or vault keys.

pub mod application;
pub mod config;
pub mod domain;
pub mod errors;
pub mod infrastructure;
pub mod middleware;
pub mod modules;
pub mod routes;

pub use application::AppState;
pub use config::Config;

/// Build the HTTP application for the given state.
pub fn build_app(state: AppState) -> axum::Router {
    routes::build(state)
}
