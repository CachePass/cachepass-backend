//! Client metadata extractor (IP address and user agent).

use std::net::{IpAddr, SocketAddr};

use axum::extract::{ConnectInfo, FromRequestParts};
use axum::http::header;
use axum::http::request::Parts;

use crate::application::AppState;
use crate::errors::AppError;

/// Network metadata about the caller, used for rate limiting, audit logs and
/// the session list.
#[derive(Debug, Clone)]
pub struct ClientInfo {
    /// Best-effort client IP.
    pub ip: Option<IpAddr>,
    /// User agent, truncated to 512 characters.
    pub user_agent: Option<String>,
}

impl ClientInfo {
    /// IP as text for storage / rate-limit keys.
    pub fn ip_string(&self) -> String {
        self.ip.map_or_else(|| "unknown".to_owned(), |ip| ip.to_string())
    }
}

impl FromRequestParts<AppState> for ClientInfo {
    type Rejection = AppError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Self::Rejection> {
        let peer = parts.extensions.get::<ConnectInfo<SocketAddr>>().map(|ci| ci.0.ip());
        // Behind the bundled reverse proxy, the rightmost X-Forwarded-For entry
        // is the address the proxy saw. Only trusted when explicitly enabled.
        let forwarded = if state.config.trust_proxy {
            parts
                .headers
                .get("x-forwarded-for")
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.rsplit(',').next())
                .and_then(|v| v.trim().parse::<IpAddr>().ok())
        } else {
            None
        };
        let user_agent = parts
            .headers
            .get(header::USER_AGENT)
            .and_then(|v| v.to_str().ok())
            .map(|ua| ua.chars().take(512).collect());
        Ok(Self {
            ip: forwarded.or(peer),
            user_agent,
        })
    }
}
