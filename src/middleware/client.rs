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
    /// IP as text for storage and display.
    pub fn ip_string(&self) -> String {
        self.ip.map_or_else(|| "unknown".to_owned(), |ip| ip.to_string())
    }

    /// Key for per-IP rate limits. IPv6 clients usually control a whole /64,
    /// so limits apply per /64 prefix rather than per address.
    pub fn rate_key(&self) -> String {
        match self.ip {
            Some(IpAddr::V6(v6)) => match v6.to_ipv4_mapped() {
                Some(v4) => v4.to_string(),
                None => {
                    let s = v6.segments();
                    format!("{:x}:{:x}:{:x}:{:x}::/64", s[0], s[1], s[2], s[3])
                }
            },
            Some(IpAddr::V4(v4)) => v4.to_string(),
            None => "unknown".to_owned(),
        }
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

#[cfg(test)]
mod tests {
    use super::*;

    fn info(ip: &str) -> ClientInfo {
        ClientInfo {
            ip: ip.parse().ok(),
            user_agent: None,
        }
    }

    #[test]
    fn rate_keys_bucket_ipv6_by_64() {
        assert_eq!(
            info("2001:db8:1:2:aaaa::1").rate_key(),
            info("2001:db8:1:2:ffff::9").rate_key()
        );
        assert_ne!(info("2001:db8:1:2::1").rate_key(), info("2001:db8:1:3::1").rate_key());
        assert_eq!(info("192.0.2.7").rate_key(), "192.0.2.7");
        assert_eq!(info("::ffff:192.0.2.7").rate_key(), "192.0.2.7");
        assert_eq!(
            ClientInfo {
                ip: None,
                user_agent: None
            }
            .rate_key(),
            "unknown"
        );
    }
}
