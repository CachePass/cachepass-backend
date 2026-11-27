//! Minimal cookie parsing and `Set-Cookie` construction. All cookies are
//! `HttpOnly; SameSite=Strict; Path=/`, and `Secure` with a `__Host-` prefix
//! when `CACHEPASS_COOKIE_SECURE=true` (the default).

use axum::http::{HeaderMap, HeaderValue, header};

/// Cookie names for the current security mode.
#[derive(Debug, Clone)]
pub struct CookieNames {
    /// Session token cookie.
    pub session: &'static str,
    /// CSRF double-submit cookie.
    pub csrf: &'static str,
    /// Long-lived device identifier cookie.
    pub device: &'static str,
    secure: bool,
}

/// Device cookie lifetime (400 days, the browser maximum).
pub const DEVICE_MAX_AGE_SECS: u64 = 400 * 24 * 3600;

impl CookieNames {
    /// Names with or without the `__Host-` prefix.
    pub const fn new(secure: bool) -> Self {
        if secure {
            Self {
                session: "__Host-cachepass_session",
                csrf: "__Host-cachepass_csrf",
                device: "__Host-cachepass_device",
                secure,
            }
        } else {
            Self {
                session: "cachepass_session",
                csrf: "cachepass_csrf",
                device: "cachepass_device",
                secure,
            }
        }
    }

    /// Build a `Set-Cookie` header value. `max_age = Some(0)` deletes.
    pub fn build(&self, name: &str, value: &str, max_age_secs: Option<u64>) -> Option<HeaderValue> {
        let mut cookie = format!("{name}={value}; Path=/; HttpOnly; SameSite=Strict");
        if self.secure {
            cookie.push_str("; Secure");
        }
        if let Some(age) = max_age_secs {
            cookie.push_str(&format!("; Max-Age={age}"));
        }
        HeaderValue::from_str(&cookie).ok()
    }

    /// `Set-Cookie` value that clears `name`.
    pub fn clear(&self, name: &str) -> Option<HeaderValue> {
        self.build(name, "", Some(0))
    }
}

/// Read a cookie value from the request headers.
pub fn get<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| v)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_and_build() {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::COOKIE,
            HeaderValue::from_static("a=1; cachepass_session=tok; b=2"),
        );
        assert_eq!(get(&headers, "cachepass_session"), Some("tok"));
        assert_eq!(get(&headers, "missing"), None);

        let secure = CookieNames::new(true);
        let v = secure
            .build(secure.session, "x", Some(10))
            .map(|v| v.to_str().unwrap_or_default().to_owned());
        assert_eq!(
            v.as_deref(),
            Some("__Host-cachepass_session=x; Path=/; HttpOnly; SameSite=Strict; Secure; Max-Age=10")
        );
    }
}
