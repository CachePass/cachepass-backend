//! Fixed-window in-process rate limiter.
//!
//! Limitation (documented in THREAT_MODEL.md): state is per process and resets
//! on restart. Adequate for the single-instance self-hosted deployment.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::errors::AppError;

/// A named limit.
#[derive(Debug, Clone, Copy)]
pub struct Limit {
    /// Key prefix.
    pub name: &'static str,
    /// Allowed requests per window.
    pub max: u32,
    /// Window length.
    pub window: Duration,
}

const fn minutes(n: u64) -> Duration {
    Duration::from_secs(n * 60)
}

/// Login attempts per IP.
pub const LOGIN_IP: Limit = Limit {
    name: "login-ip",
    max: 20,
    window: minutes(5),
};
/// Login attempts per account email.
pub const LOGIN_EMAIL: Limit = Limit {
    name: "login-email",
    max: 10,
    window: minutes(15),
};
/// Registrations per IP.
pub const REGISTER_IP: Limit = Limit {
    name: "register-ip",
    max: 5,
    window: minutes(60),
};
/// Email-sending requests per IP (resend verification, forgot password).
pub const EMAIL_SEND_IP: Limit = Limit {
    name: "email-ip",
    max: 10,
    window: minutes(60),
};
/// Email-sending requests per target address.
pub const EMAIL_SEND_ADDRESS: Limit = Limit {
    name: "email-address",
    max: 3,
    window: minutes(60),
};
/// Token redemption (verify email, reset password) per IP.
pub const TOKEN_IP: Limit = Limit {
    name: "token-ip",
    max: 20,
    window: minutes(60),
};
/// MFA code attempts per IP.
pub const MFA_IP: Limit = Limit {
    name: "mfa-ip",
    max: 20,
    window: minutes(5),
};
/// MFA code attempts per account (across all pending sessions and IPs).
pub const MFA_USER: Limit = Limit {
    name: "mfa-user",
    max: 10,
    window: minutes(15),
};
/// Password re-verification for sensitive actions, per user.
pub const SENSITIVE_USER: Limit = Limit {
    name: "sensitive-user",
    max: 10,
    window: minutes(15),
};

const MAX_ENTRIES: usize = 200_000;

struct Window {
    started: Instant,
    window: Duration,
    count: u32,
}

/// Thread-safe limiter.
pub struct RateLimiter {
    enabled: bool,
    windows: Mutex<HashMap<String, Window>>,
}

impl RateLimiter {
    /// Create a limiter; when disabled every check passes.
    pub fn new(enabled: bool) -> Self {
        Self {
            enabled,
            windows: Mutex::new(HashMap::new()),
        }
    }

    /// Count one request against `limit` for `subject`.
    pub fn check(&self, limit: Limit, subject: &str) -> Result<(), AppError> {
        if !self.enabled {
            return Ok(());
        }
        let now = Instant::now();
        let mut windows = self
            .windows
            .lock()
            .map_err(|_| AppError::Internal("rate limiter poisoned".into()))?;
        if windows.len() >= MAX_ENTRIES {
            windows.retain(|_, w| now.duration_since(w.started) < w.window);
        }
        let key = format!("{}:{subject}", limit.name);
        let entry = windows.entry(key).or_insert(Window {
            started: now,
            window: limit.window,
            count: 0,
        });
        if now.duration_since(entry.started) >= limit.window {
            *entry = Window {
                started: now,
                window: limit.window,
                count: 0,
            };
        }
        if entry.count >= limit.max {
            let retry = limit.window.saturating_sub(now.duration_since(entry.started));
            return Err(AppError::RateLimited {
                retry_after_secs: retry.as_secs().max(1),
            });
        }
        entry.count += 1;
        Ok(())
    }

    /// Drop expired windows (called periodically).
    pub fn purge(&self) {
        let now = Instant::now();
        if let Ok(mut windows) = self.windows.lock() {
            windows.retain(|_, w| now.duration_since(w.started) < w.window);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_limit_per_subject() {
        let limiter = RateLimiter::new(true);
        let limit = Limit {
            name: "t",
            max: 3,
            window: Duration::from_secs(60),
        };
        for _ in 0..3 {
            assert!(limiter.check(limit, "a").is_ok());
        }
        assert!(
            matches!(limiter.check(limit, "a"), Err(AppError::RateLimited { retry_after_secs }) if retry_after_secs >= 1)
        );
        assert!(limiter.check(limit, "b").is_ok(), "other subjects unaffected");
    }

    #[test]
    fn window_resets() {
        let limiter = RateLimiter::new(true);
        let limit = Limit {
            name: "t",
            max: 1,
            window: Duration::from_millis(20),
        };
        assert!(limiter.check(limit, "a").is_ok());
        assert!(limiter.check(limit, "a").is_err());
        std::thread::sleep(Duration::from_millis(25));
        assert!(limiter.check(limit, "a").is_ok());
        limiter.purge();
    }

    #[test]
    fn disabled_limiter_allows_everything() {
        let limiter = RateLimiter::new(false);
        let limit = Limit {
            name: "t",
            max: 0,
            window: Duration::from_secs(60),
        };
        assert!(limiter.check(limit, "a").is_ok());
    }
}
