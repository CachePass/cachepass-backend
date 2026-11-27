//! Shared application state and background maintenance.

pub mod maintenance;

use std::sync::Arc;

use sqlx::PgPool;

use crate::config::Config;
use crate::errors::AppError;
use crate::infrastructure::mailer::Mailer;
use crate::infrastructure::password::PasswordHasher;
use crate::infrastructure::secret_box::SecretBox;
use crate::middleware::cookies::CookieNames;
use crate::middleware::rate_limit::RateLimiter;

/// State shared by all handlers. Cheap to clone.
#[derive(Clone)]
pub struct AppState {
    /// Database pool.
    pub db: PgPool,
    /// Validated configuration.
    pub config: Arc<Config>,
    /// Account password hasher.
    pub hasher: PasswordHasher,
    /// Mail delivery.
    pub mailer: Mailer,
    /// Server-key encryption for MFA secrets.
    pub secret_box: SecretBox,
    /// In-process rate limiter.
    pub limiter: Arc<RateLimiter>,
    /// Cookie names (depend on `cookie_secure`).
    pub cookies: CookieNames,
}

impl AppState {
    /// Build state from configuration and an open pool.
    pub fn new(config: Config, db: PgPool) -> Result<Self, AppError> {
        let hasher = PasswordHasher::new(config.password_hash)?;
        let mailer = Mailer::from_config(&config.mail_transport, &config.mail_from)?;
        let secret_box = SecretBox::new(config.secret_key.clone());
        let limiter = Arc::new(RateLimiter::new(config.rate_limit_enabled));
        let cookies = CookieNames::new(config.cookie_secure);
        Ok(Self {
            db,
            config: Arc::new(config),
            hasher,
            mailer,
            secret_box,
            limiter,
            cookies,
        })
    }
}
