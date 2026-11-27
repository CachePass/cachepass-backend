//! Environment-based configuration, validated once at startup.

use std::net::SocketAddr;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use thiserror::Error;
use url::Url;
use zeroize::Zeroizing;

/// Configuration error with the offending variable name. Values are never
/// echoed, because some of them are secrets.
#[derive(Debug, Error)]
pub enum ConfigError {
    /// A required variable is missing.
    #[error("missing required environment variable {0}")]
    Missing(&'static str),
    /// A variable could not be parsed or failed validation.
    #[error("invalid value for {0}: {1}")]
    Invalid(&'static str, &'static str),
}

/// How outgoing email is delivered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MailTransport {
    /// Send through an SMTP relay.
    Smtp(SmtpConfig),
    /// Do not send email (only allowed when email verification is disabled).
    Disabled,
    /// Capture in memory (tests only; not selectable from the environment).
    Memory,
}

/// SMTP TLS mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SmtpTls {
    /// Implicit TLS (usually port 465).
    Tls,
    /// STARTTLS upgrade (usually port 587).
    StartTls,
    /// Plaintext — only for local development relays such as Mailpit.
    None,
}

/// SMTP relay settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SmtpConfig {
    /// Relay host name.
    pub host: String,
    /// Relay port.
    pub port: u16,
    /// Optional username.
    pub username: Option<String>,
    /// Optional password.
    pub password: Option<String>,
    /// TLS mode.
    pub tls: SmtpTls,
}

/// Argon2id parameters for account password hashing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PasswordHashConfig {
    /// Memory cost in KiB.
    pub memory_kib: u32,
    /// Iterations.
    pub iterations: u32,
    /// Parallelism.
    pub parallelism: u32,
    /// Maximum Argon2id computations running at once. Each uses `memory_kib`,
    /// so this bounds hashing memory (default 4 × 19 MiB) and blocks
    /// memory-exhaustion attacks via login/register/reset floods.
    pub max_concurrent: usize,
}

/// Full application configuration.
#[derive(Clone)]
pub struct Config {
    /// Listen address.
    pub bind_addr: SocketAddr,
    /// PostgreSQL connection string.
    pub database_url: String,
    /// Connection pool size.
    pub database_max_connections: u32,
    /// Public base URL of the webapp (used for email links and the default origin).
    pub public_url: Url,
    /// Origins allowed to make credentialed requests.
    pub allowed_origins: Vec<String>,
    /// 32-byte server key (MFA secret encryption).
    pub secret_key: Zeroizing<[u8; 32]>,
    /// Mark cookies `Secure` and use `__Host-` names.
    pub cookie_secure: bool,
    /// Trust `X-Forwarded-For` from the reverse proxy.
    pub trust_proxy: bool,
    /// Require verified email before login.
    pub require_email_verification: bool,
    /// Allow new registrations.
    pub registration_enabled: bool,
    /// Run migrations on startup.
    pub run_migrations: bool,
    /// Emit JSON logs.
    pub log_json: bool,
    /// Session idle timeout.
    pub session_idle_timeout: Duration,
    /// Session absolute lifetime.
    pub session_absolute_timeout: Duration,
    /// Account password hashing parameters.
    pub password_hash: PasswordHashConfig,
    /// Email transport.
    pub mail_transport: MailTransport,
    /// Sender address.
    pub mail_from: String,
    /// Enable rate limiting.
    pub rate_limit_enabled: bool,
    /// Days a trashed item is kept before automatic permanent deletion.
    pub trash_retention_days: u32,
    /// Days audit log entries are kept.
    pub audit_retention_days: u32,
    /// Maximum number of items per vault.
    pub max_items_per_vault: i64,
}

impl std::fmt::Debug for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Deliberately omits database_url, secret_key and SMTP credentials.
        f.debug_struct("Config")
            .field("bind_addr", &self.bind_addr)
            .field("public_url", &self.public_url.as_str())
            .field("allowed_origins", &self.allowed_origins)
            .field("cookie_secure", &self.cookie_secure)
            .field("trust_proxy", &self.trust_proxy)
            .field("require_email_verification", &self.require_email_verification)
            .field("registration_enabled", &self.registration_enabled)
            .finish_non_exhaustive()
    }
}

fn var(name: &'static str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
}

fn required(name: &'static str) -> Result<String, ConfigError> {
    var(name).ok_or(ConfigError::Missing(name))
}

fn parse_or<T: std::str::FromStr>(name: &'static str, default: T) -> Result<T, ConfigError> {
    match var(name) {
        Some(v) => v
            .parse()
            .map_err(|_| ConfigError::Invalid(name, "could not parse value")),
        None => Ok(default),
    }
}

fn parse_bool(name: &'static str, default: bool) -> Result<bool, ConfigError> {
    match var(name).as_deref().map(str::to_ascii_lowercase).as_deref() {
        None => Ok(default),
        Some("1" | "true" | "yes" | "on") => Ok(true),
        Some("0" | "false" | "no" | "off") => Ok(false),
        Some(_) => Err(ConfigError::Invalid(name, "expected true or false")),
    }
}

/// Origin (`scheme://host[:port]`) of a URL, as browsers send it.
pub fn origin_of(url: &Url) -> String {
    url.origin().ascii_serialization()
}

fn decode_secret_key(raw: &str) -> Result<Zeroizing<[u8; 32]>, ConfigError> {
    const NAME: &str = "CACHEPASS_SECRET_KEY";
    let bytes = Zeroizing::new(
        STANDARD
            .decode(raw)
            .map_err(|_| ConfigError::Invalid(NAME, "must be base64 (generate with: openssl rand -base64 32)"))?,
    );
    let key: [u8; 32] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| ConfigError::Invalid(NAME, "must decode to exactly 32 bytes"))?;
    Ok(Zeroizing::new(key))
}

impl Config {
    /// Load and validate configuration from the process environment.
    pub fn from_env() -> Result<Self, ConfigError> {
        let public_url: Url = required("CACHEPASS_PUBLIC_URL")?
            .parse()
            .map_err(|_| ConfigError::Invalid("CACHEPASS_PUBLIC_URL", "must be an absolute URL"))?;
        if !matches!(public_url.scheme(), "http" | "https") {
            return Err(ConfigError::Invalid("CACHEPASS_PUBLIC_URL", "must use http or https"));
        }
        let cookie_secure = parse_bool("CACHEPASS_COOKIE_SECURE", true)?;
        if cookie_secure && public_url.scheme() != "https" && public_url.host_str() != Some("localhost") {
            return Err(ConfigError::Invalid(
                "CACHEPASS_PUBLIC_URL",
                "must be https when secure cookies are enabled",
            ));
        }

        let mut allowed_origins = vec![origin_of(&public_url)];
        if let Some(extra) = var("CACHEPASS_ALLOWED_ORIGINS") {
            for raw in extra.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                let url: Url = raw
                    .parse()
                    .map_err(|_| ConfigError::Invalid("CACHEPASS_ALLOWED_ORIGINS", "entries must be absolute URLs"))?;
                let origin = origin_of(&url);
                if !allowed_origins.contains(&origin) {
                    allowed_origins.push(origin);
                }
            }
        }

        let require_email_verification = parse_bool("CACHEPASS_REQUIRE_EMAIL_VERIFICATION", true)?;
        let mail_transport = match var("CACHEPASS_MAIL_TRANSPORT").as_deref().unwrap_or("smtp") {
            "smtp" => MailTransport::Smtp(SmtpConfig {
                host: required("CACHEPASS_SMTP_HOST")?,
                port: parse_or("CACHEPASS_SMTP_PORT", 587)?,
                username: var("CACHEPASS_SMTP_USERNAME"),
                password: var("CACHEPASS_SMTP_PASSWORD"),
                tls: match var("CACHEPASS_SMTP_TLS").as_deref().unwrap_or("starttls") {
                    "tls" => SmtpTls::Tls,
                    "starttls" => SmtpTls::StartTls,
                    "none" => SmtpTls::None,
                    _ => {
                        return Err(ConfigError::Invalid(
                            "CACHEPASS_SMTP_TLS",
                            "expected tls, starttls or none",
                        ));
                    }
                },
            }),
            "disabled" => MailTransport::Disabled,
            _ => {
                return Err(ConfigError::Invalid(
                    "CACHEPASS_MAIL_TRANSPORT",
                    "expected smtp or disabled",
                ));
            }
        };
        if mail_transport == MailTransport::Disabled && require_email_verification {
            return Err(ConfigError::Invalid(
                "CACHEPASS_MAIL_TRANSPORT",
                "email verification requires a mail transport; set CACHEPASS_REQUIRE_EMAIL_VERIFICATION=false to disable it",
            ));
        }

        let password_hash = PasswordHashConfig {
            memory_kib: parse_or("CACHEPASS_ARGON2_MEMORY_KIB", 19_456)?,
            iterations: parse_or("CACHEPASS_ARGON2_ITERATIONS", 2)?,
            parallelism: parse_or("CACHEPASS_ARGON2_PARALLELISM", 1)?,
            max_concurrent: parse_or("CACHEPASS_ARGON2_MAX_CONCURRENT", 4)?,
        };
        if password_hash.max_concurrent == 0 {
            return Err(ConfigError::Invalid(
                "CACHEPASS_ARGON2_MAX_CONCURRENT",
                "must be at least 1",
            ));
        }
        if password_hash.memory_kib < 19_456 || password_hash.iterations < 2 || password_hash.parallelism < 1 {
            return Err(ConfigError::Invalid(
                "CACHEPASS_ARGON2_*",
                "must be at least memory 19456 KiB, 2 iterations, parallelism 1 (OWASP minimum)",
            ));
        }

        let idle_minutes: u64 = parse_or("CACHEPASS_SESSION_IDLE_MINUTES", 30)?;
        let absolute_hours: u64 = parse_or("CACHEPASS_SESSION_ABSOLUTE_HOURS", 168)?;
        if idle_minutes == 0 || absolute_hours == 0 || idle_minutes > absolute_hours * 60 {
            return Err(ConfigError::Invalid(
                "CACHEPASS_SESSION_*",
                "timeouts must be positive and idle must not exceed absolute",
            ));
        }

        Ok(Self {
            bind_addr: parse_or("CACHEPASS_BIND_ADDR", SocketAddr::from(([0, 0, 0, 0], 8080)))?,
            database_url: required("DATABASE_URL")?,
            database_max_connections: parse_or("CACHEPASS_DATABASE_MAX_CONNECTIONS", 10)?,
            public_url,
            allowed_origins,
            secret_key: decode_secret_key(&required("CACHEPASS_SECRET_KEY")?)?,
            cookie_secure,
            trust_proxy: parse_bool("CACHEPASS_TRUST_PROXY", false)?,
            require_email_verification,
            registration_enabled: parse_bool("CACHEPASS_REGISTRATION_ENABLED", true)?,
            run_migrations: parse_bool("CACHEPASS_RUN_MIGRATIONS", true)?,
            log_json: var("CACHEPASS_LOG_FORMAT").as_deref() != Some("pretty"),
            session_idle_timeout: Duration::from_secs(idle_minutes * 60),
            session_absolute_timeout: Duration::from_secs(absolute_hours * 3600),
            password_hash,
            mail_transport,
            mail_from: var("CACHEPASS_MAIL_FROM").unwrap_or_else(|| "CachePass <no-reply@localhost>".to_owned()),
            rate_limit_enabled: parse_bool("CACHEPASS_RATE_LIMIT_ENABLED", true)?,
            trash_retention_days: parse_or("CACHEPASS_TRASH_RETENTION_DAYS", 30)?,
            audit_retention_days: parse_or("CACHEPASS_AUDIT_RETENTION_DAYS", 180)?,
            max_items_per_vault: parse_or("CACHEPASS_MAX_ITEMS_PER_VAULT", 10_000)?,
        })
    }

    /// Configuration for integration tests: in-memory mail, fast hashing
    /// parameters still at the OWASP minimum, non-secure cookies.
    #[allow(clippy::expect_used, reason = "parsing a constant, valid URL; test-only constructor")]
    pub fn for_tests(database_url: String) -> Self {
        let public_url = Url::parse("http://localhost:5173").expect("constant URL is valid");
        Self {
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            database_url,
            database_max_connections: 5,
            allowed_origins: vec![origin_of(&public_url)],
            public_url,
            secret_key: Zeroizing::new([42u8; 32]),
            cookie_secure: false,
            trust_proxy: false,
            require_email_verification: true,
            registration_enabled: true,
            run_migrations: false,
            log_json: false,
            session_idle_timeout: Duration::from_secs(30 * 60),
            session_absolute_timeout: Duration::from_secs(7 * 24 * 3600),
            password_hash: PasswordHashConfig {
                memory_kib: 19_456,
                iterations: 2,
                parallelism: 1,
                max_concurrent: 4,
            },
            mail_transport: MailTransport::Memory,
            mail_from: "CachePass <no-reply@localhost>".to_owned(),
            rate_limit_enabled: true,
            trash_retention_days: 30,
            audit_retention_days: 180,
            max_items_per_vault: 10_000,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_key_must_be_32_bytes() {
        assert!(decode_secret_key(&STANDARD.encode([1u8; 32])).is_ok());
        assert!(decode_secret_key(&STANDARD.encode([1u8; 31])).is_err());
        assert!(decode_secret_key("not base64!").is_err());
    }

    #[test]
    fn origin_serialization() {
        let url = Url::parse("https://vault.example.com/some/path").ok();
        assert_eq!(
            url.as_ref().map(origin_of).as_deref(),
            Some("https://vault.example.com")
        );
    }
}
