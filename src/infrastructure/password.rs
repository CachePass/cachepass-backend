//! Account password hashing with Argon2id (server side).
//!
//! This is the *account* password used to log in. The master password never
//! reaches the server. Hashing runs on the blocking thread pool.

use std::sync::Arc;
use std::time::Duration;

use argon2::password_hash::{PasswordHasher as _, PasswordVerifier as _};
use argon2::{Algorithm, Argon2, Params, Version};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use zeroize::Zeroizing;

use crate::config::PasswordHashConfig;
use crate::errors::AppError;

/// Argon2id hasher with configured parameters.
#[derive(Clone)]
pub struct PasswordHasher {
    params: Params,
    /// Hash of a random password, verified against when the account does not
    /// exist so that login timing does not reveal registered emails.
    dummy_hash: Arc<str>,
    /// Bounds concurrent Argon2 computations (memory = permits × m_cost).
    permits: Arc<Semaphore>,
}

/// How long a request may wait for a hashing slot before getting 503.
const HASH_QUEUE_TIMEOUT: Duration = Duration::from_secs(5);

impl PasswordHasher {
    /// Build the hasher and precompute the dummy hash.
    pub fn new(config: PasswordHashConfig) -> Result<Self, AppError> {
        let params = Params::new(config.memory_kib, config.iterations, config.parallelism, None)
            .map_err(|e| AppError::internal("argon2 params", e))?;
        let random = crate::infrastructure::tokens::random_bytes::<32>()?;
        let dummy_hash = hash_sync(&params, &random)?;
        Ok(Self {
            params,
            dummy_hash: dummy_hash.into(),
            permits: Arc::new(Semaphore::new(config.max_concurrent)),
        })
    }

    async fn permit(&self) -> Result<OwnedSemaphorePermit, AppError> {
        match tokio::time::timeout(HASH_QUEUE_TIMEOUT, Arc::clone(&self.permits).acquire_owned()).await {
            Ok(Ok(permit)) => Ok(permit),
            Ok(Err(_)) => Err(AppError::Internal("hash semaphore closed".into())),
            Err(_) => Err(AppError::Busy),
        }
    }

    /// Hash a password into a PHC string.
    pub async fn hash(&self, password: &str) -> Result<String, AppError> {
        let params = self.params.clone();
        let password = Zeroizing::new(password.as_bytes().to_vec());
        let permit = self.permit().await?;
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            hash_sync(&params, &password)
        })
        .await
        .map_err(|e| AppError::internal("argon2 task", e))?
    }

    /// Verify a password. `None` performs a dummy verification and returns false.
    pub async fn verify(&self, password: &str, phc: Option<&str>) -> Result<bool, AppError> {
        let phc: String = phc.map_or_else(|| self.dummy_hash.to_string(), str::to_owned);
        let is_real = phc != *self.dummy_hash;
        let password = Zeroizing::new(password.as_bytes().to_vec());
        let permit = self.permit().await?;
        let ok = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            Argon2::default().verify_password(&password, phc.as_str()).is_ok()
        })
        .await
        .map_err(|e| AppError::internal("argon2 task", e))?;
        Ok(ok && is_real)
    }
}

fn hash_sync(params: &Params, password: &[u8]) -> Result<String, AppError> {
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params.clone())
        .hash_password(password)
        .map(|h| h.to_string())
        .map_err(|e| AppError::internal("argon2 hash", e))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn hash_and_verify() -> Result<(), AppError> {
        let hasher = PasswordHasher::new(PasswordHashConfig {
            memory_kib: 19_456,
            iterations: 2,
            parallelism: 1,
            max_concurrent: 1,
        })?;
        let phc = hasher.hash("correct horse battery").await?;
        assert!(phc.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"));
        assert!(hasher.verify("correct horse battery", Some(&phc)).await?);
        assert!(!hasher.verify("wrong", Some(&phc)).await?);
        assert!(!hasher.verify("anything", None).await?);
        assert!(!hasher.verify("x", Some("not a phc string")).await?);
        Ok(())
    }

    #[tokio::test]
    async fn concurrency_is_bounded() -> Result<(), AppError> {
        let hasher = PasswordHasher::new(PasswordHashConfig {
            memory_kib: 19_456,
            iterations: 2,
            parallelism: 1,
            max_concurrent: 1,
        })?;
        let held = hasher.permit().await?;
        assert_eq!(hasher.permits.available_permits(), 0, "the single slot is taken");
        drop(held);
        let (a, b) = tokio::join!(hasher.hash("first password!"), hasher.hash("second password"));
        assert!(a.is_ok() && b.is_ok(), "queued requests complete once a slot frees up");
        assert_eq!(hasher.permits.available_permits(), 1);
        Ok(())
    }
}
