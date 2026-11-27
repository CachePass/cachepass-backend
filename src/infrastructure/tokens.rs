//! Random tokens (sessions, devices, CSRF, email links) and their hashes.
//!
//! Tokens are 32 bytes from the OS CSPRNG, encoded as unpadded base64url.
//! Only `SHA-256(token string)` is ever stored.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::{Digest, Sha256};

use crate::errors::AppError;

/// A freshly generated token and the hash to persist.
pub struct GeneratedToken {
    /// Value sent to the client (cookie or email link). Never stored.
    pub token: String,
    /// SHA-256 of `token`, stored in the database.
    pub hash: [u8; 32],
}

/// Fill a buffer from the OS CSPRNG.
pub fn random_bytes<const N: usize>() -> Result<[u8; N], AppError> {
    let mut out = [0u8; N];
    getrandom::fill(&mut out).map_err(|e| AppError::internal("csprng", e))?;
    Ok(out)
}

/// Generate a 256-bit token.
pub fn generate() -> Result<GeneratedToken, AppError> {
    let token = URL_SAFE_NO_PAD.encode(random_bytes::<32>()?);
    let hash = hash(&token);
    Ok(GeneratedToken { token, hash })
}

/// Hash a token presented by a client for lookup.
pub fn hash(token: &str) -> [u8; 32] {
    Sha256::digest(token.as_bytes()).into()
}

/// Cheap shape check before hitting the database: 43 base64url characters.
pub fn looks_valid(token: &str) -> bool {
    token.len() == 43
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_are_unique_and_well_formed() {
        let a = generate().ok();
        let b = generate().ok();
        assert!(a.is_some() && b.is_some());
        let (a, b) = (a.unwrap_or_else(|| unreachable!()), b.unwrap_or_else(|| unreachable!()));
        assert_ne!(a.token, b.token);
        assert!(looks_valid(&a.token));
        assert_eq!(hash(&a.token), a.hash);
        assert!(!looks_valid("short"));
        assert!(!looks_valid(&"!".repeat(43)));
    }
}
