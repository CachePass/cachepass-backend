//! Server-side encryption at rest for account-level secrets (TOTP seeds),
//! using XChaCha20-Poly1305 with the operator's `CACHEPASS_SECRET_KEY`.
//! Format: `nonce(24) ‖ ciphertext ‖ tag(16)`; AAD binds the owning user id.
//! This has nothing to do with vault encryption, which the server cannot do.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::errors::AppError;
use crate::infrastructure::tokens::random_bytes;

const NONCE_LEN: usize = 24;
const CONTEXT: &[u8] = b"cachepass/server/mfa-secret/v1";

/// Authenticated encryption under the server key.
#[derive(Clone)]
pub struct SecretBox {
    key: Zeroizing<[u8; 32]>,
}

impl SecretBox {
    /// Wrap the server key.
    pub const fn new(key: Zeroizing<[u8; 32]>) -> Self {
        Self { key }
    }

    fn aad(owner: Uuid) -> Vec<u8> {
        [CONTEXT, owner.as_bytes()].concat()
    }

    /// Encrypt `plaintext` for `owner`.
    pub fn seal(&self, owner: Uuid, plaintext: &[u8]) -> Result<Vec<u8>, AppError> {
        let nonce = random_bytes::<NONCE_LEN>()?;
        let cipher = XChaCha20Poly1305::new((&*self.key).into());
        let ct = cipher
            .encrypt(
                &XNonce::from(nonce),
                Payload {
                    msg: plaintext,
                    aad: &Self::aad(owner),
                },
            )
            .map_err(|_| AppError::Internal("secret box seal failed".into()))?;
        Ok([nonce.as_slice(), &ct].concat())
    }

    /// Decrypt a value sealed for `owner`.
    pub fn open(&self, owner: Uuid, sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>, AppError> {
        let (nonce, ct) = sealed
            .split_at_checked(NONCE_LEN)
            .ok_or_else(|| AppError::Internal("secret box: truncated".into()))?;
        let nonce = XNonce::try_from(nonce).map_err(|_| AppError::Internal("secret box: bad nonce".into()))?;
        let cipher = XChaCha20Poly1305::new((&*self.key).into());
        cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: ct,
                    aad: &Self::aad(owner),
                },
            )
            .map(Zeroizing::new)
            .map_err(|_| AppError::Internal("secret box: authentication failed (wrong CACHEPASS_SECRET_KEY?)".into()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_owner_binding() -> Result<(), AppError> {
        let sb = SecretBox::new(Zeroizing::new([9u8; 32]));
        let alice = Uuid::new_v4();
        let sealed = sb.seal(alice, b"secret")?;
        assert_eq!(sb.open(alice, &sealed)?.as_slice(), b"secret");
        assert!(sb.open(Uuid::new_v4(), &sealed).is_err());
        assert!(SecretBox::new(Zeroizing::new([8u8; 32])).open(alice, &sealed).is_err());
        assert!(sb.open(alice, &sealed[..10]).is_err());
        Ok(())
    }
}
