//! Domain value types. Constructors validate, so holding a value means it is valid.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use cachepass_envelope::{EnvelopeKind, validate};

use crate::errors::AppError;

/// Normalised email address (trimmed, lower-cased, basic shape checked).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Email(String);

impl Email {
    /// Parse and normalise. Deliverability is proven by the verification email,
    /// so only the shape is checked here.
    pub fn parse(raw: &str) -> Result<Self, AppError> {
        let email = raw.trim().to_lowercase();
        let valid_shape = (3..=254).contains(&email.len())
            && !email.chars().any(|c| c.is_whitespace() || c.is_control())
            && email.split_once('@').is_some_and(|(local, domain)| {
                !local.is_empty()
                    && local.len() <= 64
                    && domain.contains('.')
                    && !domain.contains('@')
                    && !domain.starts_with('.')
                    && !domain.ends_with('.')
            });
        if valid_shape {
            Ok(Self(email))
        } else {
            Err(AppError::field("email", "must be a valid email address"))
        }
    }

    /// The normalised address.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Account password policy (the login password, not the master password).
pub struct AccountPassword;

impl AccountPassword {
    /// Minimum length in characters.
    pub const MIN_CHARS: usize = 12;
    /// Maximum length in characters (bounds Argon2 input and request size).
    pub const MAX_CHARS: usize = 256;

    /// Validate a new account password.
    pub fn validate(field: &str, password: &str) -> Result<(), AppError> {
        let chars = password.chars().count();
        if chars < Self::MIN_CHARS {
            return Err(AppError::field(field, "must be at least 12 characters"));
        }
        if chars > Self::MAX_CHARS {
            return Err(AppError::field(field, "must be at most 256 characters"));
        }
        Ok(())
    }

    /// Cheap bound for passwords presented for verification (login etc.), to
    /// avoid hashing megabytes of attacker input.
    pub fn check_presented(password: &str) -> Result<(), AppError> {
        if password.is_empty() || password.chars().count() > Self::MAX_CHARS {
            return Err(AppError::InvalidCredentials);
        }
        Ok(())
    }
}

/// Decoded, structurally validated ciphertext envelope.
#[derive(Debug, Clone)]
pub struct EncryptedBlob(Vec<u8>);

impl EncryptedBlob {
    /// Decode base64url (no padding) and validate the envelope structure.
    pub fn decode(field: &str, kind: EnvelopeKind, encoded: &str) -> Result<Self, AppError> {
        // Reject absurd inputs before decoding (base64 expands by 4/3).
        if encoded.len() > cachepass_envelope::MAX_ITEM_LEN.div_ceil(3) * 4 + 4 {
            return Err(AppError::PayloadTooLarge);
        }
        let bytes = URL_SAFE_NO_PAD
            .decode(encoded)
            .map_err(|_| AppError::field(field, "must be unpadded base64url"))?;
        validate(kind, &bytes).map_err(|e| AppError::field(field, e.message()))?;
        Ok(Self(bytes))
    }

    /// Raw bytes for storage.
    pub fn into_bytes(self) -> Vec<u8> {
        self.0
    }
}

/// Encode bytes as unpadded base64url for responses.
pub fn b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Decode unpadded base64url with a field-specific error.
pub fn decode_b64(field: &str, encoded: &str) -> Result<Vec<u8>, AppError> {
    URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|_| AppError::field(field, "must be unpadded base64url"))
}

/// Validate an expected revision supplied by a client.
pub fn expected_revision(field: &str, revision: i64) -> Result<i64, AppError> {
    if revision >= 1 {
        Ok(revision)
    } else {
        Err(AppError::field(field, "must be a positive integer"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn email_normalisation_and_validation() {
        assert_eq!(
            Email::parse("  Alice@Example.COM ").map(|e| e.0).ok().as_deref(),
            Some("alice@example.com")
        );
        for bad in [
            "",
            "a",
            "noatsign.com",
            "@example.com",
            "a@b",
            "a@.com",
            "a@com.",
            "a b@example.com",
            "a@b@c.com",
        ] {
            assert!(Email::parse(bad).is_err(), "{bad} accepted");
        }
        assert!(Email::parse(&format!("{}@example.com", "a".repeat(65))).is_err());
    }

    #[test]
    fn account_password_policy() {
        assert!(AccountPassword::validate("password", "short").is_err());
        assert!(AccountPassword::validate("password", "twelve chars").is_ok());
        assert!(AccountPassword::validate("password", &"x".repeat(257)).is_err());
        assert!(AccountPassword::check_presented("").is_err());
    }

    #[test]
    fn blob_decoding() {
        let mut env = vec![1u8, 1];
        env.resize(cachepass_envelope::MIN_LEN + 64, 0);
        assert!(EncryptedBlob::decode("ciphertext", EnvelopeKind::Item, &b64(&env)).is_ok());
        assert!(EncryptedBlob::decode("ciphertext", EnvelopeKind::Item, "not base64 !").is_err());
        assert!(EncryptedBlob::decode("ciphertext", EnvelopeKind::Item, &format!("{}=", b64(&env))).is_err());
        assert!(EncryptedBlob::decode("ciphertext", EnvelopeKind::Item, &b64(&[1, 1, 0])).is_err());
        assert!(matches!(
            EncryptedBlob::decode("ciphertext", EnvelopeKind::Item, &"A".repeat(400_000)),
            Err(AppError::PayloadTooLarge)
        ));
    }
}
