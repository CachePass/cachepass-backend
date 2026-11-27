//! Server-side structural validation for the CachePass v1 crypto formats
//! (`docs/CRYPTOGRAPHY.md` §3.2, §4, §6, §7).
//!
//! The server never holds keys, so it cannot authenticate ciphertexts. What it
//! *can* do is refuse anything that is not shaped like a valid envelope:
//! unknown versions or algorithms, truncated data, oversized blobs and KDF
//! parameters outside the client-enforced policy. This keeps garbage out of
//! the database and gives clients early, explicit errors.

#![cfg_attr(test, allow(clippy::unwrap_used, clippy::indexing_slicing))]

use core::fmt;

/// Envelope format version 1.
pub const VERSION_1: u8 = 0x01;
/// XChaCha20-Poly1305 algorithm identifier.
pub const ALGORITHM_XCHACHA20POLY1305: u8 = 0x01;
/// Nonce length.
pub const NONCE_LEN: usize = 24;
/// Authentication tag length.
pub const TAG_LEN: usize = 16;
/// Header length (version + algorithm + nonce).
pub const HEADER_LEN: usize = 2 + NONCE_LEN;
/// Minimum envelope length (empty plaintext).
pub const MIN_LEN: usize = HEADER_LEN + TAG_LEN;
/// Exact length of a wrapped 256-bit vault key.
pub const WRAPPED_KEY_LEN: usize = MIN_LEN + 32;
/// Maximum item envelope length.
pub const MAX_ITEM_LEN: usize = 262_144;
/// Maximum folder envelope length.
pub const MAX_FOLDER_LEN: usize = 4_096;
/// Plaintext padding block (items and folders are padded to multiples of it).
pub const PADDING_BLOCK: usize = 64;

/// Key envelope document version.
pub const KEY_ENVELOPE_VERSION: u16 = 1;
/// The only supported KDF algorithm name.
pub const KDF_ARGON2ID: &str = "argon2id";
/// KDF salt length.
pub const SALT_LEN: usize = 16;
/// Accepted Argon2id memory cost range (KiB).
pub const MEMORY_KIB_RANGE: core::ops::RangeInclusive<u32> = 19_456..=1_048_576;
/// Accepted Argon2id iteration range.
pub const ITERATIONS_RANGE: core::ops::RangeInclusive<u32> = 2..=32;
/// Accepted Argon2id parallelism range.
pub const PARALLELISM_RANGE: core::ops::RangeInclusive<u32> = 1..=16;

/// Validation failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnvelopeError {
    /// Shorter than the minimum envelope.
    TooShort,
    /// Larger than allowed for this object type.
    TooLarge,
    /// Unknown version byte.
    UnsupportedVersion,
    /// Unknown algorithm byte.
    UnsupportedAlgorithm,
    /// The ciphertext length cannot result from a padded plaintext.
    InvalidPadding,
    /// Wrong length for a wrapped vault key.
    InvalidWrappedKeyLength,
    /// Unsupported key envelope document version.
    UnsupportedKeyEnvelopeVersion,
    /// Unknown KDF algorithm.
    UnsupportedKdf,
    /// KDF parameters outside the accepted policy.
    KdfParamsOutOfRange,
    /// Salt has the wrong length.
    InvalidSaltLength,
}

impl EnvelopeError {
    /// Human-readable description, safe to return to clients.
    pub const fn message(self) -> &'static str {
        match self {
            Self::TooShort => "ciphertext is shorter than the minimum envelope size",
            Self::TooLarge => "ciphertext exceeds the maximum size",
            Self::UnsupportedVersion => "unsupported envelope version",
            Self::UnsupportedAlgorithm => "unsupported envelope algorithm",
            Self::InvalidPadding => "ciphertext length is not consistent with padded plaintext",
            Self::InvalidWrappedKeyLength => "wrapped key must be exactly 74 bytes",
            Self::UnsupportedKeyEnvelopeVersion => "unsupported key envelope version",
            Self::UnsupportedKdf => "unsupported KDF algorithm",
            Self::KdfParamsOutOfRange => "KDF parameters are outside the accepted range",
            Self::InvalidSaltLength => "KDF salt must be exactly 16 bytes",
        }
    }
}

impl fmt::Display for EnvelopeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

impl std::error::Error for EnvelopeError {}

/// Kind of object an envelope belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnvelopeKind {
    /// A vault item (padded, ≤ 256 KiB).
    Item,
    /// A folder (padded, ≤ 4 KiB).
    Folder,
    /// The wrapped vault key (unpadded, exactly 74 bytes).
    WrappedKey,
}

fn validate_header(bytes: &[u8]) -> Result<(), EnvelopeError> {
    match bytes {
        [version, algorithm, ..] if bytes.len() >= MIN_LEN => {
            if *version != VERSION_1 {
                Err(EnvelopeError::UnsupportedVersion)
            } else if *algorithm != ALGORITHM_XCHACHA20POLY1305 {
                Err(EnvelopeError::UnsupportedAlgorithm)
            } else {
                Ok(())
            }
        }
        _ => Err(EnvelopeError::TooShort),
    }
}

/// Validate the structure of an envelope of the given kind.
pub fn validate(kind: EnvelopeKind, bytes: &[u8]) -> Result<(), EnvelopeError> {
    match kind {
        EnvelopeKind::WrappedKey => {
            validate_header(bytes)?;
            if bytes.len() == WRAPPED_KEY_LEN {
                Ok(())
            } else {
                Err(EnvelopeError::InvalidWrappedKeyLength)
            }
        }
        EnvelopeKind::Item | EnvelopeKind::Folder => {
            let max = if kind == EnvelopeKind::Item {
                MAX_ITEM_LEN
            } else {
                MAX_FOLDER_LEN
            };
            if bytes.len() > max {
                return Err(EnvelopeError::TooLarge);
            }
            validate_header(bytes)?;
            // Padded plaintext is a non-empty multiple of the block size.
            let plaintext_len = bytes.len() - MIN_LEN;
            if plaintext_len == 0 || !plaintext_len.is_multiple_of(PADDING_BLOCK) {
                return Err(EnvelopeError::InvalidPadding);
            }
            Ok(())
        }
    }
}

/// Validate the KDF portion of a key envelope document.
pub fn validate_kdf(
    algorithm: &str,
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
    salt: &[u8],
) -> Result<(), EnvelopeError> {
    if algorithm != KDF_ARGON2ID {
        return Err(EnvelopeError::UnsupportedKdf);
    }
    if !MEMORY_KIB_RANGE.contains(&memory_kib)
        || !ITERATIONS_RANGE.contains(&iterations)
        || !PARALLELISM_RANGE.contains(&parallelism)
    {
        return Err(EnvelopeError::KdfParamsOutOfRange);
    }
    if salt.len() != SALT_LEN {
        return Err(EnvelopeError::InvalidSaltLength);
    }
    Ok(())
}

/// Validate the document version of a key envelope.
pub fn validate_key_envelope_version(version: u16) -> Result<(), EnvelopeError> {
    if version == KEY_ENVELOPE_VERSION {
        Ok(())
    } else {
        Err(EnvelopeError::UnsupportedKeyEnvelopeVersion)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Vectors from docs/CRYPTOGRAPHY.md §9.1.
    const WRAPPED: &str = "0101404142434445464748494a4b4c4d4e4f5051525354555657766b9b6de612c45b9b386b77f75a2c279cde4e71d3de75dc8539aa7d05b7ed72a49df5ff889f4db69f8362e9338e4ac2";
    const ITEM: &str = "0101606162636465666768696a6b6c6d6e6f707172737475767793053345ed14f6a0883ba42330d556e912ce9637078aad03420e1b945bf8e7a519b3297452c4065fc6b8276ec7b40652d6ee092f5dd26df31e40e8a56bde809019e7bbe60e1d1cce6cb0439c8dbe60cf";

    #[test]
    fn accepts_spec_vectors() {
        assert_eq!(
            validate(EnvelopeKind::WrappedKey, &hex::decode(WRAPPED).unwrap()),
            Ok(())
        );
        assert_eq!(validate(EnvelopeKind::Item, &hex::decode(ITEM).unwrap()), Ok(()));
        // The item vector is small enough to be a valid folder too (structure only).
        assert_eq!(validate(EnvelopeKind::Folder, &hex::decode(ITEM).unwrap()), Ok(()));
    }

    #[test]
    fn rejects_bad_headers() {
        let mut item = hex::decode(ITEM).unwrap();
        item[0] = 0x02;
        assert_eq!(
            validate(EnvelopeKind::Item, &item),
            Err(EnvelopeError::UnsupportedVersion)
        );
        item[0] = 0x01;
        item[1] = 0x09;
        assert_eq!(
            validate(EnvelopeKind::Item, &item),
            Err(EnvelopeError::UnsupportedAlgorithm)
        );
    }

    #[test]
    fn rejects_bad_lengths() {
        assert_eq!(validate(EnvelopeKind::Item, &[]), Err(EnvelopeError::TooShort));
        assert_eq!(validate(EnvelopeKind::Item, &[1, 1]), Err(EnvelopeError::TooShort));
        let item = hex::decode(ITEM).unwrap();
        assert_eq!(
            validate(EnvelopeKind::Item, &item[..item.len() - 1]),
            Err(EnvelopeError::InvalidPadding)
        );
        // Empty padded plaintext is impossible (padding always adds a byte).
        let mut empty = vec![1u8, 1];
        empty.resize(MIN_LEN, 0);
        assert_eq!(validate(EnvelopeKind::Item, &empty), Err(EnvelopeError::InvalidPadding));
        let mut huge = vec![1u8, 1];
        huge.resize(MAX_ITEM_LEN + 1, 0);
        assert_eq!(validate(EnvelopeKind::Item, &huge), Err(EnvelopeError::TooLarge));
        let mut big_folder = vec![1u8, 1];
        big_folder.resize(MAX_FOLDER_LEN + 1, 0);
        assert_eq!(
            validate(EnvelopeKind::Folder, &big_folder),
            Err(EnvelopeError::TooLarge)
        );
        let wrapped = hex::decode(WRAPPED).unwrap();
        assert_eq!(
            validate(EnvelopeKind::WrappedKey, &wrapped[..73]),
            Err(EnvelopeError::InvalidWrappedKeyLength)
        );
    }

    #[test]
    fn kdf_policy() {
        let salt = [0u8; 16];
        assert_eq!(validate_kdf("argon2id", 65_536, 3, 1, &salt), Ok(()));
        assert_eq!(validate_kdf("argon2id", 19_456, 2, 1, &salt), Ok(()));
        assert_eq!(
            validate_kdf("argon2i", 65_536, 3, 1, &salt),
            Err(EnvelopeError::UnsupportedKdf)
        );
        assert_eq!(
            validate_kdf("argon2id", 19_455, 3, 1, &salt),
            Err(EnvelopeError::KdfParamsOutOfRange)
        );
        assert_eq!(
            validate_kdf("argon2id", 65_536, 1, 1, &salt),
            Err(EnvelopeError::KdfParamsOutOfRange)
        );
        assert_eq!(
            validate_kdf("argon2id", 65_536, 3, 17, &salt),
            Err(EnvelopeError::KdfParamsOutOfRange)
        );
        assert_eq!(
            validate_kdf("argon2id", 65_536, 3, 1, &[0; 15]),
            Err(EnvelopeError::InvalidSaltLength)
        );
        assert_eq!(validate_key_envelope_version(1), Ok(()));
        assert_eq!(
            validate_key_envelope_version(2),
            Err(EnvelopeError::UnsupportedKeyEnvelopeVersion)
        );
    }
}
