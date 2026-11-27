//! Account TOTP MFA with single-use recovery codes.

use chrono::Utc;
use sha2::{Digest, Sha256};
use sqlx::PgConnection;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::application::AppState;
use crate::errors::{AppError, AppResult};
use crate::infrastructure::tokens::random_bytes;
use crate::infrastructure::totp;

/// Number of recovery codes issued.
pub const RECOVERY_CODE_COUNT: usize = 10;

/// Stored MFA method.
#[derive(Debug, sqlx::FromRow)]
pub struct MfaMethod {
    /// Encrypted TOTP secret.
    pub secret_ciphertext: Vec<u8>,
    /// Confirmation time (None while enrolment is pending).
    pub enabled_at: Option<chrono::DateTime<Utc>>,
    /// Last accepted TOTP step.
    pub last_used_step: Option<i64>,
}

/// Which kind of code was accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AcceptedCode {
    /// A TOTP code.
    Totp,
    /// A recovery code (now consumed).
    Recovery,
}

/// Load the user's TOTP method, if any.
pub async fn load(conn: &mut PgConnection, user_id: Uuid) -> AppResult<Option<MfaMethod>> {
    Ok(sqlx::query_as(
        "SELECT secret_ciphertext, enabled_at, last_used_step FROM mfa_methods WHERE user_id = $1 AND kind = 'totp'",
    )
    .bind(user_id)
    .fetch_optional(conn)
    .await?)
}

/// Whether TOTP is enabled for the user.
pub async fn is_enabled(conn: &mut PgConnection, user_id: Uuid) -> AppResult<bool> {
    Ok(load(conn, user_id).await?.is_some_and(|m| m.enabled_at.is_some()))
}

fn normalize_recovery(code: &str) -> String {
    code.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

fn hash_recovery(normalized: &str) -> Vec<u8> {
    Sha256::digest(normalized.as_bytes()).to_vec()
}

/// Generate recovery codes; returns `(display codes, hashes)`.
pub fn generate_recovery_codes() -> AppResult<(Vec<String>, Vec<Vec<u8>>)> {
    let mut codes = Vec::with_capacity(RECOVERY_CODE_COUNT);
    let mut hashes = Vec::with_capacity(RECOVERY_CODE_COUNT);
    for _ in 0..RECOVERY_CODE_COUNT {
        let raw = totp::base32_encode(&random_bytes::<10>()?); // 80 bits, 16 chars
        hashes.push(hash_recovery(&raw));
        let grouped: Vec<String> = raw
            .as_bytes()
            .chunks(4)
            .map(|c| String::from_utf8_lossy(c).into_owned())
            .collect();
        codes.push(grouped.join("-"));
    }
    Ok((codes, hashes))
}

/// Verify a TOTP or recovery code against an *enabled or pending* method and
/// persist the side effect (replay step or recovery code consumption)
/// atomically. Returns `None` when the code is wrong.
pub async fn verify_and_consume(
    conn: &mut PgConnection,
    state: &AppState,
    user_id: Uuid,
    method: &MfaMethod,
    code: &str,
    allow_recovery: bool,
) -> AppResult<Option<AcceptedCode>> {
    let trimmed = code.trim();
    if trimmed.len() == totp::DIGITS as usize && trimmed.bytes().all(|b| b.is_ascii_digit()) {
        let secret: Zeroizing<Vec<u8>> = state.secret_box.open(user_id, &method.secret_ciphertext)?;
        let Some(step) = totp::verify(&secret, trimmed, Utc::now().timestamp(), method.last_used_step) else {
            return Ok(None);
        };
        // Conditional update closes the race between two concurrent uses of one code.
        let updated = sqlx::query(
            "UPDATE mfa_methods SET last_used_step = $2 \
             WHERE user_id = $1 AND kind = 'totp' AND (last_used_step IS NULL OR last_used_step < $2)",
        )
        .bind(user_id)
        .bind(step)
        .execute(conn)
        .await?;
        return Ok((updated.rows_affected() == 1).then_some(AcceptedCode::Totp));
    }
    if !allow_recovery {
        return Ok(None);
    }
    let normalized = normalize_recovery(trimmed);
    if normalized.len() != 16 {
        return Ok(None);
    }
    let hash = hash_recovery(&normalized);
    let updated = sqlx::query(
        "UPDATE mfa_methods SET recovery_codes = array_remove(recovery_codes, $2) \
         WHERE user_id = $1 AND kind = 'totp' AND enabled_at IS NOT NULL AND $2 = ANY(recovery_codes)",
    )
    .bind(user_id)
    .bind(&hash)
    .execute(conn)
    .await?;
    Ok((updated.rows_affected() == 1).then_some(AcceptedCode::Recovery))
}

/// Start (or restart) enrolment: store a new encrypted secret, pending confirmation.
pub async fn begin_setup(conn: &mut PgConnection, state: &AppState, user_id: Uuid) -> AppResult<Zeroizing<Vec<u8>>> {
    if is_enabled(conn, user_id).await? {
        return Err(AppError::Conflict {
            code: "mfa_already_enabled",
            message: "Two-factor authentication is already enabled.",
            current_revision: None,
        });
    }
    let secret = Zeroizing::new(random_bytes::<{ totp::SECRET_LEN }>()?.to_vec());
    let sealed = state.secret_box.seal(user_id, &secret)?;
    sqlx::query(
        "INSERT INTO mfa_methods (id, user_id, kind, secret_ciphertext) VALUES ($1, $2, 'totp', $3) \
         ON CONFLICT (user_id, kind) DO UPDATE SET secret_ciphertext = EXCLUDED.secret_ciphertext, \
         enabled_at = NULL, last_used_step = NULL, recovery_codes = '{}'",
    )
    .bind(Uuid::new_v4())
    .bind(user_id)
    .bind(sealed)
    .execute(conn)
    .await?;
    Ok(secret)
}

/// Mark enabled and store recovery code hashes.
pub async fn enable(conn: &mut PgConnection, user_id: Uuid, hashes: &[Vec<u8>]) -> AppResult<()> {
    sqlx::query("UPDATE mfa_methods SET enabled_at = now(), recovery_codes = $2 WHERE user_id = $1 AND kind = 'totp'")
        .bind(user_id)
        .bind(hashes)
        .execute(conn)
        .await?;
    Ok(())
}

/// Replace recovery codes.
pub async fn replace_recovery_codes(conn: &mut PgConnection, user_id: Uuid, hashes: &[Vec<u8>]) -> AppResult<()> {
    sqlx::query("UPDATE mfa_methods SET recovery_codes = $2 WHERE user_id = $1 AND kind = 'totp'")
        .bind(user_id)
        .bind(hashes)
        .execute(conn)
        .await?;
    Ok(())
}

/// Remove TOTP entirely.
pub async fn disable(conn: &mut PgConnection, user_id: Uuid) -> AppResult<()> {
    sqlx::query("DELETE FROM mfa_methods WHERE user_id = $1 AND kind = 'totp'")
        .bind(user_id)
        .execute(conn)
        .await?;
    Ok(())
}

/// `otpauth://` URI for authenticator apps.
pub fn otpauth_uri(email: &str, secret_b32: &str) -> String {
    let label: String = url::form_urlencoded::byte_serialize(format!("CachePass:{email}").as_bytes()).collect();
    format!("otpauth://totp/{label}?secret={secret_b32}&issuer=CachePass&algorithm=SHA1&digits=6&period=30")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovery_codes_format_and_hashing() -> AppResult<()> {
        let (codes, hashes) = generate_recovery_codes()?;
        assert_eq!(codes.len(), RECOVERY_CODE_COUNT);
        for (code, hash) in codes.iter().zip(&hashes) {
            assert_eq!(code.len(), 19);
            assert_eq!(&hash_recovery(&normalize_recovery(&code.to_lowercase())), hash);
        }
        Ok(())
    }

    #[test]
    fn otpauth_uri_is_encoded() {
        let uri = otpauth_uri("a+b@example.com", "ABC");
        assert!(uri.starts_with("otpauth://totp/CachePass%3Aa%2Bb%40example.com?secret=ABC"));
    }
}
