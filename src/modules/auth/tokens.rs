//! Single-use email tokens (verification, password reset), stored hashed.

use chrono::{Duration, Utc};
use sqlx::PgConnection;
use uuid::Uuid;

use crate::errors::AppResult;
use crate::infrastructure::tokens;

/// Token purpose; selects the table and lifetime.
#[derive(Debug, Clone, Copy)]
pub enum TokenKind {
    /// Email verification (24 h).
    EmailVerification,
    /// Password reset (30 min).
    PasswordReset,
}

impl TokenKind {
    const fn ttl(self) -> Duration {
        match self {
            Self::EmailVerification => Duration::hours(24),
            Self::PasswordReset => Duration::minutes(30),
        }
    }
    const fn insert_sql(self) -> &'static str {
        match self {
            Self::EmailVerification => {
                "INSERT INTO email_verification_tokens (id, user_id, token_hash, expires_at) VALUES ($1, $2, $3, $4)"
            }
            Self::PasswordReset => {
                "INSERT INTO password_reset_tokens (id, user_id, token_hash, expires_at) VALUES ($1, $2, $3, $4)"
            }
        }
    }
    const fn delete_for_user_sql(self) -> &'static str {
        match self {
            Self::EmailVerification => "DELETE FROM email_verification_tokens WHERE user_id = $1",
            Self::PasswordReset => "DELETE FROM password_reset_tokens WHERE user_id = $1",
        }
    }
    const fn consume_sql(self) -> &'static str {
        match self {
            Self::EmailVerification => {
                "DELETE FROM email_verification_tokens WHERE token_hash = $1 AND expires_at > now() RETURNING user_id"
            }
            Self::PasswordReset => {
                "DELETE FROM password_reset_tokens WHERE token_hash = $1 AND expires_at > now() RETURNING user_id"
            }
        }
    }
}

/// Replace any outstanding tokens of this kind with a new one; returns the
/// token value for the email link.
pub async fn issue(conn: &mut PgConnection, kind: TokenKind, user_id: Uuid) -> AppResult<String> {
    sqlx::query(kind.delete_for_user_sql())
        .bind(user_id)
        .execute(&mut *conn)
        .await?;
    let token = tokens::generate()?;
    sqlx::query(kind.insert_sql())
        .bind(Uuid::new_v4())
        .bind(user_id)
        .bind(token.hash.as_slice())
        .bind(Utc::now() + kind.ttl())
        .execute(&mut *conn)
        .await?;
    Ok(token.token)
}

/// Atomically consume a valid, unexpired token. Returns its user.
pub async fn consume(conn: &mut PgConnection, kind: TokenKind, token: &str) -> AppResult<Option<Uuid>> {
    if !tokens::looks_valid(token) {
        return Ok(None);
    }
    let row: Option<(Uuid,)> = sqlx::query_as(kind.consume_sql())
        .bind(tokens::hash(token).as_slice())
        .fetch_optional(&mut *conn)
        .await?;
    if let Some((user_id,)) = row {
        // Invalidate siblings too: any token use ends that flow.
        sqlx::query(kind.delete_for_user_sql())
            .bind(user_id)
            .execute(&mut *conn)
            .await?;
        return Ok(Some(user_id));
    }
    Ok(None)
}
