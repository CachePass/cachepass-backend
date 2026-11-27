//! SQL for `users`.

use chrono::{DateTime, Utc};
use sqlx::PgExecutor;
use uuid::Uuid;

use crate::errors::AppResult;

/// A user row.
#[derive(Debug, sqlx::FromRow)]
pub struct UserRow {
    /// Id.
    pub id: Uuid,
    /// Email.
    pub email: String,
    /// Display name.
    pub name: Option<String>,
    /// Argon2id PHC string.
    pub password_hash: String,
    /// Verification time.
    pub email_verified_at: Option<DateTime<Utc>>,
    /// Creation time.
    pub created_at: DateTime<Utc>,
}

/// `SELECT … FROM users WHERE <cond>` as a compile-time constant string.
macro_rules! select_user {
    ($cond:literal) => {
        concat!(
            "SELECT id, email, name, password_hash, email_verified_at, created_at FROM users WHERE ",
            $cond
        )
    };
}

/// Find by normalised email.
pub async fn find_by_email<'e>(exec: impl PgExecutor<'e>, email: &str) -> AppResult<Option<UserRow>> {
    Ok(sqlx::query_as(select_user!("email = $1"))
        .bind(email)
        .fetch_optional(exec)
        .await?)
}

/// Find by id.
pub async fn find_by_id<'e>(exec: impl PgExecutor<'e>, id: Uuid) -> AppResult<Option<UserRow>> {
    Ok(sqlx::query_as(select_user!("id = $1"))
        .bind(id)
        .fetch_optional(exec)
        .await?)
}

/// Insert unless the email exists. Returns `false` on conflict.
pub async fn insert<'e>(exec: impl PgExecutor<'e>, id: Uuid, email: &str, password_hash: &str) -> AppResult<bool> {
    let result =
        sqlx::query("INSERT INTO users (id, email, password_hash) VALUES ($1, $2, $3) ON CONFLICT (email) DO NOTHING")
            .bind(id)
            .bind(email)
            .bind(password_hash)
            .execute(exec)
            .await?;
    Ok(result.rows_affected() == 1)
}

/// Replace the password hash.
pub async fn set_password<'e>(exec: impl PgExecutor<'e>, id: Uuid, password_hash: &str) -> AppResult<()> {
    sqlx::query("UPDATE users SET password_hash = $2, password_changed_at = now(), updated_at = now() WHERE id = $1")
        .bind(id)
        .bind(password_hash)
        .execute(exec)
        .await?;
    Ok(())
}

/// Mark the email verified (idempotent).
pub async fn mark_verified<'e>(exec: impl PgExecutor<'e>, id: Uuid) -> AppResult<()> {
    sqlx::query(
        "UPDATE users SET email_verified_at = COALESCE(email_verified_at, now()), updated_at = now() WHERE id = $1",
    )
    .bind(id)
    .execute(exec)
    .await?;
    Ok(())
}

/// Update the display name.
pub async fn set_name<'e>(exec: impl PgExecutor<'e>, id: Uuid, name: Option<&str>) -> AppResult<()> {
    sqlx::query("UPDATE users SET name = $2, updated_at = now() WHERE id = $1")
        .bind(id)
        .bind(name)
        .execute(exec)
        .await?;
    Ok(())
}

/// Delete the user; every owned row cascades.
pub async fn delete<'e>(exec: impl PgExecutor<'e>, id: Uuid) -> AppResult<()> {
    sqlx::query("DELETE FROM users WHERE id = $1")
        .bind(id)
        .execute(exec)
        .await?;
    Ok(())
}
