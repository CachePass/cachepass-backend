//! Account rules.

use uuid::Uuid;

use super::AccountDto;
use super::repository as users;
use crate::application::AppState;
use crate::errors::{AppError, AppResult};
use crate::middleware::auth::AuthSession;
use crate::middleware::client::ClientInfo;
use crate::modules::audit::{self, events};
use crate::modules::auth::{mfa, service as auth_service};

/// Load the account view for a user.
pub async fn account(state: &AppState, user_id: Uuid) -> AppResult<AccountDto> {
    let user = users::find_by_id(&state.db, user_id)
        .await?
        .ok_or(AppError::Unauthorized)?;
    let mut conn = state.db.acquire().await?;
    let mfa_enabled = mfa::is_enabled(&mut conn, user_id).await?;
    let (vault_id,): (Uuid,) = sqlx::query_as("SELECT id FROM vaults WHERE user_id = $1")
        .bind(user_id)
        .fetch_one(&mut *conn)
        .await?;
    Ok(AccountDto {
        id: user.id,
        email: user.email,
        name: user.name,
        email_verified: user.email_verified_at.is_some(),
        mfa_enabled,
        vault_id,
        created_at: user.created_at,
    })
}

/// Update profile fields. An empty name clears it.
pub async fn update_name(
    state: &AppState,
    auth: &AuthSession,
    name: Option<&str>,
    client: &ClientInfo,
) -> AppResult<AccountDto> {
    let name = name.map(str::trim).filter(|n| !n.is_empty());
    if let Some(n) = name
        && (n.chars().count() > 100 || n.chars().any(char::is_control))
    {
        return Err(AppError::field("name", "must be at most 100 printable characters"));
    }
    let mut tx = state.db.begin().await?;
    users::set_name(&mut *tx, auth.user_id, name).await?;
    audit::record(&mut *tx, auth.user_id, events::ACCOUNT_UPDATED, client).await?;
    tx.commit().await?;
    account(state, auth.user_id).await
}

/// Permanently delete the account, vault and every related row.
pub async fn delete(
    state: &AppState,
    auth: &AuthSession,
    password: &str,
    mfa_code: Option<&str>,
    client: &ClientInfo,
) -> AppResult<()> {
    auth_service::require_password(state, auth.user_id, password).await?;
    auth_service::require_mfa_if_enabled(state, auth.user_id, mfa_code, client).await?;
    let mut tx = state.db.begin().await?;
    users::delete(&mut *tx, auth.user_id).await?;
    tx.commit().await?;
    tracing::info!(user_id = %auth.user_id, "account deleted");
    Ok(())
}
