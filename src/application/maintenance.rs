//! Periodic housekeeping: expired sessions and tokens, trash retention,
//! audit log retention, rate-limiter cleanup.

use std::time::Duration;

use uuid::Uuid;

use crate::application::AppState;
use crate::errors::AppResult;
use crate::modules::vault::repository as vaults;

/// Run one maintenance pass.
pub async fn run_once(state: &AppState) -> AppResult<()> {
    let idle_secs = i64::try_from(state.config.session_idle_timeout.as_secs()).unwrap_or(i64::MAX);
    sqlx::query("DELETE FROM sessions WHERE expires_at <= now() OR last_seen_at <= now() - make_interval(secs => $1)")
        .bind(idle_secs as f64)
        .execute(&state.db)
        .await?;
    sqlx::query("DELETE FROM email_verification_tokens WHERE expires_at <= now()")
        .execute(&state.db)
        .await?;
    sqlx::query("DELETE FROM password_reset_tokens WHERE expires_at <= now()")
        .execute(&state.db)
        .await?;
    sqlx::query("DELETE FROM audit_logs WHERE created_at < now() - make_interval(days => $1)")
        .bind(i32::try_from(state.config.audit_retention_days).unwrap_or(i32::MAX))
        .execute(&state.db)
        .await?;
    purge_trash(state).await?;
    state.limiter.purge();
    Ok(())
}

async fn purge_trash(state: &AppState) -> AppResult<()> {
    let days = i32::try_from(state.config.trash_retention_days).unwrap_or(i32::MAX);
    let vault_ids: Vec<(Uuid,)> = sqlx::query_as(
        "SELECT DISTINCT vault_id FROM vault_items WHERE deleted_at < now() - make_interval(days => $1)",
    )
    .bind(days)
    .fetch_all(&state.db)
    .await?;
    for (vault_id,) in vault_ids {
        let mut tx = state.db.begin().await?;
        let revision = vaults::bump_revision(&mut tx, vault_id).await?;
        let purged: Vec<(Uuid,)> = sqlx::query_as(
            "DELETE FROM vault_items WHERE vault_id = $1 AND deleted_at < now() - make_interval(days => $2) RETURNING id",
        )
        .bind(vault_id)
        .bind(days)
        .fetch_all(&mut *tx)
        .await?;
        for (id,) in &purged {
            vaults::insert_tombstone(&mut tx, vault_id, "item", *id, revision).await?;
        }
        tx.commit().await?;
        tracing::info!(vault_id = %vault_id, count = purged.len(), "purged expired trash");
    }
    Ok(())
}

/// Spawn the maintenance loop (every 10 minutes).
pub fn spawn(state: AppState) {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(600));
        loop {
            interval.tick().await;
            if let Err(err) = run_once(&state).await {
                tracing::error!(error = %err, "maintenance pass failed");
            }
        }
    });
}
