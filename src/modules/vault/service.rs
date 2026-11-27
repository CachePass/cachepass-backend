//! Vault rules: ownership scoping, optimistic concurrency, trash semantics,
//! vault revision bookkeeping and sync.

use cachepass_envelope::EnvelopeKind;
use uuid::Uuid;

use super::dto::{
    FolderDto, ItemDto, ItemPage, ItemState, KdfDto, KeyEnvelopeDto, SyncResponse, TombstoneDto, TombstoneKind,
    UpdateKeyEnvelopeRequest, VaultDto,
};
use super::repository::{self as repo, ItemOp, ObjectRow};
use crate::application::AppState;
use crate::domain::{EncryptedBlob, b64, expected_revision};
use crate::errors::{AppError, AppResult};
use crate::middleware::auth::AuthSession;
use crate::middleware::client::ClientInfo;
use crate::modules::audit::{self, events};
use crate::modules::auth::service as auth_service;

fn item_dto(row: ObjectRow) -> ItemDto {
    ItemDto {
        id: row.id,
        revision: row.revision,
        ciphertext: b64(&row.ciphertext),
        deleted_at: row.deleted_at,
        created_at: row.created_at,
        updated_at: row.updated_at,
    }
}

fn folder_dto(row: ObjectRow) -> FolderDto {
    FolderDto {
        id: row.id,
        revision: row.revision,
        ciphertext: b64(&row.ciphertext),
        created_at: row.created_at,
        updated_at: row.updated_at,
    }
}

const fn conflict(code: &'static str, message: &'static str) -> AppError {
    AppError::Conflict {
        code,
        message,
        current_revision: None,
    }
}

// ------------------------------------------------------------------ vault

/// Vault metadata.
pub async fn vault(state: &AppState, auth: &AuthSession) -> AppResult<VaultDto> {
    let row = repo::get(&state.db, auth.vault_id).await?.ok_or(AppError::NotFound)?;
    let (item_count, folder_count) = repo::counts(&state.db, auth.vault_id).await?;
    Ok(VaultDto {
        id: row.id,
        revision: row.revision,
        item_count,
        folder_count,
        created_at: row.created_at,
        updated_at: row.updated_at,
    })
}

/// Current key envelope.
pub async fn key_envelope(state: &AppState, auth: &AuthSession) -> AppResult<KeyEnvelopeDto> {
    let row = repo::key_envelope(&state.db, auth.vault_id)
        .await?
        .ok_or(AppError::NotFound)?;
    let to_u32 = |v: i32| u32::try_from(v).map_err(|e| AppError::internal("kdf column", e));
    Ok(KeyEnvelopeDto {
        version: u16::try_from(row.key_envelope_version).map_err(|e| AppError::internal("envelope version", e))?,
        kdf: KdfDto {
            algorithm: row.kdf_algorithm,
            memory_kib: to_u32(row.kdf_memory_kib)?,
            iterations: to_u32(row.kdf_iterations)?,
            parallelism: to_u32(row.kdf_parallelism)?,
            salt: b64(&row.kdf_salt),
        },
        wrapped_key: b64(&row.wrapped_key),
        revision: row.key_revision,
    })
}

/// Replace the key envelope (master password change) with optimistic concurrency.
pub async fn update_key_envelope(
    state: &AppState,
    auth: &AuthSession,
    req: &UpdateKeyEnvelopeRequest,
    client: &ClientInfo,
) -> AppResult<KeyEnvelopeDto> {
    let expected = expected_revision("expected_revision", req.expected_revision)?;
    let valid = req.envelope.validate()?;
    auth_service::require_password(state, auth.user_id, &req.current_password).await?;
    auth_service::require_mfa_if_enabled(state, auth.user_id, req.code.as_deref(), client).await?;
    let mut tx = state.db.begin().await?;
    if repo::update_key_envelope(&mut tx, auth.vault_id, expected, &valid)
        .await?
        .is_none()
    {
        let current = repo::get(&mut *tx, auth.vault_id).await?.ok_or(AppError::NotFound)?;
        return Err(AppError::revision_conflict(current.key_revision));
    }
    repo::bump_revision(&mut tx, auth.vault_id).await?;
    audit::record(&mut *tx, auth.user_id, events::KEY_ENVELOPE_UPDATED, client).await?;
    tx.commit().await?;
    key_envelope(state, auth).await
}

// ------------------------------------------------------------------ items

/// Page through items.
pub async fn list_items(
    state: &AppState,
    auth: &AuthSession,
    limit: Option<i64>,
    cursor: Option<Uuid>,
    filter: Option<ItemState>,
) -> AppResult<ItemPage> {
    let limit = limit.unwrap_or(100);
    if !(1..=500).contains(&limit) {
        return Err(AppError::field("limit", "must be between 1 and 500"));
    }
    let rows = repo::list_items(&state.db, auth.vault_id, cursor, filter.unwrap_or_default(), limit).await?;
    let next_cursor = if rows.len() == usize::try_from(limit).unwrap_or(usize::MAX) {
        rows.last().map(|r| r.id)
    } else {
        None
    };
    Ok(ItemPage {
        items: rows.into_iter().map(item_dto).collect(),
        next_cursor,
    })
}

/// One item.
pub async fn get_item(state: &AppState, auth: &AuthSession, id: Uuid) -> AppResult<ItemDto> {
    repo::get_item(&state.db, auth.vault_id, id)
        .await?
        .map(item_dto)
        .ok_or(AppError::NotFound)
}

/// Create an item with a client-generated id.
pub async fn create_item(state: &AppState, auth: &AuthSession, id: Uuid, ciphertext: &str) -> AppResult<ItemDto> {
    let blob = EncryptedBlob::decode("ciphertext", EnvelopeKind::Item, ciphertext)?;
    let mut tx = state.db.begin().await?;
    let vault_revision = repo::bump_revision(&mut tx, auth.vault_id).await?;
    if repo::count_items(&mut tx, auth.vault_id).await? >= state.config.max_items_per_vault {
        return Err(conflict(
            "vault_full",
            "The vault has reached the maximum number of items.",
        ));
    }
    let row = repo::insert_item(&mut tx, auth.vault_id, id, &blob.into_bytes(), vault_revision)
        .await?
        .ok_or_else(|| {
            conflict(
                "id_conflict",
                "An object with this id already exists. Generate a new id.",
            )
        })?;
    tx.commit().await?;
    Ok(item_dto(row))
}

/// Explain why a conditional item mutation did not apply.
async fn item_failure(
    conn: &mut sqlx::PgConnection,
    auth: &AuthSession,
    id: Uuid,
    expected: i64,
    op: ItemOp,
) -> AppError {
    match repo::get_item(&mut *conn, auth.vault_id, id).await {
        Err(err) => err,
        Ok(None) => AppError::NotFound,
        Ok(Some(row)) if row.revision != expected => AppError::revision_conflict(row.revision),
        Ok(Some(row)) => match (op, row.deleted_at.is_some()) {
            (ItemOp::Restore, false) => conflict("item_not_in_trash", "The item is not in the trash."),
            (_, true) => conflict("item_in_trash", "The item is in the trash. Restore it first."),
            _ => AppError::revision_conflict(row.revision),
        },
    }
}

async fn mutate(
    state: &AppState,
    auth: &AuthSession,
    id: Uuid,
    expected: i64,
    op: ItemOp,
    ciphertext: Option<Vec<u8>>,
) -> AppResult<ItemDto> {
    let expected = expected_revision("revision", expected)?;
    let mut tx = state.db.begin().await?;
    let vault_revision = repo::bump_revision(&mut tx, auth.vault_id).await?;
    match repo::mutate_item(
        &mut tx,
        auth.vault_id,
        id,
        expected,
        op,
        ciphertext.as_deref(),
        vault_revision,
    )
    .await?
    {
        Some(row) => {
            tx.commit().await?;
            Ok(item_dto(row))
        }
        None => Err(item_failure(&mut tx, auth, id, expected, op).await),
    }
}

/// Replace an item's ciphertext.
pub async fn update_item(
    state: &AppState,
    auth: &AuthSession,
    id: Uuid,
    expected: i64,
    ciphertext: &str,
) -> AppResult<ItemDto> {
    let blob = EncryptedBlob::decode("ciphertext", EnvelopeKind::Item, ciphertext)?;
    mutate(state, auth, id, expected, ItemOp::Update, Some(blob.into_bytes())).await
}

/// Move an item to the trash.
pub async fn trash_item(state: &AppState, auth: &AuthSession, id: Uuid, expected: i64) -> AppResult<ItemDto> {
    mutate(state, auth, id, expected, ItemOp::Trash, None).await
}

/// Restore an item from the trash.
pub async fn restore_item(state: &AppState, auth: &AuthSession, id: Uuid, expected: i64) -> AppResult<ItemDto> {
    mutate(state, auth, id, expected, ItemOp::Restore, None).await
}

/// Permanently delete an item that is already in the trash.
pub async fn purge_item(state: &AppState, auth: &AuthSession, id: Uuid, expected: i64) -> AppResult<()> {
    let expected = expected_revision("revision", expected)?;
    let mut tx = state.db.begin().await?;
    let vault_revision = repo::bump_revision(&mut tx, auth.vault_id).await?;
    if !repo::purge_item(&mut tx, auth.vault_id, id, expected).await? {
        let err = match repo::get_item(&mut *tx, auth.vault_id, id).await? {
            None => AppError::NotFound,
            Some(row) if row.revision != expected => AppError::revision_conflict(row.revision),
            Some(_) => conflict(
                "item_not_in_trash",
                "Move the item to the trash before deleting it permanently.",
            ),
        };
        return Err(err);
    }
    repo::insert_tombstone(&mut tx, auth.vault_id, "item", id, vault_revision).await?;
    tx.commit().await?;
    Ok(())
}

// ---------------------------------------------------------------- folders

/// All folders.
pub async fn list_folders(state: &AppState, auth: &AuthSession) -> AppResult<Vec<FolderDto>> {
    Ok(repo::list_folders(&state.db, auth.vault_id)
        .await?
        .into_iter()
        .map(folder_dto)
        .collect())
}

/// Create a folder with a client-generated id.
pub async fn create_folder(state: &AppState, auth: &AuthSession, id: Uuid, ciphertext: &str) -> AppResult<FolderDto> {
    let blob = EncryptedBlob::decode("ciphertext", EnvelopeKind::Folder, ciphertext)?;
    let mut tx = state.db.begin().await?;
    let vault_revision = repo::bump_revision(&mut tx, auth.vault_id).await?;
    let row = repo::insert_folder(&mut tx, auth.vault_id, id, &blob.into_bytes(), vault_revision)
        .await?
        .ok_or_else(|| {
            conflict(
                "id_conflict",
                "An object with this id already exists. Generate a new id.",
            )
        })?;
    tx.commit().await?;
    Ok(folder_dto(row))
}

/// Rename (re-encrypt) a folder.
pub async fn update_folder(
    state: &AppState,
    auth: &AuthSession,
    id: Uuid,
    expected: i64,
    ciphertext: &str,
) -> AppResult<FolderDto> {
    let expected = expected_revision("revision", expected)?;
    let blob = EncryptedBlob::decode("ciphertext", EnvelopeKind::Folder, ciphertext)?;
    let mut tx = state.db.begin().await?;
    let vault_revision = repo::bump_revision(&mut tx, auth.vault_id).await?;
    match repo::update_folder(&mut tx, auth.vault_id, id, expected, &blob.into_bytes(), vault_revision).await? {
        Some(row) => {
            tx.commit().await?;
            Ok(folder_dto(row))
        }
        None => Err(match repo::get_folder(&mut *tx, auth.vault_id, id).await? {
            None => AppError::NotFound,
            Some(row) => AppError::revision_conflict(row.revision),
        }),
    }
}

/// Delete a folder. Items referencing it (inside their ciphertext) are not
/// touched; clients treat dangling folder references as "no folder".
pub async fn delete_folder(state: &AppState, auth: &AuthSession, id: Uuid, expected: i64) -> AppResult<()> {
    let expected = expected_revision("revision", expected)?;
    let mut tx = state.db.begin().await?;
    let vault_revision = repo::bump_revision(&mut tx, auth.vault_id).await?;
    if !repo::delete_folder(&mut tx, auth.vault_id, id, expected).await? {
        return Err(match repo::get_folder(&mut *tx, auth.vault_id, id).await? {
            None => AppError::NotFound,
            Some(row) => AppError::revision_conflict(row.revision),
        });
    }
    repo::insert_tombstone(&mut tx, auth.vault_id, "folder", id, vault_revision).await?;
    tx.commit().await?;
    Ok(())
}

// ------------------------------------------------------------------- sync

/// Full or incremental sync from a consistent snapshot.
pub async fn sync(state: &AppState, auth: &AuthSession, since: Option<i64>) -> AppResult<SyncResponse> {
    let mut tx = state.db.begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .execute(&mut *tx)
        .await?;
    let vault = repo::get(&mut *tx, auth.vault_id).await?.ok_or(AppError::NotFound)?;
    // A client claiming a future or negative revision gets a full snapshot.
    let incremental = since.filter(|s| (0..=vault.revision).contains(s));
    let from = incremental.unwrap_or(0);
    let items = repo::items_since(&mut tx, auth.vault_id, from).await?;
    let folders = repo::folders_since(&mut tx, auth.vault_id, from).await?;
    let tombstones = if incremental.is_some() {
        repo::tombstones_since(&mut tx, auth.vault_id, from)
            .await?
            .into_iter()
            .map(|t| TombstoneDto {
                kind: if t.entity_type == "folder" {
                    TombstoneKind::Folder
                } else {
                    TombstoneKind::Item
                },
                id: t.entity_id,
                revision: t.deleted_at_vault_revision,
            })
            .collect()
    } else {
        Vec::new()
    };
    tx.commit().await?;
    Ok(SyncResponse {
        vault_id: vault.id,
        revision: vault.revision,
        full: incremental.is_none(),
        items: items.into_iter().map(item_dto).collect(),
        folders: folders.into_iter().map(folder_dto).collect(),
        tombstones,
        key_revision: vault.key_revision,
    })
}
