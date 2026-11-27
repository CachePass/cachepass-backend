//! SQL for vaults, items, folders and tombstones. Every statement is scoped
//! by `vault_id`, which callers take from the authenticated session.

use chrono::{DateTime, Utc};
use sqlx::{PgConnection, PgExecutor};
use uuid::Uuid;

use super::dto::{ItemState, ValidKeyEnvelope};
use crate::errors::AppResult;

/// Vault metadata row.
#[derive(Debug, sqlx::FromRow)]
pub struct VaultRow {
    /// Id.
    pub id: Uuid,
    /// Vault revision.
    pub revision: i64,
    /// Key envelope revision.
    pub key_revision: i64,
    /// Created.
    pub created_at: DateTime<Utc>,
    /// Updated.
    pub updated_at: DateTime<Utc>,
}

/// Key envelope columns.
#[derive(Debug, sqlx::FromRow)]
pub struct KeyEnvelopeRow {
    /// Document version.
    pub key_envelope_version: i16,
    /// KDF algorithm.
    pub kdf_algorithm: String,
    /// Memory.
    pub kdf_memory_kib: i32,
    /// Iterations.
    pub kdf_iterations: i32,
    /// Parallelism.
    pub kdf_parallelism: i32,
    /// Salt.
    pub kdf_salt: Vec<u8>,
    /// Wrapped key.
    pub wrapped_key: Vec<u8>,
    /// Revision.
    pub key_revision: i64,
}

/// Encrypted object row (items and folders share the shape; folders have no `deleted_at`).
#[derive(Debug, sqlx::FromRow)]
pub struct ObjectRow {
    /// Id.
    pub id: Uuid,
    /// Revision.
    pub revision: i64,
    /// Ciphertext.
    pub ciphertext: Vec<u8>,
    /// Trash timestamp (items only).
    pub deleted_at: Option<DateTime<Utc>>,
    /// Created.
    pub created_at: DateTime<Utc>,
    /// Updated.
    pub updated_at: DateTime<Utc>,
}

/// Tombstone row.
#[derive(Debug, sqlx::FromRow)]
pub struct TombstoneRow {
    /// `item` or `folder`.
    pub entity_type: String,
    /// Id.
    pub entity_id: Uuid,
    /// Vault revision at deletion.
    pub deleted_at_vault_revision: i64,
}

/// Create a vault with its key envelope. Returns `false` if the id is taken.
pub async fn insert(conn: &mut PgConnection, id: Uuid, user_id: Uuid, env: &ValidKeyEnvelope) -> AppResult<bool> {
    let r = sqlx::query(
        "INSERT INTO vaults (id, user_id, key_envelope_version, kdf_algorithm, kdf_memory_kib, kdf_iterations, \
                             kdf_parallelism, kdf_salt, wrapped_key) \
         VALUES ($1, $2, 1, 'argon2id', $3, $4, $5, $6, $7) ON CONFLICT (id) DO NOTHING",
    )
    .bind(id)
    .bind(user_id)
    .bind(env.memory_kib)
    .bind(env.iterations)
    .bind(env.parallelism)
    .bind(&env.salt)
    .bind(&env.wrapped_key)
    .execute(conn)
    .await?;
    Ok(r.rows_affected() == 1)
}

/// Vault metadata.
pub async fn get<'e>(exec: impl PgExecutor<'e>, vault_id: Uuid) -> AppResult<Option<VaultRow>> {
    Ok(
        sqlx::query_as("SELECT id, revision, key_revision, created_at, updated_at FROM vaults WHERE id = $1")
            .bind(vault_id)
            .fetch_optional(exec)
            .await?,
    )
}

/// `(item_count, folder_count)`.
pub async fn counts<'e>(exec: impl PgExecutor<'e>, vault_id: Uuid) -> AppResult<(i64, i64)> {
    Ok(sqlx::query_as(
        "SELECT (SELECT COUNT(*) FROM vault_items WHERE vault_id = $1), \
                (SELECT COUNT(*) FROM folders WHERE vault_id = $1)",
    )
    .bind(vault_id)
    .fetch_one(exec)
    .await?)
}

/// Increment and return the vault revision. Locks the vault row for the rest
/// of the transaction, serialising writes per vault.
pub async fn bump_revision(conn: &mut PgConnection, vault_id: Uuid) -> AppResult<i64> {
    let (rev,): (i64,) = sqlx::query_as(
        "UPDATE vaults SET revision = revision + 1, updated_at = now() WHERE id = $1 RETURNING revision",
    )
    .bind(vault_id)
    .fetch_one(conn)
    .await?;
    Ok(rev)
}

/// Current key envelope.
pub async fn key_envelope<'e>(exec: impl PgExecutor<'e>, vault_id: Uuid) -> AppResult<Option<KeyEnvelopeRow>> {
    Ok(sqlx::query_as(
        "SELECT key_envelope_version, kdf_algorithm, kdf_memory_kib, kdf_iterations, kdf_parallelism, kdf_salt, \
                wrapped_key, key_revision FROM vaults WHERE id = $1",
    )
    .bind(vault_id)
    .fetch_optional(exec)
    .await?)
}

/// Replace the key envelope if `expected` matches. Returns the new revision.
pub async fn update_key_envelope(
    conn: &mut PgConnection,
    vault_id: Uuid,
    expected: i64,
    env: &ValidKeyEnvelope,
) -> AppResult<Option<i64>> {
    let row: Option<(i64,)> = sqlx::query_as(
        "UPDATE vaults SET kdf_memory_kib = $3, kdf_iterations = $4, kdf_parallelism = $5, kdf_salt = $6, \
                wrapped_key = $7, key_revision = key_revision + 1, updated_at = now() \
         WHERE id = $1 AND key_revision = $2 RETURNING key_revision",
    )
    .bind(vault_id)
    .bind(expected)
    .bind(env.memory_kib)
    .bind(env.iterations)
    .bind(env.parallelism)
    .bind(&env.salt)
    .bind(&env.wrapped_key)
    .fetch_optional(conn)
    .await?;
    Ok(row.map(|(r,)| r))
}

// ----------------------------------------------------------------- items

/// Count items in a vault.
pub async fn count_items(conn: &mut PgConnection, vault_id: Uuid) -> AppResult<i64> {
    let (n,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM vault_items WHERE vault_id = $1")
        .bind(vault_id)
        .fetch_one(conn)
        .await?;
    Ok(n)
}

/// Insert an item unless the id exists anywhere.
pub async fn insert_item(
    conn: &mut PgConnection,
    vault_id: Uuid,
    id: Uuid,
    ciphertext: &[u8],
    vault_revision: i64,
) -> AppResult<Option<ObjectRow>> {
    Ok(sqlx::query_as(
        "INSERT INTO vault_items (id, vault_id, ciphertext, changed_at_vault_revision) VALUES ($1, $2, $3, $4) \
         ON CONFLICT (id) DO NOTHING RETURNING id, revision, ciphertext, deleted_at, created_at, updated_at",
    )
    .bind(id)
    .bind(vault_id)
    .bind(ciphertext)
    .bind(vault_revision)
    .fetch_optional(conn)
    .await?)
}

/// One item.
pub async fn get_item<'e>(exec: impl PgExecutor<'e>, vault_id: Uuid, id: Uuid) -> AppResult<Option<ObjectRow>> {
    Ok(sqlx::query_as(
        "SELECT id, revision, ciphertext, deleted_at, created_at, updated_at FROM vault_items \
         WHERE id = $1 AND vault_id = $2",
    )
    .bind(id)
    .bind(vault_id)
    .fetch_optional(exec)
    .await?)
}

/// Keyset page of items ordered by id.
pub async fn list_items<'e>(
    exec: impl PgExecutor<'e>,
    vault_id: Uuid,
    cursor: Option<Uuid>,
    state: ItemState,
    limit: i64,
) -> AppResult<Vec<ObjectRow>> {
    Ok(sqlx::query_as(
        "SELECT id, revision, ciphertext, deleted_at, created_at, updated_at FROM vault_items \
         WHERE vault_id = $1 AND ($2::uuid IS NULL OR id > $2) \
           AND ($3 = 'all' OR ($3 = 'active' AND deleted_at IS NULL) OR ($3 = 'trashed' AND deleted_at IS NOT NULL)) \
         ORDER BY id LIMIT $4",
    )
    .bind(vault_id)
    .bind(cursor)
    .bind(match state {
        ItemState::All => "all",
        ItemState::Active => "active",
        ItemState::Trashed => "trashed",
    })
    .bind(limit)
    .fetch_all(exec)
    .await?)
}

/// Conditional item mutation. `op` selects the statement.
#[derive(Debug, Clone, Copy)]
pub enum ItemOp {
    /// Replace ciphertext (only when not trashed).
    Update,
    /// Move to trash (only when not trashed).
    Trash,
    /// Restore from trash (only when trashed).
    Restore,
}

/// Apply `op` if the item exists in this vault with `expected` revision and
/// the right trash state. `None` means the precondition failed.
pub async fn mutate_item(
    conn: &mut PgConnection,
    vault_id: Uuid,
    id: Uuid,
    expected: i64,
    op: ItemOp,
    ciphertext: Option<&[u8]>,
    vault_revision: i64,
) -> AppResult<Option<ObjectRow>> {
    let sql = match op {
        ItemOp::Update => {
            "UPDATE vault_items SET ciphertext = $5, revision = revision + 1, changed_at_vault_revision = $4, \
                    updated_at = now() \
             WHERE id = $1 AND vault_id = $2 AND revision = $3 AND deleted_at IS NULL \
             RETURNING id, revision, ciphertext, deleted_at, created_at, updated_at"
        }
        ItemOp::Trash => {
            "UPDATE vault_items SET deleted_at = now(), revision = revision + 1, changed_at_vault_revision = $4, \
                    updated_at = now() \
             WHERE id = $1 AND vault_id = $2 AND revision = $3 AND deleted_at IS NULL AND ($5::bytea IS NULL) \
             RETURNING id, revision, ciphertext, deleted_at, created_at, updated_at"
        }
        ItemOp::Restore => {
            "UPDATE vault_items SET deleted_at = NULL, revision = revision + 1, changed_at_vault_revision = $4, \
                    updated_at = now() \
             WHERE id = $1 AND vault_id = $2 AND revision = $3 AND deleted_at IS NOT NULL AND ($5::bytea IS NULL) \
             RETURNING id, revision, ciphertext, deleted_at, created_at, updated_at"
        }
    };
    Ok(sqlx::query_as(sql)
        .bind(id)
        .bind(vault_id)
        .bind(expected)
        .bind(vault_revision)
        .bind(ciphertext)
        .fetch_optional(conn)
        .await?)
}

/// Permanently delete a trashed item with `expected` revision.
pub async fn purge_item(conn: &mut PgConnection, vault_id: Uuid, id: Uuid, expected: i64) -> AppResult<bool> {
    let r = sqlx::query(
        "DELETE FROM vault_items WHERE id = $1 AND vault_id = $2 AND revision = $3 AND deleted_at IS NOT NULL",
    )
    .bind(id)
    .bind(vault_id)
    .bind(expected)
    .execute(conn)
    .await?;
    Ok(r.rows_affected() == 1)
}

// --------------------------------------------------------------- folders

/// Insert a folder unless the id exists anywhere.
pub async fn insert_folder(
    conn: &mut PgConnection,
    vault_id: Uuid,
    id: Uuid,
    ciphertext: &[u8],
    vault_revision: i64,
) -> AppResult<Option<ObjectRow>> {
    Ok(sqlx::query_as(
        "INSERT INTO folders (id, vault_id, ciphertext, changed_at_vault_revision) VALUES ($1, $2, $3, $4) \
         ON CONFLICT (id) DO NOTHING \
         RETURNING id, revision, ciphertext, NULL::timestamptz AS deleted_at, created_at, updated_at",
    )
    .bind(id)
    .bind(vault_id)
    .bind(ciphertext)
    .bind(vault_revision)
    .fetch_optional(conn)
    .await?)
}

/// One folder.
pub async fn get_folder<'e>(exec: impl PgExecutor<'e>, vault_id: Uuid, id: Uuid) -> AppResult<Option<ObjectRow>> {
    Ok(sqlx::query_as(
        "SELECT id, revision, ciphertext, NULL::timestamptz AS deleted_at, created_at, updated_at FROM folders \
         WHERE id = $1 AND vault_id = $2",
    )
    .bind(id)
    .bind(vault_id)
    .fetch_optional(exec)
    .await?)
}

/// All folders of a vault.
pub async fn list_folders<'e>(exec: impl PgExecutor<'e>, vault_id: Uuid) -> AppResult<Vec<ObjectRow>> {
    Ok(sqlx::query_as(
        "SELECT id, revision, ciphertext, NULL::timestamptz AS deleted_at, created_at, updated_at FROM folders \
         WHERE vault_id = $1 ORDER BY created_at, id",
    )
    .bind(vault_id)
    .fetch_all(exec)
    .await?)
}

/// Replace folder ciphertext if `expected` matches.
pub async fn update_folder(
    conn: &mut PgConnection,
    vault_id: Uuid,
    id: Uuid,
    expected: i64,
    ciphertext: &[u8],
    vault_revision: i64,
) -> AppResult<Option<ObjectRow>> {
    Ok(sqlx::query_as(
        "UPDATE folders SET ciphertext = $4, revision = revision + 1, changed_at_vault_revision = $5, updated_at = now() \
         WHERE id = $1 AND vault_id = $2 AND revision = $3 \
         RETURNING id, revision, ciphertext, NULL::timestamptz AS deleted_at, created_at, updated_at",
    )
    .bind(id)
    .bind(vault_id)
    .bind(expected)
    .bind(ciphertext)
    .bind(vault_revision)
    .fetch_optional(conn)
    .await?)
}

/// Delete a folder if `expected` matches.
pub async fn delete_folder(conn: &mut PgConnection, vault_id: Uuid, id: Uuid, expected: i64) -> AppResult<bool> {
    let r = sqlx::query("DELETE FROM folders WHERE id = $1 AND vault_id = $2 AND revision = $3")
        .bind(id)
        .bind(vault_id)
        .bind(expected)
        .execute(conn)
        .await?;
    Ok(r.rows_affected() == 1)
}

// ------------------------------------------------------------- tombstones / sync

/// Record a permanent deletion for incremental sync.
pub async fn insert_tombstone(
    conn: &mut PgConnection,
    vault_id: Uuid,
    entity_type: &'static str,
    id: Uuid,
    vault_revision: i64,
) -> AppResult<()> {
    sqlx::query(
        "INSERT INTO vault_tombstones (vault_id, entity_type, entity_id, deleted_at_vault_revision) \
         VALUES ($1, $2, $3, $4) \
         ON CONFLICT (vault_id, entity_type, entity_id) DO UPDATE SET \
           deleted_at_vault_revision = EXCLUDED.deleted_at_vault_revision, deleted_at = now()",
    )
    .bind(vault_id)
    .bind(entity_type)
    .bind(id)
    .bind(vault_revision)
    .execute(conn)
    .await?;
    Ok(())
}

/// Items changed after `since` (all items when `since` is 0).
pub async fn items_since(conn: &mut PgConnection, vault_id: Uuid, since: i64) -> AppResult<Vec<ObjectRow>> {
    Ok(sqlx::query_as(
        "SELECT id, revision, ciphertext, deleted_at, created_at, updated_at FROM vault_items \
         WHERE vault_id = $1 AND changed_at_vault_revision > $2 ORDER BY id",
    )
    .bind(vault_id)
    .bind(since)
    .fetch_all(conn)
    .await?)
}

/// Folders changed after `since`.
pub async fn folders_since(conn: &mut PgConnection, vault_id: Uuid, since: i64) -> AppResult<Vec<ObjectRow>> {
    Ok(sqlx::query_as(
        "SELECT id, revision, ciphertext, NULL::timestamptz AS deleted_at, created_at, updated_at FROM folders \
         WHERE vault_id = $1 AND changed_at_vault_revision > $2 ORDER BY id",
    )
    .bind(vault_id)
    .bind(since)
    .fetch_all(conn)
    .await?)
}

/// Tombstones after `since`.
pub async fn tombstones_since(conn: &mut PgConnection, vault_id: Uuid, since: i64) -> AppResult<Vec<TombstoneRow>> {
    Ok(sqlx::query_as(
        "SELECT entity_type, entity_id, deleted_at_vault_revision FROM vault_tombstones \
         WHERE vault_id = $1 AND deleted_at_vault_revision > $2 ORDER BY deleted_at_vault_revision",
    )
    .bind(vault_id)
    .bind(since)
    .fetch_all(conn)
    .await?)
}
