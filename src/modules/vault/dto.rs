//! Vault request/response types.

use cachepass_envelope::{EnvelopeKind, validate_kdf, validate_key_envelope_version};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use crate::domain::{EncryptedBlob, decode_b64};
use crate::errors::{AppError, AppResult};

/// Argon2id parameters used to derive the key-encryption key in the browser.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct KdfDto {
    /// Always `argon2id`.
    #[schema(example = "argon2id")]
    pub algorithm: String,
    /// Memory cost in KiB (19456–1048576).
    #[schema(example = 65536)]
    pub memory_kib: u32,
    /// Iterations (2–32).
    #[schema(example = 3)]
    pub iterations: u32,
    /// Parallelism (1–16).
    #[schema(example = 1)]
    pub parallelism: u32,
    /// 16-byte salt, unpadded base64url.
    pub salt: String,
}

/// Key envelope submitted by the client (registration, master password change).
#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct KeyEnvelopeInput {
    /// Envelope document version (1).
    pub version: u16,
    /// KDF parameters.
    pub kdf: KdfDto,
    /// Vault key wrapped under the KEK: 74-byte v1 envelope, unpadded base64url.
    pub wrapped_key: String,
}

/// A key envelope that passed structural validation.
#[derive(Debug, Clone)]
pub struct ValidKeyEnvelope {
    /// Memory cost.
    pub memory_kib: i32,
    /// Iterations.
    pub iterations: i32,
    /// Parallelism.
    pub parallelism: i32,
    /// Salt bytes.
    pub salt: Vec<u8>,
    /// Wrapped key bytes.
    pub wrapped_key: Vec<u8>,
}

impl KeyEnvelopeInput {
    /// Validate version, KDF policy, salt and wrapped-key structure.
    pub fn validate(&self) -> AppResult<ValidKeyEnvelope> {
        validate_key_envelope_version(self.version)
            .map_err(|e| AppError::field("key_envelope.version", e.message()))?;
        let salt = decode_b64("key_envelope.kdf.salt", &self.kdf.salt)?;
        validate_kdf(
            &self.kdf.algorithm,
            self.kdf.memory_kib,
            self.kdf.iterations,
            self.kdf.parallelism,
            &salt,
        )
        .map_err(|e| AppError::field("key_envelope.kdf", e.message()))?;
        let wrapped_key =
            EncryptedBlob::decode("key_envelope.wrapped_key", EnvelopeKind::WrappedKey, &self.wrapped_key)?
                .into_bytes();
        let to_i32 = |v: u32| i32::try_from(v).map_err(|_| AppError::field("key_envelope.kdf", "value out of range"));
        Ok(ValidKeyEnvelope {
            memory_kib: to_i32(self.kdf.memory_kib)?,
            iterations: to_i32(self.kdf.iterations)?,
            parallelism: to_i32(self.kdf.parallelism)?,
            salt,
            wrapped_key,
        })
    }
}

/// Stored key envelope.
#[derive(Debug, Serialize, ToSchema)]
pub struct KeyEnvelopeDto {
    /// Envelope document version.
    pub version: u16,
    /// KDF parameters.
    pub kdf: KdfDto,
    /// Wrapped vault key (unpadded base64url).
    pub wrapped_key: String,
    /// Optimistic-concurrency revision of the envelope.
    pub revision: i64,
}

/// `PUT /vault/key-envelope` body.
#[derive(Debug, Deserialize, ToSchema)]
pub struct UpdateKeyEnvelopeRequest {
    /// Revision the client last saw.
    pub expected_revision: i64,
    /// Replacement envelope (same vault key, new KEK).
    pub envelope: KeyEnvelopeInput,
    /// Current ACCOUNT password. Replacing the envelope can make the vault
    /// unreadable, so it requires re-authentication like account deletion.
    pub current_password: String,
    /// TOTP or recovery code, required when two-factor authentication is enabled.
    pub code: Option<String>,
}

/// Vault metadata.
#[derive(Debug, Serialize, ToSchema)]
pub struct VaultDto {
    /// Vault id (bound into every ciphertext's AAD).
    pub id: Uuid,
    /// Vault-wide revision, incremented on every change.
    pub revision: i64,
    /// Items, including those in the trash.
    pub item_count: i64,
    /// Folders.
    pub folder_count: i64,
    /// Created.
    pub created_at: DateTime<Utc>,
    /// Last change.
    pub updated_at: DateTime<Utc>,
}

/// An encrypted vault item.
#[derive(Debug, Serialize, ToSchema)]
pub struct ItemDto {
    /// Item id (client-generated UUID, bound into the AAD).
    pub id: Uuid,
    /// Optimistic-concurrency revision.
    pub revision: i64,
    /// v1 envelope, unpadded base64url.
    pub ciphertext: String,
    /// When the item was moved to the trash (null if not trashed).
    pub deleted_at: Option<DateTime<Utc>>,
    /// Created.
    pub created_at: DateTime<Utc>,
    /// Last modified.
    pub updated_at: DateTime<Utc>,
}

/// `POST /vault/items` body.
#[derive(Debug, Deserialize, ToSchema)]
pub struct CreateItemRequest {
    /// Client-generated UUIDv4 (already bound into the ciphertext AAD).
    pub id: Uuid,
    /// v1 envelope, unpadded base64url, ≤ 256 KiB decoded.
    pub ciphertext: String,
}

/// `PUT /vault/items/{id}` body.
#[derive(Debug, Deserialize, ToSchema)]
pub struct UpdateItemRequest {
    /// Revision the client last saw.
    pub revision: i64,
    /// Replacement envelope.
    pub ciphertext: String,
}

/// `POST /vault/items/{id}/restore` body.
#[derive(Debug, Deserialize, ToSchema)]
pub struct RevisionRequest {
    /// Revision the client last saw.
    pub revision: i64,
}

/// Item list filter.
#[derive(Debug, Clone, Copy, Default, Deserialize, ToSchema, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ItemState {
    /// Active and trashed items.
    #[default]
    All,
    /// Items not in the trash.
    Active,
    /// Items in the trash.
    Trashed,
}

/// `GET /vault/items` query.
#[derive(Debug, Deserialize, IntoParams)]
pub struct ListItemsQuery {
    /// Page size (1–500, default 100).
    pub limit: Option<i64>,
    /// Return items with id greater than this cursor.
    pub cursor: Option<Uuid>,
    /// Filter by trash state (default `all`).
    pub state: Option<ItemState>,
}

/// A page of items ordered by id.
#[derive(Debug, Serialize, ToSchema)]
pub struct ItemPage {
    /// Items.
    pub items: Vec<ItemDto>,
    /// Cursor for the next page; null when exhausted.
    pub next_cursor: Option<Uuid>,
}

/// `DELETE /vault/items/{id}` query.
#[derive(Debug, Deserialize, IntoParams)]
pub struct DeleteItemQuery {
    /// Revision the client last saw.
    pub revision: i64,
    /// Permanently delete (only allowed for items already in the trash).
    #[serde(default)]
    pub permanent: bool,
}

/// An encrypted folder.
#[derive(Debug, Serialize, ToSchema)]
pub struct FolderDto {
    /// Folder id (client-generated UUID, bound into the AAD).
    pub id: Uuid,
    /// Optimistic-concurrency revision.
    pub revision: i64,
    /// v1 envelope of the folder payload, unpadded base64url.
    pub ciphertext: String,
    /// Created.
    pub created_at: DateTime<Utc>,
    /// Last modified.
    pub updated_at: DateTime<Utc>,
}

/// Kind of permanently deleted object.
#[derive(Debug, Clone, Copy, Serialize, ToSchema, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum TombstoneKind {
    /// A vault item.
    Item,
    /// A folder.
    Folder,
}

/// A permanently deleted object.
#[derive(Debug, Serialize, ToSchema)]
pub struct TombstoneDto {
    /// Object kind.
    #[serde(rename = "type")]
    pub kind: TombstoneKind,
    /// Object id.
    pub id: Uuid,
    /// Vault revision at deletion.
    pub revision: i64,
}

/// `GET /vault/sync` query.
#[derive(Debug, Deserialize, IntoParams)]
pub struct SyncQuery {
    /// Return only changes after this vault revision. Omit for a full sync.
    pub since: Option<i64>,
}

/// Sync payload: everything (full) or everything changed since `since`.
#[derive(Debug, Serialize, ToSchema)]
pub struct SyncResponse {
    /// Vault id.
    pub vault_id: Uuid,
    /// Current vault revision; pass as `since` next time.
    pub revision: i64,
    /// Whether this is a full snapshot (clients must replace local state).
    pub full: bool,
    /// Items created/changed (including trash state changes).
    pub items: Vec<ItemDto>,
    /// Folders created/changed.
    pub folders: Vec<FolderDto>,
    /// Objects permanently deleted (incremental sync only).
    pub tombstones: Vec<TombstoneDto>,
    /// Revision of the key envelope; if it changed, re-fetch it.
    pub key_revision: i64,
}

/// `POST /folders` body.
#[derive(Debug, Deserialize, ToSchema)]
pub struct CreateFolderRequest {
    /// Client-generated UUIDv4.
    pub id: Uuid,
    /// v1 envelope, ≤ 4 KiB decoded.
    pub ciphertext: String,
}

/// `PUT /folders/{id}` body.
#[derive(Debug, Deserialize, ToSchema)]
pub struct UpdateFolderRequest {
    /// Revision the client last saw.
    pub revision: i64,
    /// Replacement envelope.
    pub ciphertext: String,
}

/// `DELETE /folders/{id}` query.
#[derive(Debug, Deserialize, IntoParams)]
pub struct DeleteFolderQuery {
    /// Revision the client last saw.
    pub revision: i64,
}
