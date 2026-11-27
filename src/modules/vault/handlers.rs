//! `/api/v1/vault/*` handlers.

use crate::middleware::extract::{PathParam, QueryParams};
use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use uuid::Uuid;

use super::dto::{
    CreateItemRequest, DeleteItemQuery, ItemDto, ItemPage, KeyEnvelopeDto, ListItemsQuery, RevisionRequest, SyncQuery,
    SyncResponse, UpdateItemRequest, UpdateKeyEnvelopeRequest, VaultDto,
};
use super::service;
use crate::application::AppState;
use crate::errors::{AppResult, ErrorBody};
use crate::middleware::auth::AuthSession;
use crate::middleware::client::ClientInfo;
use crate::middleware::extract::JsonBody;

/// Vault metadata.
#[utoipa::path(get, path = "/api/v1/vault", tag = "vault",
    responses((status = 200, body = VaultDto), (status = 401, body = ErrorBody)))]
pub async fn get_vault(State(state): State<AppState>, auth: AuthSession) -> AppResult<Json<VaultDto>> {
    Ok(Json(service::vault(&state, &auth).await?))
}

/// The key envelope needed to unlock the vault locally.
#[utoipa::path(get, path = "/api/v1/vault/key-envelope", tag = "vault",
    responses((status = 200, body = KeyEnvelopeDto), (status = 401, body = ErrorBody)))]
pub async fn get_key_envelope(State(state): State<AppState>, auth: AuthSession) -> AppResult<Json<KeyEnvelopeDto>> {
    Ok(Json(service::key_envelope(&state, &auth).await?))
}

/// Replace the key envelope (master password change).
#[utoipa::path(put, path = "/api/v1/vault/key-envelope", tag = "vault", request_body = UpdateKeyEnvelopeRequest,
    responses((status = 200, body = KeyEnvelopeDto), (status = 409, body = ErrorBody), (status = 422, body = ErrorBody)))]
pub async fn put_key_envelope(
    State(state): State<AppState>,
    auth: AuthSession,
    client: ClientInfo,
    JsonBody(req): JsonBody<UpdateKeyEnvelopeRequest>,
) -> AppResult<Json<KeyEnvelopeDto>> {
    Ok(Json(
        service::update_key_envelope(&state, &auth, req.expected_revision, &req.envelope, &client).await?,
    ))
}

/// Full or incremental sync.
#[utoipa::path(get, path = "/api/v1/vault/sync", tag = "vault", params(SyncQuery),
    responses((status = 200, body = SyncResponse), (status = 401, body = ErrorBody)))]
pub async fn sync(
    State(state): State<AppState>,
    auth: AuthSession,
    QueryParams(query): QueryParams<SyncQuery>,
) -> AppResult<Json<SyncResponse>> {
    Ok(Json(service::sync(&state, &auth, query.since).await?))
}

/// List items (keyset pagination).
#[utoipa::path(get, path = "/api/v1/vault/items", tag = "items", params(ListItemsQuery),
    responses((status = 200, body = ItemPage), (status = 422, body = ErrorBody)))]
pub async fn list_items(
    State(state): State<AppState>,
    auth: AuthSession,
    QueryParams(query): QueryParams<ListItemsQuery>,
) -> AppResult<Json<ItemPage>> {
    Ok(Json(
        service::list_items(&state, &auth, query.limit, query.cursor, query.state).await?,
    ))
}

/// Create an item.
#[utoipa::path(post, path = "/api/v1/vault/items", tag = "items", request_body = CreateItemRequest,
    responses((status = 201, body = ItemDto), (status = 409, body = ErrorBody), (status = 422, body = ErrorBody)))]
pub async fn create_item(
    State(state): State<AppState>,
    auth: AuthSession,
    JsonBody(req): JsonBody<CreateItemRequest>,
) -> AppResult<(StatusCode, Json<ItemDto>)> {
    Ok((
        StatusCode::CREATED,
        Json(service::create_item(&state, &auth, req.id, &req.ciphertext).await?),
    ))
}

/// Get one item.
#[utoipa::path(get, path = "/api/v1/vault/items/{id}", tag = "items", params(("id" = Uuid, Path)),
    responses((status = 200, body = ItemDto), (status = 404, body = ErrorBody)))]
pub async fn get_item(
    State(state): State<AppState>,
    auth: AuthSession,
    PathParam(id): PathParam<Uuid>,
) -> AppResult<Json<ItemDto>> {
    Ok(Json(service::get_item(&state, &auth, id).await?))
}

/// Replace an item's ciphertext.
#[utoipa::path(put, path = "/api/v1/vault/items/{id}", tag = "items", params(("id" = Uuid, Path)),
    request_body = UpdateItemRequest,
    responses((status = 200, body = ItemDto), (status = 404, body = ErrorBody),
              (status = 409, body = ErrorBody, description = "revision_conflict or item_in_trash")))]
pub async fn update_item(
    State(state): State<AppState>,
    auth: AuthSession,
    PathParam(id): PathParam<Uuid>,
    JsonBody(req): JsonBody<UpdateItemRequest>,
) -> AppResult<Json<ItemDto>> {
    Ok(Json(
        service::update_item(&state, &auth, id, req.revision, &req.ciphertext).await?,
    ))
}

/// Move an item to the trash, or permanently delete a trashed item (`permanent=true`).
#[utoipa::path(delete, path = "/api/v1/vault/items/{id}", tag = "items",
    params(("id" = Uuid, Path), DeleteItemQuery),
    responses((status = 200, body = ItemDto, description = "Moved to trash"),
              (status = 204, description = "Permanently deleted"),
              (status = 404, body = ErrorBody), (status = 409, body = ErrorBody)))]
pub async fn delete_item(
    State(state): State<AppState>,
    auth: AuthSession,
    PathParam(id): PathParam<Uuid>,
    QueryParams(query): QueryParams<DeleteItemQuery>,
) -> AppResult<axum::response::Response> {
    use axum::response::IntoResponse;
    if query.permanent {
        service::purge_item(&state, &auth, id, query.revision).await?;
        Ok(StatusCode::NO_CONTENT.into_response())
    } else {
        Ok(Json(service::trash_item(&state, &auth, id, query.revision).await?).into_response())
    }
}

/// Restore an item from the trash.
#[utoipa::path(post, path = "/api/v1/vault/items/{id}/restore", tag = "items", params(("id" = Uuid, Path)),
    request_body = RevisionRequest,
    responses((status = 200, body = ItemDto), (status = 404, body = ErrorBody), (status = 409, body = ErrorBody)))]
pub async fn restore_item(
    State(state): State<AppState>,
    auth: AuthSession,
    PathParam(id): PathParam<Uuid>,
    JsonBody(req): JsonBody<RevisionRequest>,
) -> AppResult<Json<ItemDto>> {
    Ok(Json(service::restore_item(&state, &auth, id, req.revision).await?))
}
