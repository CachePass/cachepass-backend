//! `/api/v1/folders`.

use crate::middleware::extract::{PathParam, QueryParams};
use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use uuid::Uuid;

use crate::application::AppState;
use crate::errors::{AppResult, ErrorBody};
use crate::middleware::auth::AuthSession;
use crate::middleware::extract::JsonBody;
use crate::modules::vault::dto::{CreateFolderRequest, DeleteFolderQuery, FolderDto, UpdateFolderRequest};
use crate::modules::vault::service;

/// List folders.
#[utoipa::path(get, path = "/api/v1/folders", tag = "folders",
    responses((status = 200, body = [FolderDto]), (status = 401, body = ErrorBody)))]
pub async fn list(State(state): State<AppState>, auth: AuthSession) -> AppResult<Json<Vec<FolderDto>>> {
    Ok(Json(service::list_folders(&state, &auth).await?))
}

/// Create a folder.
#[utoipa::path(post, path = "/api/v1/folders", tag = "folders", request_body = CreateFolderRequest,
    responses((status = 201, body = FolderDto), (status = 409, body = ErrorBody), (status = 422, body = ErrorBody)))]
pub async fn create(
    State(state): State<AppState>,
    auth: AuthSession,
    JsonBody(req): JsonBody<CreateFolderRequest>,
) -> AppResult<(StatusCode, Json<FolderDto>)> {
    Ok((
        StatusCode::CREATED,
        Json(service::create_folder(&state, &auth, req.id, &req.ciphertext).await?),
    ))
}

/// Rename (re-encrypt) a folder.
#[utoipa::path(put, path = "/api/v1/folders/{id}", tag = "folders", params(("id" = Uuid, Path)),
    request_body = UpdateFolderRequest,
    responses((status = 200, body = FolderDto), (status = 404, body = ErrorBody), (status = 409, body = ErrorBody)))]
pub async fn update(
    State(state): State<AppState>,
    auth: AuthSession,
    PathParam(id): PathParam<Uuid>,
    JsonBody(req): JsonBody<UpdateFolderRequest>,
) -> AppResult<Json<FolderDto>> {
    Ok(Json(
        service::update_folder(&state, &auth, id, req.revision, &req.ciphertext).await?,
    ))
}

/// Delete a folder (items keep their encrypted reference and appear unfiled).
#[utoipa::path(delete, path = "/api/v1/folders/{id}", tag = "folders", params(("id" = Uuid, Path), DeleteFolderQuery),
    responses((status = 204), (status = 404, body = ErrorBody), (status = 409, body = ErrorBody)))]
pub async fn delete(
    State(state): State<AppState>,
    auth: AuthSession,
    PathParam(id): PathParam<Uuid>,
    QueryParams(query): QueryParams<DeleteFolderQuery>,
) -> AppResult<StatusCode> {
    service::delete_folder(&state, &auth, id, query.revision).await?;
    Ok(StatusCode::NO_CONTENT)
}
