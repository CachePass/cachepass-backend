//! Encrypted vault storage, concurrency, trash and sync.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use axum::http::StatusCode;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use common::*;
use serde_json::json;
use sqlx::PgPool;
use uuid::Uuid;

#[sqlx::test(migrator = "cachepass_backend::infrastructure::db::MIGRATOR")]
async fn item_crud_and_ciphertext_roundtrip(pool: PgPool) {
    let state = state(pool.clone());
    let mut c = signed_in(&state, "items@example.com").await;
    let id = Uuid::new_v4();
    let ct = envelope(2);
    let created = c
        .post("/api/v1/vault/items", json!({ "id": id, "ciphertext": ct }))
        .await;
    assert_eq!(created.status, StatusCode::CREATED);
    assert_eq!(created.body["revision"], 1);
    assert_eq!(created.body["ciphertext"], ct, "server returns exactly what it stored");

    // Stored bytes are the decoded envelope; no plaintext columns exist.
    let (stored,): (Vec<u8>,) = sqlx::query_as("SELECT ciphertext FROM vault_items WHERE id = $1")
        .bind(id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(stored, URL_SAFE_NO_PAD.decode(&ct).unwrap());

    let new_ct = envelope(3);
    let updated = c
        .put(
            &format!("/api/v1/vault/items/{id}"),
            json!({ "revision": 1, "ciphertext": new_ct }),
        )
        .await;
    assert_eq!(updated.status, StatusCode::OK);
    assert_eq!(updated.body["revision"], 2);
    assert_eq!(
        c.get(&format!("/api/v1/vault/items/{id}")).await.body["ciphertext"],
        new_ct
    );

    let dup = c
        .post("/api/v1/vault/items", json!({ "id": id, "ciphertext": ct }))
        .await;
    assert_eq!(dup.status, StatusCode::CONFLICT);
    assert_eq!(dup.code(), "id_conflict");
}

#[sqlx::test(migrator = "cachepass_backend::infrastructure::db::MIGRATOR")]
async fn revision_conflicts_are_reported(pool: PgPool) {
    let state = state(pool);
    let mut c = signed_in(&state, "rev@example.com").await;
    let (id, rev) = create_item(&mut c).await;
    let path = format!("/api/v1/vault/items/{id}");
    assert_eq!(
        c.put(&path, json!({ "revision": rev, "ciphertext": envelope(1) }))
            .await
            .status,
        StatusCode::OK
    );
    // A second client still holding revision 1 loses.
    let stale = c
        .put(&path, json!({ "revision": rev, "ciphertext": envelope(1) }))
        .await;
    assert_eq!(stale.status, StatusCode::CONFLICT);
    assert_eq!(stale.code(), "revision_conflict");
    assert_eq!(stale.body["error"]["current_revision"], 2);
    let stale_delete = c.delete(&format!("{path}?revision=1")).await;
    assert_eq!(stale_delete.code(), "revision_conflict");
    let bad = c.put(&path, json!({ "revision": 0, "ciphertext": envelope(1) })).await;
    assert_eq!(bad.status, StatusCode::UNPROCESSABLE_ENTITY);
}

#[sqlx::test(migrator = "cachepass_backend::infrastructure::db::MIGRATOR")]
async fn trash_restore_and_permanent_delete(pool: PgPool) {
    let state = state(pool);
    let mut c = signed_in(&state, "trash@example.com").await;
    let (id, _) = create_item(&mut c).await;
    let path = format!("/api/v1/vault/items/{id}");

    let not_trashed = c.delete(&format!("{path}?revision=1&permanent=true")).await;
    assert_eq!(not_trashed.code(), "item_not_in_trash");

    let trashed = c.delete(&format!("{path}?revision=1")).await;
    assert_eq!(trashed.status, StatusCode::OK);
    assert!(trashed.body["deleted_at"].is_string());
    assert_eq!(trashed.body["revision"], 2);

    let edit = c.put(&path, json!({ "revision": 2, "ciphertext": envelope(1) })).await;
    assert_eq!(edit.code(), "item_in_trash");

    let trashed_list = c.get("/api/v1/vault/items?state=trashed").await;
    assert_eq!(trashed_list.body["items"].as_array().unwrap().len(), 1);
    assert_eq!(
        c.get("/api/v1/vault/items?state=active").await.body["items"]
            .as_array()
            .unwrap()
            .len(),
        0
    );

    let restored = c.post(&format!("{path}/restore"), json!({ "revision": 2 })).await;
    assert_eq!(restored.status, StatusCode::OK);
    assert!(restored.body["deleted_at"].is_null());
    assert_eq!(
        c.post(&format!("{path}/restore"), json!({ "revision": 3 }))
            .await
            .code(),
        "item_not_in_trash"
    );

    c.delete(&format!("{path}?revision=3")).await;
    let gone = c.delete(&format!("{path}?revision=4&permanent=true")).await;
    assert_eq!(gone.status, StatusCode::NO_CONTENT);
    assert_eq!(c.get(&path).await.status, StatusCode::NOT_FOUND);
}

#[sqlx::test(migrator = "cachepass_backend::infrastructure::db::MIGRATOR")]
async fn incremental_sync_with_tombstones(pool: PgPool) {
    let state = state(pool);
    let mut c = signed_in(&state, "sync@example.com").await;
    let full = c.get("/api/v1/vault/sync").await;
    assert_eq!(full.body["full"], true);
    let base = full.body["revision"].as_i64().unwrap();

    let (a, _) = create_item(&mut c).await;
    let (b, _) = create_item(&mut c).await;
    let folder = Uuid::new_v4();
    c.post("/api/v1/folders", json!({ "id": folder, "ciphertext": envelope(1) }))
        .await;

    let delta = c.get(&format!("/api/v1/vault/sync?since={base}")).await;
    assert_eq!(delta.body["full"], false);
    assert_eq!(delta.body["items"].as_array().unwrap().len(), 2);
    assert_eq!(delta.body["folders"].as_array().unwrap().len(), 1);
    let mid = delta.body["revision"].as_i64().unwrap();

    c.delete(&format!("/api/v1/vault/items/{a}?revision=1")).await;
    c.delete(&format!("/api/v1/vault/items/{a}?revision=2&permanent=true"))
        .await;
    c.delete(&format!("/api/v1/folders/{folder}?revision=1")).await;
    let delta = c.get(&format!("/api/v1/vault/sync?since={mid}")).await;
    let tombstones = delta.body["tombstones"].as_array().unwrap();
    assert_eq!(tombstones.len(), 2);
    assert!(
        tombstones
            .iter()
            .any(|t| t["type"] == "item" && t["id"] == a.to_string())
    );
    assert!(
        tombstones
            .iter()
            .any(|t| t["type"] == "folder" && t["id"] == folder.to_string())
    );
    // Item b was untouched since `mid`.
    assert!(
        delta.body["items"]
            .as_array()
            .unwrap()
            .iter()
            .all(|i| i["id"] != b.to_string())
    );

    // A revision from the future forces a full resync.
    let future = c.get("/api/v1/vault/sync?since=999999").await;
    assert_eq!(future.body["full"], true);
    assert_eq!(future.body["items"].as_array().unwrap().len(), 1);
}

#[sqlx::test(migrator = "cachepass_backend::infrastructure::db::MIGRATOR")]
async fn envelope_validation(pool: PgPool) {
    let state = state(pool);
    let mut c = signed_in(&state, "env@example.com").await;
    let bad_version = {
        let mut bytes = URL_SAFE_NO_PAD.decode(envelope(1)).unwrap();
        bytes[0] = 2;
        URL_SAFE_NO_PAD.encode(bytes)
    };
    let cases = [
        ("not base64!".to_owned(), "must be unpadded base64url"),
        (bad_version, "unsupported envelope version"),
        (
            URL_SAFE_NO_PAD.encode([1u8, 1, 0, 0]),
            "ciphertext is shorter than the minimum envelope size",
        ),
        (
            URL_SAFE_NO_PAD.encode(vec![1u8; 26 + 16 + 63]),
            "ciphertext length is not consistent with padded plaintext",
        ),
    ];
    for (ct, message) in cases {
        let res = c
            .post("/api/v1/vault/items", json!({ "id": Uuid::new_v4(), "ciphertext": ct }))
            .await;
        assert_eq!(res.status, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(res.body["error"]["fields"][0]["message"], message);
    }
    let too_big = c
        .post(
            "/api/v1/vault/items",
            json!({ "id": Uuid::new_v4(), "ciphertext": envelope(4100) }),
        )
        .await;
    assert!(matches!(
        too_big.status,
        StatusCode::UNPROCESSABLE_ENTITY | StatusCode::PAYLOAD_TOO_LARGE
    ));
    let big_folder = c
        .post(
            "/api/v1/folders",
            json!({ "id": Uuid::new_v4(), "ciphertext": envelope(64) }),
        )
        .await;
    assert_eq!(big_folder.status, StatusCode::UNPROCESSABLE_ENTITY);
    let huge_body = c
        .post(
            "/api/v1/vault/items",
            json!({ "id": Uuid::new_v4(), "ciphertext": "A".repeat(2 * 1024 * 1024) }),
        )
        .await;
    assert_eq!(huge_body.status, StatusCode::PAYLOAD_TOO_LARGE);
}

#[sqlx::test(migrator = "cachepass_backend::infrastructure::db::MIGRATOR")]
async fn pagination(pool: PgPool) {
    let state = state(pool);
    let mut c = signed_in(&state, "page@example.com").await;
    for _ in 0..5 {
        create_item(&mut c).await;
    }
    let first = c.get("/api/v1/vault/items?limit=2").await;
    assert_eq!(first.body["items"].as_array().unwrap().len(), 2);
    let cursor = first.body["next_cursor"].as_str().unwrap().to_owned();
    let second = c.get(&format!("/api/v1/vault/items?limit=2&cursor={cursor}")).await;
    assert_eq!(second.body["items"].as_array().unwrap().len(), 2);
    assert!(second.body["items"][0]["id"].as_str().unwrap() > cursor.as_str());
    let third = c
        .get(&format!(
            "/api/v1/vault/items?limit=2&cursor={}",
            second.body["next_cursor"].as_str().unwrap()
        ))
        .await;
    assert_eq!(third.body["items"].as_array().unwrap().len(), 1);
    assert!(third.body["next_cursor"].is_null());
    assert_eq!(
        c.get("/api/v1/vault/items?limit=0").await.status,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    assert_eq!(c.get("/api/v1/vault/items?limit=abc").await.code(), "invalid_query");
}

#[sqlx::test(migrator = "cachepass_backend::infrastructure::db::MIGRATOR")]
async fn item_limit_per_vault(pool: PgPool) {
    let state = state_with(pool, |c| c.max_items_per_vault = 2);
    let mut c = signed_in(&state, "full@example.com").await;
    create_item(&mut c).await;
    create_item(&mut c).await;
    let res = c
        .post(
            "/api/v1/vault/items",
            json!({ "id": Uuid::new_v4(), "ciphertext": envelope(1) }),
        )
        .await;
    assert_eq!(res.code(), "vault_full");
}

#[sqlx::test(migrator = "cachepass_backend::infrastructure::db::MIGRATOR")]
async fn folder_crud(pool: PgPool) {
    let state = state(pool);
    let mut c = signed_in(&state, "folders@example.com").await;
    let id = Uuid::new_v4();
    assert_eq!(
        c.post("/api/v1/folders", json!({ "id": id, "ciphertext": envelope(1) }))
            .await
            .status,
        StatusCode::CREATED
    );
    assert_eq!(c.get("/api/v1/folders").await.body.as_array().unwrap().len(), 1);
    let up = c
        .put(
            &format!("/api/v1/folders/{id}"),
            json!({ "revision": 1, "ciphertext": envelope(1) }),
        )
        .await;
    assert_eq!(up.body["revision"], 2);
    assert_eq!(
        c.put(
            &format!("/api/v1/folders/{id}"),
            json!({ "revision": 1, "ciphertext": envelope(1) })
        )
        .await
        .code(),
        "revision_conflict"
    );
    assert_eq!(
        c.delete(&format!("/api/v1/folders/{id}?revision=1")).await.code(),
        "revision_conflict"
    );
    assert_eq!(
        c.delete(&format!("/api/v1/folders/{id}?revision=2")).await.status,
        StatusCode::NO_CONTENT
    );
    assert!(c.get("/api/v1/folders").await.body.as_array().unwrap().is_empty());
}

#[sqlx::test(migrator = "cachepass_backend::infrastructure::db::MIGRATOR")]
async fn key_envelope_update_with_concurrency(pool: PgPool) {
    let state = state(pool);
    let mut c = signed_in(&state, "keys@example.com").await;
    let current = c.get("/api/v1/vault/key-envelope").await;
    assert_eq!(current.body["revision"], 1);
    assert_eq!(current.body["kdf"]["memory_kib"], 65536);

    let mut env = key_envelope();
    env["kdf"]["salt"] = json!(URL_SAFE_NO_PAD.encode([9u8; 16]));
    let ok = c
        .put(
            "/api/v1/vault/key-envelope",
            json!({ "expected_revision": 1, "envelope": env, "current_password": PASSWORD }),
        )
        .await;
    assert_eq!(ok.status, StatusCode::OK, "{:?}", ok.body);
    assert_eq!(ok.body["revision"], 2);
    assert_eq!(ok.body["kdf"]["salt"], URL_SAFE_NO_PAD.encode([9u8; 16]));
    let stale = c
        .put(
            "/api/v1/vault/key-envelope",
            json!({ "expected_revision": 1, "envelope": key_envelope(), "current_password": PASSWORD }),
        )
        .await;
    assert_eq!(stale.code(), "revision_conflict");
    assert_eq!(stale.body["error"]["current_revision"], 2);

    let mut weak = key_envelope();
    weak["kdf"]["iterations"] = json!(1);
    let res = c
        .put(
            "/api/v1/vault/key-envelope",
            json!({ "expected_revision": 2, "envelope": weak, "current_password": PASSWORD }),
        )
        .await;
    assert_eq!(res.status, StatusCode::UNPROCESSABLE_ENTITY);
}

#[sqlx::test(migrator = "cachepass_backend::infrastructure::db::MIGRATOR")]
async fn maintenance_purges_old_trash_with_tombstones(pool: PgPool) {
    let state = state(pool.clone());
    let mut c = signed_in(&state, "purge@example.com").await;
    let (id, _) = create_item(&mut c).await;
    c.delete(&format!("/api/v1/vault/items/{id}?revision=1")).await;
    let before = c.get("/api/v1/vault/sync").await.body["revision"].as_i64().unwrap();
    sqlx::query("UPDATE vault_items SET deleted_at = now() - interval '31 days'")
        .execute(&pool)
        .await
        .unwrap();
    cachepass_backend::application::maintenance::run_once(&state)
        .await
        .unwrap();
    assert_eq!(
        c.get(&format!("/api/v1/vault/items/{id}")).await.status,
        StatusCode::NOT_FOUND
    );
    let delta = c.get(&format!("/api/v1/vault/sync?since={before}")).await;
    assert_eq!(delta.body["tombstones"][0]["id"], id.to_string());
}

#[sqlx::test(migrator = "cachepass_backend::infrastructure::db::MIGRATOR")]
async fn replacing_the_key_envelope_requires_the_account_password(pool: PgPool) {
    let state = state(pool);
    let mut c = signed_in(&state, "reauth@example.com").await;
    let body =
        |password: &str| json!({ "expected_revision": 1, "envelope": key_envelope(), "current_password": password });
    let res = c.put("/api/v1/vault/key-envelope", body("not the password")).await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED);
    let res = c
        .put(
            "/api/v1/vault/key-envelope",
            json!({ "expected_revision": 1, "envelope": key_envelope() }),
        )
        .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "password field is mandatory");
    assert_eq!(
        c.get("/api/v1/vault/key-envelope").await.body["revision"],
        1,
        "envelope untouched"
    );
    assert_eq!(
        c.put("/api/v1/vault/key-envelope", body(PASSWORD)).await.status,
        StatusCode::OK
    );
}
