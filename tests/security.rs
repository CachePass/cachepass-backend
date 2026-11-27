//! CSRF, CORS, authorization (IDOR), headers, error hygiene, rate limiting.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use axum::http::StatusCode;
use common::*;
use serde_json::json;
use sqlx::PgPool;
use uuid::Uuid;

#[sqlx::test(migrator = "cachepass_backend::infrastructure::db::MIGRATOR")]
async fn csrf_token_required_on_unsafe_methods(pool: PgPool) {
    let state = state(pool);
    let mut c = signed_in(&state, "csrf@example.com").await;
    c.send_csrf = false;
    let res = c
        .post(
            "/api/v1/vault/items",
            json!({ "id": Uuid::new_v4(), "ciphertext": envelope(1) }),
        )
        .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN);
    assert_eq!(res.code(), "csrf_failed");
    let res = c
        .post(
            "/api/v1/auth/login",
            json!({ "email": "csrf@example.com", "password": PASSWORD }),
        )
        .await;
    assert_eq!(res.code(), "csrf_failed", "login CSRF is blocked too");
    assert_eq!(
        c.get("/api/v1/vault").await.status,
        StatusCode::OK,
        "safe methods are not affected"
    );

    c.send_csrf = true;
    c.csrf = Some("A".repeat(43));
    let res = c.post("/api/v1/auth/logout-all", json!({})).await;
    assert_eq!(res.code(), "csrf_failed", "token must match the cookie");
}

#[sqlx::test(migrator = "cachepass_backend::infrastructure::db::MIGRATOR")]
async fn foreign_origins_are_rejected(pool: PgPool) {
    let state = state(pool);
    let mut c = signed_in(&state, "origin@example.com").await;
    c.origin = Some("https://evil.example".to_owned());
    let res = c.post("/api/v1/auth/logout-all", json!({})).await;
    assert_eq!(res.status, StatusCode::FORBIDDEN);
    assert_eq!(res.code(), "origin_not_allowed");
    // CORS does not grant the foreign origin.
    let res = c.get("/api/v1/vault").await;
    assert!(res.headers.get("access-control-allow-origin").is_none());
    c.origin = Some(ORIGIN.to_owned());
    let res = c.get("/api/v1/vault").await;
    assert_eq!(res.headers.get("access-control-allow-origin").unwrap(), ORIGIN);
}

#[sqlx::test(migrator = "cachepass_backend::infrastructure::db::MIGRATOR")]
async fn users_cannot_touch_each_others_data(pool: PgPool) {
    let state = state(pool);
    let mut alice = signed_in(&state, "alice@example.com").await;
    let mut mallory = signed_in(&state, "mallory@example.com").await;
    let (item, rev) = create_item(&mut alice).await;
    let folder = Uuid::new_v4();
    alice
        .post("/api/v1/folders", json!({ "id": folder, "ciphertext": envelope(1) }))
        .await;
    let sessions = alice.get("/api/v1/sessions").await.body;
    let alice_session = sessions[0]["id"].as_str().unwrap().to_owned();
    let devices = alice.get("/api/v1/devices").await.body;
    let alice_device = devices[0]["id"].as_str().unwrap().to_owned();

    let item_path = format!("/api/v1/vault/items/{item}");
    for res in [
        mallory.get(&item_path).await,
        mallory
            .put(&item_path, json!({ "revision": rev, "ciphertext": envelope(1) }))
            .await,
        mallory.delete(&format!("{item_path}?revision={rev}")).await,
        mallory
            .post(&format!("{item_path}/restore"), json!({ "revision": rev }))
            .await,
        mallory
            .put(
                &format!("/api/v1/folders/{folder}"),
                json!({ "revision": 1, "ciphertext": envelope(1) }),
            )
            .await,
        mallory.delete(&format!("/api/v1/folders/{folder}?revision=1")).await,
        mallory.delete(&format!("/api/v1/sessions/{alice_session}")).await,
        mallory.delete(&format!("/api/v1/devices/{alice_device}")).await,
    ] {
        assert_eq!(res.status, StatusCode::NOT_FOUND, "{:?}", res.body);
    }
    // Mallory's own views are empty.
    assert!(
        mallory.get("/api/v1/vault/items").await.body["items"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert!(mallory.get("/api/v1/folders").await.body.as_array().unwrap().is_empty());
    let sync = mallory.get("/api/v1/vault/sync").await.body;
    assert!(sync["items"].as_array().unwrap().is_empty());
    // Reusing Alice's item id in Mallory's vault conflicts without revealing content.
    let res = mallory
        .post("/api/v1/vault/items", json!({ "id": item, "ciphertext": envelope(1) }))
        .await;
    assert_eq!(res.code(), "id_conflict");
    // Alice is unaffected.
    assert_eq!(alice.get(&item_path).await.body["revision"], rev);
    assert_eq!(alice.get("/api/v1/auth/me").await.status, StatusCode::OK);
}

#[sqlx::test(migrator = "cachepass_backend::infrastructure::db::MIGRATOR")]
async fn unauthenticated_requests_are_rejected(pool: PgPool) {
    let state = state(pool);
    let mut c = Client::new(&state).await;
    for path in [
        "/api/v1/vault",
        "/api/v1/vault/items",
        "/api/v1/vault/sync",
        "/api/v1/folders",
        "/api/v1/sessions",
        "/api/v1/devices",
        "/api/v1/account",
        "/api/v1/auth/me",
        "/api/v1/vault/key-envelope",
        "/api/v1/audit-logs",
    ] {
        let res = c.get(path).await;
        assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{path}");
        assert_eq!(res.code(), "unauthorized");
    }
    c.jar.insert("cachepass_session".into(), "A".repeat(43));
    assert_eq!(
        c.get("/api/v1/vault").await.status,
        StatusCode::UNAUTHORIZED,
        "forged token"
    );
}

#[sqlx::test(migrator = "cachepass_backend::infrastructure::db::MIGRATOR")]
async fn security_headers_and_error_hygiene(pool: PgPool) {
    let state = state(pool);
    let mut c = Client::new(&state).await;
    let res = c.get("/api/v1/does-not-exist").await;
    assert_eq!(res.status, StatusCode::NOT_FOUND);
    assert_eq!(res.code(), "not_found");
    for (name, value) in [
        ("cache-control", "no-store"),
        ("x-content-type-options", "nosniff"),
        ("x-frame-options", "DENY"),
        ("referrer-policy", "no-referrer"),
        ("content-security-policy", "default-src 'none'; frame-ancestors 'none'"),
    ] {
        assert_eq!(res.headers.get(name).unwrap(), value, "{name}");
    }
    assert!(res.headers.get("x-request-id").is_some());
    let res = c.get("/api/v1/vault/items/not-a-uuid").await;
    assert_eq!(
        res.status,
        StatusCode::UNAUTHORIZED,
        "auth is checked before path parsing leaks anything"
    );
    // Malformed JSON never echoes input.
    let res = c
        .send(
            axum::http::Method::POST,
            "/api/v1/auth/login",
            Some(json!({ "email": 1, "password": "secret-value" })),
        )
        .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST);
    assert!(!res.body.to_string().contains("secret-value"));
}

#[sqlx::test(migrator = "cachepass_backend::infrastructure::db::MIGRATOR")]
async fn sql_injection_attempts_are_inert(pool: PgPool) {
    let state = state(pool.clone());
    let mut c = Client::new(&state).await;
    for email in [
        "' OR '1'='1",
        "a@b.com'; DROP TABLE users; --",
        "\" OR 1=1 --@example.com",
    ] {
        let res = c
            .post(
                "/api/v1/auth/login",
                json!({ "email": email, "password": "' OR '1'='1" }),
            )
            .await;
        assert_eq!(res.status, StatusCode::UNAUTHORIZED);
    }
    let mut alice = signed_in(&state, "sqli@example.com").await;
    let res = alice.get("/api/v1/vault/items?cursor=1%27%20OR%201%3D1").await;
    assert_eq!(res.code(), "invalid_query");
    let (n,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM users")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(n, 1, "users table intact");
}

#[sqlx::test(migrator = "cachepass_backend::infrastructure::db::MIGRATOR")]
async fn login_is_rate_limited_per_ip_and_email(pool: PgPool) {
    let state = state(pool);
    let mut c = Client::new(&state).await;
    for i in 0..10 {
        let res = c
            .post(
                "/api/v1/auth/login",
                json!({ "email": "target@example.com", "password": format!("guess {i} guess") }),
            )
            .await;
        assert_eq!(res.status, StatusCode::UNAUTHORIZED);
    }
    let res = c
        .post(
            "/api/v1/auth/login",
            json!({ "email": "target@example.com", "password": "guess guess guess" }),
        )
        .await;
    assert_eq!(res.status, StatusCode::TOO_MANY_REQUESTS, "per-email limit");
    assert!(res.headers.get("retry-after").is_some());
    // Another IP is still limited for the same email (protects the account)…
    c.ip = [10, 0, 0, 2];
    let res = c
        .post(
            "/api/v1/auth/login",
            json!({ "email": "target@example.com", "password": "guess guess guess" }),
        )
        .await;
    assert_eq!(res.status, StatusCode::TOO_MANY_REQUESTS);
    // …while per-IP limits cap spraying across many emails.
    c.ip = [10, 0, 0, 3];
    let mut limited = false;
    for i in 0..25 {
        let res = c
            .post(
                "/api/v1/auth/login",
                json!({ "email": format!("user{i}@example.com"), "password": "guess guess guess" }),
            )
            .await;
        if res.status == StatusCode::TOO_MANY_REQUESTS {
            limited = true;
            assert!(i >= 20);
            break;
        }
    }
    assert!(limited, "per-IP limit reached");
}

#[sqlx::test(migrator = "cachepass_backend::infrastructure::db::MIGRATOR")]
async fn email_endpoints_are_rate_limited(pool: PgPool) {
    let state = state(pool);
    let mut c = Client::new(&state).await;
    for _ in 0..3 {
        assert_eq!(
            c.post("/api/v1/auth/forgot-password", json!({ "email": "x@example.com" }))
                .await
                .status,
            StatusCode::ACCEPTED
        );
    }
    let res = c
        .post("/api/v1/auth/forgot-password", json!({ "email": "x@example.com" }))
        .await;
    assert_eq!(res.status, StatusCode::TOO_MANY_REQUESTS);
    for _ in 0..5 {
        c.post(
            "/api/v1/auth/register",
            register_body(&format!("{}@example.com", Uuid::new_v4())),
        )
        .await;
    }
    let res = c
        .post("/api/v1/auth/register", register_body("sixth@example.com"))
        .await;
    assert_eq!(res.status, StatusCode::TOO_MANY_REQUESTS);
}

#[sqlx::test(migrator = "cachepass_backend::infrastructure::db::MIGRATOR")]
async fn sessions_and_devices_listing_and_revocation(pool: PgPool) {
    let state = state(pool);
    let mut a = signed_in(&state, "multi@example.com").await;
    let mut b = Client::new(&state).await;
    b.ip = [10, 0, 0, 9];
    b.post(
        "/api/v1/auth/login",
        json!({ "email": "multi@example.com", "password": PASSWORD }),
    )
    .await;

    let sessions = a.get("/api/v1/sessions").await.body;
    let sessions = sessions.as_array().unwrap();
    assert_eq!(sessions.len(), 2);
    assert_eq!(sessions.iter().filter(|s| s["current"] == true).count(), 1);
    let other = sessions.iter().find(|s| s["current"] == false).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(
        a.delete(&format!("/api/v1/sessions/{other}")).await.status,
        StatusCode::NO_CONTENT
    );
    assert_eq!(b.get("/api/v1/auth/me").await.status, StatusCode::UNAUTHORIZED);

    // Logging in again from the same browser reuses its device record.
    b.post(
        "/api/v1/auth/login",
        json!({ "email": "multi@example.com", "password": PASSWORD }),
    )
    .await;
    b.post(
        "/api/v1/auth/login",
        json!({ "email": "multi@example.com", "password": PASSWORD }),
    )
    .await;
    let devices = a.get("/api/v1/devices").await.body;
    assert_eq!(devices.as_array().unwrap().len(), 2);
    assert_eq!(devices[0]["name"], "Browser on Linux");
    let b_device = devices
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["current"] == false)
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(
        a.delete(&format!("/api/v1/devices/{b_device}")).await.status,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        b.get("/api/v1/auth/me").await.status,
        StatusCode::UNAUTHORIZED,
        "device removal revokes its sessions"
    );

    let audit = a.get("/api/v1/audit-logs").await.body;
    let events: Vec<&str> = audit["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["event"].as_str().unwrap())
        .collect();
    assert!(
        events.contains(&"device_removed")
            && events.contains(&"session_revoked")
            && events.contains(&"login_succeeded")
    );
}

#[sqlx::test(migrator = "cachepass_backend::infrastructure::db::MIGRATOR")]
async fn taken_vault_ids_do_not_reveal_whether_an_email_exists(pool: PgPool) {
    let state = state(pool);
    let mut existing = signed_in(&state, "victim@example.com").await;
    let taken = existing.get("/api/v1/auth/me").await.body["vault_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let mut attacker = Client::new(&state).await;
    let probe = |email: &str| {
        let mut body = register_body(email);
        body["vault_id"] = json!(taken);
        body
    };
    let known = attacker
        .post("/api/v1/auth/register", probe("victim@example.com"))
        .await;
    let unknown = attacker
        .post("/api/v1/auth/register", probe("nobody-here@example.com"))
        .await;
    assert_eq!(known.status, unknown.status);
    assert_eq!(known.body, unknown.body);
    assert_eq!(known.code(), "vault_id_conflict");
}
