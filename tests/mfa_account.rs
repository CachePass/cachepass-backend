//! Account MFA (TOTP + recovery codes), account management and the OpenAPI contract.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use axum::http::StatusCode;
use cachepass_backend::infrastructure::totp;
use common::*;
use serde_json::json;
use sqlx::PgPool;

fn base32_decode(s: &str) -> Vec<u8> {
    let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let (mut buf, mut bits, mut out) = (0u32, 0u32, Vec::new());
    for c in s.bytes() {
        buf = (buf << 5) | alphabet.iter().position(|&a| a == c).unwrap() as u32;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
        }
    }
    out
}

fn code_at(secret: &[u8], offset_steps: i64) -> String {
    let step = totp::step_at(chrono::Utc::now().timestamp()) + offset_steps;
    format!("{:06}", totp::hotp(secret, step as u64).unwrap())
}

async fn enable_mfa(c: &mut Client) -> (Vec<u8>, Vec<String>) {
    let setup = c
        .post("/api/v1/auth/mfa/totp/setup", json!({ "password": PASSWORD }))
        .await;
    assert_eq!(setup.status, StatusCode::OK, "{:?}", setup.body);
    assert!(
        setup.body["otpauth_uri"]
            .as_str()
            .unwrap()
            .starts_with("otpauth://totp/CachePass%3A")
    );
    let secret = base32_decode(setup.body["secret"].as_str().unwrap());
    assert_eq!(secret.len(), 20);
    let wrong = c
        .post("/api/v1/auth/mfa/totp/enable", json!({ "code": "000000" }))
        .await;
    assert_eq!(wrong.status, StatusCode::UNAUTHORIZED);
    let enabled = c
        .post("/api/v1/auth/mfa/totp/enable", json!({ "code": code_at(&secret, -1) }))
        .await;
    assert_eq!(enabled.status, StatusCode::OK, "{:?}", enabled.body);
    let codes: Vec<String> = enabled.body["recovery_codes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_owned())
        .collect();
    assert_eq!(codes.len(), 10);
    (secret, codes)
}

#[sqlx::test(migrator = "cachepass_backend::infrastructure::db::MIGRATOR")]
async fn totp_login_flow_with_replay_protection(pool: PgPool) {
    let state = state(pool.clone());
    let mut c = signed_in(&state, "mfa@example.com").await;
    let (secret, _) = enable_mfa(&mut c).await;
    assert_eq!(c.get("/api/v1/auth/me").await.body["mfa_enabled"], true);

    // The TOTP secret is encrypted at rest.
    let (stored,): (Vec<u8>,) = sqlx::query_as("SELECT secret_ciphertext FROM mfa_methods")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(!stored.windows(secret.len()).any(|w| w == secret.as_slice()));

    let mut login = Client::new(&state).await;
    let res = login
        .post(
            "/api/v1/auth/login",
            json!({ "email": "mfa@example.com", "password": PASSWORD }),
        )
        .await;
    assert_eq!(res.body["status"], "mfa_required");
    assert!(res.body["account"].is_null());
    assert_eq!(
        login.get("/api/v1/vault").await.status,
        StatusCode::UNAUTHORIZED,
        "pending session has no access"
    );
    let pending_cookie = login.jar.get("cachepass_session").cloned();

    let bad = login.post("/api/v1/auth/login/mfa", json!({ "code": "123456" })).await;
    assert_eq!(bad.status, StatusCode::UNAUTHORIZED);
    // The step used during enable (-1) is rejected now (replay protection).
    let replay = login
        .post("/api/v1/auth/login/mfa", json!({ "code": code_at(&secret, -1) }))
        .await;
    assert_eq!(replay.status, StatusCode::UNAUTHORIZED);
    let ok = login
        .post("/api/v1/auth/login/mfa", json!({ "code": code_at(&secret, 0) }))
        .await;
    assert_eq!(ok.status, StatusCode::OK, "{:?}", ok.body);
    assert_eq!(ok.body["status"], "authenticated");
    assert_ne!(
        login.jar.get("cachepass_session").cloned(),
        pending_cookie,
        "token rotated after MFA"
    );
    assert_eq!(login.get("/api/v1/vault").await.status, StatusCode::OK);
}

#[sqlx::test(migrator = "cachepass_backend::infrastructure::db::MIGRATOR")]
async fn mfa_attempts_are_capped_and_recovery_codes_are_single_use(pool: PgPool) {
    let state = state(pool);
    let mut c = signed_in(&state, "rec@example.com").await;
    let (_, codes) = enable_mfa(&mut c).await;

    let mut login = Client::new(&state).await;
    login
        .post(
            "/api/v1/auth/login",
            json!({ "email": "rec@example.com", "password": PASSWORD }),
        )
        .await;
    for _ in 0..5 {
        login.post("/api/v1/auth/login/mfa", json!({ "code": "999999" })).await;
    }
    let res = login.post("/api/v1/auth/login/mfa", json!({ "code": codes[0] })).await;
    assert_eq!(
        res.status,
        StatusCode::UNAUTHORIZED,
        "pending login discarded after 5 failures"
    );

    login
        .post(
            "/api/v1/auth/login",
            json!({ "email": "rec@example.com", "password": PASSWORD }),
        )
        .await;
    let res = login
        .post("/api/v1/auth/login/mfa", json!({ "code": codes[0].to_lowercase() }))
        .await;
    assert_eq!(res.status, StatusCode::OK, "recovery code accepted (case-insensitive)");

    let mut again = Client::new(&state).await;
    again
        .post(
            "/api/v1/auth/login",
            json!({ "email": "rec@example.com", "password": PASSWORD }),
        )
        .await;
    let res = again.post("/api/v1/auth/login/mfa", json!({ "code": codes[0] })).await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED, "recovery code is single use");
}

#[sqlx::test(migrator = "cachepass_backend::infrastructure::db::MIGRATOR")]
async fn disabling_mfa_requires_password_and_code(pool: PgPool) {
    let state = state(pool);
    let mut c = signed_in(&state, "off@example.com").await;
    let (secret, _) = enable_mfa(&mut c).await;
    let res = c
        .post(
            "/api/v1/auth/mfa/totp/disable",
            json!({ "password": "wrong password!", "code": code_at(&secret, 0) }),
        )
        .await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED);
    let res = c
        .post(
            "/api/v1/auth/mfa/totp/disable",
            json!({ "password": PASSWORD, "code": "000000" }),
        )
        .await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED);
    let res = c
        .post(
            "/api/v1/auth/mfa/totp/disable",
            json!({ "password": PASSWORD, "code": code_at(&secret, 0) }),
        )
        .await;
    assert_eq!(res.status, StatusCode::NO_CONTENT);
    assert_eq!(c.get("/api/v1/auth/me").await.body["mfa_enabled"], false);
    let setup_again = c
        .post("/api/v1/auth/mfa/totp/setup", json!({ "password": PASSWORD }))
        .await;
    assert_eq!(setup_again.status, StatusCode::OK);
}

#[sqlx::test(migrator = "cachepass_backend::infrastructure::db::MIGRATOR")]
async fn account_update_and_deletion_cascades(pool: PgPool) {
    let state = state(pool.clone());
    let mut c = signed_in(&state, "gone@example.com").await;
    create_item(&mut c).await;
    c.post(
        "/api/v1/folders",
        json!({ "id": uuid::Uuid::new_v4(), "ciphertext": envelope(1) }),
    )
    .await;

    let res = c.patch("/api/v1/account", json!({ "name": "  Grace  " })).await;
    assert_eq!(res.body["name"], "Grace");
    let res = c.patch("/api/v1/account", json!({ "name": "x".repeat(101) })).await;
    assert_eq!(res.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(c.patch("/api/v1/account", json!({ "name": "" })).await.body["name"].is_null());

    let res = c
        .delete_json("/api/v1/account", json!({ "password": "not the password" }))
        .await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED);
    let res = c.delete_json("/api/v1/account", json!({ "password": PASSWORD })).await;
    assert_eq!(res.status, StatusCode::NO_CONTENT);
    assert_eq!(c.get("/api/v1/auth/me").await.status, StatusCode::UNAUTHORIZED);

    for table in [
        "users",
        "vaults",
        "vault_items",
        "folders",
        "sessions",
        "devices",
        "audit_logs",
        "email_verification_tokens",
    ] {
        let (n,): (i64,) = sqlx::query_as(sqlx::AssertSqlSafe(format!("SELECT COUNT(*) FROM {table}")))
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(n, 0, "{table} not empty after account deletion");
    }
}

#[sqlx::test(migrator = "cachepass_backend::infrastructure::db::MIGRATOR")]
async fn account_deletion_requires_mfa_when_enabled(pool: PgPool) {
    let state = state(pool);
    let mut c = signed_in(&state, "mfadel@example.com").await;
    let (secret, _) = enable_mfa(&mut c).await;
    let res = c.delete_json("/api/v1/account", json!({ "password": PASSWORD })).await;
    assert_eq!(res.status, StatusCode::UNPROCESSABLE_ENTITY);
    let res = c
        .delete_json(
            "/api/v1/account",
            json!({ "password": PASSWORD, "code": code_at(&secret, 0) }),
        )
        .await;
    assert_eq!(res.status, StatusCode::NO_CONTENT);
}

#[test]
fn committed_openapi_document_is_up_to_date() {
    let generated = cachepass_backend::routes::openapi::json();
    let committed = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/openapi.json")).unwrap_or_default();
    assert!(
        committed.trim() == generated.trim(),
        "openapi.json is stale: run `cargo run --quiet -- openapi > openapi.json`"
    );
}

#[sqlx::test(migrator = "cachepass_backend::infrastructure::db::MIGRATOR")]
async fn concurrent_mfa_guesses_cannot_exceed_the_attempt_cap(pool: PgPool) {
    let state = state_with(pool, |c| c.rate_limit_enabled = false);
    let mut c = signed_in(&state, "race@example.com").await;
    enable_mfa(&mut c).await;

    let mut login = Client::new(&state).await;
    let res = login
        .post(
            "/api/v1/auth/login",
            json!({ "email": "race@example.com", "password": PASSWORD }),
        )
        .await;
    assert_eq!(res.body["status"], "mfa_required");
    let pending = login.jar.get("cachepass_session").cloned().unwrap();

    // 20 clients guess in parallel using the same pending session.
    let mut tasks = tokio::task::JoinSet::new();
    for i in 0..20 {
        let mut guesser = Client::new(&state).await;
        guesser.jar.insert("cachepass_session".into(), pending.clone());
        tasks.spawn(async move {
            guesser
                .post(
                    "/api/v1/auth/login/mfa",
                    json!({ "code": format!("{:06}", 100_000 + i) }),
                )
                .await
                .status
        });
    }
    let mut graded = 0;
    while let Some(status) = tasks.join_next().await {
        if status.unwrap() == StatusCode::UNAUTHORIZED {
            graded += 1;
        }
    }
    assert_eq!(graded, 20, "every guess is rejected");
    let (attempts,): (Option<i32>,) =
        sqlx::query_as("SELECT (SELECT mfa_attempts FROM sessions WHERE state = 'mfa_pending')")
            .fetch_one(&state.db)
            .await
            .unwrap();
    assert!(
        attempts.is_none(),
        "pending session is destroyed once the cap is reached"
    );
    let (failed,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM audit_logs WHERE event = 'login_mfa_failed'")
        .fetch_one(&state.db)
        .await
        .unwrap();
    assert!(failed <= 5, "at most 5 codes were actually checked, got {failed}");
}

#[sqlx::test(migrator = "cachepass_backend::infrastructure::db::MIGRATOR")]
async fn mfa_attempts_are_limited_per_account_across_sessions(pool: PgPool) {
    let state = state(pool);
    let mut c = signed_in(&state, "peruser@example.com").await;
    enable_mfa(&mut c).await;
    let mut limited = false;
    for round in 0..4 {
        let mut login = Client::new(&state).await;
        login.ip = [10, 9, round, 1];
        login
            .post(
                "/api/v1/auth/login",
                json!({ "email": "peruser@example.com", "password": PASSWORD }),
            )
            .await;
        for _ in 0..4 {
            let res = login.post("/api/v1/auth/login/mfa", json!({ "code": "000000" })).await;
            if res.status == StatusCode::TOO_MANY_REQUESTS {
                limited = true;
            }
        }
    }
    assert!(
        limited,
        "per-account MFA limit applies even from different IPs and sessions"
    );
}

#[sqlx::test(migrator = "cachepass_backend::infrastructure::db::MIGRATOR")]
async fn key_envelope_change_requires_mfa_when_enabled(pool: PgPool) {
    let state = state(pool);
    let mut c = signed_in(&state, "envmfa@example.com").await;
    let (secret, _) = enable_mfa(&mut c).await;
    let body = |code: Option<String>| json!({ "expected_revision": 1, "envelope": key_envelope(), "current_password": PASSWORD, "code": code });
    assert_eq!(
        c.put("/api/v1/vault/key-envelope", body(None)).await.status,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    assert_eq!(
        c.put("/api/v1/vault/key-envelope", body(Some(code_at(&secret, 0))))
            .await
            .status,
        StatusCode::OK
    );
}
