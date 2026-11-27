//! Authentication flow tests.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use axum::http::StatusCode;
use common::*;
use serde_json::json;
use sqlx::PgPool;

#[sqlx::test(migrator = "cachepass_backend::infrastructure::db::MIGRATOR")]
async fn register_verify_login_me_logout(pool: PgPool) {
    let state = state(pool.clone());
    let mut c = signed_in(&state, "alice@example.com").await;

    let me = c.get("/api/v1/auth/me").await;
    assert_eq!(me.status, StatusCode::OK);
    assert_eq!(me.body["email"], "alice@example.com");
    assert_eq!(me.body["email_verified"], true);
    assert_eq!(me.body["mfa_enabled"], false);

    // Session cookie flags.
    let login = c
        .post(
            "/api/v1/auth/login",
            json!({ "email": "ALICE@example.com ", "password": PASSWORD }),
        )
        .await;
    let cookie = login
        .set_cookies()
        .into_iter()
        .find(|c| c.starts_with("cachepass_session="))
        .unwrap();
    assert!(cookie.contains("HttpOnly") && cookie.contains("SameSite=Strict") && cookie.contains("Path=/"));

    // The database holds SHA-256(token), never the token itself.
    let token = c.jar.get("cachepass_session").cloned().unwrap();
    let (hashed, raw): (i64, i64) = sqlx::query_as(
        "SELECT COUNT(*) FILTER (WHERE token_hash = sha256(convert_to($1, 'UTF8'))), \
                COUNT(*) FILTER (WHERE position(convert_to($1, 'UTF8') in token_hash) > 0) FROM sessions",
    )
    .bind(&token)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!((hashed, raw), (1, 0));

    let out = c.post("/api/v1/auth/logout", json!({})).await;
    assert_eq!(out.status, StatusCode::NO_CONTENT);
    assert_eq!(c.get("/api/v1/auth/me").await.status, StatusCode::UNAUTHORIZED);
}

#[sqlx::test(migrator = "cachepass_backend::infrastructure::db::MIGRATOR")]
async fn passwords_are_argon2id_hashed(pool: PgPool) {
    let state = state(pool.clone());
    signed_in(&state, "hash@example.com").await;
    let (hash,): (String,) = sqlx::query_as("SELECT password_hash FROM users WHERE email = 'hash@example.com'")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(hash.starts_with("$argon2id$v=19$"));
    assert!(!hash.contains(PASSWORD));
}

#[sqlx::test(migrator = "cachepass_backend::infrastructure::db::MIGRATOR")]
async fn registration_does_not_reveal_existing_accounts(pool: PgPool) {
    let state = state(pool);
    let mut c = Client::new(&state).await;
    let first = c.post("/api/v1/auth/register", register_body("dup@example.com")).await;
    let second = c.post("/api/v1/auth/register", register_body("dup@example.com")).await;
    assert_eq!(first.status, StatusCode::ACCEPTED);
    assert_eq!(second.status, StatusCode::ACCEPTED);
    assert_eq!(first.body, second.body);
    let mails = state.mailer.captured();
    assert_eq!(mails.len(), 2);
    assert!(mails[1].subject.contains("sign-up attempt"));
}

#[sqlx::test(migrator = "cachepass_backend::infrastructure::db::MIGRATOR")]
async fn login_requires_verified_email(pool: PgPool) {
    let state = state(pool);
    let mut c = Client::new(&state).await;
    c.post("/api/v1/auth/register", register_body("new@example.com")).await;
    let res = c
        .post(
            "/api/v1/auth/login",
            json!({ "email": "new@example.com", "password": PASSWORD }),
        )
        .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN);
    assert_eq!(res.code(), "email_not_verified");
}

#[sqlx::test(migrator = "cachepass_backend::infrastructure::db::MIGRATOR")]
async fn invalid_credentials_are_indistinguishable(pool: PgPool) {
    let state = state(pool);
    signed_in(&state, "bob@example.com").await;
    let mut c = Client::new(&state).await;
    let wrong = c
        .post(
            "/api/v1/auth/login",
            json!({ "email": "bob@example.com", "password": "wrong password!!" }),
        )
        .await;
    let unknown = c
        .post(
            "/api/v1/auth/login",
            json!({ "email": "nobody@example.com", "password": "wrong password!!" }),
        )
        .await;
    assert_eq!(wrong.status, StatusCode::UNAUTHORIZED);
    assert_eq!(wrong.body, unknown.body);
    assert_eq!(wrong.code(), "invalid_credentials");
}

#[sqlx::test(migrator = "cachepass_backend::infrastructure::db::MIGRATOR")]
async fn verification_tokens_are_single_use_and_resend_works(pool: PgPool) {
    let state = state(pool);
    let mut c = Client::new(&state).await;
    c.post("/api/v1/auth/register", register_body("v@example.com")).await;
    let first = last_token_for(&state, "v@example.com");
    assert_eq!(
        c.post("/api/v1/auth/resend-verification", json!({ "email": "v@example.com" }))
            .await
            .status,
        StatusCode::ACCEPTED
    );
    let second = last_token_for(&state, "v@example.com");
    assert_ne!(first, second);
    // Resending invalidates the old token.
    let res = c.post("/api/v1/auth/verify-email", json!({ "token": first })).await;
    assert_eq!(res.code(), "invalid_token");
    assert_eq!(
        c.post("/api/v1/auth/verify-email", json!({ "token": second }))
            .await
            .status,
        StatusCode::OK
    );
    assert_eq!(
        c.post("/api/v1/auth/verify-email", json!({ "token": second }))
            .await
            .status,
        StatusCode::BAD_REQUEST
    );
    // Unknown addresses get the same answer and no email.
    let before = state.mailer.captured().len();
    let res = c
        .post(
            "/api/v1/auth/resend-verification",
            json!({ "email": "ghost@example.com" }),
        )
        .await;
    assert_eq!(res.status, StatusCode::ACCEPTED);
    assert_eq!(state.mailer.captured().len(), before);
}

#[sqlx::test(migrator = "cachepass_backend::infrastructure::db::MIGRATOR")]
async fn password_reset_revokes_sessions_and_keeps_vault(pool: PgPool) {
    let state = state(pool.clone());
    let mut alice = signed_in(&state, "reset@example.com").await;
    let (item_id, _) = create_item(&mut alice).await;
    let envelope_before = alice.get("/api/v1/vault/key-envelope").await.body;

    let mut anon = Client::new(&state).await;
    let res = anon
        .post("/api/v1/auth/forgot-password", json!({ "email": "reset@example.com" }))
        .await;
    assert_eq!(res.status, StatusCode::ACCEPTED);
    let mail = state.mailer.captured().into_iter().last().unwrap();
    assert!(mail.body.contains("does NOT reset your master password"));
    let token = last_token_for(&state, "reset@example.com");

    let weak = anon
        .post(
            "/api/v1/auth/reset-password",
            json!({ "token": token, "password": "short" }),
        )
        .await;
    assert_eq!(weak.status, StatusCode::UNPROCESSABLE_ENTITY);
    let ok = anon
        .post(
            "/api/v1/auth/reset-password",
            json!({ "token": token, "password": "brand new password 1" }),
        )
        .await;
    assert_eq!(ok.status, StatusCode::OK);
    assert_eq!(
        anon.post(
            "/api/v1/auth/reset-password",
            json!({ "token": token, "password": "another new pass 1" })
        )
        .await
        .code(),
        "invalid_token"
    );

    assert_eq!(
        alice.get("/api/v1/auth/me").await.status,
        StatusCode::UNAUTHORIZED,
        "old session revoked"
    );
    let login = anon
        .post(
            "/api/v1/auth/login",
            json!({ "email": "reset@example.com", "password": "brand new password 1" }),
        )
        .await;
    assert_eq!(login.status, StatusCode::OK);
    // Vault and key envelope are untouched by an account password reset.
    assert_eq!(anon.get("/api/v1/vault/key-envelope").await.body, envelope_before);
    assert_eq!(
        anon.get(&format!("/api/v1/vault/items/{item_id}")).await.status,
        StatusCode::OK
    );
}

#[sqlx::test(migrator = "cachepass_backend::infrastructure::db::MIGRATOR")]
async fn forgot_password_for_unknown_email_is_silent(pool: PgPool) {
    let state = state(pool);
    let mut c = Client::new(&state).await;
    let res = c
        .post("/api/v1/auth/forgot-password", json!({ "email": "nobody@example.com" }))
        .await;
    assert_eq!(res.status, StatusCode::ACCEPTED);
    assert!(state.mailer.captured().is_empty());
}

#[sqlx::test(migrator = "cachepass_backend::infrastructure::db::MIGRATOR")]
async fn change_password_rotates_and_revokes_others(pool: PgPool) {
    let state = state(pool);
    let mut first = signed_in(&state, "carol@example.com").await;
    let mut second = Client::new(&state).await;
    second
        .post(
            "/api/v1/auth/login",
            json!({ "email": "carol@example.com", "password": PASSWORD }),
        )
        .await;
    let old_cookie = first.jar.get("cachepass_session").cloned();

    let wrong = first
        .post(
            "/api/v1/auth/change-password",
            json!({ "current_password": "not my password", "new_password": "a whole new password" }),
        )
        .await;
    assert_eq!(wrong.status, StatusCode::UNAUTHORIZED);
    let res = first
        .post(
            "/api/v1/auth/change-password",
            json!({ "current_password": PASSWORD, "new_password": "a whole new password" }),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{:?}", res.body);
    assert_ne!(first.jar.get("cachepass_session").cloned(), old_cookie, "token rotated");
    assert_eq!(first.get("/api/v1/auth/me").await.status, StatusCode::OK);
    assert_eq!(second.get("/api/v1/auth/me").await.status, StatusCode::UNAUTHORIZED);
}

#[sqlx::test(migrator = "cachepass_backend::infrastructure::db::MIGRATOR")]
async fn logout_all_revokes_every_session(pool: PgPool) {
    let state = state(pool);
    let mut a = signed_in(&state, "dave@example.com").await;
    let mut b = Client::new(&state).await;
    b.post(
        "/api/v1/auth/login",
        json!({ "email": "dave@example.com", "password": PASSWORD }),
    )
    .await;
    assert_eq!(
        a.post("/api/v1/auth/logout-all", json!({})).await.status,
        StatusCode::NO_CONTENT
    );
    assert_eq!(a.get("/api/v1/auth/me").await.status, StatusCode::UNAUTHORIZED);
    assert_eq!(b.get("/api/v1/auth/me").await.status, StatusCode::UNAUTHORIZED);
}

#[sqlx::test(migrator = "cachepass_backend::infrastructure::db::MIGRATOR")]
async fn sessions_expire_when_idle_or_past_absolute_lifetime(pool: PgPool) {
    let state = state(pool.clone());
    let mut c = signed_in(&state, "idle@example.com").await;
    sqlx::query("UPDATE sessions SET last_seen_at = now() - interval '31 minutes'")
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(c.get("/api/v1/auth/me").await.status, StatusCode::UNAUTHORIZED);
    let (n,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM sessions")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(n, 0, "expired session deleted");

    c.post(
        "/api/v1/auth/login",
        json!({ "email": "idle@example.com", "password": PASSWORD }),
    )
    .await;
    sqlx::query("UPDATE sessions SET expires_at = now() - interval '1 second'")
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(c.get("/api/v1/auth/me").await.status, StatusCode::UNAUTHORIZED);
}

#[sqlx::test(migrator = "cachepass_backend::infrastructure::db::MIGRATOR")]
async fn registration_validation(pool: PgPool) {
    let state = state(pool);
    let mut c = Client::new(&state).await;
    let mut body = register_body("x@example.com");
    body["password"] = json!("too short");
    let res = c.post("/api/v1/auth/register", body).await;
    assert_eq!(res.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(res.body["error"]["fields"][0]["field"], "password");

    let mut body = register_body("not-an-email");
    let res = c.post("/api/v1/auth/register", body.clone()).await;
    assert_eq!(res.body["error"]["fields"][0]["field"], "email");

    body = register_body("kdf@example.com");
    body["key_envelope"]["kdf"]["memory_kib"] = json!(1024);
    let res = c.post("/api/v1/auth/register", body).await;
    assert_eq!(res.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(res.body["error"]["fields"][0]["field"], "key_envelope.kdf");

    body = register_body("wrap@example.com");
    body["key_envelope"]["wrapped_key"] = json!(envelope(1));
    let res = c.post("/api/v1/auth/register", body).await;
    assert_eq!(res.body["error"]["fields"][0]["field"], "key_envelope.wrapped_key");

    let res = c
        .post("/api/v1/auth/register", json!({ "email": "x@example.com" }))
        .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST);
    assert_eq!(res.code(), "invalid_body");
    // Nothing was created by the failed attempts.
    assert!(state.mailer.captured().is_empty());
}

#[sqlx::test(migrator = "cachepass_backend::infrastructure::db::MIGRATOR")]
async fn registration_can_be_disabled(pool: PgPool) {
    let state = state_with(pool, |c| c.registration_enabled = false);
    let mut c = Client::new(&state).await;
    let res = c
        .post("/api/v1/auth/register", register_body("closed@example.com"))
        .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN);
    assert_eq!(res.code(), "registration_disabled");
}
