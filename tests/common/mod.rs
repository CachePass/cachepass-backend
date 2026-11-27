//! Integration test harness: a cookie-aware client driving the real router
//! against a fresh PostgreSQL database (`#[sqlx::test]`).

#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::HashMap;
use std::net::SocketAddr;

use axum::Router;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{HeaderMap, Method, Request, StatusCode, header};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use cachepass_backend::{AppState, Config, build_app};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

pub const ORIGIN: &str = "http://localhost:5173";
pub const PASSWORD: &str = "account password 123";

pub fn state(pool: PgPool) -> AppState {
    state_with(pool, |_| {})
}

pub fn state_with(pool: PgPool, tweak: impl FnOnce(&mut Config)) -> AppState {
    let mut config = Config::for_tests(String::new());
    tweak(&mut config);
    AppState::new(config, pool).expect("state")
}

/// Response captured by the client.
pub struct Res {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Value,
}

impl Res {
    pub fn code(&self) -> &str {
        self.body["error"]["code"].as_str().unwrap_or("")
    }
    pub fn set_cookies(&self) -> Vec<String> {
        self.headers
            .get_all(header::SET_COOKIE)
            .iter()
            .map(|v| v.to_str().unwrap().to_owned())
            .collect()
    }
}

/// A browser-like client with its own cookie jar.
pub struct Client {
    app: Router,
    pub state: AppState,
    pub jar: HashMap<String, String>,
    pub csrf: Option<String>,
    pub ip: [u8; 4],
    pub send_csrf: bool,
    pub origin: Option<String>,
}

impl Client {
    pub async fn new(state: &AppState) -> Self {
        let mut client = Self {
            app: build_app(state.clone()),
            state: state.clone(),
            jar: HashMap::new(),
            csrf: None,
            ip: [10, 0, 0, 1],
            send_csrf: true,
            origin: Some(ORIGIN.to_owned()),
        };
        let res = client.get("/api/v1/auth/csrf").await;
        assert_eq!(res.status, StatusCode::OK);
        client.csrf = Some(res.body["token"].as_str().unwrap().to_owned());
        client
    }

    pub async fn send(&mut self, method: Method, path: &str, body: Option<Value>) -> Res {
        let mut builder = Request::builder()
            .method(method)
            .uri(path)
            .header(header::USER_AGENT, "TestAgent/1.0 (X11; Linux)");
        if !self.jar.is_empty() {
            let cookie = self
                .jar
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect::<Vec<_>>()
                .join("; ");
            builder = builder.header(header::COOKIE, cookie);
        }
        if let Some(origin) = &self.origin {
            builder = builder.header("origin", origin);
        }
        if self.send_csrf
            && let Some(token) = &self.csrf
        {
            builder = builder.header("x-csrf-token", token);
        }
        let body = match body {
            Some(v) => {
                builder = builder.header(header::CONTENT_TYPE, "application/json");
                Body::from(serde_json::to_vec(&v).unwrap())
            }
            None => Body::empty(),
        };
        let mut req = builder.body(body).unwrap();
        req.extensions_mut()
            .insert(ConnectInfo(SocketAddr::from((self.ip, 40000))));
        let response = self.app.clone().oneshot(req).await.unwrap();
        let status = response.status();
        let headers = response.headers().clone();
        for raw in headers.get_all(header::SET_COOKIE) {
            let raw = raw.to_str().unwrap();
            let (pair, attrs) = raw.split_once(';').unwrap_or((raw, ""));
            let (name, value) = pair.split_once('=').unwrap();
            if attrs.contains("Max-Age=0") {
                self.jar.remove(name);
            } else {
                self.jar.insert(name.to_owned(), value.to_owned());
            }
        }
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let body = if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes).unwrap_or(Value::Null)
        };
        Res { status, headers, body }
    }

    pub async fn get(&mut self, path: &str) -> Res {
        self.send(Method::GET, path, None).await
    }
    pub async fn post(&mut self, path: &str, body: Value) -> Res {
        self.send(Method::POST, path, Some(body)).await
    }
    pub async fn put(&mut self, path: &str, body: Value) -> Res {
        self.send(Method::PUT, path, Some(body)).await
    }
    pub async fn patch(&mut self, path: &str, body: Value) -> Res {
        self.send(Method::PATCH, path, Some(body)).await
    }
    pub async fn delete(&mut self, path: &str) -> Res {
        self.send(Method::DELETE, path, None).await
    }
    pub async fn delete_json(&mut self, path: &str, body: Value) -> Res {
        self.send(Method::DELETE, path, Some(body)).await
    }
}

/// A structurally valid v1 envelope with `blocks` × 64 bytes of padded
/// "plaintext". The server cannot tell real ciphertext from random bytes.
pub fn envelope(blocks: usize) -> String {
    let mut bytes = vec![1u8, 1];
    bytes.extend((0..24 + blocks * 64 + 16).map(|i| (i % 251) as u8));
    URL_SAFE_NO_PAD.encode(bytes)
}

pub fn key_envelope() -> Value {
    let mut wrapped = vec![1u8, 1];
    wrapped.extend([7u8; 72]);
    json!({
        "version": 1,
        "kdf": { "algorithm": "argon2id", "memory_kib": 65536, "iterations": 3, "parallelism": 1,
                 "salt": URL_SAFE_NO_PAD.encode([3u8; 16]) },
        "wrapped_key": URL_SAFE_NO_PAD.encode(wrapped),
    })
}

pub fn register_body(email: &str) -> Value {
    json!({ "email": email, "password": PASSWORD, "vault_id": Uuid::new_v4(), "key_envelope": key_envelope() })
}

/// Extract `#token=…` from the most recent email to `to`.
pub fn last_token_for(state: &AppState, to: &str) -> String {
    let mail = state
        .mailer
        .captured()
        .into_iter()
        .rev()
        .find(|m| m.to == to)
        .expect("email sent");
    let start = mail.body.find("#token=").expect("token link") + 7;
    mail.body[start..].split_whitespace().next().unwrap().to_owned()
}

/// Register, verify and log in a fresh user. Returns the logged-in client.
pub async fn signed_in(state: &AppState, email: &str) -> Client {
    let mut client = Client::new(state).await;
    let res = client.post("/api/v1/auth/register", register_body(email)).await;
    assert_eq!(res.status, StatusCode::ACCEPTED, "{:?}", res.body);
    let token = last_token_for(state, email);
    let res = client
        .post("/api/v1/auth/verify-email", json!({ "token": token }))
        .await;
    assert_eq!(res.status, StatusCode::OK, "{:?}", res.body);
    let res = client
        .post("/api/v1/auth/login", json!({ "email": email, "password": PASSWORD }))
        .await;
    assert_eq!(res.status, StatusCode::OK, "{:?}", res.body);
    assert_eq!(res.body["status"], "authenticated");
    client
}

/// Create an item and return `(id, revision)`.
pub async fn create_item(client: &mut Client) -> (Uuid, i64) {
    let id = Uuid::new_v4();
    let res = client
        .post("/api/v1/vault/items", json!({ "id": id, "ciphertext": envelope(1) }))
        .await;
    assert_eq!(res.status, StatusCode::CREATED, "{:?}", res.body);
    (id, res.body["revision"].as_i64().unwrap())
}
