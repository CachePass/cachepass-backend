# cachepass-backend — instructions for Claude Code

Rust (edition 2024) modular monolith: Axum + Tokio + SQLx (PostgreSQL) + Utoipa.
Cargo workspace = this repo only (`.` + `crates/cachepass-envelope`).

## Boundaries
- Independent repo. Never depend on `cachepass-webapp`/`cachepass-website` code or
  add them to this workspace. Compose references the webapp only as an image.
- The server is zero-knowledge for vault data: it stores and returns ciphertext and
  validates structure only (`crates/cachepass-envelope`). Never add plaintext vault
  columns, server-side search over vault data, or anything that needs vault keys.
- Crypto format contract: `docs/CRYPTOGRAPHY.md` (workspace root symlink → `cachepass-docs` repo). Keep the envelope
  crate's constants and vectors in sync with it.

## Layering
`modules/<m>/handlers.rs` (parse, rate-limit, call service, set cookies) →
`service.rs` (rules, transactions) → `repository.rs` (SQL). No business logic in
handlers. Shared adapters in `infrastructure/`, value types in `domain/`.

## Security rules
- Scope every query by `AuthSession.user_id` / `vault_id` from the session — never
  by ids from the request. Foreign ids → 404.
- Parameterised SQL only; SQL strings must be `&'static str` (use `concat!`).
- Mutations of vault objects: one transaction, `bump_revision` first, conditional
  `UPDATE … WHERE revision = $expected`, explain failures (404 / 409).
- Never log bodies, headers, cookies, tokens, passwords or ciphertext. Errors to
  clients go through `AppError`; internal details are logged, not returned.
- No `unwrap`/`expect`/`panic!` outside tests (workspace lints deny them).
- New unsafe endpoints get CSRF automatically (router layer); auth endpoints need
  explicit rate limits in the handler.

## Commands (must pass before committing)
```sh
docker compose -f docker-compose.dev.yml up -d
export DATABASE_URL=postgres://cachepass:cachepass@127.0.0.1:55433/cachepass
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace
cargo run --quiet -- openapi > openapi.json   # after any API change (a test checks it)
```
Every new endpoint needs: `#[utoipa::path]`, an entry in `routes/openapi.rs`,
integration tests (happy path, validation, authz/IDOR, conflicts), and a matching
update in the webapp's `src/lib/api/`.

## Git
Conventional commits, focused, never force-push, never commit `.env` or backups.
Clean up with `cargo clean` when disk space matters.
