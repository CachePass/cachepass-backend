<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/assets/cachepass-logo-dark.png">
    <img src=".github/assets/cachepass-logo-light.png" alt="CachePass" width="340">
  </picture>
</p>

<h3 align="center">CachePass Backend</h3>

<p align="center">
  The API server for CachePass: accounts, sessions, two-factor authentication and<br>
  <strong>zero-knowledge storage</strong> of client-encrypted vault data.
</p>

<p align="center">
  <a href="LICENSE"><img alt="License: AGPL-3.0-only" src="https://img.shields.io/badge/license-AGPL--3.0--only-1f3a5f"></a>
  <img alt="Rust 2024 edition" src="https://img.shields.io/badge/Rust-2024%20edition-b7410e">
  <img alt="Axum and PostgreSQL" src="https://img.shields.io/badge/Axum%20%C2%B7%20SQLx-PostgreSQL-336791">
  <a href="https://github.com/CachePass/cachepass-docs/blob/main/docs/ROADMAP.md#security-audit-milestones"><img alt="Status: pre-1.0, not audited" src="https://img.shields.io/badge/status-pre--1.0%20%C2%B7%20not%20audited-d97706"></a>
</p>

<p align="center">
  <a href="#highlights">Highlights</a> ·
  <a href="#architecture">Architecture</a> ·
  <a href="#api">API</a> ·
  <a href="#development">Development</a> ·
  <a href="#configuration">Configuration</a> ·
  <a href="#self-hosting">Self-hosting</a> ·
  <a href="#security">Security</a>
</p>

---

The server never receives master passwords, vault keys or vault plaintext. It
stores opaque, versioned ciphertext envelopes produced by the
[web app's](https://github.com/CachePass/cachepass-webapp) WebAssembly engine and
validates only their structure (`crates/cachepass-envelope`).

> [!IMPORTANT]
> CachePass is **pre-1.0 and has not been independently audited**. Read the
> [threat model](https://github.com/CachePass/cachepass-docs/blob/main/docs/THREAT_MODEL.md)
> before trusting it with important secrets.

## Highlights

- **Zero-knowledge storage** — items, folder names and the wrapped vault key are opaque
  ciphertext; item type, name, folder and favourite flag live inside it.
- **Hardened authentication** — Argon2id account passwords, hashed `__Host-` session
  cookies, CSRF double-submit + origin checks, TOTP 2FA with recovery codes,
  enumeration-resistant flows and layered rate limits.
- **Correct under concurrency** — optimistic revisions with `409` conflicts, per-vault
  write serialisation and incremental sync with tombstones.
- **Strict authorization** — every query is scoped to the session's user and vault;
  other users' ids are indistinguishable from missing ones.
- **Self-documenting API** — OpenAPI 3.1 generated from the code with Utoipa, checked
  into the repository and verified by a test.
- **Production-ready deployment** — Docker Compose with Caddy (automatic TLS),
  non-root read-only containers, an internal-only database network, health checks
  and backup / restore scripts.

## Architecture

Modular monolith; each module is `handlers` (HTTP, thin) → `service` (rules,
transactions) → `repository` (SQL).

```
src/
├── main.rs            CLI: serve | migrate | openapi | healthcheck
├── lib.rs             build_app()
├── config/            env configuration, validated at startup (secrets never logged)
├── errors/            AppError → uniform JSON error envelope
├── routes/            /api/v1 router, OpenAPI document, health probes
├── middleware/        CSRF, security headers, rate limiting, client info, cookies, auth extractors
├── application/       AppState, maintenance task (expiry, trash retention, audit retention)
├── domain/            Email, AccountPassword policy, EncryptedBlob
├── infrastructure/    PostgreSQL, Argon2id, tokens, server-side secret box, TOTP, SMTP
└── modules/           auth · users (account) · vault · folders · sessions · devices · audit
crates/cachepass-envelope/   pure structural validation of v1 envelopes + KDF policy
migrations/                  SQLx migrations (applied on startup or via `migrate`)
tests/                       integration tests against a real PostgreSQL
```

### Data model

| Table | Holds |
|---|---|
| `users` | email (normalised), Argon2id hash of the **account** password, verification time |
| `vaults` | one per user; vault revision; KDF parameters + wrapped vault key (74-byte envelope) |
| `vault_items` | item ciphertext, per-item revision, `changed_at_vault_revision`, soft-delete time |
| `folders` | folder-name ciphertext, revision |
| `vault_tombstones` | permanently deleted ids for incremental sync |
| `sessions` / `devices` | SHA-256 hashes of session/device tokens, expiry, metadata |
| `email_verification_tokens` / `password_reset_tokens` | hashed single-use tokens |
| `mfa_methods` | TOTP secret encrypted with `CACHEPASS_SECRET_KEY`, hashed recovery codes, replay step |
| `audit_logs` | per-user security events (retained 180 days by default) |

Item type, name, folder and favourite flag live **inside** the ciphertext; the
server cannot search or filter them. Every user-owned row cascades on account
deletion.

## API

Base path `/api/v1`. The OpenAPI 3.1 document is generated from the code with
Utoipa:

- committed at [`openapi.json`](openapi.json) (a test fails if it is stale);
- served at `GET /api/v1/openapi.json`;
- regenerate: `cargo run --quiet -- openapi > openapi.json`.

| Area | Endpoints |
|---|---|
| Auth | `GET auth/csrf` · `POST auth/register` · `POST auth/login` · `POST auth/login/mfa` · `POST auth/logout` · `POST auth/logout-all` · `POST auth/verify-email` · `POST auth/resend-verification` · `POST auth/forgot-password` · `POST auth/reset-password` · `POST auth/change-password` · `GET auth/me` |
| MFA | `POST auth/mfa/totp/setup` · `POST auth/mfa/totp/enable` · `POST auth/mfa/totp/disable` · `POST auth/mfa/recovery-codes` |
| Vault | `GET vault` · `GET vault/key-envelope` · `PUT vault/key-envelope` (requires `current_password` and, with 2FA, `code`) · `GET vault/sync[?since=n]` |
| Items | `GET vault/items` · `POST vault/items` · `GET/PUT vault/items/{id}` · `DELETE vault/items/{id}?revision=n[&permanent=true]` · `POST vault/items/{id}/restore` |
| Folders | `GET folders` · `POST folders` · `PUT folders/{id}` · `DELETE folders/{id}?revision=n` |
| Sessions / devices | `GET sessions` · `DELETE sessions/{id}` · `GET devices` · `DELETE devices/{id}` |
| Account | `GET account` · `PATCH account` · `DELETE account` · `GET audit-logs` |
| Health | `GET /health/live` · `GET /health/ready` (not under `/api`, not exposed by the proxy) |

Conventions:

- **Auth:** HttpOnly `__Host-cachepass_session` cookie. `POST`/`PUT`/`PATCH`/`DELETE`
  require `X-CSRF-Token` matching the CSRF cookie from `GET auth/csrf`, and an
  allowed `Origin`.
- **Errors:** `{"error": {"code", "message", "fields"?, "current_revision"?}}`.
  Database errors and internals are never returned.
- **Concurrency:** writes carry the revision the client last saw; a stale write
  returns `409 revision_conflict` with `current_revision`.
- **Ownership:** every query is scoped by the session's user/vault; other users'
  ids return `404`.
- **Binary values** are unpadded base64url. Item/folder ids are client-generated
  UUIDv4 (they are bound into the ciphertext's associated data).
- **Pagination:** `GET vault/items?limit=1..500&cursor=<last id>&state=all|active|trashed`.
- **Limits:** request body 1 MiB, item envelope 256 KiB, folder 4 KiB, 10 000 items per vault.

## Development

Requirements: Rust stable (1.85+, edition 2024), Docker (for PostgreSQL and Mailpit).

```sh
docker compose -f docker-compose.dev.yml up -d   # Postgres :55433, Mailpit SMTP :51025 / UI :58025
export DATABASE_URL=postgres://cachepass:cachepass@127.0.0.1:55433/cachepass

# Run the API for the webapp dev server (http://localhost:5173)
CACHEPASS_PUBLIC_URL=http://localhost:5173 \
CACHEPASS_SECRET_KEY=$(openssl rand -base64 32) \
CACHEPASS_SMTP_HOST=127.0.0.1 CACHEPASS_SMTP_PORT=51025 CACHEPASS_SMTP_TLS=none \
CACHEPASS_BIND_ADDR=127.0.0.1:8080 CACHEPASS_LOG_FORMAT=pretty \
cargo run
```

Emails (verification, reset) appear in Mailpit at http://127.0.0.1:58025.
Secure cookies work on `http://localhost` in current browsers, so the default
`CACHEPASS_COOKIE_SECURE=true` is fine for development.

Quality gates (all must pass):

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
DATABASE_URL=… cargo test --workspace     # integration tests create throw-away databases
cargo audit                               # dependency advisories
```

The integration tests (`tests/`) use `#[sqlx::test]`: each test gets a fresh
database with migrations applied, and drives the real router including cookies,
CSRF, rate limits and the in-memory mailer.

## Configuration

All configuration comes from environment variables, validated at startup. Values
are never logged.

| Variable | Default | Purpose |
|---|---|---|
| `DATABASE_URL` | — (required) | PostgreSQL connection string |
| `CACHEPASS_PUBLIC_URL` | — (required) | Public webapp URL; email links and the default allowed origin. Must be `https` unless `localhost` |
| `CACHEPASS_SECRET_KEY` | — (required) | 32 random bytes, base64 (`openssl rand -base64 32`). Encrypts MFA secrets at rest |
| `CACHEPASS_BIND_ADDR` | `0.0.0.0:8080` | Listen address |
| `CACHEPASS_ALLOWED_ORIGINS` | public URL origin | Extra comma-separated origins for split-origin deployments (CORS + CSRF) |
| `CACHEPASS_COOKIE_SECURE` | `true` | `Secure` + `__Host-` cookies; HSTS on API responses |
| `CACHEPASS_TRUST_PROXY` | `false` | Use the rightmost `X-Forwarded-For` entry as client IP (enable only behind your proxy) |
| `CACHEPASS_REGISTRATION_ENABLED` | `true` | Allow new sign-ups |
| `CACHEPASS_REQUIRE_EMAIL_VERIFICATION` | `true` | Block login until the email is verified |
| `CACHEPASS_MAIL_TRANSPORT` | `smtp` | `smtp` or `disabled` (disabled requires verification off) |
| `CACHEPASS_SMTP_HOST` / `_PORT` / `_USERNAME` / `_PASSWORD` | — / `587` | SMTP relay |
| `CACHEPASS_SMTP_TLS` | `starttls` | `starttls`, `tls` or `none` (local relays only) |
| `CACHEPASS_MAIL_FROM` | `CachePass <no-reply@localhost>` | Sender |
| `CACHEPASS_SESSION_IDLE_MINUTES` | `30` | Idle session expiry |
| `CACHEPASS_SESSION_ABSOLUTE_HOURS` | `168` | Absolute session lifetime |
| `CACHEPASS_ARGON2_MEMORY_KIB` / `_ITERATIONS` / `_PARALLELISM` | `19456` / `2` / `1` | Account password hashing (OWASP minimums enforced) |
| `CACHEPASS_ARGON2_MAX_CONCURRENT` | `4` | Maximum simultaneous Argon2 computations (bounds memory; excess requests wait up to 5 s, then get `503 server_busy`) |
| `CACHEPASS_RATE_LIMIT_ENABLED` | `true` | In-process rate limits on auth endpoints |
| `CACHEPASS_TRASH_RETENTION_DAYS` | `30` | Trashed items are purged after this |
| `CACHEPASS_AUDIT_RETENTION_DAYS` | `180` | Audit log retention |
| `CACHEPASS_MAX_ITEMS_PER_VAULT` | `10000` | Item limit |
| `CACHEPASS_RUN_MIGRATIONS` | `true` | Apply migrations on startup |
| `CACHEPASS_LOG_FORMAT` | `json` | `json` or `pretty`; `RUST_LOG` sets levels |

## Self-hosting

Target: a Linux VPS with Docker Engine + Compose plugin, a DNS name pointing at
it, ports 80/443 open, and an SMTP provider. 1 vCPU / 1 GB RAM is enough for a
small household or team (Argon2id hashing uses ~19 MiB per concurrent login).

```
Internet ──443──► Caddy (TLS, HSTS) ──┬── /api/*  → api:8080  ──► db:5432 (internal network, volume pgdata)
                                      └── /*      → webapp:8080 (static SPA)
```

```sh
git clone https://github.com/CachePass/cachepass-backend.git
git clone https://github.com/CachePass/cachepass-webapp.git
cd cachepass-backend
cp .env.example .env          # fill in every REQUIRED value
chmod 600 .env
docker build -t cachepass-webapp:local ../cachepass-webapp
docker compose up -d --build
docker compose ps             # all services healthy
```

Then open `https://<CACHEPASS_DOMAIN>/register`. To close registration after
creating your accounts, set `CACHEPASS_REGISTRATION_ENABLED=false` and run
`docker compose up -d`.

What the compose file does for you:

- PostgreSQL has **no published port** and sits on an `internal: true` network.
- API: distroless image, non-root (uid 65532), read-only root filesystem, all
  capabilities dropped, `no-new-privileges`, health check, memory limit.
- Webapp: non-root Caddy static server, read-only root filesystem.
- Caddy: automatic certificates (`CACHEPASS_TLS` = your ACME email), HTTP/3,
  admin API off, `/health/*` blocked from the internet.
- `restart: unless-stopped`, log rotation (10 MB × 5) for every service.
- No debug ports are published.

Keep `.env` safe and **back up `CACHEPASS_SECRET_KEY` separately**: without it,
users with two-factor authentication cannot sign in (their TOTP secrets cannot
be decrypted); they would need recovery codes. It has no effect on vault
encryption.

## Backup and restore

```sh
scripts/backup.sh                     # → ./backups/cachepass-<UTC timestamp>.dump (pg_dump custom format, mode 600)
scripts/restore.sh backups/cachepass-20261127T120000Z.dump   # asks for confirmation; stops the API meanwhile
```

- Backups contain ciphertext, password hashes and account metadata. Encrypt them
  and store them off-host (e.g. `age`/`gpg` + object storage). Automate with cron:
  `0 3 * * * cd /opt/cachepass-backend && scripts/backup.sh >> backups/backup.log 2>&1`.
- `backup.sh` verifies that the archive lists the core tables before reporting success.
- Restores are transactional (`--single-transaction`): a failed restore leaves the
  previous data in place.
- Test a restore regularly, e.g. into a scratch `docker compose -p cachepass-restore-test …` stack.
- Restoring an older backup brings back accounts deleted since it was taken, and a
  deleted user's ciphertext stays in old backups until you rotate them out.

## Upgrades

```sh
scripts/backup.sh                                   # always back up first
git -C ../cachepass-webapp pull && docker build -t cachepass-webapp:local ../cachepass-webapp
git pull
docker compose up -d --build                        # migrations run automatically on start
docker compose logs -f api                          # check "database migrations applied"
```

Migrations are forward-only. To roll back, restore the backup taken before the
upgrade and redeploy the previous version.

## Security

- Account passwords: Argon2id (PHC). Tokens (session, device, CSRF, email): 256-bit
  random, stored as SHA-256 hashes. Constant-time comparisons for CSRF and codes.
- Enumeration resistance: identical responses for register / forgot / resend;
  dummy Argon2 verification for unknown emails; emails sent asynchronously.
- Rate limits (per IP — IPv6 per /64 — and per email/account): login, registration,
  email sending, token redemption, MFA, password re-verification. In-process; single instance only.
- Argon2 work is bounded by a semaphore (`CACHEPASS_ARGON2_MAX_CONCURRENT`), so floods
  of login/register/reset requests cannot exhaust memory; reset tokens are checked
  before hashing.
- Replacing the vault key envelope (master password change) requires the account
  password and, if enabled, a 2FA code — it is as destructive as account deletion.
- Sessions: idle 30 min / absolute 7 days, rotated on MFA completion and password
  change; password change revokes other sessions; reset revokes all.
- MFA: TOTP (RFC 6238) with ±1 step and replay protection, 10 single-use recovery
  codes, 5 attempts per pending login (reserved atomically, so parallel guesses
  cannot exceed the cap) and 10 per account per 15 minutes.
- Logging: method, path, status, latency and request id only — never bodies,
  headers, cookies, query strings or tokens.

Report vulnerabilities privately via a GitHub security advisory on
[CachePass/cachepass-backend](https://github.com/CachePass/cachepass-backend/security/advisories/new)
(see [SECURITY.md](https://github.com/CachePass/cachepass-docs/blob/main/docs/SECURITY.md)).

## Related repositories

| Repository | Role |
|---|---|
| [cachepass-webapp](https://github.com/CachePass/cachepass-webapp) | Client application and vault cryptography (Rust → WebAssembly) |
| [cachepass-website](https://github.com/CachePass/cachepass-website) | Public product site |
| [cachepass-docs](https://github.com/CachePass/cachepass-docs) | Architecture, cryptography specification, threat model, security policy |

## License

Licensed under the [GNU Affero General Public License v3.0 only](LICENSE).
