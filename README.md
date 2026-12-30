<div align="center">

<h1><img src=".github/logo.svg" alt="" width="48" height="48" align="absmiddle"> Kit</h1>

**The shared Rust crates every FerrLabs API is built on.**

Auth, permissions, database, errors, telemetry, billing, queues.<br />
Written once here, consumed everywhere, never copy-pasted between products.

[![CI](https://github.com/FerrLabs/Kit/actions/workflows/ci.yml/badge.svg)](https://github.com/FerrLabs/Kit/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue)](#license)

[FerrLabs](https://github.com/FerrLabs) | [Changelog](https://ferrlabs.com/changelog/)

</div>

## Crates

24 crates, all real code in production use. Versions are independent, each published to
crates.io.

### Platform

| Crate | Role |
|---|---|
| [`auth`](crates/auth) | JWT, sessions, password hashing (argon2id), TOTP |
| [`oauth`](crates/oauth) | Authorization-code clients, PKCE S256 with CSRF state: fixed providers (Google, GitHub, Discord) and per-tenant OIDC issuers discovered at runtime, with id_token validation and cached JWKS |
| [`github`](crates/github) | GitHub App auth: scoped installation access tokens, and verifying a user actually owns the installation they are claiming |
| [`permissions`](crates/permissions) | Typed scope and capability checks. A closed enum of every scope on the platform, so adding one is a crate change rather than a typo in a string literal |
| [`id`](crates/id) | Typed id newtypes over UUID, turning cross-tenant and IDOR mistakes into compile errors |
| [`types`](crates/types) | Shared domain types: `User`, `Organization`, `Membership`, `Plan`, and `contact::ContactRequest`, the contact-form contract between FerrLabs-Cloud and FerrTrack |
| [`license`](crates/license) | Offline ed25519-signed license keys for self-host editions: mint, verify, gate |
| [`mail`](crates/mail) | DKIM signing for outgoing mail, applied before the message reaches the relay |

### Data

| Crate | Role |
|---|---|
| [`db`](crates/db) | Postgres pool, transaction helpers, migration runner |
| [`cache`](crates/cache) | Shared Valkey pool and config |
| [`queue`](crates/queue) | Postgres-backed durable job queue: SKIP LOCKED, LISTEN/NOTIFY, retries, idempotency |
| [`audit`](crates/audit) | Append-only audit log with typed actions and actors |

### HTTP

| Crate | Role |
|---|---|
| [`errors`](crates/errors) | Error types, domain error codes, axum `IntoResponse` |
| [`middleware`](crates/middleware) | Rate limit, CORS, request ID, security headers |
| [`ratelimit`](crates/ratelimit) | Token-bucket limiting and trusted-proxy client-IP extraction |
| [`http`](crates/http) | Outbound client with SSRF defenses: IP allowlist, DNS pinning, redirect re-checks, bounded body and deadline |
| [`api-version`](crates/api-version) | Date-based contract versioning, rendering older shapes to older clients |
| [`webhooks`](crates/webhooks) | Inbound HMAC-SHA256 verification and idempotent delivery dedup |

### Security and operations

| Crate | Role |
|---|---|
| [`crypto`](crates/crypto) | Envelope encryption and GCP Cloud KMS integration |
| [`vault`](crates/vault) | HashiCorp Vault KV v2 client |
| [`billing`](crates/billing) | Stripe customers, subscriptions, webhooks |
| [`telemetry`](crates/telemetry) | Tracing and OTLP setup, Prometheus metrics, product analytics event registry |
| [`testkit`](crates/testkit) | Ephemeral Postgres for integration tests, via testcontainers |
| [`archtest`](crates/archtest) | Ready-made architecture tests for product APIs, with a ratcheting baseline |

## Consumption

Every crate is published to [crates.io](https://crates.io/search?q=ferrlabs-) under `MIT OR Apache-2.0`:

```toml
[dependencies]
ferrlabs-auth   = "3"
ferrlabs-db     = "2"
ferrlabs-errors = "2"
```

Consumed by the FerrVault, FerrTrack, FerrGrowth, FerrFleet, FerrLens and FerrLabs-Cloud APIs.
FerrGames takes leaf crates only (`api-version`, `mail`) and none of the shared identity, data
or error model, because its gameplay is stateful and real-time over WebSocket.

Renovate updates them through the `ferrlabs-*` rule in the shared preset. The version in a
product's `Cargo.toml` is only a floor, so compare against its `Cargo.lock`.

## Adding to a crate

If a product needs something a crate almost does, add it here in its own PR, then consume it.
Copying a struct or a function into a product API is not an option, including as a temporary
measure, because the migration back never happens.

## Schema ownership

`users`, `organizations`, `memberships` and `subscriptions` live in `crates/db/migrations/` and
are applied by `ferrlabs-db::migrate_shared`. Product tables (releases, secrets, issues, runs)
live in each product API's own migrations and version independently.

## Develop

```bash
cargo check
cargo test
cargo clippy -- -D warnings
cargo fmt --check
```

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE) or https://www.apache.org/licenses/LICENSE-2.0)
- MIT license ([LICENSE-MIT](LICENSE-MIT) or https://opensource.org/licenses/MIT)

at your option.

### Contribution

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in
the work by you, as defined in the Apache-2.0 license, shall be dual licensed as above, without
any additional terms or conditions.
