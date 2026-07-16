# aeryth-proxy-enterprise

Aeryth enterprise egress proxy — the data-plane relay for LLM traffic
governance. This crate is the **Phase 0 slice**: a working relay that routes
recognized provider traffic, measures token usage without inspecting content,
and ships those measurements to an optional ingestion endpoint. It never
blocks or delays the request/response path on the way it is measured.

## The two-product picture

Aeryth ships two related products from this codebase family:

- **Aery OSS** — the open-core relay (this repo's sibling), a drop-in local
  proxy anyone can run.
- **Aeryth Enterprise** (this crate) — the same data-plane discipline, built
  out for enterprise egress governance: provider routing, fail-open
  measurement, and metadata-only ingestion into a central control plane.

See the product/requirements spec for the full picture:
`docs/superpowers/specs/2026-07-16-aeryth-proxy-enterprise-prd.md` (in the
`aeryth` monorepo).

## What this slice does

- Accepts requests shaped like calls to a supported provider (Anthropic, in
  this slice) and relays them upstream unmodified, streaming the response
  back to the client as-is.
- Measures token usage (`tokens_in`/`tokens_out`/model/etc.) by reading the
  request/response stream in parallel — never buffering the whole response,
  never altering it.
- Optionally reports those measurements (metadata only — no bodies, no
  content) to an ingestion endpoint (contract v1, see below).
- Polls a kill-switch endpoint for the account's operating mode (`rgpd` /
  `full`); starts and falls back to `rgpd` if the poll is unavailable.
- Refuses to guess: a request that doesn't match a known provider host/path
  gets a `404`, never a blind forward to a default upstream.

## Invariants

- **Fail-open.** Any error in measurement or ingestion is swallowed and
  logged — never returned to the client, never delays a byte on the hot
  path. Upstream errors (e.g. a `502` from the provider) are relayed as-is,
  never masked.
- **Metadata-only.** No request or response body content is ever logged or
  shipped to ingestion — only provider, model, host, token counters, and
  latency.
- **No secrets in logs.** `Authorization`, `x-api-key`, and body content are
  never logged.
- **TLS-safe by construction.** The upstream and any URL carrying a secret
  must be `https://`, or `http://` to localhost only. An unsafe upstream
  fails startup; an unsafe ingestion URL disables ingestion (with a logged
  warning) rather than sending secrets over it.
- **No blind forwarding.** Unrecognized traffic is rejected, not routed to a
  default upstream.

## Configuration

Config layers in this order (later overrides earlier):
built-in defaults `<` `~/.aeryth/config.toml` (or the path in
`AERYTH_CONFIG`) `<` environment variables.

| Variable | Purpose | Default |
| --- | --- | --- |
| `PROXY_PORT` (or `AERYTH_PORT`) | Port the proxy listens on | `8080` |
| `AERYTH_UPSTREAM` | Anthropic upstream base URL (must be TLS-safe) | `https://api.anthropic.com` |
| `AERYTH_INGEST_URL` | Ingestion base URL (contract v1) | unset (ingestion disabled) |
| `AERYTH_INGEST_ACCOUNT` | Ingestion account id | unset |
| `AERYTH_INGEST_KEY_ID` | Ingestion API key id | unset |
| `AERYTH_INGEST_SECRET` | Ingestion API secret (sent as `Authorization: Bearer`) | unset |
| `AERYTH_MODE_POLL_SECS` | How often to poll the kill-switch mode endpoint | `3` |
| `RUST_LOG` | Log level/filter (standard `tracing` env-filter syntax) | `info` |

Ingestion is only enabled once all four `AERYTH_INGEST_*` values are set
*and* the resulting URL is TLS-safe; otherwise the proxy runs measurement
locally (logged only) and skips ingestion.

## Identity

Each measured request is attributed to a directory *subject* through an
ordered `IdentityResolver` chain: the handler builds an `IdentityInput`
(source IP + request headers) and calls `AppState.identity.resolve(&input)`,
which tries resolvers in configured precedence order and returns the first
subject id found. All resolvers on this chain are hot-path-safe — they read
in-memory state only; nothing on the chain ever waits on a directory
round-trip. An unresolved subject means the ingested event's `subjectId` is
`null` — the request is still relayed and measured, never dropped or
delayed (fail-open).

Configure precedence with `identity.order`, a subset of `["header", "ip",
"ldap"]` (default `["header", "ip"]`):

```toml
[identity]
order = ["header", "ip", "ldap"]
trusted_header = "x-user-id"       # default; see caveat below

[[identity.ip_rules]]
cidr = "10.0.0.0/8"
subject = "corp-lan"
```

- **`header`** — trusts a header (default `x-user-id`, override with
  `trusted_header` or the `AERYTH_TRUSTED_HEADER` env var) injected by an
  upstream network-auth layer. This is only sound when clients cannot set
  the header themselves — the deployment must strip it from raw client
  traffic before it reaches this proxy (stripping it here is a later
  hardening item, not yet implemented).
- **`ip`** — maps the request's source IP (from `ConnectInfo`) to a subject
  via `[[identity.ip_rules]]` CIDR entries; first match wins.
- **`ldap`** — resolves a subject via an LDAP directory lookup, gated behind
  the `id-ldap` Cargo feature (`cargo build --features id-ldap`). A cache hit
  returns the subject immediately; a cache miss returns `None` for *this*
  request and fires a background lookup (`tokio::spawn`) that fills a TTL
  cache, so later requests from the same key attribute correctly — the
  directory round-trip is never on the request's critical path. Configure it
  with:

  ```toml
  [identity.ldap]
  url = "ldaps://dir.example.com"
  base_dn = "dc=example,dc=com"
  filter = "(uid={key})"
  attribute = "mail"
  key_source = "header:x-remote-user"  # or "ip"
  cache_ttl_secs = 300
  ```

  If `order` lists `ldap` but the binary wasn't built with `id-ldap`, or no
  `[identity.ldap]` block is configured, the resolver is skipped with a
  logged warning rather than failing startup. Building with LDAP support:

  ```bash
  cargo build --features id-ldap
  ```

- **No secrets in logs.** An LDAP bind password, a trusted-header value, and
  `subjectId` itself are never logged at info level — only resolver name and
  cache hit/miss.

## Ingestion contract v1

- `POST /v1/w/{account}/{key}/events` with `Authorization: Bearer <secret>`
  → `202`. Body is a single event, JSON, **camelCase** keys. Cost, CO2,
  account, and user attribution are computed server-side and never appear
  in the body.
- `GET /v1/w/{account}/mode` → `{ "mode": "rgpd" | "full" }`.
- The ingest queue is bounded (1024 events), drop-newest on overflow
  (non-blocking `try_send`), posts with a 5s timeout, and does not retry in
  this slice.

## Running it

```bash
cargo run
```

The proxy listens on `http://127.0.0.1:8080` (or `PROXY_PORT`) by default.
Point any Anthropic-API client at it by setting its base URL to that
address and sending the same `host` / `x-api-key` / `anthropic-version`
headers it would send to `api.anthropic.com` — the proxy routes on the
`host` header and relays the rest through unmodified.

## Dev commands

```bash
cargo test --all-targets
cargo clippy --all-targets -- -D warnings
cargo fmt
```

## Smoke run

With no ingestion configured, the proxy still measures and logs usage
locally:

```bash
RUST_LOG=info cargo run
# in another shell, send an Anthropic-shaped request through the proxy with a real/mock key:
curl -s http://127.0.0.1:8080/v1/messages \
  -H "host: api.anthropic.com" -H "x-api-key: $ANTHROPIC_API_KEY" \
  -H "anthropic-version: 2023-06-01" -H "content-type: application/json" \
  -d '{"model":"claude-sonnet-4-6","max_tokens":16,"messages":[{"role":"user","content":"hi"}]}'
```

Expected: the response is relayed to the client as-is, and the proxy logs a
`usage` line carrying `tokens_in`/`tokens_out`/`model`/`latency_ms` — with
no secret anywhere in the log. If you don't have a real Anthropic key handy,
point `AERYTH_UPSTREAM` at a local mock upstream instead.
