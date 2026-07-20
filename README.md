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
| `AERYTH_BIND` (or config `bind`) | Interface the listener binds to | `127.0.0.1` |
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

By default the proxy binds `127.0.0.1` — loopback-only, unreachable from
other hosts. A fleet deployment (clients pointed at this proxy over the
network, e.g. for the forward-proxy/MITM/Kerberos feature set) must set
`bind` (or `AERYTH_BIND`) to a reachable address, such as `0.0.0.0` or a
specific interface address. Doing so **exposes the proxy to the network**
— pair it with a tight `connect_allowed_ports` allowlist (see "Forward
proxy & Shadow AI" below) and policy rules (see "Policy / re-routing"
below) so an open bind doesn't also become an open relay.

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

- **`kerberos`** — authenticates forward-proxy clients via
  `Proxy-Authorization: Negotiate <token>` (SPNEGO/Kerberos SSO, sent on the
  `CONNECT` request) and uses the validated principal (e.g.
  `alice@CORP.EXAMPLE`) as the `subjectId`. Gated behind the `id-kerberos`
  Cargo feature (`cargo build --features id-kerberos`), which links
  `cross-krb5` (SSPI on Windows, GSSAPI on Unix — Linux builds need
  `libkrb5-dev`). An absent/invalid token resolves to `None` (fail-closed on
  auth; it never blocks traffic). The proxy needs a service keytab; configure:

  ```toml
  [identity.kerberos]
  spn = "HTTP/proxy.corp.example@CORP.EXAMPLE"
  keytab = "/etc/aeryth/proxy.keytab"
  ```

  Like `ldap`, `kerberos` in `order` without the feature (or without an
  `[identity.kerberos]` block) is skipped with a logged warning. The real
  GSSAPI path is validated at deployment against a KDC; the resolver logic is
  unit-tested against a mock acceptor. Issuing a `407 Proxy-Authenticate:
  Negotiate` challenge (the proxy *demanding* auth) is a planned follow-up —
  today the resolver consumes a token the client sends. See
  `clients/example-corp-krb/` for a Kerberos client fork (contrast with
  `clients/example-acme/`, which uses LDAP — same core, different overlay).
  See `docs/FORKING.md` for how a client overlay (a real git fork under
  `clients/<name>/`) is created, built, and kept in sync with upstream.

- **No secrets in logs.** An LDAP bind password, a trusted-header value, and
  `subjectId` itself are never logged at info level — only resolver name and
  cache hit/miss.

## Forward proxy & Shadow AI

Beyond the relay path above, this crate is also a real HTTP **forward
proxy**: point any client's `HTTPS_PROXY` (or `https_proxy`) at it —
`HTTPS_PROXY=http://proxy:8080` — and it accepts `CONNECT host:443`,
tunnels the bytes through untouched, and records the destination for the
Shadow-AI inventory.

This gives two ingress modes, chosen by how a client is configured:

- **Relay / base-URL** (above) — point a client's API base URL at this
  proxy for a *recognized provider*. Full token measurement (`tokens_in`,
  `tokens_out`, model, latency) because the request/response is a known
  shape the proxy can read.
- **CONNECT / forward-proxy** (this section) — point a client's
  `HTTPS_PROXY` at this proxy for *everything else*. The proxy sees only
  the destination host (from the TLS `CONNECT` target) and cannot read
  inside the encrypted tunnel, so it records **destination observation
  only**: no tokens, no model, no content.

### How it works

1. The proxy parses the `CONNECT` target's authority (`host:port`).
   A malformed target gets a clean `400`, never a panic.
2. **Anti open-relay:** the port must be in `connect_allowed_ports`
   (default `[443]`); anything else gets a `403` and no tunnel is opened.
   An empty allowlist denies all `CONNECT`s.
3. If shadow classification is enabled, the host is classified —
   `approved` (a known LLM API), `shadow` (a known consumer AI tool), or
   `unknown` — and a **metadata-only** usage event is emitted
   fire-and-forget to the same ingestion pipeline as the relay path:
   `host` + `toolStatus` (+ subject/app-source) only. `tokens*`, `model`,
   and `provider` are always `None` on this path — TLS content never
   touches Aeryth.
4. The proxy responds `200`, then upgrades the connection and pipes bytes
   bidirectionally to a raw TCP connection to the real destination. No
   decryption, no buffering, no inspection of the tunnelled bytes.

### Invariants

- **Never blocks / fails open.** Classification and event emission are
  fire-and-forget and never delay or break the tunnel. If ingestion is
  down, the event is dropped — the tunnel is never dropped.
- **Blind by default.** The CONNECT path never decrypts, buffers, or
  inspects bytes *unless* the MITM triple-gate holds for this destination
  (feature `mitm` + `[mitm].enabled` + backend mode `full` + an approved,
  catalog-routable API on port 443 — see "Content governance (MITM)"
  below); a shadow event carries only `host` + `toolStatus` (+
  subject/app-source), never content, either way. Blind-tunnelled traffic
  — every case that doesn't clear all four gates — is never decrypted,
  buffered, or inspected.
- **No secrets in logs.** The CONNECT path logs only destination `host`,
  `port`, and classification — never body content (there is none to see)
  or auth headers. `subjectId` is not logged at info level.
- **Anti open-relay.** `CONNECT` only tunnels to ports in
  `connect_allowed_ports`; every other port is refused with `403`.
- **Runtime toggle, not a Cargo feature.** Shadow classification has no
  heavy/optional dependencies, so it's gated by `[shadow].enabled`
  (config), not a build-time feature. When disabled, `CONNECT` still
  tunnels normally — it just emits no shadow event.

### Configuration

```toml
[shadow]
enabled = true                 # runtime toggle; default true
approved_hosts = ["api.anthropic.com", "api.openai.com", "generativelanguage.googleapis.com", "..."]
shadow_hosts = ["chat.openai.com", "chatgpt.com", "claude.ai", "..."]

connect_allowed_ports = [443]  # anti open-relay; empty = deny all CONNECTs
```

- `approved_hosts` / `shadow_hosts` are lowercased and matched on the
  **domain boundary**, not a raw substring: a destination host matches an
  entry only if it *is* that entry, or is a subdomain of it (a trailing
  dot on the destination host is trimmed first, so an absolute FQDN still
  matches). For example `chat.openai.com` matches the `shadow_hosts` entry
  `chat.openai.com`, but does **not** match an `approved_hosts` entry of
  `api.openai.com` — it isn't `api.openai.com` and isn't a subdomain of
  it — so it correctly classifies as `shadow`, not `approved`. A
  destination host matching an `approved_hosts` entry wins over a
  `shadow_hosts` match, and anything matching neither is `unknown`.
  Both lists ship with sensible defaults (major LLM APIs as `approved`;
  major consumer AI chat apps as `shadow`) and are only overridable via
  the config file (no env var), same as `connect_allowed_ports`.
- `AERYTH_SHADOW_ENABLED` (env var) overrides `[shadow].enabled` — set it
  to `false` or `0` to disable shadow classification/observation
  entirely; any other value (or unset) leaves it enabled.

## Policy / re-routing

On top of classification and measurement, this crate carries a deterministic
**policy engine**: it evaluates each request — by destination
`classification` (`approved`/`shadow`/`unknown`), `host` (suffix match), or
`subject` — to an action: `allow | warn | block`. It runs synchronously,
in-memory, on **both** ingress paths:

- **CONNECT** (forward-proxy) — a `block` refuses the tunnel with a `403`
  before any bytes are relayed.
- **Relay** (base-URL) — a `block` refuses the forward with a `403` before
  the request reaches the upstream provider.

`warn` records the decision (`rerouteAction = "warn"` on the usage event)
and lets the request proceed unchanged; `allow` is a no-op. Either way the
decision is evaluated before any network call on that path — policy
evaluation never adds I/O to the hot path.

### Block is not fail-open

`block` is an explicit, operator-configured decision, not an error path.
It is the *opposite* of fail-open: everywhere else in this proxy, a
component error (upstream unreachable, ingestion down, an identity
resolver failing) still relays the request — errors never become a policy
block. A `block` only ever happens because a rule (or the configured
default action) said so. With the engine disabled, or enabled with no
matching rule and the default `allow`, traffic is entirely unaffected.

### Configuration

```toml
[policy]
enabled = true          # runtime toggle; default true
default_action = "allow" # "allow" | "warn" | "block"; used when no rule matches

[[policy.rules]]
match = "classification:shadow"
action = "block"

[[policy.rules]]
match = "host:claude.ai"
action = "warn"

[[policy.rules]]
match = "subject:contractor-42"
action = "block"
```

- `match` is one of `"classification:approved|shadow|unknown"`,
  `"host:<suffix>"` (matches the host itself or any subdomain of it),
  `"subject:<id>"` (the resolved identity subject), or `"any"`.
- Rules are evaluated in order and the **first matching rule wins**; if
  none match, `default_action` applies.
- `AERYTH_POLICY_ENABLED` (env var) overrides `[policy].enabled` — set it
  to `false` or `0` to disable the engine entirely (falls back to
  `allow` for every request); any other value (or unset) leaves it
  enabled.
- A block on either path emits a metadata-only audit event (`host`,
  `classification`, `rerouteAction = "block"`) fire-and-forget to the same
  ingestion pipeline — never content, never tokens.
- **Runtime toggle, not a Cargo feature.** Like shadow classification, the
  policy engine has no heavy/optional dependencies, so it's a config
  toggle (`[policy].enabled`), not a build-time feature.
- `redirect` (rewriting the upstream/account for a request) is a planned
  future action, not implemented in this slice.

## Content governance (MITM) — setup

Everything above (relay, CONNECT/Shadow-AI, policy) observes **metadata
only** — destinations, hosts, token counts — never request/response
content. Content governance (reading inside the TLS tunnel, so DLP-style
rules can act on it) is a separate, opt-in capability built in two phases:
a proxy-managed private CA + per-host leaf certs (Phase A, cert machinery
only), and TLS termination + token measurement over the decrypted stream
(Phase B, this slice). **Prompt/response body content is still not
persisted anywhere** — that's Phase C.

MITM is triple-gated, and all gates must be satisfied before the proxy
terminates TLS on *any* connection:

1. **Compile-time**: the `mitm` Cargo feature (heavy deps, `rcgen` +
   `tokio-rustls` + `rustls-pemfile`, only linked when you opt in):

   ```bash
   cargo build --features mitm
   ```

2. **Runtime**: `[mitm].enabled = true` in config (or
   `AERYTH_MITM_ENABLED=true`) — off by default even in a `mitm`-featured
   binary. This is what makes a CA available (`state.ca.is_some()`).
3. **Backend mode**: the account's polled operating mode must be `full`
   (see the kill-switch poll above); the proxy always starts in `rgpd` and
   only begins terminating TLS once the backend reports `full`. Flipping
   the backend back to `rgpd` stops the proxy from *starting* any new TLS
   termination within one poll interval (the gate is re-checked on every
   new `CONNECT`) — but a MITM session that was already terminated before
   the flip keeps running as a terminated (decrypted) HTTP/1 connection
   for its lifetime; it is not force-closed or "un-terminated" back to a
   blind tunnel, and stays terminated until the client itself closes it.
4. **Destination**: the CONNECT target must classify as an **approved**
   LLM API (Shadow-AI catalog) on port **443**. Shadow/unknown
   destinations, non-443 ports, and anything that fails an earlier gate
   are always blind-tunnelled — byte-identical to the no-MITM path, no
   decryption, no cert presented.

When all four gates hold, the proxy completes the CONNECT tunnel, then
terminates TLS on it with a per-host leaf signed by the fleet CA
(`CaManager::leaf_for(host)`), and serves the decrypted HTTP/1 stream
through the **same relay handler** used for the base-URL integration —
so CONNECT/`HTTPS_PROXY` traffic (browsers, unmanaged apps/scripts) now
gets real token measurement, exactly like configured-upstream traffic
does. The handler forwards the request body to the real upstream and
tees usage from the response; **by default it does not capture or persist
the body** — only counts/metadata reach the ingestion pipeline. Reading
the body content itself is a further opt-in, gated separately (see
"Content channel + DLP" below). A TLS-terminate or HTTP-serve error
closes only that one session (logged as host + a session marker, never
the CA/leaf private key, body, or auth headers) — it never turns into a
broader proxy failure.

On first start with `[mitm].enabled = true`, the proxy generates a private
CA under `[mitm].ca_dir` (default `~/.aeryth/ca`) and persists it as
`ca-cert.pem` + `ca-key.pem`. **The CA private key never leaves the host,
is never logged, and is written owner-only (`0600` on Unix).** Subsequent
starts reload the same CA instead of regenerating it.

IT distributes the CA's *public* certificate to the fleet (GPO/MDM) so
managed devices trust the per-host certs the proxy presents once it starts
terminating TLS. Fetch it from the running proxy:

```bash
curl http://127.0.0.1:8080/_aeryth/ca.pem
```

```toml
[mitm]
enabled = true
ca_dir = "/etc/aeryth/ca"   # default: ~/.aeryth/ca
```

**Without MITM (feature absent, `enabled = false`, mode `rgpd`, or a
shadow/non-443 destination), the proxy sees destinations and token
metadata only** — it never reads request or response content. Reading
content in flight is subject to the RGPD gate: a documented legal basis, a
DPIA, and CSE (works council) consultation before it is switched on for
real traffic.

## Content channel + DLP (Article-9)

With the decrypted body already in hand on the relay/MITM path (Phase C),
the proxy can optionally capture prompt content — under a strict,
independent gate — run it through a heuristic DLP scan for GDPR Article-9
special categories, and drop anything flagged rather than ever ship it.
This is the enforcement of the RGPD gate above: content-analysis still
requires a documented legal basis, a DPIA, and CSE consultation before an
organization switches it on for real traffic; nothing here substitutes for
that process.

**Content capture requires ALL of the following; any one failing means no
content is read for shipping, only metadata:**

1. **Runtime toggle**: `[content].enabled = true` (or
   `AERYTH_CONTENT_ENABLED=true`, default `false`) *and* an ingest endpoint
   configured — content capture is dependency-free, so this is a config
   flag, not a Cargo feature.
2. **Backend mode (FR13 kill switch)**: the account's polled operating
   mode must be `full` (the same kill switch as MITM — `mode.current()` is
   read **per request**, so a backend flip `full → rgpd` stops content
   *capture* on every subsequent request within one poll interval; a
   `rgpd` start means no capture at all). This is narrower than "instant
   fleet-wide un-decryption": the same flip also stops the MITM gate from
   starting any *new* TLS termination (gate 3 above), but it does not
   touch a MITM tunnel that was already terminated before the flip — that
   tunnel keeps serving decrypted requests (with capture now suppressed by
   this same mode check) until the client closes it.
3. **Approved provider**: the request's tool/provider classification must
   be `Approved` (sanctioned APIs only — never Shadow-AI or unknown
   destinations).

This applies uniformly to **both the relay path and the MITM-terminated
path**, since both flow through the same handler hook right after the
request body is buffered.

When the gate holds, a `DlpScanner` (dependency-free, keyword heuristics
over English + French terms) scans the first `[content].max_capture_bytes`
of the body (default 256 KiB — bounded, in-memory, synchronous) for
GDPR Article-9 special-category signals: health, sexual orientation,
religion, political opinion, racial/ethnic origin, trade-union membership,
genetic/biometric data.

- **Flagged sensitive → drop-and-never-persist.** The prompt text is
  never sent to the content channel and never logged. Only a derivative —
  `isSensitive: true` on the usage event — rides the existing metadata
  pipeline; the categories that matched are logged, the text never is.
- **Not flagged → shipped fire-and-forget** to the encrypted content
  channel, `POST {ingestBase}/w/{account}/{key}/content` (reusing the
  ingest key/account), where the server encrypts at rest with a short
  retention window. The send goes through a bounded queue that
  drop-newest on overflow — like ingest, it never blocks the client
  request, and a delivery failure is logged (host/status only, never the
  content) and otherwise swallowed.

The heuristic DLP scanner is intentionally **conservative and
low-precision by design**: it is a cheap gate whose job is to keep
special-category content out of storage, not to classify prompts
accurately. High-precision perso/pro and Article-9 classification is a
control-plane (RAG) concern, deferred beyond this slice — along with
redaction (as opposed to drop), per-scope content policy, conversation
stitching, a content-audit exception mode, and the consent/DPIA workflow
itself (all control-plane/console work).

## Ingestion contract v1

- `POST /v1/w/{account}/{key}/events` with `Authorization: Bearer <secret>`
  → `202`. Body is a single event, JSON, **camelCase** keys. Cost, CO2,
  account, and user attribution are computed server-side and never appear
  in the body.
- `GET /v1/w/{account}/mode` → `{ "mode": "rgpd" | "full" }`.
- `POST /v1/w/{account}/{key}/content` with `Authorization: Bearer <secret>`
  — the encrypted content channel (see "Content channel + DLP" above), used
  only when `[content].enabled` and the rest of the capture gate hold.
- The ingest queue is bounded (1024 events), drop-newest on overflow
  (non-blocking `try_send`), posts with a 5s timeout, and does not retry in
  this slice. The content queue (512) follows the same drop-newest,
  fire-and-forget discipline.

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
