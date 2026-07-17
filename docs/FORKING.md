# Forking a client deployment

## Model

There is one generic upstream repo: `aeryth-proxy-enterprise` (binary `aeryth`). Every
enterprise client is a **real git fork** of that repo. A client fork adds **only**
an overlay under `clients/<name>/`:

- `clients/<name>/build.profile` — the Cargo feature set for that client (e.g.
  `id-ldap` for LDAP identity, `id-kerberos` for Kerberos).
- `clients/<name>/config.toml` — the deployment config that `Config::load()` reads
  via `AERYTH_CONFIG` (see `src/config.rs`).

Core (everything under `src/**`, plus the workspace/tooling files) is **never
patched** by a fork. Because a fork's only changes live under `clients/**`,
`git merge upstream/main` is conflict-free by construction — there is nothing in
core for the merge to conflict with.

This is what makes "LDAP for client A, Kerberos for client B" a **feature + config
choice**, not a code fork: same core, different overlay.

## Create a fork

1. Fork the `aeryth-proxy-enterprise` repo on your git host.
2. Add the canonical repo as the upstream remote:

   ```bash
   git remote add upstream <upstream-repo-url>
   ```

3. Scaffold a new client overlay from the template:

   ```bash
   cargo run -p xtask -- new-client <name>
   ```

   This copies `clients/_template/{build.profile,config.toml,README.md}` into
   `clients/<name>/`.

4. Edit `clients/<name>/build.profile` (feature set) and `clients/<name>/config.toml`
   (deployment config) for the client.

## Build

```bash
cargo run -p xtask -- build-client <name> --release
```

This reads `clients/<name>/build.profile`, parses its `features = "..."` line, and
runs `cargo build [--release] --features <features>`. Deploy the resulting binary
with:

```bash
AERYTH_CONFIG=clients/<name>/config.toml ./target/release/aeryth
```

## Sync with upstream

```bash
git fetch upstream
git merge upstream/main
```

This is conflict-free because only `clients/**` diverges between the fork and
upstream — core never changes in the fork, so there is nothing to conflict with.

## CI core-gate

The `core-gate` CI job fails a fork's build if any path outside `clients/**`
changed relative to the upstream base. It runs `cargo run -p xtask -- core-gate
--base <ref>`, comparing the fork's HEAD against the upstream base ref.

To enable enforcement in your fork, set these repo variables (Settings → Secrets
and variables → Actions → Variables):

- `AERYTH_UPSTREAM_REMOTE` — the canonical upstream repo's URL.
- `AERYTH_GATE_BASE` — the base ref to diff against (default `upstream/main`).

In the canonical upstream repo itself, neither variable is set, so the gate's
"fetch upstream" step finds no upstream remote/ref, and `core-gate` prints a skip
notice and exits 0 — it only enforces inside a real fork that has an upstream
base to diff against.

### WARNING: an unconfigured fork is green but unenforced

If `AERYTH_UPSTREAM_REMOTE` is unset or wrong, or the "fetch upstream" step
fails for any reason (bad URL, network hiccup, private-repo auth), the base
ref never resolves. By default `core-gate` treats that as "not a fork
context" and **skips — the job goes green having enforced nothing at all.**
A fork that never got around to configuring its upstream remote looks exactly
as healthy in CI as one that is fully protected.

Fork operators should:

1. **Set the repo variable `AERYTH_GATE_STRICT=1`** (Settings → Secrets and
   variables → Actions → Variables). With this set (or the CLI's `--strict`
   flag), a base ref that fails to resolve makes `core-gate` **fail the
   build** instead of skipping — so a misconfigured upstream is loud, not
   silent.
2. **Verify the gate actually ran** by checking that the `core-gate` job's
   log does **not** contain the string `skipping`. A skip notice there means
   the gate did not check anything on that run, strict or not.

Because a fork controls its own CI runner (and can edit the workflow file,
disable the job, or fork without ever adding the upstream remote), this gate
is an **advisory guardrail against accidental core drift** — a good-faith
fork keeping itself honest — **not a hard security boundary**. Nothing stops
an adversarial fork operator from removing the gate outright; treat it as a
correctness aid, not enforcement against a hostile actor.

## Worked example: LDAP vs Kerberos

- **Client A** (`clients/example-acme/`): `features = "id-ldap"` +
  an `[identity.ldap]` config block pointing at ACME's directory.
- **Client B**: `features = "id-kerberos"` + a Kerberos config block, once a
  `id-kerberos` feature exists.

Same core (`src/**`), different overlay (`clients/<name>/build.profile` +
`config.toml`). Zero lines of core changed between the two clients.

## When a client needs bespoke code

Features + config cover the currently supported identity backends (LDAP,
Kerberos, SAML, OIDC — as they land). If a client genuinely needs code that
doesn't fit a feature flag, that is out of scope for the overlay model and is
deferred to a future **core extension hook**: a public builder that accepts
extra resolvers/modules from outside `src/**` without patching core. Until that
hook exists, bespoke-code requests should be evaluated against upstream instead
of forked around the core-gate.
