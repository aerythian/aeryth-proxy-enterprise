# Client overlay template

This directory is a **fork overlay**, not core. A client fork adds only what
lives under `clients/<name>/` — it never touches `src/**`.

- Edit `build.profile` to pick this client's Cargo feature set (e.g.
  `features = "id-ldap"`).
- Edit `config.toml` to set this client's deployment config (the file
  `Config::load()` reads via `AERYTH_CONFIG`).
- Build the client artifact: `cargo run -p xtask -- build-client <name>`
  (add `--release` for a release build).
- Sync with upstream: `git fetch upstream && git merge upstream/main` — this
  stays conflict-free as long as only `clients/**` has changed.
