#![forbid(unsafe_code)]

pub mod cli;

pub mod config;
pub use config::{is_tls_safe, Config, IngestConfig};

pub mod error;

pub mod forward;

pub mod event;
pub use event::{ToolStatus, UsageEvent};

pub mod ingest;
pub use ingest::Ingest;

pub mod mode;
pub use mode::{Mode, ModeController};

pub mod tee;

pub mod telemetry;

pub mod usage;
pub use usage::{Usage, UsageParser};

pub mod providers;
pub use providers::{catalog::Catalog, Provider};

pub mod modules;
pub use modules::{Module, Registry, RequestCtx};

pub mod identity;
pub use identity::{IdentityInput, IdentityResolver};

pub mod shadow;
pub use shadow::ShadowCatalog;

pub mod policy;
pub use policy::{Action, PolicyEngine};

pub mod dlp;
pub use dlp::{DlpScanner, DlpVerdict};

pub mod content;
pub use content::{ContentPayload, ContentSender};

#[cfg(feature = "mitm")]
pub mod mitm;

pub mod server;
pub use server::{build_router, run};

pub const NAME: &str = "aeryth-proxy-enterprise";

/// Shared, immutable per-process state handed to every request.
pub struct AppState {
    pub http: reqwest::Client,
    pub catalog: Catalog,
    pub ingest: Option<Ingest>,
    pub mode: ModeController,
    pub registry: Registry,
    pub identity: crate::identity::chain::IdentityChain,
    /// The configured trusted-identity header name (mirrors
    /// `cfg.identity.trusted_header`, e.g. `"x-user-id"`). Used defensively
    /// to strip that header from a MITM-decrypted inner request before it
    /// reaches identity resolution, so a client can never assert a subject
    /// on a path where a stronger one (e.g. Kerberos, at the CONNECT layer)
    /// was already established. See `mitm::session::serve`.
    pub trusted_header: String,
    pub shadow: crate::shadow::ShadowCatalog,
    pub connect_allowed_ports: Vec<u16>,
    /// Bounds the number of simultaneously-open CONNECT tunnels (anti-DoS).
    /// A permit is acquired before spawning a tunnel task and held for its
    /// lifetime, released automatically on drop when the tunnel closes.
    pub tunnel_permits: std::sync::Arc<tokio::sync::Semaphore>,
    /// Default-deny CONNECT destinations that resolve to a reserved
    /// (loopback/private/link-local/unspecified/broadcast) address.
    pub connect_block_reserved: bool,
    pub policy: crate::policy::PolicyEngine,
    /// Fire-and-forget sender for the encrypted content channel. `Some` only
    /// when `[content].enabled` AND ingest is configured; `None` means the
    /// capture hook is a no-op regardless of mode/tool-status (a default
    /// deployment never captures).
    pub content: Option<crate::content::ContentSender>,
    /// Heuristic Article-9 DLP scanner, always constructed (cheap,
    /// dependency-free); it only ever runs on the path gated by
    /// `AppState.content.is_some()`.
    pub dlp: crate::dlp::DlpScanner,
    /// Bound on how many bytes of a request body are DLP-scanned and, if
    /// clean, shipped to the content channel. Mirrors `[content].max_capture_bytes`.
    pub content_max_bytes: usize,
    /// The private CA used to mint per-host leaf certs, when the `mitm`
    /// content-governance capability is compiled in and enabled at runtime.
    /// `None` when disabled (or the feature is off) — there is no
    /// request-path behavior in this slice, so `None` simply means the
    /// CA-serving route (Task 4) responds `404`.
    #[cfg(feature = "mitm")]
    pub ca: Option<std::sync::Arc<crate::mitm::CaManager>>,
}

impl AppState {
    /// Anti open-relay guardrail: `CONNECT` may only tunnel to ports in the
    /// configured allowlist (default `[443]`); everything else is refused
    /// with a `403` before any bytes are tunnelled.
    #[must_use]
    pub fn config_ports_allow(&self, port: u16) -> bool {
        self.connect_allowed_ports.contains(&port)
    }
}

impl AppState {
    /// Builds the upstream HTTP client (no redirects, bounded timeouts) and
    /// wires the catalog, ingest, mode controller and module registry from
    /// `cfg`. `Config::load`/`from_sources` already enforce the TLS-safe
    /// guardrail on the upstream before this runs.
    ///
    /// # Errors
    ///
    /// Returns an error if the upstream `reqwest::Client` fails to build.
    pub fn from_config(cfg: &Config) -> anyhow::Result<std::sync::Arc<Self>> {
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(std::time::Duration::from_secs(10))
            .read_timeout(std::time::Duration::from_secs(45))
            .build()?;
        let catalog = Catalog::from_config(cfg);
        let ingest = cfg.ingest.as_ref().map(|i| Ingest::spawn(i, http.clone()));
        let mode = ModeController::spawn(cfg, http.clone());
        let registry = Registry::from_config(cfg);
        let identity = crate::identity::chain::IdentityChain::from_config(cfg);
        let trusted_header = cfg.identity.trusted_header.clone();
        let shadow = crate::shadow::ShadowCatalog::from_config(cfg);
        let policy = crate::policy::PolicyEngine::from_config(cfg);
        let content = if cfg.content.enabled {
            cfg.ingest
                .as_ref()
                .map(|i| crate::content::ContentSender::spawn(i, http.clone()))
        } else {
            None
        };
        let dlp = crate::dlp::DlpScanner::new();
        let content_max_bytes = cfg.content.max_capture_bytes;
        #[cfg(feature = "mitm")]
        let ca = if cfg.mitm.enabled {
            Some(std::sync::Arc::new(
                crate::mitm::CaManager::load_or_generate(std::path::Path::new(&cfg.mitm.ca_dir))?,
            ))
        } else {
            None
        };
        #[cfg(not(feature = "mitm"))]
        if cfg.mitm.enabled {
            tracing::warn!(
                "[mitm].enabled is true but binary built without the mitm feature; content/MITM disabled"
            );
        }
        Ok(std::sync::Arc::new(Self {
            http,
            catalog,
            ingest,
            mode,
            registry,
            identity,
            trusted_header,
            shadow,
            connect_allowed_ports: cfg.connect_allowed_ports.clone(),
            tunnel_permits: std::sync::Arc::new(tokio::sync::Semaphore::new(
                cfg.max_connect_tunnels,
            )),
            connect_block_reserved: cfg.connect_block_reserved,
            policy,
            content,
            dlp,
            content_max_bytes,
            #[cfg(feature = "mitm")]
            ca,
        }))
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn crate_is_named() {
        assert_eq!(super::NAME, "aeryth-proxy-enterprise");
    }
}
