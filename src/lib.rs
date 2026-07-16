#![forbid(unsafe_code)]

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

pub const NAME: &str = "aeryth-proxy-enterprise";

#[cfg(test)]
mod tests {
    #[test]
    fn crate_is_named() {
        assert_eq!(super::NAME, "aeryth-proxy-enterprise");
    }
}
