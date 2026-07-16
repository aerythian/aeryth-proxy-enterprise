#![forbid(unsafe_code)]

pub mod config;
pub use config::{is_tls_safe, Config, IngestConfig};

pub mod error;

pub const NAME: &str = "aeryth-proxy-enterprise";

#[cfg(test)]
mod tests {
    #[test]
    fn crate_is_named() {
        assert_eq!(super::NAME, "aeryth-proxy-enterprise");
    }
}
