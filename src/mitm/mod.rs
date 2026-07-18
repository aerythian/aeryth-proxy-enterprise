//! MITM content-capture machinery. Feature `mitm`. Phase A laid the CA
//! foundation (cert minting); Phase B (this module's `tls` submodule) adds
//! TLS termination from a per-host leaf. No content capture happens here.
pub mod ca;
pub use ca::{CaManager, LeafCert};

pub mod tls;

pub mod session;
