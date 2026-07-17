//! MITM content-capture machinery (Phase A: CA + cert minting). Feature
//! `mitm`. This slice only lays the CA foundation — no TLS termination or
//! content capture happens here.
pub mod ca;
pub use ca::{CaManager, LeafCert};
