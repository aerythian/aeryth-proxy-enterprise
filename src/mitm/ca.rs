//! Private CA management for on-the-fly, per-host TLS interception.
//!
//! `CaManager` owns (or loads) a private certificate authority used to sign
//! leaf certificates for hosts the proxy terminates TLS for. The CA private
//! key never leaves the host and is never logged; the CA's public
//! certificate is safe to serve so IT can push it to the fleet.
//!
//! This module only covers CA load/generate (Phase A, Task 2). Per-host
//! leaf minting is added in a later slice.

use std::path::Path;

use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, KeyPair, KeyUsagePurpose,
};

/// Owns the private CA certificate used to sign per-host leaf certs.
pub struct CaManager {
    ca_cert_pem: String,
}

impl CaManager {
    /// Loads the CA from `dir` (`ca-cert.pem` + `ca-key.pem`) or generates
    /// and persists a fresh CA on first run. The private key is written
    /// with owner-only permissions on Unix (0600) and is never logged.
    ///
    /// # Errors
    ///
    /// Returns an error if the directory can't be created, the persisted
    /// files can't be read or written, or certificate generation fails.
    /// Callers should treat this as a startup error: if `mitm` is enabled
    /// but the CA can't be loaded or generated, the proxy must not start
    /// half-configured.
    pub fn load_or_generate(dir: &Path) -> anyhow::Result<Self> {
        let cert_path = dir.join("ca-cert.pem");
        let key_path = dir.join("ca-key.pem");

        let ca_cert_pem = if cert_path.exists() && key_path.exists() {
            std::fs::read_to_string(&cert_path)?
        } else {
            let key = KeyPair::generate()?;
            let cert = ca_params()?.self_signed(&key)?;
            let cert_pem = cert.pem();
            std::fs::create_dir_all(dir)?;
            std::fs::write(&cert_path, &cert_pem)?;
            write_private_key(&key_path, &key.serialize_pem())?;
            cert_pem
        };

        Ok(Self { ca_cert_pem })
    }

    /// The CA's public certificate, PEM-encoded. Safe to serve to the fleet
    /// (e.g. at `/_aeryth/ca.pem`) for GPO/MDM trust distribution — this is
    /// the CA's *public* half only, never the private key.
    #[must_use]
    pub fn ca_cert_pem(&self) -> &str {
        &self.ca_cert_pem
    }
}

/// The fixed parameters for the proxy's private CA: a self-signable,
/// CA-capable certificate authorized to sign other certificates
/// (`KeyCertSign`/`CrlSign`).
fn ca_params() -> anyhow::Result<CertificateParams> {
    let mut params = CertificateParams::new(Vec::<String>::new())?;
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, "Aeryth Enterprise Proxy CA");
    params.distinguished_name = dn;
    Ok(params)
}

/// Persists the CA private key with owner-only permissions (0600). Never
/// logs key material.
#[cfg(unix)]
fn write_private_key(path: &Path, pem: &str) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)?;
    f.write_all(pem.as_bytes())
}

/// Windows: rely on the profile directory's own ACLs (same posture as the
/// OSS relay) — there is no portable 0600-equivalent without extra deps.
#[cfg(not(unix))]
fn write_private_key(path: &Path, pem: &str) -> std::io::Result<()> {
    std::fs::write(path, pem)
}
