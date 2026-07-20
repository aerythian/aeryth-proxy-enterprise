//! Private CA management for on-the-fly, per-host TLS interception.
//!
//! `CaManager` owns (or loads) a private certificate authority used to sign
//! leaf certificates for hosts the proxy terminates TLS for. The CA private
//! key never leaves the host and is never logged; the CA's public
//! certificate is safe to serve so IT can push it to the fleet.
//!
//! This module covers CA load/generate (Phase A, Task 2) and per-host leaf
//! minting, cached (Phase A, Task 3). No TLS termination or content capture
//! happens here — that is Phase B.

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Mutex, PoisonError};

use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DistinguishedName, DnType, IsCa, KeyPair,
    KeyUsagePurpose,
};

/// A minted leaf certificate: the PEM-encoded cert and its private key.
///
/// The private key here is per-leaf (not the CA key) — still sensitive, and
/// callers must not log it, but its blast radius is a single host's TLS
/// identity rather than the CA itself.
#[derive(Clone)]
pub struct LeafCert {
    pub cert_pem: String,
    pub key_pem: String,
}

/// Owns the private CA certificate used to sign per-host leaf certs, and
/// caches minted leaves so repeated requests for the same host reuse the
/// same cert instead of re-signing.
pub struct CaManager {
    ca_cert_pem: String,
    ca_cert: Certificate,
    ca_key: KeyPair,
    leaves: Mutex<HashMap<String, LeafCert>>,
}

impl CaManager {
    /// Loads the CA from `dir` (`ca-cert.pem` + `ca-key.pem`) or generates
    /// and persists a fresh CA on first run. The private key is written
    /// with owner-only permissions on Unix (0600) and is never logged.
    ///
    /// If only ONE of the two files is present, this refuses to touch the
    /// directory rather than silently overwriting whatever partial state is
    /// there — a fleet-distributed CA (trusted by every client via GPO/MDM)
    /// must never be clobbered just because e.g. the cert failed to sync.
    ///
    /// # Errors
    ///
    /// Returns an error if the directory can't be created, the persisted
    /// files can't be read or written, certificate generation fails, or
    /// exactly one of `ca-cert.pem`/`ca-key.pem` exists (half-present CA
    /// directory — refused, not regenerated). Callers should treat this as a
    /// startup error: if `mitm` is enabled but the CA can't be loaded or
    /// generated, the proxy must not start half-configured.
    pub fn load_or_generate(dir: &Path) -> anyhow::Result<Self> {
        let cert_path = dir.join("ca-cert.pem");
        let key_path = dir.join("ca-key.pem");
        let cert_exists = cert_path.exists();
        let key_exists = key_path.exists();

        let (ca_cert_pem, ca_cert, ca_key) = if cert_exists && key_exists {
            let ca_cert_pem = std::fs::read_to_string(&cert_path)?;
            let ca_key = KeyPair::from_pem(&std::fs::read_to_string(&key_path)?)?;
            // Reconstruct a `Certificate` usable as a signing issuer: same
            // fixed CA parameters (subject, is_ca, key usages) re-signed
            // with the loaded key. Its subject and public key match the
            // persisted CA cert exactly (both derive from `ca_params()` and
            // the same key pair), which is all `signed_by` needs from an
            // issuer — we never serve this reconstruction, only
            // `ca_cert_pem` (the original persisted PEM) is servable.
            let ca_cert = ca_params()?.self_signed(&ca_key)?;
            (ca_cert_pem, ca_cert, ca_key)
        } else if cert_exists {
            anyhow::bail!(
                "CA directory {} has ca-cert.pem but is missing ca-key.pem — refusing to regenerate over a half-present CA",
                dir.display()
            );
        } else if key_exists {
            anyhow::bail!(
                "CA directory {} has ca-key.pem but is missing ca-cert.pem — refusing to regenerate over a half-present CA",
                dir.display()
            );
        } else {
            let ca_key = KeyPair::generate()?;
            let ca_cert = ca_params()?.self_signed(&ca_key)?;
            let ca_cert_pem = ca_cert.pem();
            std::fs::create_dir_all(dir)?;
            std::fs::write(&cert_path, &ca_cert_pem)?;
            write_private_key(&key_path, &ca_key.serialize_pem())?;
            tracing::info!(
                dir = %dir.display(),
                "generated a NEW CA — the fleet must (re-)trust this CA's public cert"
            );
            (ca_cert_pem, ca_cert, ca_key)
        };

        Ok(Self {
            ca_cert_pem,
            ca_cert,
            ca_key,
            leaves: Mutex::new(HashMap::new()),
        })
    }

    /// The CA's public certificate, PEM-encoded. Safe to serve to the fleet
    /// (e.g. at `/_aeryth/ca.pem`) for GPO/MDM trust distribution — this is
    /// the CA's *public* half only, never the private key.
    #[must_use]
    pub fn ca_cert_pem(&self) -> &str {
        &self.ca_cert_pem
    }

    /// Mints (and caches) a leaf certificate for `host`, signed by the CA,
    /// with `SAN = host`. Cached per host so repeated calls for the same
    /// host reuse the identical cert instead of re-signing.
    ///
    /// # Errors
    ///
    /// Returns an error if leaf key generation or CA signing fails.
    pub fn leaf_for(&self, host: &str) -> anyhow::Result<LeafCert> {
        if let Some(existing) = self
            .leaves
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(host)
        {
            return Ok(existing.clone());
        }

        let key = KeyPair::generate()?;
        let mut params = CertificateParams::new(vec![host.to_string()])?; // SAN = host
        params.distinguished_name.push(DnType::CommonName, host);
        let cert = params.signed_by(&key, &self.ca_cert, &self.ca_key)?;
        let leaf = LeafCert {
            cert_pem: cert.pem(),
            key_pem: key.serialize_pem(),
        };

        self.leaves
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(host.to_string(), leaf.clone());
        Ok(leaf)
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
///
/// Any pre-existing file at `path` is removed first: `OpenOptions::mode`
/// only applies to a freshly *created* file, so reopening (and truncating)
/// an existing file with looser permissions would silently retain them.
#[cfg(unix)]
fn write_private_key(path: &Path, pem: &str) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let _ = std::fs::remove_file(path);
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
