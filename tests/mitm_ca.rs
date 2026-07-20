#![cfg(feature = "mitm")]
use aeryth_proxy_enterprise::mitm::CaManager;

#[test]
fn generates_persists_and_reloads_ca() {
    let dir = std::env::temp_dir().join(format!("aeryth-ca-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);

    let ca1 = CaManager::load_or_generate(&dir).unwrap();
    let pem1 = ca1.ca_cert_pem().to_string();
    assert!(pem1.contains("BEGIN CERTIFICATE"));
    // files persisted
    assert!(dir.join("ca-cert.pem").exists());
    assert!(dir.join("ca-key.pem").exists());
    // it is a CA cert
    let der = pem_to_der(&pem1);
    let (_, cert) = x509_parser::parse_x509_certificate(&der).unwrap();
    assert!(
        cert.tbs_certificate.is_ca(),
        "CA cert must have basicConstraints CA:TRUE"
    );

    // reload returns the SAME cert (persisted, not regenerated)
    let ca2 = CaManager::load_or_generate(&dir).unwrap();
    assert_eq!(ca2.ca_cert_pem(), pem1);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn half_present_ca_dir_errors_instead_of_regenerating() {
    let dir = std::env::temp_dir().join(format!("aeryth-ca-half-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);

    // Generate a full CA first.
    let original_pem = {
        let ca = CaManager::load_or_generate(&dir).unwrap();
        ca.ca_cert_pem().to_string()
    };

    // Remove just the key -> only ca-cert.pem remains.
    std::fs::remove_file(dir.join("ca-key.pem")).unwrap();
    // `.err().unwrap()` rather than `.unwrap_err()`: `CaManager` (the Ok side)
    // doesn't implement `Debug` (it holds private key material), which
    // `Result::unwrap_err` requires.
    let err = CaManager::load_or_generate(&dir).err().unwrap();
    assert!(
        err.to_string().contains("ca-key.pem"),
        "error should name the missing file, got: {err}"
    );
    // The surviving cert file must be untouched, not silently regenerated.
    assert_eq!(
        std::fs::read_to_string(dir.join("ca-cert.pem")).unwrap(),
        original_pem
    );

    let _ = std::fs::remove_dir_all(&dir);

    // Now the reverse: only ca-key.pem present.
    let dir2 = std::env::temp_dir().join(format!("aeryth-ca-half2-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir2);
    {
        let ca = CaManager::load_or_generate(&dir2).unwrap();
        let _ = ca.ca_cert_pem();
    }
    std::fs::remove_file(dir2.join("ca-cert.pem")).unwrap();
    let err = CaManager::load_or_generate(&dir2).err().unwrap();
    assert!(
        err.to_string().contains("ca-cert.pem"),
        "error should name the missing file, got: {err}"
    );

    let _ = std::fs::remove_dir_all(&dir2);
}

fn pem_to_der(pem: &str) -> Vec<u8> {
    let (_, doc) = x509_parser::pem::parse_x509_pem(pem.as_bytes()).unwrap();
    doc.contents
}

#[test]
fn mints_leaf_with_san_signed_by_ca_and_caches() {
    let dir = std::env::temp_dir().join(format!("aeryth-ca-leaf-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let ca = CaManager::load_or_generate(&dir).unwrap();

    let leaf = ca.leaf_for("api.anthropic.com").unwrap();
    assert!(leaf.cert_pem.contains("BEGIN CERTIFICATE"));
    assert!(leaf.key_pem.contains("PRIVATE KEY"));

    let der = pem_to_der(&leaf.cert_pem);
    let (_, cert) = x509_parser::parse_x509_certificate(&der).unwrap();
    // SAN contains the host
    let san = cert
        .tbs_certificate
        .subject_alternative_name()
        .unwrap()
        .unwrap();
    let names: Vec<String> = san
        .value
        .general_names
        .iter()
        .map(|g| format!("{g:?}"))
        .collect();
    assert!(
        names.iter().any(|n| n.contains("api.anthropic.com")),
        "SAN must include the host, got {names:?}"
    );
    // issued by the CA (issuer == CA subject)
    let ca_der = pem_to_der(ca.ca_cert_pem());
    let (_, ca_cert) = x509_parser::parse_x509_certificate(&ca_der).unwrap();
    assert_eq!(
        cert.tbs_certificate.issuer.to_string(),
        ca_cert.tbs_certificate.subject.to_string()
    );

    // cached: same host returns the identical cert
    let leaf2 = ca.leaf_for("api.anthropic.com").unwrap();
    assert_eq!(leaf2.cert_pem, leaf.cert_pem);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn reloaded_manager_mints_leaf_that_verifies_against_original_ca() {
    let dir = std::env::temp_dir().join(format!("aeryth-ca-verify-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);

    // First manager generates + persists the CA.
    let original_ca_pem = {
        let ca = CaManager::load_or_generate(&dir).unwrap();
        ca.ca_cert_pem().to_string()
    };
    // A SECOND manager reloads (issuer is reconstructed from params+loaded key).
    let ca = CaManager::load_or_generate(&dir).unwrap();
    let leaf = ca.leaf_for("api.anthropic.com").unwrap();

    // Parse the ORIGINAL persisted CA cert + the leaf, verify the leaf's signature
    // against the ORIGINAL CA public key (name match is NOT enough — this checks the
    // actual cryptographic chain a fleet client would validate).
    let ca_der = pem_to_der(&original_ca_pem);
    let (_, ca_cert) = x509_parser::parse_x509_certificate(&ca_der).unwrap();
    let leaf_der = pem_to_der(&leaf.cert_pem);
    let (_, leaf_cert) = x509_parser::parse_x509_certificate(&leaf_der).unwrap();
    leaf_cert
        .verify_signature(Some(ca_cert.public_key()))
        .expect("leaf must chain to the original served CA");

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn serves_ca_cert_when_mitm_enabled() {
    use aeryth_proxy_enterprise::{build_router, AppState};
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use tower::ServiceExt;

    let dir = std::env::temp_dir().join(format!("aeryth-ca-route-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let mut cfg = aeryth_proxy_enterprise::config::Config::default();
    cfg.mitm.enabled = true;
    cfg.mitm.ca_dir = dir.to_string_lossy().into_owned();

    let app = build_router(AppState::from_config(&cfg).unwrap());
    let resp = app
        .oneshot(
            Request::builder()
                .uri("/_aeryth/ca.pem")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .unwrap();
    assert!(String::from_utf8_lossy(&bytes).contains("BEGIN CERTIFICATE"));
    let _ = std::fs::remove_dir_all(&dir);
}
