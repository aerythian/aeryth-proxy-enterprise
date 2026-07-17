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
