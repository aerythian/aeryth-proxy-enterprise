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
