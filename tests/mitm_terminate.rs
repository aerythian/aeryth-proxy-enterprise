#![cfg(feature = "mitm")]
use aeryth_proxy_enterprise::mitm::{tls::server_config_for_leaf, CaManager};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{rustls, TlsAcceptor, TlsConnector};

#[tokio::test]
async fn client_trusting_ca_completes_handshake_and_echoes() {
    let dir = std::env::temp_dir().join(format!("aeryth-tls-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let ca = CaManager::load_or_generate(&dir).unwrap();
    let leaf = ca.leaf_for("api.anthropic.com").unwrap();
    let server_cfg = server_config_for_leaf(&leaf).unwrap();

    // server: accept one TLS conn, echo one message
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let acceptor = TlsAcceptor::from(server_cfg);
    tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut tls = acceptor.accept(tcp).await.unwrap();
        let mut buf = [0u8; 5];
        tls.read_exact(&mut buf).await.unwrap();
        tls.write_all(&buf).await.unwrap();
        tls.flush().await.unwrap();
    });

    // client: trust ONLY our CA, connect for "api.anthropic.com"
    let mut roots = rustls::RootCertStore::empty();
    for c in rustls_pemfile::certs(&mut ca.ca_cert_pem().as_bytes()) {
        roots.add(c.unwrap()).unwrap();
    }
    let client_cfg = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = TlsConnector::from(std::sync::Arc::new(client_cfg));
    let tcp = TcpStream::connect(addr).await.unwrap();
    let name = rustls::pki_types::ServerName::try_from("api.anthropic.com").unwrap();
    let mut tls = connector
        .connect(name, tcp)
        .await
        .expect("handshake must succeed against our leaf");
    tls.write_all(b"hello").await.unwrap();
    let mut back = [0u8; 5];
    tls.read_exact(&mut back).await.unwrap();
    assert_eq!(&back, b"hello");
    let _ = std::fs::remove_dir_all(&dir);
}
