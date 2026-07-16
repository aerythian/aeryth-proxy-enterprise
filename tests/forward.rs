use aeryth_proxy_enterprise::forward;
use axum::http::{HeaderMap, Method};
use axum::{routing::post, Router};
use futures::StreamExt;
use tokio::net::TcpListener;

#[tokio::test]
async fn forwards_and_streams_response() {
    let app = Router::new().route(
        "/echo",
        post(|body: String| async move { format!("up:{body}") }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let url = format!("http://127.0.0.1:{}/echo", addr.port());
    let client = reqwest::Client::new();
    let resp = forward::send(
        &client,
        Method::POST,
        &url,
        HeaderMap::new(),
        b"hi".to_vec(),
    )
    .await
    .unwrap();
    assert_eq!(resp.status, 200);
    let mut body = Vec::new();
    let mut s = Box::pin(resp.stream);
    while let Some(chunk) = s.next().await {
        body.extend_from_slice(&chunk.unwrap());
    }
    assert_eq!(String::from_utf8(body).unwrap(), "up:hi");
}
