use crate::error::ProxyError;
use axum::http::{HeaderMap, HeaderName, Method, StatusCode};
use bytes::Bytes;
use futures::Stream;

pub struct ForwardedResponse {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub stream: std::pin::Pin<Box<dyn Stream<Item = reqwest::Result<Bytes>> + Send>>,
}

const HOP_BY_HOP: &[&str] = &[
    "host",
    "content-length",
    "transfer-encoding",
    "accept-encoding",
];

/// Sends the request upstream and returns the streamed response.
/// Header hygiene: drops hop-by-hop + accept-encoding (reqwest negotiates and
/// decompresses so the usage parser sees plaintext). Client is configured with
/// no redirects + timeouts in `AppState::from_config`.
///
/// # Errors
///
/// Returns [`ProxyError::Upstream`] if the upstream request fails to send
/// (connect/timeout/transport error).
pub async fn send(
    client: &reqwest::Client,
    method: Method,
    url: &str,
    headers: HeaderMap,
    body: Vec<u8>,
) -> Result<ForwardedResponse, ProxyError> {
    let mut req = client.request(method, url).body(body);
    for (name, value) in &headers {
        if HOP_BY_HOP.contains(&name.as_str()) {
            continue;
        }
        req = req.header(name, value);
    }
    let resp = req
        .send()
        .await
        .map_err(|e| ProxyError::Upstream(e.into()))?;
    let status = resp.status();
    // Copy upstream headers, stripping ones axum recomputes / that lie post-decompress.
    let mut out = HeaderMap::new();
    for (name, value) in resp.headers() {
        let n = name.as_str();
        if HOP_BY_HOP.contains(&n) || n == "content-encoding" || n == "connection" {
            continue;
        }
        if let Ok(hn) = HeaderName::try_from(name.as_str()) {
            out.insert(hn, value.clone());
        }
    }
    Ok(ForwardedResponse {
        status,
        headers: out,
        stream: Box::pin(resp.bytes_stream()),
    })
}
