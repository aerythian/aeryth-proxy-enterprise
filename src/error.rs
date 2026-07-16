use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};

#[derive(Debug, thiserror::Error)]
pub enum ProxyError {
    #[error("no provider recognizes this request")]
    Unroutable,
    #[error("upstream error: {0}")]
    Upstream(#[source] anyhow::Error),
    #[error("request body too large")]
    BodyTooLarge,
}

impl IntoResponse for ProxyError {
    fn into_response(self) -> Response {
        let code = match self {
            ProxyError::Unroutable => StatusCode::NOT_FOUND,
            ProxyError::Upstream(_) => StatusCode::BAD_GATEWAY,
            ProxyError::BodyTooLarge => StatusCode::PAYLOAD_TOO_LARGE,
        };
        // Body intentionally minimal; never leak internals to the client.
        (code, code.canonical_reason().unwrap_or("error")).into_response()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::StatusCode;
    use axum::response::IntoResponse;

    #[test]
    fn maps_status_codes() {
        assert_eq!(
            ProxyError::Unroutable.into_response().status(),
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            ProxyError::BodyTooLarge.into_response().status(),
            StatusCode::PAYLOAD_TOO_LARGE
        );
        assert_eq!(
            ProxyError::Upstream(anyhow::anyhow!("boom"))
                .into_response()
                .status(),
            StatusCode::BAD_GATEWAY
        );
    }
}
