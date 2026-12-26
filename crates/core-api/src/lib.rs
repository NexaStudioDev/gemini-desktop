//! HTTPS/TLS client layer for `gemini-desktop`.

pub mod client;
pub mod error;

pub use client::{
    DEFAULT_CONNECT_TIMEOUT, DEFAULT_IO_TIMEOUT, DEFAULT_MAX_RESPONSE_BYTES, HttpResponse,
    TlsClient, TlsMetadata,
};
pub use error::ApiError;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_builds_with_bundled_roots() {
        let client = TlsClient::new().expect("build TlsClient");
        assert_eq!(client.connect_timeout, DEFAULT_CONNECT_TIMEOUT);
        assert_eq!(client.io_timeout, DEFAULT_IO_TIMEOUT);
        assert_eq!(client.max_response_bytes, DEFAULT_MAX_RESPONSE_BYTES);
    }

    #[test]
    fn rejects_invalid_server_name() {
        let client = TlsClient::new().expect("build TlsClient");
        let err = client
            .get_bounded("not a valid host", 443, "/")
            .expect_err("must reject invalid host");
        assert!(matches!(err, ApiError::InvalidHost));
    }

    #[test]
    fn rejects_crlf_or_whitespace_in_path() {
        let client = TlsClient::new().expect("build TlsClient");
        let err = client
            .get_bounded("example.com", 443, "/ok\r\nInjected: 1")
            .expect_err("must reject CRLF in path");
        assert!(matches!(err, ApiError::InvalidPath));
    }
}
