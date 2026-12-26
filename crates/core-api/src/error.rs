use std::fmt;

/// Errors produced by the TLS/HTTPS client layer.
#[derive(Debug)]
pub enum ApiError {
    InvalidHost,
    InvalidPath,
    DnsFailed(String),
    ConnectFailed(String),
    TlsConfig(String),
    TlsHandshake(String),
    Io(std::io::Error),
    ResponseTooLarge { limit_bytes: usize },
    UnexpectedProtocol,
}

impl fmt::Display for ApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidHost => write!(f, "invalid DNS server name"),
            Self::InvalidPath => write!(f, "invalid HTTP request path"),
            Self::DnsFailed(msg) => write!(f, "DNS resolution failed: {msg}"),
            Self::ConnectFailed(msg) => write!(f, "TCP connection failed: {msg}"),
            Self::TlsConfig(msg) => write!(f, "TLS configuration error: {msg}"),
            Self::TlsHandshake(msg) => write!(f, "TLS handshake failed: {msg}"),
            Self::Io(err) => write!(f, "TLS I/O error: {err}"),
            Self::ResponseTooLarge { limit_bytes } => {
                write!(f, "HTTP response exceeded {limit_bytes} bytes")
            }
            Self::UnexpectedProtocol => write!(f, "negotiated TLS version is not TLS 1.2 or 1.3"),
        }
    }
}

impl std::error::Error for ApiError {}

impl From<std::io::Error> for ApiError {
    fn from(value: std::io::Error) -> Self {
        Self::Io(value)
    }
}
