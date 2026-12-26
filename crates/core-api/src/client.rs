//! Minimal TLS 1.2/1.3 client backed by `rustls`, `aws-lc-rs`, and `webpki-roots` (no system store).

use std::io::{ErrorKind, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, ProtocolVersion, RootCertStore, StreamOwned};

use crate::error::ApiError;

pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(8);
pub const DEFAULT_IO_TIMEOUT: Duration = Duration::from_secs(10);
pub const DEFAULT_MAX_RESPONSE_BYTES: usize = 64 * 1024;
const MAX_HANDSHAKE_ROUNDS: usize = 16;

/// Negotiated TLS metadata for observability and diagnostics.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TlsMetadata {
    pub protocol: ProtocolVersion,
    pub cipher_suite: &'static str,
    pub alpn: Option<String>,
}

/// Raw HTTP/1.1 response captured over a verified TLS stream.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpResponse {
    pub status_line: String,
    pub raw_bytes: Vec<u8>,
    pub tls: TlsMetadata,
}

/// Reusable HTTPS client configuration.
#[derive(Clone)]
pub struct TlsClient {
    config: Arc<ClientConfig>,
    pub(crate) connect_timeout: Duration,
    pub(crate) io_timeout: Duration,
    pub(crate) max_response_bytes: usize,
}

impl TlsClient {
    /// Build a client using `aws-lc-rs` explicitly and bundled `webpki-roots` anchors.
    pub fn new() -> Result<Self, ApiError> {
        let mut root_store = RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        if root_store.is_empty() {
            return Err(ApiError::TlsConfig(String::from(
                "webpki-roots anchor store is empty",
            )));
        }

        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let config = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| ApiError::TlsConfig(e.to_string()))?
            .with_root_certificates(root_store)
            .with_no_client_auth();

        Ok(Self {
            config: Arc::new(config),
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            io_timeout: DEFAULT_IO_TIMEOUT,
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
        })
    }

    /// Perform an HTTPS `GET` to `host:port` (`Connection: close`) with bounded reads.
    pub fn get_bounded(&self, host: &str, port: u16, path: &str) -> Result<HttpResponse, ApiError> {
        let server_name =
            ServerName::try_from(host.to_owned()).map_err(|_| ApiError::InvalidHost)?;

        let clean_path = if path.is_empty() { "/" } else { path };
        if !clean_path.starts_with('/')
            || clean_path
                .bytes()
                .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
        {
            return Err(ApiError::InvalidPath);
        }

        let addrs: Vec<_> = (host, port)
            .to_socket_addrs()
            .map_err(|e| ApiError::DnsFailed(e.to_string()))?
            .collect();
        if addrs.is_empty() {
            return Err(ApiError::DnsFailed(String::from("empty address list")));
        }

        let mut stream: Option<TcpStream> = None;
        let mut last_err = String::new();
        for addr in &addrs {
            match TcpStream::connect_timeout(addr, self.connect_timeout) {
                Ok(s) => {
                    stream = Some(s);
                    break;
                }
                Err(e) => last_err = e.to_string(),
            }
        }
        let stream = stream.ok_or(ApiError::ConnectFailed(last_err))?;
        let _ = stream.set_nodelay(true);
        let _ = stream.set_read_timeout(Some(self.io_timeout));
        let _ = stream.set_write_timeout(Some(self.io_timeout));

        let conn = ClientConnection::new(Arc::clone(&self.config), server_name)
            .map_err(|e| ApiError::TlsConfig(e.to_string()))?;
        let mut tls = StreamOwned::new(conn, stream);

        let mut rounds = 0usize;
        while tls.conn.is_handshaking() {
            rounds += 1;
            if rounds > MAX_HANDSHAKE_ROUNDS {
                return Err(ApiError::TlsHandshake(String::from(
                    "exceeded max I/O rounds",
                )));
            }
            let (read_n, written_n) = tls
                .conn
                .complete_io(&mut tls.sock)
                .map_err(|e| ApiError::TlsHandshake(e.to_string()))?;
            if read_n == 0 && written_n == 0 {
                return Err(ApiError::TlsHandshake(String::from("handshake stalled")));
            }
        }

        let protocol = tls
            .conn
            .protocol_version()
            .ok_or(ApiError::UnexpectedProtocol)?;
        if !matches!(
            protocol,
            ProtocolVersion::TLSv1_2 | ProtocolVersion::TLSv1_3
        ) {
            return Err(ApiError::UnexpectedProtocol);
        }

        let tls_meta = TlsMetadata {
            protocol,
            cipher_suite: tls
                .conn
                .negotiated_cipher_suite()
                .map(|s| match s.suite() {
                    rustls::CipherSuite::TLS13_AES_128_GCM_SHA256 => "TLS13_AES_128_GCM_SHA256",
                    rustls::CipherSuite::TLS13_AES_256_GCM_SHA384 => "TLS13_AES_256_GCM_SHA384",
                    rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256 => {
                        "TLS13_CHACHA20_POLY1305_SHA256"
                    }
                    rustls::CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 => {
                        "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"
                    }
                    rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 => {
                        "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"
                    }
                    _ => "OTHER",
                })
                .unwrap_or("NONE"),
            alpn: tls
                .conn
                .alpn_protocol()
                .map(|raw| String::from_utf8_lossy(raw).into_owned()),
        };

        let req = format!(
            "GET {clean_path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: gemini-desktop/0.1\r\nAccept: */*\r\nConnection: close\r\n\r\n"
        );
        tls.write_all(req.as_bytes())?;
        tls.flush()?;

        let mut raw_bytes = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            match tls.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if raw_bytes.len() + n > self.max_response_bytes {
                        return Err(ApiError::ResponseTooLarge {
                            limit_bytes: self.max_response_bytes,
                        });
                    }
                    raw_bytes.extend_from_slice(&buf[..n]);
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => return Err(ApiError::Io(e)),
            }
        }

        let status_line = String::from_utf8_lossy(&raw_bytes)
            .lines()
            .next()
            .unwrap_or("")
            .trim_end()
            .to_owned();

        Ok(HttpResponse {
            status_line,
            raw_bytes,
            tls: tls_meta,
        })
    }
}
