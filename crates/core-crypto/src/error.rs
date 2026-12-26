use std::fmt;

/// Errors returned by key management, KDF, envelope, and signing operations.
#[derive(Debug)]
pub enum CryptoError {
    RandomFailed,
    KdfFailed,
    DomainTooLong,
    InvalidEnvelopeMagic,
    UnsupportedEnvelopeVersion(u8),
    UnsupportedProtectionScheme(u8),
    TruncatedEnvelope,
    EnvelopeTooLarge,
    LengthMismatch { expected: usize, actual: usize },
    InvalidSignature,
    Dpapi(win_platform::dpapi::DpapiError),
    Memory(String),
    Io(std::io::Error),
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RandomFailed => write!(f, "CSPRNG fill failed"),
            Self::KdfFailed => write!(f, "HKDF-SHA256 derivation failed"),
            Self::DomainTooLong => write!(f, "HKDF domain label exceeds u32::MAX bytes"),
            Self::InvalidEnvelopeMagic => write!(f, "invalid key envelope magic header"),
            Self::UnsupportedEnvelopeVersion(v) => {
                write!(f, "unsupported key envelope version: {v}")
            }
            Self::UnsupportedProtectionScheme(s) => {
                write!(f, "unsupported key protection scheme: {s}")
            }
            Self::TruncatedEnvelope => write!(f, "key envelope is truncated or corrupted"),
            Self::EnvelopeTooLarge => write!(f, "key envelope file exceeds maximum size"),
            Self::LengthMismatch { expected, actual } => {
                write!(
                    f,
                    "envelope length mismatch: expected {expected}, got {actual}"
                )
            }
            Self::InvalidSignature => write!(f, "Ed25519 signature verification failed"),
            Self::Dpapi(err) => write!(f, "DPAPI error: {err}"),
            Self::Memory(msg) => write!(f, "protected memory error: {msg}"),
            Self::Io(err) => write!(f, "key store I/O error: {err}"),
        }
    }
}

impl std::error::Error for CryptoError {}

impl From<win_platform::dpapi::DpapiError> for CryptoError {
    fn from(value: win_platform::dpapi::DpapiError) -> Self {
        Self::Dpapi(value)
    }
}

impl From<std::io::Error> for CryptoError {
    fn from(value: std::io::Error) -> Self {
        Self::Io(value)
    }
}
