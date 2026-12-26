//! Domain-separated HKDF-SHA256 derivation backed by `aws-lc-rs`.

use aws_lc_rs::hkdf;

use crate::error::CryptoError;

pub const KEY_BYTES: usize = 32;
pub const SALT_BYTES: usize = 32;

const HKDF_INFO_PREFIX: &[u8] = b"gemini-desktop/hkdf-info/v1\0";

struct KeyLen(usize);

impl hkdf::KeyType for KeyLen {
    fn len(&self) -> usize {
        self.0
    }
}

/// Derive a 32-byte subkey using length-prefixed domain separation (RFC 5869).
pub fn derive_key_into(
    master_key: &[u8; KEY_BYTES],
    salt: &[u8; SALT_BYTES],
    domain: &str,
    out: &mut [u8; KEY_BYTES],
) -> Result<(), CryptoError> {
    let domain_len = u32::try_from(domain.len()).map_err(|_| CryptoError::DomainTooLong)?;
    let domain_len_be = domain_len.to_be_bytes();
    let info = [HKDF_INFO_PREFIX, &domain_len_be, domain.as_bytes()];

    let prk = hkdf::Salt::new(hkdf::HKDF_SHA256, salt).extract(master_key);
    let okm = prk
        .expand(&info, KeyLen(KEY_BYTES))
        .map_err(|_| CryptoError::KdfFailed)?;
    okm.fill(out).map_err(|_| CryptoError::KdfFailed)
}
