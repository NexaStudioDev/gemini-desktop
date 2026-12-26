use std::fmt;

use win_platform::excluded_memory::ExcludedSecretPage;

use crate::error::StorageError;

/// Exact byte length of a raw 256-bit ChaCha20 database key.
pub const KEY_BYTES: usize = 32;

const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";
const HEXKEY_PREFIX: &[u8] = b"PRAGMA hexkey = '";
const HEXKEY_SUFFIX: &[u8] = b"';\0";

/// Database encryption key stored inside a locked, WER-excluded page.
pub struct CipherKey {
    page: ExcludedSecretPage,
}

impl CipherKey {
    /// Copy a 32-byte key into a locked, WER-excluded memory page.
    pub fn from_bytes(raw: &[u8; KEY_BYTES]) -> Result<Self, StorageError> {
        let mut page = ExcludedSecretPage::allocate(KEY_BYTES)?;
        page.as_mut_slice()[..KEY_BYTES].copy_from_slice(raw);
        Ok(Self { page })
    }

    /// Encode `PRAGMA hexkey = '<64 lowercase hex>';\0` directly into a caller-supplied
    /// excluded page so the hex key never lands on the Rust heap.
    pub(crate) fn write_hexkey_pragma(&self, dest: &mut ExcludedSecretPage) -> usize {
        let buf = dest.as_mut_slice();
        let mut offset = 0usize;

        buf[offset..offset + HEXKEY_PREFIX.len()].copy_from_slice(HEXKEY_PREFIX);
        offset += HEXKEY_PREFIX.len();

        for &byte in &self.page.as_slice()[..KEY_BYTES] {
            buf[offset] = HEX_DIGITS[(byte >> 4) as usize];
            buf[offset + 1] = HEX_DIGITS[(byte & 0x0F) as usize];
            offset += 2;
        }

        buf[offset..offset + HEXKEY_SUFFIX.len()].copy_from_slice(HEXKEY_SUFFIX);
        offset + HEXKEY_SUFFIX.len()
    }
}

impl fmt::Debug for CipherKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CipherKey")
            .field("bits", &(KEY_BYTES * 8))
            .field("redacted", &true)
            .finish()
    }
}
