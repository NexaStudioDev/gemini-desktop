//! DPAPI-protected master key envelope and domain-separated subkey derivation (ADR-003).
//!
//! Envelope layout (little-endian):
//! - `[0..8]`   Magic `b"GMDKENV1"`
//! - `[8]`      Format version (`1`)
//! - `[9]`      Protection scheme (`1 = DPAPI current-user scope`)
//! - `[10..42]` Non-secret random HKDF salt (32 bytes; also bound into DPAPI entropy)
//! - `[42..46]` Ciphertext byte length (`u32`)
//! - `[46..]`   DPAPI-protected 32-byte master key blob

use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::path::Path;

use aws_lc_rs::rand;
use secrecy::SecretBox;
use win_platform::dpapi::{protect_user_scope, unprotect_user_scope_into_page};
use win_platform::excluded_memory::ExcludedSecretPage;
use zeroize::Zeroizing;

use crate::error::CryptoError;
use crate::kdf::{KEY_BYTES, SALT_BYTES, derive_key_into};

pub const ENVELOPE_MAGIC: &[u8; 8] = b"GMDKENV1";
pub const ENVELOPE_VERSION: u8 = 1;
pub const PROTECTION_DPAPI_USER: u8 = 1;
pub const MAX_ENVELOPE_BYTES: usize = 16 * 1024;
const HEADER_LEN: usize = 8 + 1 + 1 + SALT_BYTES + 4;

const DPAPI_ENTROPY_PREFIX: &[u8] = b"gemini-desktop/dpapi/master-key/v1\0";

/// Standard HKDF domain label for the SQLite3MC ChaCha20 database key.
pub const DOMAIN_DB_CHACHA20: &str = "gemini-desktop/v1/storage/sqlite3mc-chacha20";

/// Master key kept inside a locked, WER-excluded page alongside its envelope salt.
pub struct MasterKey {
    page: ExcludedSecretPage,
    salt: [u8; SALT_BYTES],
}

impl MasterKey {
    /// Generate a fresh random 256-bit master key and 256-bit HKDF salt.
    pub fn generate() -> Result<Self, CryptoError> {
        let mut salt = [0u8; SALT_BYTES];
        rand::fill(&mut salt).map_err(|_| CryptoError::RandomFailed)?;

        let mut page = ExcludedSecretPage::allocate(KEY_BYTES)
            .map_err(|e| CryptoError::Memory(e.to_string()))?;
        rand::fill(&mut page.as_mut_slice()[..KEY_BYTES]).map_err(|_| CryptoError::RandomFailed)?;

        Ok(Self { page, salt })
    }

    /// Seal this master key into a versioned DPAPI envelope bound to `self.salt`.
    pub fn seal_dpapi(&self) -> Result<Vec<u8>, CryptoError> {
        let entropy = build_dpapi_entropy(&self.salt);
        let blob = protect_user_scope(&self.page.as_slice()[..KEY_BYTES], &entropy)?;
        let blob_len = u32::try_from(blob.len()).map_err(|_| CryptoError::EnvelopeTooLarge)?;

        let total = HEADER_LEN + blob.len();
        if total > MAX_ENVELOPE_BYTES {
            return Err(CryptoError::EnvelopeTooLarge);
        }

        let mut out = Vec::with_capacity(total);
        out.extend_from_slice(ENVELOPE_MAGIC);
        out.push(ENVELOPE_VERSION);
        out.push(PROTECTION_DPAPI_USER);
        out.extend_from_slice(&self.salt);
        out.extend_from_slice(&blob_len.to_le_bytes());
        out.extend_from_slice(&blob);
        Ok(out)
    }

    /// Open a versioned DPAPI envelope directly into a locked, WER-excluded page.
    pub fn open_dpapi(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() > MAX_ENVELOPE_BYTES {
            return Err(CryptoError::EnvelopeTooLarge);
        }
        if bytes.len() < HEADER_LEN {
            return Err(CryptoError::TruncatedEnvelope);
        }
        if &bytes[..8] != ENVELOPE_MAGIC {
            return Err(CryptoError::InvalidEnvelopeMagic);
        }
        let version = bytes[8];
        if version != ENVELOPE_VERSION {
            return Err(CryptoError::UnsupportedEnvelopeVersion(version));
        }
        let scheme = bytes[9];
        if scheme != PROTECTION_DPAPI_USER {
            return Err(CryptoError::UnsupportedProtectionScheme(scheme));
        }

        let mut salt = [0u8; SALT_BYTES];
        salt.copy_from_slice(&bytes[10..10 + SALT_BYTES]);

        let len_bytes: [u8; 4] = bytes[42..46]
            .try_into()
            .map_err(|_| CryptoError::TruncatedEnvelope)?;
        let blob_len = u32::from_le_bytes(len_bytes) as usize;
        let expected_total = HEADER_LEN
            .checked_add(blob_len)
            .ok_or(CryptoError::TruncatedEnvelope)?;
        if bytes.len() != expected_total {
            return Err(CryptoError::LengthMismatch {
                expected: expected_total,
                actual: bytes.len(),
            });
        }

        let entropy = build_dpapi_entropy(&salt);
        let page = unprotect_user_scope_into_page(&bytes[HEADER_LEN..], &entropy, KEY_BYTES)?;
        Ok(Self { page, salt })
    }

    /// Load an existing DPAPI envelope from `path`, or create and atomically persist a new one.
    pub fn load_or_create(path: &Path) -> Result<Self, CryptoError> {
        match OpenOptions::new().read(true).open(path) {
            Ok(file) => {
                let mut buf = Vec::new();
                file.take((MAX_ENVELOPE_BYTES + 1) as u64)
                    .read_to_end(&mut buf)?;
                Self::open_dpapi(&buf)
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {
                let key = Self::generate()?;
                let sealed = key.seal_dpapi()?;
                write_envelope_atomically(path, &sealed)?;
                Ok(key)
            }
            Err(err) => Err(CryptoError::Io(err)),
        }
    }

    /// Derive a 256-bit subkey directly into a locked, WER-excluded page.
    pub fn derive_key_page(&self, domain: &str) -> Result<ExcludedSecretPage, CryptoError> {
        let master_ref: &[u8; KEY_BYTES] = self.page.as_slice()[..KEY_BYTES]
            .try_into()
            .map_err(|_| CryptoError::KdfFailed)?;
        let mut dest = ExcludedSecretPage::allocate(KEY_BYTES)
            .map_err(|e| CryptoError::Memory(e.to_string()))?;
        let out_ref: &mut [u8; KEY_BYTES] = (&mut dest.as_mut_slice()[..KEY_BYTES])
            .try_into()
            .map_err(|_| CryptoError::KdfFailed)?;
        derive_key_into(master_ref, &self.salt, domain, out_ref)?;
        Ok(dest)
    }

    /// Derive a 256-bit subkey wrapped in `secrecy::SecretBox` for non-page consumers.
    pub fn derive_secret_box(
        &self,
        domain: &str,
    ) -> Result<SecretBox<[u8; KEY_BYTES]>, CryptoError> {
        let master_ref: &[u8; KEY_BYTES] = self.page.as_slice()[..KEY_BYTES]
            .try_into()
            .map_err(|_| CryptoError::KdfFailed)?;
        let mut derive_err: Option<CryptoError> = None;
        let boxed = SecretBox::init_with_mut(|slot: &mut [u8; KEY_BYTES]| {
            if let Err(err) = derive_key_into(master_ref, &self.salt, domain, slot) {
                derive_err = Some(err);
            }
        });
        if let Some(err) = derive_err {
            return Err(err);
        }
        Ok(boxed)
    }

    /// Pass the derived 256-bit key to `f` via a zeroizing stack buffer.
    pub fn with_derived_key<R>(
        &self,
        domain: &str,
        f: impl FnOnce(&[u8; KEY_BYTES]) -> R,
    ) -> Result<R, CryptoError> {
        let master_ref: &[u8; KEY_BYTES] = self.page.as_slice()[..KEY_BYTES]
            .try_into()
            .map_err(|_| CryptoError::KdfFailed)?;
        let mut tmp = Zeroizing::new([0u8; KEY_BYTES]);
        derive_key_into(master_ref, &self.salt, domain, &mut tmp)?;
        Ok(f(&tmp))
    }
}

impl fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MasterKey")
            .field("bits", &(KEY_BYTES * 8))
            .field("scheme", &PROTECTION_DPAPI_USER)
            .field("redacted", &true)
            .finish()
    }
}

fn build_dpapi_entropy(salt: &[u8; SALT_BYTES]) -> Vec<u8> {
    let mut entropy = Vec::with_capacity(DPAPI_ENTROPY_PREFIX.len() + SALT_BYTES);
    entropy.extend_from_slice(DPAPI_ENTROPY_PREFIX);
    entropy.extend_from_slice(salt);
    entropy
}

fn write_envelope_atomically(path: &Path, bytes: &[u8]) -> Result<(), CryptoError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }

    let mut suffix = [0u8; 8];
    rand::fill(&mut suffix).map_err(|_| CryptoError::RandomFailed)?;
    let mut hex = String::with_capacity(16);
    for b in suffix {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }

    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("key.env");
    let tmp_path = path.with_file_name(format!("{file_name}.tmp.{hex}"));

    let write_res = (|| -> Result<(), CryptoError> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp_path, path)?;
        Ok(())
    })();

    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res
}
