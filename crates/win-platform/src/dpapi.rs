//! Minimal Win32 DPAPI wrapper (current-user scope, non-interactive).
//!
//! Uses `CRYPTPROTECT_UI_FORBIDDEN` with `pPromptStruct = NULL` and never sets
//! `CRYPTPROTECT_LOCAL_MACHINE`. Unprotected plaintext is copied directly into
//! a locked, WER-excluded page and the DPAPI buffer is volatile-zeroed before
//! calling `LocalFree`.

use std::fmt;
use std::ptr;
use std::sync::atomic::{Ordering, compiler_fence};

use windows_sys::Win32::Foundation::{GetLastError, LocalFree, SetLastError};
use windows_sys::Win32::Security::Cryptography::{
    CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
};

use crate::excluded_memory::ExcludedSecretPage;

/// Errors returned by DPAPI protect/unprotect operations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DpapiError {
    EmptyInput,
    InputTooLarge,
    LengthMismatch { expected: usize, actual: usize },
    ProtectFailed { last_error: u32 },
    UnprotectFailed { last_error: u32 },
    NullOutput,
    Memory(String),
}

impl fmt::Display for DpapiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyInput => write!(f, "DPAPI input must not be empty"),
            Self::InputTooLarge => write!(f, "DPAPI input exceeds u32::MAX bytes"),
            Self::LengthMismatch { expected, actual } => {
                write!(
                    f,
                    "DPAPI output length mismatch: expected {expected}, got {actual}"
                )
            }
            Self::ProtectFailed { last_error } => {
                write!(f, "CryptProtectData failed with GetLastError={last_error}")
            }
            Self::UnprotectFailed { last_error } => {
                write!(
                    f,
                    "CryptUnprotectData failed with GetLastError={last_error}"
                )
            }
            Self::NullOutput => write!(f, "DPAPI returned a null output buffer"),
            Self::Memory(msg) => write!(f, "excluded memory allocation failed: {msg}"),
        }
    }
}

impl std::error::Error for DpapiError {}

struct LocalAllocGuard {
    ptr: *mut u8,
    len: usize,
    wipe_on_drop: bool,
}

impl Drop for LocalAllocGuard {
    fn drop(&mut self) {
        if self.ptr.is_null() {
            return;
        }
        if self.wipe_on_drop && self.len > 0 {
            // SAFETY: `self.ptr` points to a valid writable DPAPI allocation of `self.len` bytes.
            unsafe {
                for offset in 0..self.len {
                    ptr::write_volatile(self.ptr.add(offset), 0u8);
                }
            }
            compiler_fence(Ordering::SeqCst);
        }
        // SAFETY: `self.ptr` was allocated by DPAPI (`LocalAlloc`) and is freed exactly once.
        unsafe {
            let _ = LocalFree(self.ptr.cast());
        }
    }
}

fn make_input_blob(bytes: &[u8]) -> Result<CRYPT_INTEGER_BLOB, DpapiError> {
    let cb_data = u32::try_from(bytes.len()).map_err(|_| DpapiError::InputTooLarge)?;
    Ok(CRYPT_INTEGER_BLOB {
        cbData: cb_data,
        pbData: bytes.as_ptr().cast_mut(),
    })
}

/// Protect `plaintext` under the current Windows user's DPAPI master key.
pub fn protect_user_scope(plaintext: &[u8], entropy: &[u8]) -> Result<Vec<u8>, DpapiError> {
    if plaintext.is_empty() {
        return Err(DpapiError::EmptyInput);
    }

    let data_in = make_input_blob(plaintext)?;
    let entropy_blob = make_input_blob(entropy)?;
    let entropy_ptr = if entropy.is_empty() {
        ptr::null()
    } else {
        &entropy_blob
    };
    let mut data_out = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: ptr::null_mut(),
    };

    // SAFETY: Input pointers stay valid for the duration of the call; `pvReserved`
    // and `pPromptStruct` are null per non-interactive DPAPI contract.
    let (ok, last_error) = unsafe {
        SetLastError(0);
        let rc = CryptProtectData(
            &data_in,
            ptr::null(),
            entropy_ptr,
            ptr::null(),
            ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut data_out,
        );
        (rc != 0, GetLastError())
    };
    if !ok {
        return Err(DpapiError::ProtectFailed { last_error });
    }
    if data_out.pbData.is_null() {
        return Err(DpapiError::NullOutput);
    }

    let out_len = data_out.cbData as usize;
    let _guard = LocalAllocGuard {
        ptr: data_out.pbData,
        len: out_len,
        wipe_on_drop: false,
    };

    // SAFETY: `data_out.pbData` is valid for `out_len` bytes until `_guard` drops.
    let ciphertext = unsafe { std::slice::from_raw_parts(data_out.pbData, out_len) }.to_vec();
    Ok(ciphertext)
}

/// Unprotect `ciphertext` directly into a locked, WER-excluded page and verify its exact length.
pub fn unprotect_user_scope_into_page(
    ciphertext: &[u8],
    entropy: &[u8],
    expected_len: usize,
) -> Result<ExcludedSecretPage, DpapiError> {
    if ciphertext.is_empty() {
        return Err(DpapiError::EmptyInput);
    }

    let data_in = make_input_blob(ciphertext)?;
    let entropy_blob = make_input_blob(entropy)?;
    let entropy_ptr = if entropy.is_empty() {
        ptr::null()
    } else {
        &entropy_blob
    };
    let mut data_out = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: ptr::null_mut(),
    };

    // SAFETY: Input pointers stay valid for the duration of the call; `ppszDataDescr`,
    // `pvReserved`, and `pPromptStruct` are null per non-interactive DPAPI contract.
    let (ok, last_error) = unsafe {
        SetLastError(0);
        let rc = CryptUnprotectData(
            &data_in,
            ptr::null_mut(),
            entropy_ptr,
            ptr::null(),
            ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut data_out,
        );
        (rc != 0, GetLastError())
    };
    if !ok {
        return Err(DpapiError::UnprotectFailed { last_error });
    }
    if data_out.pbData.is_null() {
        return Err(DpapiError::NullOutput);
    }

    let out_len = data_out.cbData as usize;
    let _guard = LocalAllocGuard {
        ptr: data_out.pbData,
        len: out_len,
        wipe_on_drop: true,
    };
    if out_len != expected_len {
        return Err(DpapiError::LengthMismatch {
            expected: expected_len,
            actual: out_len,
        });
    }

    let mut page = ExcludedSecretPage::allocate(expected_len)
        .map_err(|e| DpapiError::Memory(e.to_string()))?;
    // SAFETY: `data_out.pbData` is valid for `expected_len` bytes until `_guard` drops.
    let plain = unsafe { std::slice::from_raw_parts(data_out.pbData, expected_len) };
    page.as_mut_slice()[..expected_len].copy_from_slice(plain);
    Ok(page)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dpapi_roundtrip_and_rejects_wrong_entropy() {
        let secret = [0x5Au8; 32];
        let entropy = b"gemini-desktop/test-entropy/v1";
        let blob = protect_user_scope(&secret, entropy).expect("protect secret");
        assert_ne!(blob.as_slice(), secret.as_slice());

        let page =
            unprotect_user_scope_into_page(&blob, entropy, secret.len()).expect("unprotect secret");
        assert_eq!(&page.as_slice()[..secret.len()], &secret);

        let err = unprotect_user_scope_into_page(&blob, b"wrong-entropy", secret.len())
            .err()
            .expect("wrong entropy must fail");
        assert!(matches!(err, DpapiError::UnprotectFailed { .. }));
    }

    #[test]
    fn rejects_empty_input() {
        assert_eq!(protect_user_scope(&[], b"e"), Err(DpapiError::EmptyInput));
        assert_eq!(
            unprotect_user_scope_into_page(&[], b"e", 32).err(),
            Some(DpapiError::EmptyInput)
        );
    }
}
