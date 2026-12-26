//! Locked, WER-excluded memory pages for sensitive key material (ADR-003, ADR-005).
//!
//! Sequence on allocation: `VirtualAlloc` -> `VirtualLock` ->
//! `WerRegisterExcludedMemoryBlock`. Sequence on drop: volatile zeroize ->
//! `WerUnregisterExcludedMemoryBlock` -> `VirtualUnlock` -> `VirtualFree`.

use std::ffi::c_void;
use std::fmt;
use std::ptr::NonNull;
use std::sync::atomic::{Ordering, compiler_fence};

use windows_sys::Win32::Foundation::{GetLastError, SetLastError};
use windows_sys::Win32::System::ErrorReporting::{
    WerRegisterExcludedMemoryBlock, WerUnregisterExcludedMemoryBlock,
};
use windows_sys::Win32::System::Memory::{
    MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_READWRITE, VirtualAlloc, VirtualFree, VirtualLock,
    VirtualUnlock,
};

/// Standard Windows x64 virtual memory page size in bytes.
pub const PAGE_SIZE: usize = 4096;

/// Errors returned while creating an `ExcludedSecretPage`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExcludedMemoryError {
    InvalidSize,
    AllocFailed { last_error: u32 },
    LockFailed { last_error: u32 },
    WerRegisterFailed { hresult: i32, last_error: u32 },
}

impl fmt::Display for ExcludedMemoryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::InvalidSize => write!(f, "excluded memory size must be non-zero and fit in u32"),
            Self::AllocFailed { last_error } => {
                write!(f, "VirtualAlloc failed with GetLastError={last_error}")
            }
            Self::LockFailed { last_error } => {
                write!(f, "VirtualLock failed with GetLastError={last_error}")
            }
            Self::WerRegisterFailed {
                hresult,
                last_error,
            } => write!(
                f,
                "WerRegisterExcludedMemoryBlock failed: HRESULT=0x{hresult:08X} err={last_error}"
            ),
        }
    }
}

impl std::error::Error for ExcludedMemoryError {}

/// Round a non-zero byte request up to a multiple of `PAGE_SIZE`.
pub fn align_to_page(requested_bytes: usize) -> Option<usize> {
    if requested_bytes == 0 {
        return None;
    }
    requested_bytes.checked_next_multiple_of(PAGE_SIZE)
}

/// Unique read/write page locked in RAM and excluded from WER crash dumps.
pub struct ExcludedSecretPage {
    ptr: NonNull<c_void>,
    len: usize,
}

// SAFETY: `ExcludedSecretPage` exclusively owns its `VirtualAlloc` region and
// exposes `&mut [u8]` only through `&mut self` without interior mutability.
unsafe impl Send for ExcludedSecretPage {}
// SAFETY: Shared references only allow immutable reads of the owned buffer.
unsafe impl Sync for ExcludedSecretPage {}

impl ExcludedSecretPage {
    /// Allocate at least one page, lock it in working set, and register it with WER.
    pub fn allocate(requested_bytes: usize) -> Result<Self, ExcludedMemoryError> {
        let len = align_to_page(requested_bytes).ok_or(ExcludedMemoryError::InvalidSize)?;
        let len_u32 = u32::try_from(len).map_err(|_| ExcludedMemoryError::InvalidSize)?;

        // SAFETY: Passing NULL requests a new committed/reserved RW region of `len` bytes.
        let (raw_ptr, alloc_err) = unsafe {
            SetLastError(0);
            let p = VirtualAlloc(
                std::ptr::null(),
                len,
                MEM_COMMIT | MEM_RESERVE,
                PAGE_READWRITE,
            );
            (p, GetLastError())
        };
        let ptr = NonNull::new(raw_ptr).ok_or(ExcludedMemoryError::AllocFailed {
            last_error: alloc_err,
        })?;

        // SAFETY: `ptr` owns a committed `len`-byte region from `VirtualAlloc`.
        let (locked, lock_err) = unsafe {
            SetLastError(0);
            let ok = VirtualLock(ptr.as_ptr(), len);
            (ok != 0, GetLastError())
        };
        if !locked {
            // SAFETY: Allocation succeeded and is neither locked nor WER-registered.
            unsafe {
                let _ = VirtualFree(ptr.as_ptr(), 0, MEM_RELEASE);
            }
            return Err(ExcludedMemoryError::LockFailed {
                last_error: lock_err,
            });
        }

        // SAFETY: `ptr` is valid, locked, and spans exactly `len_u32` bytes.
        let (hr, wer_err) = unsafe {
            SetLastError(0);
            let hr = WerRegisterExcludedMemoryBlock(ptr.as_ptr().cast_const(), len_u32);
            (hr, GetLastError())
        };
        if hr < 0 {
            // SAFETY: Unregister is unnecessary because registration failed; unlock then free.
            unsafe {
                let _ = VirtualUnlock(ptr.as_ptr(), len);
                let _ = VirtualFree(ptr.as_ptr(), 0, MEM_RELEASE);
            }
            return Err(ExcludedMemoryError::WerRegisterFailed {
                hresult: hr,
                last_error: wer_err,
            });
        }

        Ok(Self { ptr, len })
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn as_slice(&self) -> &[u8] {
        // SAFETY: `self.ptr` is non-null, page-aligned, valid and initialized to zero by
        // `VirtualAlloc`, and uniquely owned for the lifetime of `self`.
        unsafe { std::slice::from_raw_parts(self.ptr.as_ptr().cast::<u8>(), self.len) }
    }

    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        // SAFETY: `&mut self` guarantees exclusive access to the committed `self.len` bytes.
        unsafe { std::slice::from_raw_parts_mut(self.ptr.as_ptr().cast::<u8>(), self.len) }
    }
}

impl fmt::Debug for ExcludedSecretPage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExcludedSecretPage")
            .field("len", &self.len)
            .field("redacted", &true)
            .finish()
    }
}

impl Drop for ExcludedSecretPage {
    fn drop(&mut self) {
        let base = self.ptr.as_ptr().cast::<u8>();
        for offset in 0..self.len {
            // SAFETY: `self.ptr` remains committed and writable until `VirtualFree` below.
            unsafe {
                std::ptr::write_volatile(base.add(offset), 0u8);
            }
        }
        compiler_fence(Ordering::SeqCst);

        // SAFETY: Both WER registration and working-set lock succeeded in `allocate`.
        unsafe {
            let _ = WerUnregisterExcludedMemoryBlock(self.ptr.as_ptr().cast_const());
            let _ = VirtualUnlock(self.ptr.as_ptr(), self.len);
            let _ = VirtualFree(self.ptr.as_ptr(), 0, MEM_RELEASE);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn align_to_page_handles_boundaries() {
        assert_eq!(align_to_page(0), None);
        assert_eq!(align_to_page(1), Some(PAGE_SIZE));
        assert_eq!(align_to_page(PAGE_SIZE), Some(PAGE_SIZE));
        assert_eq!(align_to_page(PAGE_SIZE + 1), Some(PAGE_SIZE * 2));
        assert_eq!(align_to_page(usize::MAX), None);
    }

    #[test]
    fn allocate_write_debug_redacts_and_drops_cleanly() {
        let mut page = ExcludedSecretPage::allocate(32).expect("excluded page allocation");
        assert_eq!(page.len(), PAGE_SIZE);
        assert!(page.as_slice().iter().all(|&b| b == 0));

        page.as_mut_slice()[..4].copy_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
        assert_eq!(&page.as_slice()[..4], &[0xDE, 0xAD, 0xBE, 0xEF]);

        let dbg = format!("{page:?}");
        assert!(dbg.contains("redacted: true"));
        assert!(!dbg.contains("222"));
    }
}
