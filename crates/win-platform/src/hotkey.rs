//! Minimal Win32 global hotkey wrapper over `RegisterHotKey` (ADR-006).
//!
//! Uses `windows-sys` 0.61.2 directly to avoid pulling a duplicate
//! `windows-sys` 0.59.0 tree through `global-hotkey`.

use std::fmt;
use std::ptr;

use windows_sys::Win32::Foundation::GetLastError;
use windows_sys::Win32::Foundation::HWND;
use windows_sys::Win32::Foundation::SetLastError;
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    HOT_KEY_MODIFIERS, MOD_ALT, MOD_CONTROL, MOD_NOREPEAT, MOD_SHIFT, MOD_WIN, RegisterHotKey,
    UnregisterHotKey,
};

/// Platform-independent hotkey modifier flags mapped to Win32 `MOD_*` bits.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Modifiers {
    pub alt: bool,
    pub control: bool,
    pub shift: bool,
    pub win: bool,
    pub no_repeat: bool,
}

impl Modifiers {
    pub const fn new() -> Self {
        Self {
            alt: false,
            control: false,
            shift: false,
            win: false,
            no_repeat: true,
        }
    }

    pub const fn to_win32(self) -> HOT_KEY_MODIFIERS {
        let mut flags: HOT_KEY_MODIFIERS = 0;
        if self.alt {
            flags |= MOD_ALT;
        }
        if self.control {
            flags |= MOD_CONTROL;
        }
        if self.shift {
            flags |= MOD_SHIFT;
        }
        if self.win {
            flags |= MOD_WIN;
        }
        if self.no_repeat {
            flags |= MOD_NOREPEAT;
        }
        flags
    }
}

/// Errors returned when registering or unregistering a global hotkey.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HotkeyError {
    InvalidId,
    RegisterFailed { id: i32, last_error: u32 },
}

impl fmt::Display for HotkeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::InvalidId => write!(f, "hotkey id must be in 0x0000..=0xBFFF"),
            Self::RegisterFailed { id, last_error } => {
                write!(
                    f,
                    "RegisterHotKey(id={id}) failed with GetLastError={last_error}"
                )
            }
        }
    }
}

impl std::error::Error for HotkeyError {}

/// RAII handle for a registered Win32 global hotkey.
///
/// The handle must be created and dropped on the same thread that runs the
/// message loop receiving `WM_HOTKEY`.
pub struct RegisteredHotkey {
    hwnd: HWND,
    id: i32,
}

impl RegisteredHotkey {
    /// Register a global hotkey on `hwnd` (or the current thread message queue
    /// when `hwnd` is null).
    ///
    /// # Safety
    /// If `hwnd` is non-null, it must be a valid window handle owned by the
    /// calling thread.
    pub unsafe fn register(
        hwnd: HWND,
        id: i32,
        modifiers: Modifiers,
        virtual_key: u32,
    ) -> Result<Self, HotkeyError> {
        if !(0x0000..=0xBFFF).contains(&id) {
            return Err(HotkeyError::InvalidId);
        }

        // SAFETY: Caller upholds `hwnd` validity; `id`, `modifiers`, and `virtual_key`
        // are scalar Win32 values.
        let (ok, last_error) = unsafe {
            SetLastError(0);
            let rc = RegisterHotKey(hwnd, id, modifiers.to_win32(), virtual_key);
            (rc != 0, GetLastError())
        };
        if !ok {
            return Err(HotkeyError::RegisterFailed { id, last_error });
        }

        Ok(Self { hwnd, id })
    }

    /// Convenience wrapper for thread-level hotkeys (`hwnd = NULL`).
    pub fn register_thread(
        id: i32,
        modifiers: Modifiers,
        virtual_key: u32,
    ) -> Result<Self, HotkeyError> {
        // SAFETY: Passing NULL binds the hotkey to the calling thread's message queue.
        unsafe { Self::register(ptr::null_mut(), id, modifiers, virtual_key) }
    }

    pub fn id(&self) -> i32 {
        self.id
    }
}

impl Drop for RegisteredHotkey {
    fn drop(&mut self) {
        // SAFETY: `self.hwnd` and `self.id` match a successful `RegisterHotKey` call.
        unsafe {
            let _ = UnregisterHotKey(self.hwnd, self.id);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn modifiers_map_to_expected_win32_bits() {
        let m = Modifiers {
            alt: true,
            control: true,
            shift: false,
            win: false,
            no_repeat: true,
        };
        assert_eq!(m.to_win32(), MOD_ALT | MOD_CONTROL | MOD_NOREPEAT);

        let none = Modifiers::default();
        assert_eq!(none.to_win32(), 0);
    }

    #[test]
    fn rejects_out_of_range_hotkey_ids() {
        assert_eq!(
            RegisteredHotkey::register_thread(-1, Modifiers::new(), 0x20).err(),
            Some(HotkeyError::InvalidId)
        );
        assert_eq!(
            RegisteredHotkey::register_thread(0xC000, Modifiers::new(), 0x20).err(),
            Some(HotkeyError::InvalidId)
        );
    }
}
