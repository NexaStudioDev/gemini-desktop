//! Win32 message-only window (`HWND_MESSAGE`) and message loop for `WM_HOTKEY`
//! and future tray-icon events.

use std::fmt;
use std::ptr;

use windows_sys::Win32::Foundation::{GetLastError, HWND, LPARAM, LRESULT, SetLastError, WPARAM};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GetMessageW, HWND_MESSAGE,
    MSG, PostQuitMessage, RegisterClassW, TranslateMessage, WM_HOTKEY, WNDCLASSW,
};

const WINDOW_CLASS_NAME: &[u16] = &[
    b'G' as u16,
    b'e' as u16,
    b'm' as u16,
    b'i' as u16,
    b'n' as u16,
    b'i' as u16,
    b'M' as u16,
    b's' as u16,
    b'g' as u16,
    b'W' as u16,
    b'n' as u16,
    b'd' as u16,
    0,
];

/// Errors returned by message-only window creation or the Win32 message loop.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MessageLoopError {
    ModuleHandleFailed(u32),
    RegisterClassFailed(u32),
    CreateWindowFailed(u32),
    GetMessageFailed(u32),
}

impl fmt::Display for MessageLoopError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::ModuleHandleFailed(e) => write!(f, "GetModuleHandleW failed: GetLastError={e}"),
            Self::RegisterClassFailed(e) => write!(f, "RegisterClassW failed: GetLastError={e}"),
            Self::CreateWindowFailed(e) => write!(f, "CreateWindowExW failed: GetLastError={e}"),
            Self::GetMessageFailed(e) => write!(f, "GetMessageW returned -1: GetLastError={e}"),
        }
    }
}

impl std::error::Error for MessageLoopError {}

/// RAII handle for a hidden `HWND_MESSAGE` window owned by the calling thread.
pub struct MessageWindow {
    hwnd: HWND,
}

impl MessageWindow {
    /// Create a message-only window on the calling thread.
    pub fn create() -> Result<Self, MessageLoopError> {
        // SAFETY: Passing NULL returns the module handle of the current executable.
        let instance = unsafe {
            SetLastError(0);
            GetModuleHandleW(ptr::null())
        };
        if instance.is_null() {
            // SAFETY: Reads thread-local Win32 error code.
            return Err(MessageLoopError::ModuleHandleFailed(unsafe {
                GetLastError()
            }));
        }

        // SAFETY: `WNDCLASSW` is a plain Win32 C struct where all-zero is a valid initial state.
        let mut wc: WNDCLASSW = unsafe { std::mem::zeroed() };
        wc.lpfnWndProc = Some(def_window_proc);
        wc.hInstance = instance;
        wc.lpszClassName = WINDOW_CLASS_NAME.as_ptr();

        // SAFETY: `wc` is properly initialized and `WINDOW_CLASS_NAME` is NUL-terminated UTF-16.
        // Error 1410 (ERROR_CLASS_ALREADY_EXISTS) is expected if created more than once.
        let atom = unsafe {
            SetLastError(0);
            RegisterClassW(&wc)
        };
        if atom == 0 {
            let err = unsafe { GetLastError() };
            const ERROR_CLASS_ALREADY_EXISTS: u32 = 1410;
            if err != ERROR_CLASS_ALREADY_EXISTS {
                return Err(MessageLoopError::RegisterClassFailed(err));
            }
        }

        // SAFETY: `HWND_MESSAGE` creates a message-only window; pointers are valid for the call.
        let hwnd = unsafe {
            SetLastError(0);
            CreateWindowExW(
                0,
                WINDOW_CLASS_NAME.as_ptr(),
                WINDOW_CLASS_NAME.as_ptr(),
                0,
                0,
                0,
                0,
                0,
                HWND_MESSAGE,
                ptr::null_mut(),
                instance,
                ptr::null(),
            )
        };
        if hwnd.is_null() {
            // SAFETY: Reads thread-local Win32 error code.
            return Err(MessageLoopError::CreateWindowFailed(unsafe {
                GetLastError()
            }));
        }

        Ok(Self { hwnd })
    }

    pub fn hwnd(&self) -> HWND {
        self.hwnd
    }

    /// Run a blocking Win32 message loop until `WM_QUIT` or `GetMessageW` error (`-1`).
    ///
    /// Calls `on_hotkey(hotkey_id)` whenever `WM_HOTKEY` is received.
    pub fn run_until_quit<F>(&self, mut on_hotkey: F) -> Result<(), MessageLoopError>
    where
        F: FnMut(i32),
    {
        // SAFETY: `MSG` is a plain Win32 C struct where all-zero is a valid initial state.
        let mut msg: MSG = unsafe { std::mem::zeroed() };
        loop {
            // SAFETY: `msg` is valid and `hwnd = NULL` retrieves all messages for the thread.
            let status = unsafe {
                SetLastError(0);
                GetMessageW(&mut msg, ptr::null_mut(), 0, 0)
            };
            match status {
                -1 => {
                    // SAFETY: Reads thread-local Win32 error code.
                    return Err(MessageLoopError::GetMessageFailed(unsafe {
                        GetLastError()
                    }));
                }
                0 => return Ok(()),
                _ => {
                    if msg.message == WM_HOTKEY {
                        #[allow(clippy::cast_possible_truncation)]
                        on_hotkey(msg.wParam as i32);
                    }
                    // SAFETY: `msg` was populated by a successful `GetMessageW` call.
                    unsafe {
                        let _ = TranslateMessage(&msg);
                        let _ = DispatchMessageW(&msg);
                    }
                }
            }
        }
    }
}

impl Drop for MessageWindow {
    fn drop(&mut self) {
        if !self.hwnd.is_null() {
            // SAFETY: `self.hwnd` was created by `CreateWindowExW` on this thread.
            unsafe {
                let _ = DestroyWindow(self.hwnd);
            }
        }
    }
}

/// Signal the calling thread's message loop to exit cleanly.
pub fn post_quit(exit_code: i32) {
    // SAFETY: Scalar Win32 call affecting only the calling thread's queue.
    unsafe {
        PostQuitMessage(exit_code);
    }
}

unsafe extern "system" fn def_window_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    // SAFETY: Standard forwarding to Win32 default window procedure.
    unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn message_window_starts_and_exits_on_post_quit() {
        let win = MessageWindow::create().expect("create HWND_MESSAGE window");
        assert!(!win.hwnd().is_null());
        post_quit(0);
        let mut hits = 0usize;
        win.run_until_quit(|_| hits += 1).expect("clean quit");
        assert_eq!(hits, 0);
    }
}
