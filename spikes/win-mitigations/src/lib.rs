//! Shared `SetProcessMitigationPolicy` probes for Spike 1 and Spike 5.
//!
//! Every call resets the thread's last-error to 0 first, invokes Win32 exactly
//! once, and captures `GetLastError()` immediately after the call so the log
//! shows the real BOOL/GetLastError pair for each policy.

use std::fmt;
use std::mem::size_of;

use windows_sys::Win32::Foundation::{GetLastError, SetLastError};
use windows_sys::Win32::System::SystemServices::{
    PROCESS_MITIGATION_DYNAMIC_CODE_POLICY, PROCESS_MITIGATION_DYNAMIC_CODE_POLICY_0,
    PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY,
    PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY_0, PROCESS_MITIGATION_FONT_DISABLE_POLICY,
    PROCESS_MITIGATION_FONT_DISABLE_POLICY_0,
};
use windows_sys::Win32::System::Threading::{
    PROCESS_MITIGATION_POLICY, ProcessDynamicCodePolicy, ProcessExtensionPointDisablePolicy,
    ProcessFontDisablePolicy, SetProcessMitigationPolicy,
};

/// Result of a single `SetProcessMitigationPolicy` invocation.
#[derive(Clone, Copy, Debug)]
pub struct PolicyResult {
    pub policy: &'static str,
    /// Raw `Flags` value written into the policy structure.
    pub flags: u32,
    /// BOOL returned by `SetProcessMitigationPolicy`.
    pub ok: bool,
    /// `GetLastError()` captured right after the call (after `SetLastError(0)`).
    pub last_error: u32,
}

impl PolicyResult {
    pub fn success(&self) -> bool {
        self.ok
    }
}

impl fmt::Display for PolicyResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "SetProcessMitigationPolicy({}, flags=0x{:08X}) -> BOOL={} GetLastError={} (0x{:08X})",
            self.policy,
            self.flags,
            i32::from(self.ok),
            self.last_error,
            self.last_error
        )
    }
}

// PROCESS_MITIGATION_FONT_DISABLE_POLICY layout (winnt.h):
//   DisableATMFD:1 | DisableNonSystemFonts:1 | AuditOnly:1 | EnableApplyToChildProcess:1 | reserved
// We only set DisableNonSystemFonts (0x2); DisableATMFD is not supported on
// Windows 10 1903+ and would make the whole call fail on the target machine.
const FONT_DISABLE_NON_SYSTEM_FONTS: u32 = 0x2;

// PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY: DisableExtensionPoints:1
const EXTENSION_POINT_DISABLE: u32 = 0x1;

// PROCESS_MITIGATION_DYNAMIC_CODE_POLICY: ProhibitDynamicCode:1 (opt-out/audit bits 0)
const DYNAMIC_CODE_PROHIBIT: u32 = 0x1;

/// Apply `ProcessFontDisablePolicy` with `DisableNonSystemFonts = 1`.
pub fn font_disable() -> PolicyResult {
    let policy = PROCESS_MITIGATION_FONT_DISABLE_POLICY {
        Anonymous: PROCESS_MITIGATION_FONT_DISABLE_POLICY_0 {
            Flags: FONT_DISABLE_NON_SYSTEM_FONTS,
        },
    };
    call(
        "ProcessFontDisablePolicy",
        ProcessFontDisablePolicy,
        FONT_DISABLE_NON_SYSTEM_FONTS,
        (&raw const policy).cast(),
        size_of::<PROCESS_MITIGATION_FONT_DISABLE_POLICY>(),
    )
}

/// Apply `ProcessExtensionPointDisablePolicy` with `DisableExtensionPoints = 1`.
pub fn extension_point_disable() -> PolicyResult {
    let policy = PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY {
        Anonymous: PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY_0 {
            Flags: EXTENSION_POINT_DISABLE,
        },
    };
    call(
        "ProcessExtensionPointDisablePolicy",
        ProcessExtensionPointDisablePolicy,
        EXTENSION_POINT_DISABLE,
        (&raw const policy).cast(),
        size_of::<PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY>(),
    )
}

/// Apply `ProcessDynamicCodePolicy` with `ProhibitDynamicCode = 1`.
pub fn dynamic_code_disable() -> PolicyResult {
    let policy = PROCESS_MITIGATION_DYNAMIC_CODE_POLICY {
        Anonymous: PROCESS_MITIGATION_DYNAMIC_CODE_POLICY_0 {
            Flags: DYNAMIC_CODE_PROHIBIT,
        },
    };
    call(
        "ProcessDynamicCodePolicy",
        ProcessDynamicCodePolicy,
        DYNAMIC_CODE_PROHIBIT,
        (&raw const policy).cast(),
        size_of::<PROCESS_MITIGATION_DYNAMIC_CODE_POLICY>(),
    )
}

fn call(
    policy_name: &'static str,
    policy_id: PROCESS_MITIGATION_POLICY,
    flags: u32,
    buffer: *const core::ffi::c_void,
    length: usize,
) -> PolicyResult {
    // SAFETY: `buffer` points to a stack-allocated policy structure of
    // `length` bytes that lives for the duration of the call.
    unsafe {
        SetLastError(0);
        let ok = SetProcessMitigationPolicy(policy_id, buffer, length);
        let last_error = GetLastError();
        PolicyResult {
            policy: policy_name,
            flags,
            ok: ok != 0,
            last_error,
        }
    }
}
