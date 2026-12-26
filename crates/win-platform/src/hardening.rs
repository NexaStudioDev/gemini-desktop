//! Startup process hardening and WER configuration (ADR-005).
//!
//! Applies `SetErrorMode`, `WerSetFlags`, and the `SetProcessMitigationPolicy`
//! controls validated in `spike5-mitigations-wer` without panicking on partial
//! failure so callers can record exact Win32 error codes via `core-logging`.

use std::mem::size_of;
use std::ptr;

use windows_sys::Win32::Foundation::{GetLastError, SetLastError};
use windows_sys::Win32::System::Diagnostics::Debug::{
    SEM_FAILCRITICALERRORS, SEM_NOGPFAULTERRORBOX, SEM_NOOPENFILEERRORBOX, SetErrorMode,
};
use windows_sys::Win32::System::ErrorReporting::{
    WER_FAULT_REPORTING_DISABLE_SNAPSHOT_CRASH, WER_FAULT_REPORTING_DISABLE_SNAPSHOT_HANG,
    WER_FAULT_REPORTING_FLAG_DISABLE_THREAD_SUSPENSION, WER_FAULT_REPORTING_FLAG_NO_HEAP_ON_QUEUE,
    WER_FAULT_REPORTING_FLAG_NOHEAP, WER_FAULT_REPORTING_NO_UI, WerSetFlags,
};
use windows_sys::Win32::System::SystemServices::{
    PROCESS_MITIGATION_IMAGE_LOAD_POLICY, PROCESS_MITIGATION_IMAGE_LOAD_POLICY_0,
    PROCESS_MITIGATION_REDIRECTION_TRUST_POLICY, PROCESS_MITIGATION_REDIRECTION_TRUST_POLICY_0,
    PROCESS_MITIGATION_STRICT_HANDLE_CHECK_POLICY, PROCESS_MITIGATION_STRICT_HANDLE_CHECK_POLICY_0,
};
use windows_sys::Win32::System::Threading::{
    PROCESS_MITIGATION_POLICY, ProcessImageLoadPolicy, ProcessRedirectionTrustPolicy,
    ProcessStrictHandleCheckPolicy, SetProcessMitigationPolicy,
};

use crate::mitigations::{self, PolicyResult};

/// `SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX` (`0x00008003`).
pub const ERROR_MODE_MASK: u32 =
    SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX;

/// Combined WER flags verified in ADR-005 (`0x000001E5`).
pub const WER_FLAGS_MASK: u32 = WER_FAULT_REPORTING_NO_UI
    | WER_FAULT_REPORTING_FLAG_NOHEAP
    | WER_FAULT_REPORTING_FLAG_NO_HEAP_ON_QUEUE
    | WER_FAULT_REPORTING_DISABLE_SNAPSHOT_CRASH
    | WER_FAULT_REPORTING_DISABLE_SNAPSHOT_HANG
    | WER_FAULT_REPORTING_FLAG_DISABLE_THREAD_SUSPENSION;

/// `NoRemoteImages (0x1) | NoLowMandatoryLabelImages (0x2) | PreferSystem32Images (0x4)`.
pub const IMAGE_LOAD_POLICY_FLAGS: u32 = 0x7;

/// `EnforceRedirectionTrust (0x1)`.
pub const REDIRECTION_TRUST_FLAGS: u32 = 0x1;

/// `RaiseExceptionOnInvalidHandleReference (0x1) | HandleExceptionsPermanentlyEnabled (0x2)`.
pub const STRICT_HANDLE_CHECK_FLAGS: u32 = 0x3;

/// Controls which startup mitigations are requested.
#[derive(Clone, Copy, Debug)]
pub struct HardeningConfig {
    pub enable_redirection_trust: bool,
    pub enable_extension_point_disable: bool,
    pub image_load_flags: Option<u32>,
    pub enable_font_disable: bool,
    pub enable_strict_handle_check: bool,
    pub enable_dynamic_code_disable: bool,
}

impl Default for HardeningConfig {
    fn default() -> Self {
        Self {
            enable_redirection_trust: true,
            enable_extension_point_disable: true,
            image_load_flags: Some(IMAGE_LOAD_POLICY_FLAGS),
            enable_font_disable: true,
            enable_strict_handle_check: true,
            enable_dynamic_code_disable: true,
        }
    }
}

/// Captured return values from startup hardening so failures are never silent.
#[derive(Clone, Debug)]
pub struct HardeningReport {
    pub previous_error_mode: u32,
    pub error_mode_after: u32,
    pub error_mode_last_error: u32,
    pub wer_hresult: i32,
    pub wer_last_error: u32,
    pub policies: Vec<PolicyResult>,
}

impl HardeningReport {
    pub fn all_succeeded(&self) -> bool {
        self.error_mode_after == ERROR_MODE_MASK
            && self.wer_hresult >= 0
            && self.policies.iter().all(PolicyResult::success)
    }
}

/// Apply `SetErrorMode`, `WerSetFlags`, and all configured process mitigations.
pub fn apply_startup_hardening(config: HardeningConfig) -> HardeningReport {
    // SAFETY: `SetErrorMode` and `WerSetFlags` accept bitmask scalars with no
    // pointer preconditions.
    let (previous_error_mode, error_mode_after, error_mode_last_error) = unsafe {
        SetLastError(0);
        let previous = SetErrorMode(ERROR_MODE_MASK);
        let last_error = GetLastError();
        let after = SetErrorMode(ERROR_MODE_MASK);
        (previous, after, last_error)
    };

    // SAFETY: `WER_FLAGS_MASK` is the exact SDK bitmask verified in ADR-005.
    let (wer_hresult, wer_last_error) = unsafe {
        SetLastError(0);
        let hr = WerSetFlags(WER_FLAGS_MASK);
        let last_error = GetLastError();
        (hr, last_error)
    };

    let mut policies = Vec::with_capacity(6);

    if config.enable_redirection_trust {
        let policy = PROCESS_MITIGATION_REDIRECTION_TRUST_POLICY {
            Anonymous: PROCESS_MITIGATION_REDIRECTION_TRUST_POLICY_0 {
                Flags: REDIRECTION_TRUST_FLAGS,
            },
        };
        policies.push(apply_policy(
            "ProcessRedirectionTrustPolicy",
            ProcessRedirectionTrustPolicy,
            REDIRECTION_TRUST_FLAGS,
            &policy,
        ));
    }

    if config.enable_extension_point_disable {
        policies.push(mitigations::extension_point_disable());
    }

    if let Some(flags) = config.image_load_flags {
        let policy = PROCESS_MITIGATION_IMAGE_LOAD_POLICY {
            Anonymous: PROCESS_MITIGATION_IMAGE_LOAD_POLICY_0 { Flags: flags },
        };
        policies.push(apply_policy(
            "ProcessImageLoadPolicy",
            ProcessImageLoadPolicy,
            flags,
            &policy,
        ));
    }

    if config.enable_font_disable {
        policies.push(mitigations::font_disable());
    }

    if config.enable_strict_handle_check {
        let policy = PROCESS_MITIGATION_STRICT_HANDLE_CHECK_POLICY {
            Anonymous: PROCESS_MITIGATION_STRICT_HANDLE_CHECK_POLICY_0 {
                Flags: STRICT_HANDLE_CHECK_FLAGS,
            },
        };
        policies.push(apply_policy(
            "ProcessStrictHandleCheckPolicy",
            ProcessStrictHandleCheckPolicy,
            STRICT_HANDLE_CHECK_FLAGS,
            &policy,
        ));
    }

    if config.enable_dynamic_code_disable {
        policies.push(mitigations::dynamic_code_disable());
    }

    HardeningReport {
        previous_error_mode,
        error_mode_after,
        error_mode_last_error,
        wer_hresult,
        wer_last_error,
        policies,
    }
}

fn apply_policy<T>(
    policy_name: &'static str,
    policy_id: PROCESS_MITIGATION_POLICY,
    flags: u32,
    policy: &T,
) -> PolicyResult {
    // SAFETY: `policy` references an initialized `PROCESS_MITIGATION_*` struct
    // matching `policy_id` with exact length `size_of::<T>()` for this call.
    let (ok, last_error) = unsafe {
        SetLastError(0);
        let rc =
            SetProcessMitigationPolicy(policy_id, ptr::from_ref(policy).cast(), size_of::<T>());
        let last_error = GetLastError();
        (rc != 0, last_error)
    };
    PolicyResult {
        policy: policy_name,
        flags,
        ok,
        last_error,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masks_and_defaults_match_adr_005() {
        assert_eq!(ERROR_MODE_MASK, 0x0000_8003);
        assert_eq!(WER_FLAGS_MASK, 0x0000_01E5);
        assert_eq!(IMAGE_LOAD_POLICY_FLAGS, 0x0000_0007);
        assert_eq!(REDIRECTION_TRUST_FLAGS, 0x0000_0001);
        assert_eq!(STRICT_HANDLE_CHECK_FLAGS, 0x0000_0003);

        let cfg = HardeningConfig::default();
        assert!(cfg.enable_redirection_trust);
        assert!(cfg.enable_extension_point_disable);
        assert_eq!(cfg.image_load_flags, Some(0x7));
        assert!(cfg.enable_font_disable);
        assert!(cfg.enable_strict_handle_check);
        assert!(cfg.enable_dynamic_code_disable);
    }

    #[test]
    fn report_all_succeeded_checks_every_field() {
        let ok = HardeningReport {
            previous_error_mode: 0,
            error_mode_after: ERROR_MODE_MASK,
            error_mode_last_error: 0,
            wer_hresult: 0,
            wer_last_error: 0,
            policies: vec![PolicyResult {
                policy: "ProcessFontDisablePolicy",
                flags: 0x1,
                ok: true,
                last_error: 0,
            }],
        };
        assert!(ok.all_succeeded());

        let bad_wer = HardeningReport {
            wer_hresult: -1,
            ..ok.clone()
        };
        assert!(!bad_wer.all_succeeded());

        let bad_mode = HardeningReport {
            error_mode_after: 0,
            ..ok
        };
        assert!(!bad_mode.all_succeeded());
    }
}
