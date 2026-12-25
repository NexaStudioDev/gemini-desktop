//! Spike 5: Windows 10 19044 WER / error-mode / memory-exclusion / mitigation
//! probes. Every call logs its exact BOOL, HRESULT and GetLastError (the thread
//! last-error is reset to 0 immediately before each call and read immediately
//! after it) both to stdout and to `spike5-19044.log` next to the executable.
//!
//! `ProcessDynamicCodePolicy` is only exercised when `--test-dyn-code` is
//! passed on the command line, because prohibiting dynamic code can break
//! emulators/JITs/older GPU drivers that we still need to probe normally.

use std::env;
use std::fs::File;
use std::io::{self, Write};
use std::mem::size_of;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use windows_sys::Win32::Foundation::{GetLastError, SetLastError};
use windows_sys::Win32::System::Diagnostics::Debug::{
    SEM_FAILCRITICALERRORS, SEM_NOGPFAULTERRORBOX, SEM_NOOPENFILEERRORBOX, SetErrorMode,
};
use windows_sys::Win32::System::ErrorReporting::{
    WER_FAULT_REPORTING_DISABLE_SNAPSHOT_CRASH, WER_FAULT_REPORTING_DISABLE_SNAPSHOT_HANG,
    WER_FAULT_REPORTING_FLAG_DISABLE_THREAD_SUSPENSION, WER_FAULT_REPORTING_FLAG_NO_HEAP_ON_QUEUE,
    WER_FAULT_REPORTING_FLAG_NOHEAP, WER_FAULT_REPORTING_NO_UI, WerRegisterExcludedMemoryBlock,
    WerSetFlags, WerUnregisterExcludedMemoryBlock,
};
use windows_sys::Win32::System::Memory::{
    MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_READWRITE, VirtualAlloc, VirtualFree, VirtualLock,
    VirtualUnlock,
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

const LOG_FILE: &str = "spike5-19044.log";

struct Reporter {
    file: File,
    path: PathBuf,
}

impl Reporter {
    fn new(path: PathBuf) -> io::Result<Self> {
        let file = File::create(&path)?;
        Ok(Self { file, path })
    }

    fn line(&mut self, message: impl AsRef<str>) {
        let message = message.as_ref();
        println!("{message}");
        if let Err(error) = writeln!(self.file, "{message}").and_then(|()| self.file.flush()) {
            eprintln!("spike5: cannot write {}: {error}", self.path.display());
        }
    }
}

fn hr_text(label: &str, hr: i32, last_error: u32) -> String {
    format!(
        "{label} -> HRESULT=0x{hr:08X} (SUCCEEDED={}) GetLastError={last_error} (0x{last_error:08X})",
        hr >= 0
    )
}

fn bool_text(label: &str, ok: bool, last_error: u32) -> String {
    format!(
        "{label} -> BOOL={} GetLastError={last_error} (0x{last_error:08X})",
        i32::from(ok)
    )
}

fn probe_error_mode(reporter: &mut Reporter) {
    // 1) SetErrorMode: returns the previous process error mode (not a BOOL).
    //    Call it twice so the second call also shows that the mask stuck.
    let mask = SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX;
    unsafe {
        SetLastError(0);
        let previous = SetErrorMode(mask);
        let last_error = GetLastError();
        reporter.line(format!(
            "SetErrorMode(mask=0x{mask:08X} [SEM_FAILCRITICALERRORS=0x{:X}|SEM_NOGPFAULTERRORBOX=0x{:X}|SEM_NOOPENFILEERRORBOX=0x{:X}]) -> previous_mode=0x{previous:08X} GetLastError={last_error} (0x{last_error:08X})",
            SEM_FAILCRITICALERRORS, SEM_NOGPFAULTERRORBOX, SEM_NOOPENFILEERRORBOX
        ));

        SetLastError(0);
        let before_second = SetErrorMode(mask);
        let last_error = GetLastError();
        reporter.line(format!(
            "SetErrorMode(mask=0x{mask:08X}) [#2 read-back] -> previous_mode=0x{before_second:08X} (expected 0x{mask:08X}) GetLastError={last_error} (0x{last_error:08X})"
        ));
    }
}

fn probe_wer_flags(reporter: &mut Reporter) {
    // 2) WerSetFlags: one call per verified SDK flag, then all combined.
    let entries: [(&str, u32); 6] = [
        ("WER_FAULT_REPORTING_NO_UI", WER_FAULT_REPORTING_NO_UI),
        (
            "WER_FAULT_REPORTING_FLAG_NOHEAP",
            WER_FAULT_REPORTING_FLAG_NOHEAP,
        ),
        (
            "WER_FAULT_REPORTING_FLAG_NO_HEAP_ON_QUEUE",
            WER_FAULT_REPORTING_FLAG_NO_HEAP_ON_QUEUE,
        ),
        (
            "WER_FAULT_REPORTING_DISABLE_SNAPSHOT_CRASH",
            WER_FAULT_REPORTING_DISABLE_SNAPSHOT_CRASH,
        ),
        (
            "WER_FAULT_REPORTING_DISABLE_SNAPSHOT_HANG",
            WER_FAULT_REPORTING_DISABLE_SNAPSHOT_HANG,
        ),
        (
            "WER_FAULT_REPORTING_FLAG_DISABLE_THREAD_SUSPENSION",
            WER_FAULT_REPORTING_FLAG_DISABLE_THREAD_SUSPENSION,
        ),
    ];

    let mut combined = 0u32;
    for (name, value) in entries {
        combined |= value;
        unsafe {
            SetLastError(0);
            let hr = WerSetFlags(value);
            let last_error = GetLastError();
            reporter.line(hr_text(
                &format!("WerSetFlags(0x{value:08X} = {name})"),
                hr,
                last_error,
            ));
        }
    }

    unsafe {
        SetLastError(0);
        let hr = WerSetFlags(combined);
        let last_error = GetLastError();
        reporter.line(hr_text(
            &format!("WerSetFlags(0x{combined:08X} = all six flags combined)"),
            hr,
            last_error,
        ));
    }
}

fn probe_excluded_memory(reporter: &mut Reporter) {
    // 3) VirtualAlloc -> VirtualLock -> WerRegisterExcludedMemoryBlock ->
    //    WerUnregisterExcludedMemoryBlock -> VirtualUnlock -> VirtualFree.
    //    Unregister is never skipped before freeing the block.
    const SIZE: usize = 4096;

    let ptr = unsafe {
        SetLastError(0);
        let ptr = VirtualAlloc(
            std::ptr::null(),
            SIZE,
            MEM_COMMIT | MEM_RESERVE,
            PAGE_READWRITE,
        );
        let last_error = GetLastError();
        reporter.line(format!(
            "VirtualAlloc(size={SIZE}, MEM_COMMIT|MEM_RESERVE, PAGE_READWRITE) -> ptr=0x{:X} GetLastError={last_error} (0x{last_error:08X})",
            ptr as usize
        ));
        ptr
    };

    if ptr.is_null() {
        reporter.line(
            "memory probe: VirtualAlloc failed; cannot run lock/register/unregister/unlock/free",
        );
        return;
    }

    unsafe {
        SetLastError(0);
        let locked = VirtualLock(ptr, SIZE);
        let last_error = GetLastError();
        reporter.line(bool_text(
            &format!("VirtualLock(size={SIZE})"),
            locked != 0,
            last_error,
        ));

        SetLastError(0);
        let hr = WerRegisterExcludedMemoryBlock(ptr, SIZE as u32);
        let last_error = GetLastError();
        reporter.line(hr_text(
            &format!("WerRegisterExcludedMemoryBlock(size={SIZE})"),
            hr,
            last_error,
        ));

        SetLastError(0);
        let hr = WerUnregisterExcludedMemoryBlock(ptr);
        let last_error = GetLastError();
        reporter.line(hr_text(
            "WerUnregisterExcludedMemoryBlock()",
            hr,
            last_error,
        ));

        SetLastError(0);
        let unlocked = VirtualUnlock(ptr, SIZE);
        let last_error = GetLastError();
        reporter.line(bool_text(
            &format!("VirtualUnlock(size={SIZE})"),
            unlocked != 0,
            last_error,
        ));

        SetLastError(0);
        let freed = VirtualFree(ptr, 0, MEM_RELEASE);
        let last_error = GetLastError();
        reporter.line(bool_text(
            "VirtualFree(MEM_RELEASE)",
            freed != 0,
            last_error,
        ));
    }
}

/// # Safety
/// `policy` must point to a valid `PROCESS_MITIGATION_*` structure matching
/// `policy_id` and at least `size_of::<T>()` bytes long.
unsafe fn set_policy<T>(
    reporter: &mut Reporter,
    label: &str,
    policy_id: PROCESS_MITIGATION_POLICY,
    flags: u32,
    policy: &T,
) {
    let (ok, last_error) = unsafe {
        SetLastError(0);
        let ok = SetProcessMitigationPolicy(policy_id, (policy as *const T).cast(), size_of::<T>());
        let last_error = GetLastError();
        (ok != 0, last_error)
    };
    reporter.line(format!(
        "{}",
        bool_text(
            &format!("SetProcessMitigationPolicy({label}, flags=0x{flags:08X})"),
            ok,
            last_error
        )
    ));
}

fn probe_mitigation_policies(reporter: &mut Reporter, test_dyn_code: bool) {
    // 4) SetProcessMitigationPolicy probes. Never aborts: every return value
    //    and GetLastError is reported and execution continues.
    let redirection = PROCESS_MITIGATION_REDIRECTION_TRUST_POLICY {
        Anonymous: PROCESS_MITIGATION_REDIRECTION_TRUST_POLICY_0 { Flags: 0x1 },
    };
    unsafe {
        set_policy(
            reporter,
            "ProcessRedirectionTrustPolicy [EnforceRedirectionTrust]",
            ProcessRedirectionTrustPolicy,
            0x1,
            &redirection,
        );
    }

    reporter.line(spike_win_mitigations::extension_point_disable().to_string());

    // ProcessImageLoadPolicy: add one flag at a time (0x1 -> 0x3 -> 0x7).
    for (flags, label) in [
        (0x1u32, "ProcessImageLoadPolicy [NoRemoteImages]"),
        (
            0x3u32,
            "ProcessImageLoadPolicy [+NoLowMandatoryLabelImages]",
        ),
        (0x7u32, "ProcessImageLoadPolicy [+PreferSystem32Images]"),
    ] {
        let policy = PROCESS_MITIGATION_IMAGE_LOAD_POLICY {
            Anonymous: PROCESS_MITIGATION_IMAGE_LOAD_POLICY_0 { Flags: flags },
        };
        unsafe {
            set_policy(reporter, label, ProcessImageLoadPolicy, flags, &policy);
        }
    }

    reporter.line(spike_win_mitigations::font_disable().to_string());

    let strict_handle = PROCESS_MITIGATION_STRICT_HANDLE_CHECK_POLICY {
        Anonymous: PROCESS_MITIGATION_STRICT_HANDLE_CHECK_POLICY_0 { Flags: 0x3 },
    };
    unsafe {
        set_policy(
            reporter,
            "ProcessStrictHandleCheckPolicy [RaiseExceptionOnInvalidHandleReference|HandleExceptionsPermanentlyEnabled]",
            ProcessStrictHandleCheckPolicy,
            0x3,
            &strict_handle,
        );
    }

    if test_dyn_code {
        reporter.line(spike_win_mitigations::dynamic_code_disable().to_string());
    } else {
        reporter.line(
            "ProcessDynamicCodePolicy: SKIPPED (pass --test-dyn-code to apply ProhibitDynamicCode=1)",
        );
    }
}

fn main() {
    let test_dyn_code = env::args().skip(1).any(|arg| arg == "--test-dyn-code");
    let exe = env::current_exe().expect("current_exe failed");
    let dir = exe
        .parent()
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    let log_path = dir.join(LOG_FILE);

    let mut reporter = match Reporter::new(log_path.clone()) {
        Ok(reporter) => reporter,
        Err(error) => {
            eprintln!("spike5: cannot create {}: {error}", log_path.display());
            std::process::exit(2);
        }
    };

    let unix_seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    reporter.line("=== Spike 5: WER / error-mode / excluded-memory / mitigation probes ===");
    reporter.line(format!("exe={}", exe.display()));
    reporter.line(format!("log={}", log_path.display()));
    reporter.line(format!("pid={}", std::process::id()));
    reporter.line(format!("unix_seconds={unix_seconds}"));
    reporter.line(format!("test_dyn_code={test_dyn_code}"));

    reporter.line("");
    reporter.line("--- (1) SetErrorMode ---");
    probe_error_mode(&mut reporter);

    reporter.line("");
    reporter.line("--- (2) WerSetFlags ---");
    probe_wer_flags(&mut reporter);

    reporter.line("");
    reporter.line("--- (3) Excluded memory block ---");
    probe_excluded_memory(&mut reporter);

    reporter.line("");
    reporter.line("--- (4) SetProcessMitigationPolicy ---");
    probe_mitigation_policies(&mut reporter, test_dyn_code);

    reporter.line("");
    reporter.line("=== Spike 5 complete (process did not crash) ===");
}
