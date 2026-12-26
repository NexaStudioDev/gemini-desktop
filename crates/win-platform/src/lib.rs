pub mod dpapi;
pub mod excluded_memory;
pub mod hardening;
pub mod hotkey;
pub mod mitigations;

#[cfg(test)]
mod tests {
    use super::mitigations::PolicyResult;

    #[test]
    fn policy_result_formats_bool_and_hex_error() {
        let ok = PolicyResult {
            policy: "ProcessFontDisablePolicy",
            flags: 0x1,
            ok: true,
            last_error: 0,
        };
        assert!(ok.success());
        assert_eq!(
            ok.to_string(),
            "SetProcessMitigationPolicy(ProcessFontDisablePolicy, flags=0x00000001) -> BOOL=1 GetLastError=0 (0x00000000)"
        );

        let err = PolicyResult {
            policy: "ProcessDynamicCodePolicy",
            flags: 0x1,
            ok: false,
            last_error: 5,
        };
        assert!(!err.success());
        assert!(
            err.to_string()
                .contains("BOOL=0 GetLastError=5 (0x00000005)")
        );
    }
}
pub mod message_loop;
