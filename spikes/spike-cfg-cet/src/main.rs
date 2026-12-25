//! Spike 4: verify that the MSVC toolchain accepts `/guard:cf` on C code and
//! `/guard:cf /CETCOMPAT` at link time for a `+crt-static` Rust binary.
//!
//! The binary calls the CFG-instrumented C functions (direct and indirect),
//! writes `spike4-cfg-cet.log` next to the executable, and exits non-zero if
//! the results are wrong. Inspect the PE with `dumpbin /HEADERS` and
//! `dumpbin /LOADCONFIG` (the CI workflow uploads both).

use std::env;
use std::fs;
use std::io::Write;
use std::path::PathBuf;

unsafe extern "C" {
    fn spike4_add(a: u32, b: u32) -> u32;
    fn spike4_indirect_add(a: u32, b: u32) -> u32;
}

fn main() {
    let exe = env::current_exe().expect("current_exe failed");
    let dir = exe
        .parent()
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    let log_path = dir.join("spike4-cfg-cet.log");

    let (a, b) = (20u32, 22u32);
    // SAFETY: both symbols come from c/cfg_cet.c linked into this binary and
    // take/return plain u32 values with the C ABI.
    let direct = unsafe { spike4_add(a, b) };
    let indirect = unsafe { spike4_indirect_add(a, b) };
    let ok = direct == 42 && indirect == 42;

    let mut text = String::new();
    text.push_str("=== Spike 4: CFG/CET spike ===\n");
    text.push_str(&format!("exe={}\n", exe.display()));
    text.push_str(&format!("spike4_add({a}, {b}) = {direct} (expected 42)\n"));
    text.push_str(&format!(
        "spike4_indirect_add({a}, {b}) = {indirect} (expected 42)\n"
    ));
    text.push_str(&format!("verdict={}\n", if ok { "PASS" } else { "FAIL" }));

    print!("{text}");
    if let Err(error) = fs::write(&log_path, &text) {
        eprintln!("spike4: cannot write {}: {error}", log_path.display());
    }
    if let Ok(mut file) = fs::OpenOptions::new().append(true).open(&log_path) {
        let _ = writeln!(file, "log={}", log_path.display());
    }

    if !ok {
        std::process::exit(1);
    }
}
