use std::env;

fn main() {
    let source_dir = sqlite3mc_src::source_dir();
    let source = source_dir.join(sqlite3mc_src::SOURCE_FILE);
    println!("cargo:rerun-if-changed={}", source.display());
    println!("cargo:rerun-if-changed=build.rs");

    let target_env = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    let mut build = cc::Build::new();
    build
        .file(&source)
        .include(source_dir)
        .warnings(false)
        .static_crt(true);

    if target_env == "msvc" {
        // Instrument the SQLite3MC C amalgamation with Control Flow Guard (ADR-005).
        build.flag("/guard:cf");
    }

    build.compile("sqlite3mc");

    // Windows system libraries used by the amalgamation:
    // - advapi32: legacy SystemFunction036 (RtlGenRandom) entropy fallback.
    // - bcrypt:   BCryptGenRandom, the default Windows entropy source.
    println!("cargo:rustc-link-lib=advapi32");
    println!("cargo:rustc-link-lib=bcrypt");
}
