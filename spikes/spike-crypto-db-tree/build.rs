//! Compiles the vendored SQLite3MC 2.8.0 amalgamation (SQLite 3.54.1) as a
//! static C library with the default flags (no `?key=` URI shortcuts or
//! compile-time options are needed).

fn main() {
    let source_dir = sqlite3mc_src::source_dir();
    let source = source_dir.join(sqlite3mc_src::SOURCE_FILE);
    println!("cargo:rerun-if-changed={}", source.display());
    println!("cargo:rerun-if-changed=build.rs");

    cc::Build::new()
        .file(&source)
        .include(source_dir)
        .warnings(false)
        .static_crt(true)
        .compile("sqlite3mc");

    // Windows system libraries used by the amalgamation:
    // - advapi32: legacy SystemFunction036 (RtlGenRandom) entropy fallback.
    // - bcrypt:   BCryptGenRandom, the default Windows entropy source.
    println!("cargo:rustc-link-lib=advapi32");
    println!("cargo:rustc-link-lib=bcrypt");
}
