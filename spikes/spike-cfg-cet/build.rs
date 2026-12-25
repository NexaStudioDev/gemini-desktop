use std::env;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=c/cfg_cet.c");

    let target_env = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    let mut build = cc::Build::new();
    build.file("c/cfg_cet.c").warnings(true);

    if target_env == "msvc" {
        // Compile the C translation unit with Control Flow Guard enabled and
        // make sure the final link always requests /guard:cf and CETCOMPAT,
        // even when built outside the CI workflow.
        build.flag("/guard:cf");
        println!("cargo:rustc-link-arg=/guard:cf");
        println!("cargo:rustc-link-arg=/CETCOMPAT");
    }

    build.compile("spike4_cfg_cet");
}
