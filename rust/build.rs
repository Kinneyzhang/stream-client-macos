use std::env;
use std::path::PathBuf;

fn main() {
    println!("cargo:rerun-if-env-changed=OPUS_LIB_DIR");

    let candidate_dirs = [
        env::var("OPUS_LIB_DIR").ok().map(PathBuf::from),
        Some(PathBuf::from("/opt/homebrew/opt/opus/lib")),
        Some(PathBuf::from("/usr/local/opt/opus/lib")),
        Some(PathBuf::from("/opt/homebrew/lib")),
        Some(PathBuf::from("/usr/local/lib")),
    ];

    for dir in candidate_dirs.into_iter().flatten() {
        let static_lib = dir.join("libopus.a");
        if static_lib.exists() {
            println!("cargo:rustc-link-search=native={}", dir.display());
            println!("cargo:rustc-link-lib=static=opus");
            return;
        }
    }

    // Fallback to dynamic opus if static archive is unavailable.
    println!("cargo:rustc-link-search=native=/opt/homebrew/lib");
    println!("cargo:rustc-link-search=native=/usr/local/lib");
    println!("cargo:rustc-link-lib=dylib=opus");
}
