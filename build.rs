//! Build script: capture build-time facts the binary reports via `--version-full`.
//!
//! `--version-full` used to print `env!("CARGO_PKG_RUST_VERSION", "1.70+")` as the
//! "Rust Version". That is the crate's MSRV, not the compiler that produced the
//! binary (and the second `env!` argument is the *error message* shown when the
//! variable is missing, not a fallback value). The real compiler version is only
//! knowable at build time, so it is captured here.
//!
//! No dependencies: `rustc -vV` is invoked directly and every failure degrades to
//! "unknown" rather than breaking the build.

use std::process::Command;

fn main() {
    // Re-run only when the build script itself changes; the compiler version is
    // captured per build anyway because cargo re-runs the script on toolchain change.
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=RUSTC");

    let rustc = std::env::var("RUSTC").unwrap_or_else(|_| "rustc".to_string());
    let version = Command::new(rustc)
        .arg("--version")
        .output()
        .ok()
        .filter(|out| out.status.success())
        .and_then(|out| String::from_utf8(out.stdout).ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".to_string());

    println!("cargo:rustc-env=BUILD_RUSTC_VERSION={version}");

    let target = std::env::var("TARGET").unwrap_or_else(|_| "unknown".to_string());
    println!("cargo:rustc-env=BUILD_TARGET={target}");
}
