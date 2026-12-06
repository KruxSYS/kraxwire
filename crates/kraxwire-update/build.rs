//! Embeds the Kraxwire icon, the version resource and an asInvoker manifest
//! (assets/kraxwire-update.rc) into kraxwire-update.exe on Windows GNU targets, like
//! crates/kraxwire/build.rs does for the GUI.

use std::env;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=assets/kraxwire-update.rc");
    println!("cargo:rerun-if-changed=assets/kraxwire-update.manifest");
    println!("cargo:rerun-if-changed=../kraxwire/assets/kraxwire.ico");
    println!("cargo:rerun-if-env-changed=WINDRES");
    println!("cargo:rerun-if-env-changed=KRAXWIRE_UPDATE_SITE");
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows")
        || env::var("CARGO_CFG_TARGET_ENV").as_deref() != Ok("gnu")
    {
        return;
    }
    let arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap();
    let windres = env::var("WINDRES").unwrap_or_else(|_| {
        let prefix = if arch == "x86" { "i686" } else { "x86_64" };
        format!("{prefix}-w64-mingw32-windres")
    });
    let ver = env::var("CARGO_PKG_VERSION").unwrap();
    let mut parts = ver.split(['.', '-']).map(|p| p.parse::<u16>().unwrap_or(0));
    let (major, minor, patch) = (
        parts.next().unwrap_or(0),
        parts.next().unwrap_or(0),
        parts.next().unwrap_or(0),
    );
    let out = PathBuf::from(env::var("OUT_DIR").unwrap()).join("kraxwire-update-res.o");
    let status = Command::new(&windres)
        .current_dir("assets")
        .args([
            "--input",
            "kraxwire-update.rc",
            "--output-format=coff",
            "--output",
        ])
        .arg(&out)
        .arg(format!("-DKRAX_VER_MAJOR={major}"))
        .arg(format!("-DKRAX_VER_MINOR={minor}"))
        .arg(format!("-DKRAX_VER_PATCH={patch}"))
        .arg(format!("-DKRAX_VER_STR=\\\"{ver}\\\""))
        .status()
        .unwrap_or_else(|e| panic!("run {windres}: {e} (set WINDRES to the MinGW windres)"));
    assert!(
        status.success(),
        "{windres} failed on assets/kraxwire-update.rc"
    );
    println!("cargo:rustc-link-arg-bins={}", out.display());
}
