//! Embeds the icon and version resource (assets/kraxwire.rc) into kraxwire.exe on Windows GNU
//! targets, so the taskbar button, Explorer and shortcuts show the Kraxwire icon. winit's
//! window icon alone only sets the small (title bar) icon. On every target it also exports the
//! build line (`KRAX_BUILD_DATE`, `KRAX_GIT_REV`).

use std::env;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    build_line();
    println!("cargo:rerun-if-changed=assets/kraxwire.rc");
    println!("cargo:rerun-if-changed=assets/kraxwire.ico");
    println!("cargo:rerun-if-changed=assets/kraxwire.manifest");
    println!("cargo:rerun-if-env-changed=WINDRES");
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
    let out = PathBuf::from(env::var("OUT_DIR").unwrap()).join("kraxwire-res.o");
    let status = Command::new(&windres)
        .current_dir("assets")
        .args(["--input", "kraxwire.rc", "--output-format=coff", "--output"])
        .arg(&out)
        .arg(format!("-DKRAX_VER_MAJOR={major}"))
        .arg(format!("-DKRAX_VER_MINOR={minor}"))
        .arg(format!("-DKRAX_VER_PATCH={patch}"))
        .arg(format!("-DKRAX_VER_STR=\\\"{ver}\\\""))
        .status()
        .unwrap_or_else(|e| panic!("run {windres}: {e} (set WINDRES to the MinGW windres)"));
    assert!(status.success(), "{windres} failed on assets/kraxwire.rc");
    // An object file on the link line is always linked (unlike archive members).
    println!("cargo:rustc-link-arg-bins={}", out.display());
}

/// `KRAX_BUILD_DATE` (UTC, YYYY-MM-DD) and `KRAX_GIT_REV` (short commit) for the status bar
/// and About, in the style of the kruxsys.com footer (`BUILD 2026-12-05 REV 6bc43a9679`).
/// Both fall back to "dev" outside a git checkout.
fn build_line() {
    let git = |args: &[&str]| {
        Command::new("git")
            .args(args)
            .output()
            .ok()
            .filter(|o| o.status.success())
            .and_then(|o| String::from_utf8(o.stdout).ok())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    };
    let rev = git(&["rev-parse", "--short=7", "HEAD"]).unwrap_or_else(|| "dev".into());
    // The commit date, so a rebuild of the same commit gives the same line.
    let date = git(&["show", "-s", "--format=%cs", "HEAD"]).unwrap_or_else(|| "dev".into());
    println!("cargo:rustc-env=KRAX_GIT_REV={rev}");
    println!("cargo:rustc-env=KRAX_BUILD_DATE={date}");
    if let Some(head) = git(&["rev-parse", "--git-path", "HEAD"]) {
        println!("cargo:rerun-if-changed={head}");
        if let Some(r) = git(&["symbolic-ref", "-q", "HEAD"]) {
            if let Some(p) = git(&["rev-parse", "--git-path", &r]) {
                println!("cargo:rerun-if-changed={p}");
            }
        }
    }
}
