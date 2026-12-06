//! Settings → "Check for updates" (1.2.0). The check asks the release server the updater uses
//! (`updater.json` written by the installer, else the built-in site) for the newest stable
//! setup and compares versions. "Install" starts `kraxwire-update.exe` from the install folder
//! elevated; it downloads, verifies the SHA-256 and installs silently, then restarts the app.

use kraxwire_update::{config, manifest, version::Version};

use crate::web::Http;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateState {
    Checking,
    UpToDate(String),
    Available(String),
    Error(String),
}

impl UpdateState {
    pub fn text(&self) -> String {
        match self {
            UpdateState::Checking => "Checking\u{2026}".into(),
            UpdateState::UpToDate(v) => format!("Up to date ({v})"),
            UpdateState::Available(v) => format!("Update available: {v}"),
            UpdateState::Error(e) => format!("Update check failed: {e}"),
        }
    }
}

/// The release server: `%ProgramData%\Kraxwire\updates\updater.json` when it names one, else
/// [`config::DEFAULT_SITE`].
pub fn site() -> String {
    let file = std::env::var_os("ProgramData")
        .map(|d| std::path::PathBuf::from(d).join(r"Kraxwire\updates\updater.json"));
    file.and_then(|f| std::fs::read(f).ok())
        .and_then(|b| config::Config::parse(&b).ok())
        .and_then(|c| c.site)
        .unwrap_or_else(|| config::DEFAULT_SITE.to_string())
}

/// The version endpoint of `site`.
pub fn version_url(site: &str) -> String {
    format!(
        "{}/api/v1/version?channel=stable&arch=x64-setup",
        site.trim_end_matches('/')
    )
}

/// Compare the server's manifest with the running version.
pub fn evaluate(current: &str, status: u16, body: &[u8]) -> UpdateState {
    if status != 200 {
        return UpdateState::Error(format!("the release server answered HTTP {status}"));
    }
    let m = match manifest::parse(body) {
        Ok(m) => m,
        Err(e) => return UpdateState::Error(e),
    };
    match (Version::parse(&m.version), Version::parse(current)) {
        (Some(latest), Some(cur)) if latest > cur => UpdateState::Available(m.version),
        (Some(_), Some(_)) => UpdateState::UpToDate(current.to_string()),
        _ => UpdateState::Error(format!("cannot compare {} with {current}", m.version)),
    }
}

/// Run the check (call it off the UI thread).
pub fn check(http: &mut dyn Http, site: &str) -> UpdateState {
    match http.request("GET", &version_url(site), &[], None) {
        Ok((status, body)) => evaluate(env!("CARGO_PKG_VERSION"), status, &body),
        Err(e) => UpdateState::Error(e),
    }
}

/// Start the updater elevated from the install folder.
#[cfg(windows)]
pub fn install() -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let upd = exe
        .parent()
        .map(|d| d.join("kraxwire-update.exe"))
        .filter(|p| p.exists())
        .ok_or("kraxwire-update.exe is not next to kraxwire.exe (portable copy?)")?;
    kraxwire_win::security::run_elevated(&upd.to_string_lossy(), "")
        .map_err(|e| format!("could not start the updater: {e}"))
}

#[cfg(not(windows))]
pub fn install() -> Result<(), String> {
    Err("updates are installed on Windows only".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manifest(v: &str) -> Vec<u8> {
        format!(
            r#"{{"version":"{v}","channel":"stable","arch":"x64-setup","download_url":"/downloads/{v}/Kraxwire-{v}-setup.exe","sha256":"{}","size":5}}"#,
            "a".repeat(64)
        )
        .into_bytes()
    }

    #[test]
    fn newer_same_and_broken_answers() {
        assert_eq!(
            evaluate("1.2.0", 200, &manifest("1.2.1")),
            UpdateState::Available("1.2.1".into())
        );
        assert_eq!(
            evaluate("1.2.0", 200, &manifest("1.2.0")),
            UpdateState::UpToDate("1.2.0".into())
        );
        assert_eq!(
            evaluate("1.2.0", 200, &manifest("1.1.1")),
            UpdateState::UpToDate("1.2.0".into())
        );
        assert!(matches!(
            evaluate("1.2.0", 404, b"nope"),
            UpdateState::Error(e) if e.contains("404")
        ));
        assert!(matches!(
            evaluate("1.2.0", 200, b"{"),
            UpdateState::Error(_)
        ));
        assert_eq!(
            UpdateState::Available("1.2.1".into()).text(),
            "Update available: 1.2.1"
        );
        assert_eq!(
            version_url("https://kraxwire.kruxsys.com/"),
            "https://kraxwire.kruxsys.com/api/v1/version?channel=stable&arch=x64-setup"
        );
    }

    #[test]
    fn the_demo_server_is_up_to_date() {
        let mut h = crate::web::DemoHttp;
        assert_eq!(
            check(&mut h, "https://kraxwire.kruxsys.com"),
            UpdateState::UpToDate(env!("CARGO_PKG_VERSION").into())
        );
    }
}
