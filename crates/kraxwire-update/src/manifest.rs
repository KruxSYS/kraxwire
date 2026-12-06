//! The update manifest served at `/api/v1/version?channel=…&arch=x64-setup` (Screvia's
//! VersionInfo fields, written by `scripts/release_manifest.py`):
//!
//! ```json
//! {"version":"1.1.0","channel":"stable","arch":"x64-setup","released_at":"2026-12-06T00:00:00Z",
//!  "notes_md":"…","download_url":"/downloads/1.1.0/Kraxwire-1.1.0-setup.exe",
//!  "sha256":"…64 hex…","size":4567890,"min_supported":null}
//! ```
//!
//! Everything is validated before it is used: the download URL must be a site-relative
//! `/downloads/<version>/Kraxwire-<version>-setup.exe` (so a manifest can't point the updater at
//! another server, another folder or a zip), the SHA-256 is 64 hex digits and the size is sane.

use serde::Deserialize;

use crate::version::Version;

/// A setup larger than this is refused (1.1.0 is about 10 MB).
pub const MAX_SETUP_SIZE: u64 = 256 * 1024 * 1024;

#[derive(Debug, Clone, Deserialize)]
struct Raw {
    version: String,
    #[serde(default)]
    channel: Option<String>,
    #[serde(default)]
    arch: Option<String>,
    #[serde(default)]
    released_at: Option<String>,
    download_url: String,
    sha256: String,
    size: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    pub version: String,
    pub channel: Option<String>,
    pub released_at: Option<String>,
    /// Site-relative path of the setup.
    pub download_path: String,
    pub file_name: String,
    /// Lower-case hex.
    pub sha256: String,
    pub size: u64,
}

pub fn parse(body: &[u8]) -> Result<Manifest, String> {
    let raw: Raw =
        serde_json::from_slice(body).map_err(|e| format!("the manifest is not valid JSON: {e}"))?;
    if Version::parse(&raw.version).is_none() {
        return Err(format!(
            "the manifest version '{}' is not a semantic version",
            raw.version
        ));
    }
    if let Some(arch) = &raw.arch {
        if arch != "x64-setup" {
            return Err(format!(
                "the manifest is for package '{arch}', not x64-setup"
            ));
        }
    }
    let file_name = format!("Kraxwire-{}-setup.exe", raw.version);
    let expected = format!("/downloads/{}/{}", raw.version, file_name);
    if raw.download_url != expected {
        return Err(format!(
            "the manifest's download_url '{}' is not {expected} (the setup must come from this site)",
            raw.download_url
        ));
    }
    let sha = raw.sha256.to_ascii_lowercase();
    if sha.len() != 64 || !sha.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("the manifest's sha256 is not 64 hex digits".into());
    }
    if raw.size == 0 || raw.size > MAX_SETUP_SIZE {
        return Err(format!("the manifest's size {} is out of range", raw.size));
    }
    Ok(Manifest {
        version: raw.version,
        channel: raw.channel,
        released_at: raw.released_at,
        download_path: raw.download_url,
        file_name,
        sha256: sha,
        size: raw.size,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHA: &str = "d1e415f93101c9294c59a7ecbf49a14ef4f05db4019c6943c9cbce1e559cac9b";

    fn body(url: &str, sha: &str, size: u64, arch: &str) -> String {
        format!(
            r#"{{"version":"1.1.0","channel":"stable","arch":"{arch}","released_at":"2026-12-06T00:00:00Z",
               "notes_md":"x","download_url":"{url}","sha256":"{sha}","size":{size},"min_supported":null}}"#
        )
    }

    #[test]
    fn accepts_a_release_manifest() {
        let m = parse(
            body(
                "/downloads/1.1.0/Kraxwire-1.1.0-setup.exe",
                &SHA.to_uppercase(),
                4096,
                "x64-setup",
            )
            .as_bytes(),
        )
        .unwrap();
        assert_eq!(m.version, "1.1.0");
        assert_eq!(m.file_name, "Kraxwire-1.1.0-setup.exe");
        assert_eq!(m.sha256, SHA);
        assert_eq!(m.size, 4096);
    }

    #[test]
    fn rejects_bad_manifests() {
        let ok_url = "/downloads/1.1.0/Kraxwire-1.1.0-setup.exe";
        let cases = [
            body("https://evil.example/downloads/1.1.0/Kraxwire-1.1.0-setup.exe", SHA, 1, "x64-setup"),
            body("//evil.example/downloads/1.1.0/Kraxwire-1.1.0-setup.exe", SHA, 1, "x64-setup"),
            body("/downloads/1.1.0/../1.0.0/Kraxwire-1.1.0-setup.exe", SHA, 1, "x64-setup"),
            body("/downloads/1.1.0/Kraxwire-1.1.0-setup.zip", SHA, 1, "x64-setup"),
            body("/downloads/1.1.0/Kraxwire-1.1.0-portable.zip", SHA, 1, "x64-setup"),
            body("/downloads/1.0.1/Kraxwire-1.1.0-setup.exe", SHA, 1, "x64-setup"),
            body(ok_url, &SHA[..63], 1, "x64-setup"),
            body(ok_url, &format!("{}g", &SHA[..63]), 1, "x64-setup"),
            body(ok_url, SHA, 0, "x64-setup"),
            body(ok_url, SHA, MAX_SETUP_SIZE + 1, "x64-setup"),
            body(ok_url, SHA, 1, "x64"),
            r#"{"version":"1.1","download_url":"/downloads/1.1/Kraxwire-1.1-setup.exe","sha256":"x","size":1}"#.to_string(),
            "not json".to_string(),
        ];
        for c in cases {
            assert!(parse(c.as_bytes()).is_err(), "{c}");
        }
    }

    #[test]
    fn a_1_0_x_zip_manifest_is_refused() {
        // The 1.0.x x64-setup package was a zip; an updater pointed at such a server refuses it.
        let b = body(
            "/downloads/1.0.1/Kraxwire-1.0.1-setup.zip",
            SHA,
            11423277,
            "x64-setup",
        )
        .replace("1.1.0", "1.0.1");
        assert!(parse(b.as_bytes()).unwrap_err().contains("download_url"));
    }
}
