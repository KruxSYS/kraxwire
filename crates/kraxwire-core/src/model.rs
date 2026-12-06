//! Shared data model.

use serde::{Deserialize, Serialize};

/// Traffic direction relative to this PC.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Direction {
    In,
    Out,
}

/// Transport protocol (stored as an integer in the DB).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Proto {
    Tcp,
    Udp,
    Other,
}

impl Proto {
    pub fn to_i64(self) -> i64 {
        match self {
            Proto::Tcp => 6,
            Proto::Udp => 17,
            Proto::Other => 0,
        }
    }
    pub fn from_i64(v: i64) -> Proto {
        match v {
            6 => Proto::Tcp,
            17 => Proto::Udp,
            _ => Proto::Other,
        }
    }
}

/// Pseudo application key for kernel traffic (PID 4).
pub const SYSTEM_APP: &str = "system";

/// Canonical application key: the full image path, lower-cased, with forward slashes turned
/// into backslashes. `System` (PID 4) maps to [`SYSTEM_APP`].
pub fn app_key(path: &str) -> String {
    let p = path.trim();
    if p.eq_ignore_ascii_case("system") {
        return SYSTEM_APP.to_string();
    }
    p.replace('/', "\\").to_lowercase()
}

/// Translate an NT device path (`\device\harddiskvolume3\x\a.exe`, as WFP app ids carry it)
/// into a DOS path using `(drive, device)` pairs such as `("C:", "\Device\HarddiskVolume3")`.
/// Paths that match no drive are returned unchanged. Matching is case-insensitive and needs a
/// path separator after the device name (so `harddiskvolume1` does not match `...volume10`).
pub fn nt_to_dos(path: &str, drives: &[(String, String)]) -> String {
    let lower = path.to_lowercase();
    for (drive, device) in drives {
        let dev = device.trim_end_matches('\\').to_lowercase();
        if dev.is_empty() {
            continue;
        }
        if let Some(rest) = lower.strip_prefix(&dev) {
            if rest.starts_with('\\') {
                return format!("{}{}", drive.trim_end_matches('\\'), &path[dev.len()..]);
            }
        }
    }
    path.to_string()
}

/// The inverse of [`nt_to_dos`], spelled as WFP's ALE app id is: `c:\x\a.exe` →
/// `\device\harddiskvolume3\x\a.exe`, lower-cased. `None` if the path's drive is unknown
/// (UNC paths, unmapped letters, pseudo-apps).
pub fn dos_to_nt(path: &str, drives: &[(String, String)]) -> Option<String> {
    let (drive, rest) = path.split_at_checked(2)?;
    if !drive.ends_with(':') || !rest.starts_with('\\') {
        return None;
    }
    let (_, device) = drives
        .iter()
        .find(|(d, _)| d.trim_end_matches('\\').eq_ignore_ascii_case(drive))?;
    Some(format!("{}{}", device.trim_end_matches('\\'), rest).to_lowercase())
}

/// File name part of an app key (`c:\x\curl.exe` → `curl.exe`).
pub fn app_file_name(key: &str) -> &str {
    key.rsplit(['\\', '/']).next().unwrap_or(key)
}

/// What Kraxwire knows about an executable.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct AppInfo {
    /// Canonical key ([`app_key`]).
    pub path: String,
    /// Display name (FileDescription, else file name).
    pub name: String,
    /// Signer subject CN; `None` when unsigned.
    pub publisher: Option<String>,
    pub version: Option<String>,
    pub sha256: Option<String>,
    pub size: Option<u64>,
    pub mtime: Option<i64>,
    pub first_seen: i64,
    pub last_seen: i64,
}

impl AppInfo {
    pub fn signed(&self) -> bool {
        self.publisher.is_some()
    }
}

/// Aggregation key of a traffic row.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct RowKey {
    /// App key.
    pub app: String,
    /// Remote IP address as text.
    pub host: String,
    pub proto: Proto,
    /// Remote port.
    pub rport: u16,
}

impl RowKey {
    pub fn new(app: &str, host: &str, proto: Proto, rport: u16) -> RowKey {
        RowKey {
            app: app.to_string(),
            host: host.to_string(),
            proto,
            rport,
        }
    }
}

/// Bytes for one key in one time bucket (`ts` = bucket start, Unix seconds UTC).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Row {
    pub ts: i64,
    pub key: RowKey,
    pub bytes_in: u64,
    pub bytes_out: u64,
}

impl Row {
    pub fn total(&self) -> u64 {
        self.bytes_in + self.bytes_out
    }
}

/// Per-second live sample pushed to GUIs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiveSample {
    pub ts: i64,
    pub total_in: u64,
    pub total_out: u64,
    /// (app, in, out) sorted by total descending.
    pub per_app: Vec<(String, u64, u64)>,
}

/// A PID resolved to an executable (capture layer → [`crate::capture::ProcCache`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedProc {
    /// Canonical app key.
    pub app: String,
    /// Display name (file name).
    pub name: String,
    /// Process creation time (Unix seconds); detects PID reuse.
    pub start_time: i64,
}

/// A DNS answer from the DNS-Client ETW provider.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsAnswer {
    /// Queried name.
    pub name: String,
    /// Addresses returned.
    pub ips: Vec<std::net::IpAddr>,
}

/// One live connection (from the TCP/UDP tables).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Connection {
    pub app: String,
    pub pid: u32,
    pub proto: Proto,
    pub local: String,
    pub remote: String,
    pub state: String,
    pub direction: Option<Direction>,
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn nt_paths_map_to_drive_letters() {
        let drives = vec![
            ("C:".to_string(), r"\Device\HarddiskVolume3".to_string()),
            ("D:".to_string(), r"\Device\HarddiskVolume1".to_string()),
        ];
        assert_eq!(
            nt_to_dos(r"\device\harddiskvolume3\pipeline\curl_new.exe", &drives),
            r"C:\pipeline\curl_new.exe"
        );
        assert_eq!(
            app_key(&nt_to_dos(r"\device\harddiskvolume1\a.exe", &drives)),
            r"d:\a.exe"
        );
        // volume1 must not swallow volume10
        assert_eq!(
            nt_to_dos(r"\device\harddiskvolume10\a.exe", &drives),
            r"\device\harddiskvolume10\a.exe"
        );
        assert_eq!(nt_to_dos("System", &drives), "System");
    }

    #[test]
    fn dos_to_nt_builds_the_wfp_app_id_path() {
        let drives = vec![
            ("C:".to_string(), r"\Device\HarddiskVolume3".to_string()),
            ("D:".to_string(), r"\Device\HarddiskVolume10\".to_string()),
        ];
        assert_eq!(
            dos_to_nt(r"c:\KraxTest\Curl_A.exe", &drives).as_deref(),
            Some(r"\device\harddiskvolume3\kraxtest\curl_a.exe")
        );
        assert_eq!(
            dos_to_nt(r"D:\a.exe", &drives).as_deref(),
            Some(r"\device\harddiskvolume10\a.exe")
        );
        // round trip with nt_to_dos
        let nt = dos_to_nt(r"c:\x\a.exe", &drives).unwrap();
        assert_eq!(nt_to_dos(&nt, &drives), r"C:\x\a.exe");
        assert_eq!(dos_to_nt(r"e:\a.exe", &drives), None);
        assert_eq!(dos_to_nt(r"\\server\share\a.exe", &drives), None);
        assert_eq!(dos_to_nt("system", &drives), None);
    }

    #[test]
    fn app_keys_are_canonical() {
        assert_eq!(
            app_key(r"C:\Windows\System32\curl.EXE"),
            r"c:\windows\system32\curl.exe"
        );
        assert_eq!(app_key("C:/Tools/a.exe"), r"c:\tools\a.exe");
        assert_eq!(app_key("System"), SYSTEM_APP);
        assert_eq!(app_file_name(r"c:\windows\system32\curl.exe"), "curl.exe");
        assert_eq!(app_file_name("system"), "system");
    }
    #[test]
    fn proto_round_trip() {
        for p in [Proto::Tcp, Proto::Udp, Proto::Other] {
            assert_eq!(Proto::from_i64(p.to_i64()), p);
        }
    }
}
