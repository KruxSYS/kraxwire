//! HTTPS for the GUI (1.2.0): the update check and VirusTotal. Requests always run on a
//! background thread, never on the UI thread. On Windows they go through WinHTTP
//! ([`kraxwire_win::http`]); the demo and other OSes use canned answers.
//!
//! Kraxwire never blocks or prompts its own traffic: `kraxwire.exe` is one of the service's
//! self paths, which get an `EssentialPermit` filter (weight 14) above every block and catch-all
//! in all three modes (`RulesEngine::desired_filters`).

/// A parsed `http(s)://host[:port]/path?query` URL.
#[cfg_attr(not(windows), allow(dead_code))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Url {
    pub https: bool,
    pub host: String,
    pub port: u16,
    /// Path and query, starting with `/`.
    pub path: String,
}

#[cfg_attr(not(windows), allow(dead_code))]
pub fn split_url(url: &str) -> Result<Url, String> {
    let (https, rest) = if let Some(r) = url.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = url.strip_prefix("http://") {
        (false, r)
    } else {
        return Err(format!("not an http(s) URL: {url}"));
    };
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) if !h.ends_with(']') || authority.starts_with('[') => (
            h,
            p.parse::<u16>().map_err(|_| format!("bad port in {url}"))?,
        ),
        _ => (authority, if https { 443 } else { 80 }),
    };
    if host.is_empty() || host.contains(['@', ' ']) {
        return Err(format!("bad host in {url}"));
    }
    Ok(Url {
        https,
        host: host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_string(),
        port,
        path: path.to_string(),
    })
}

/// One HTTP exchange: (status, body). Implemented by WinHTTP and by test fakes.
pub trait Http: Send {
    fn request(
        &mut self,
        method: &str,
        url: &str,
        headers: &[String],
        body: Option<&[u8]>,
    ) -> Result<(u16, Vec<u8>), String>;
}

/// The real client (Windows).
#[cfg(windows)]
pub struct WinHttp;

#[cfg(windows)]
impl Http for WinHttp {
    fn request(
        &mut self,
        method: &str,
        url: &str,
        headers: &[String],
        body: Option<&[u8]>,
    ) -> Result<(u16, Vec<u8>), String> {
        let u = split_url(url)?;
        let t = kraxwire_win::http::Target {
            https: u.https,
            host: u.host,
            port: u.port,
            path: u.path,
        };
        let ua = format!("Kraxwire/{}", env!("CARGO_PKG_VERSION"));
        let r = kraxwire_win::http::request(method, &t, headers, body, &ua, 8 << 20)?;
        Ok((r.status, r.body))
    }
}

/// The client for this build: WinHTTP on Windows unless `demo`, else canned answers.
pub fn client(demo: bool) -> Box<dyn Http> {
    #[cfg(windows)]
    if !demo {
        return Box::new(WinHttp);
    }
    let _ = demo;
    Box::new(DemoHttp)
}

/// Canned answers for `--demo` (and Linux builds): an up-to-date version manifest and a clean
/// VirusTotal report for any hash.
pub struct DemoHttp;

impl Http for DemoHttp {
    fn request(
        &mut self,
        _method: &str,
        url: &str,
        _headers: &[String],
        _body: Option<&[u8]>,
    ) -> Result<(u16, Vec<u8>), String> {
        if url.contains("/api/v1/version") {
            let v = env!("CARGO_PKG_VERSION");
            let body = format!(
                r#"{{"version":"{v}","channel":"stable","arch":"x64-setup","download_url":"/downloads/{v}/Kraxwire-{v}-setup.exe","sha256":"{}","size":1}}"#,
                "0".repeat(64)
            );
            return Ok((200, body.into_bytes()));
        }
        if let Some(sha) = url.strip_prefix("https://www.virustotal.com/api/v3/files/") {
            let body = format!(
                r#"{{"data":{{"id":"{sha}","type":"file","attributes":{{"meaningful_name":"demo.exe","last_analysis_date":1796515200,"last_analysis_stats":{{"malicious":0,"suspicious":0,"undetected":11,"harmless":0,"timeout":0,"confirmed-timeout":0,"type-unsupported":4,"failure":0}}}}}}}}"#
            );
            return Ok((200, body.into_bytes()));
        }
        Err(format!("demo: no answer for {url}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls_split_into_host_port_and_path() {
        let u = split_url("https://kraxwire.kruxsys.com/api/v1/version?channel=stable").unwrap();
        assert_eq!(
            (u.https, u.host.as_str(), u.port, u.path.as_str()),
            (
                true,
                "kraxwire.kruxsys.com",
                443,
                "/api/v1/version?channel=stable"
            )
        );
        let u = split_url("http://127.0.0.1:18080").unwrap();
        assert_eq!((u.https, u.port, u.path.as_str()), (false, 18080, "/"));
        let u = split_url("https://www.virustotal.com/_ah/upload/AMmfu6b/").unwrap();
        assert_eq!(u.path, "/_ah/upload/AMmfu6b/");
        assert!(split_url("ftp://x").is_err());
        assert!(split_url("https://user@host/").is_err());
        assert!(split_url("https://host:99999/").is_err());
    }
}
