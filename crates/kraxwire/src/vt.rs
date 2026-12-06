//! "Analyse on VirusTotal" (1.2.0). Looks an executable up by its SHA-256 with the VirusTotal
//! v3 API and, when VirusTotal does not know it, offers to upload it. Everything runs on a
//! background thread; the UI reads [`VtJobs`]. The API key is entered in Settings and kept
//! DPAPI-encrypted for the user in the settings store ([`crate::secret`]); it is only ever
//! sent in the `x-apikey` header to www.virustotal.com and never logged.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use crate::web::Http;

pub const API: &str = "https://www.virustotal.com/api/v3";
/// Files up to this size go straight to `POST /files`; larger ones need `/files/upload_url`.
pub const DIRECT_UPLOAD_MAX: usize = 32 * 1024 * 1024;
/// VirusTotal accepts up to 650 MB through an upload URL.
pub const UPLOAD_MAX: u64 = 650 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VtReport {
    pub sha256: String,
    pub malicious: u32,
    pub suspicious: u32,
    pub harmless: u32,
    pub undetected: u32,
    /// Unix seconds of the last analysis.
    pub last_analysis: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VtState {
    Working(&'static str),
    Report(VtReport),
    /// VirusTotal has never seen this file: offer an upload.
    NotFound {
        sha256: String,
    },
    /// Uploaded; the analysis is queued.
    Queued {
        sha256: String,
    },
    Error(String),
}

/// The VirusTotal page of a file.
pub fn gui_link(sha256: &str) -> String {
    format!("https://www.virustotal.com/gui/file/{sha256}")
}

/// Parse a `GET /files/{id}` answer.
pub fn parse_report(body: &[u8]) -> Result<VtReport, String> {
    let v: serde_json::Value =
        serde_json::from_slice(body).map_err(|e| format!("VirusTotal sent invalid JSON: {e}"))?;
    let data = &v["data"];
    let attrs = &data["attributes"];
    let stats = &attrs["last_analysis_stats"];
    if !stats.is_object() {
        return Err("VirusTotal's answer has no analysis statistics".into());
    }
    let n = |k: &str| stats[k].as_u64().unwrap_or(0) as u32;
    Ok(VtReport {
        sha256: attrs["sha256"]
            .as_str()
            .or(data["id"].as_str())
            .unwrap_or_default()
            .to_string(),
        malicious: n("malicious"),
        suspicious: n("suspicious"),
        harmless: n("harmless"),
        undetected: n("undetected"),
        last_analysis: attrs["last_analysis_date"].as_i64(),
    })
}

/// A readable message for an error answer (VirusTotal explains in `error.message`).
pub fn error_message(status: u16, body: &[u8]) -> String {
    let detail = serde_json::from_slice::<serde_json::Value>(body)
        .ok()
        .and_then(|v| v["error"]["message"].as_str().map(str::to_owned));
    match status {
        401 => "VirusTotal refused the API key. Check it in Settings → VirusTotal.".into(),
        429 => "VirusTotal's rate limit was reached (the free API allows 4 lookups a minute \
                and 500 a day). Try again in a minute."
            .into(),
        _ => format!(
            "VirusTotal answered HTTP {status}{}",
            detail.map(|d| format!(": {d}")).unwrap_or_default()
        ),
    }
}

/// A `multipart/form-data` body with one `file` field: (Content-Type header value, body).
pub fn multipart(file_name: &str, data: &[u8]) -> (String, Vec<u8>) {
    let boundary = format!(
        "----KraxwireBoundary{:016x}",
        data.len() as u64 ^ 0x5eed_cafe
    );
    let safe: String = file_name
        .chars()
        .map(|c| if c == '"' || c.is_control() { '_' } else { c })
        .collect();
    let mut body = Vec::with_capacity(data.len() + 256);
    body.extend_from_slice(
        format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{safe}\"\r\n\
             Content-Type: application/octet-stream\r\n\r\n"
        )
        .as_bytes(),
    );
    body.extend_from_slice(data);
    body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    (format!("multipart/form-data; boundary={boundary}"), body)
}

/// SHA-256 of a file (lower-case hex).
pub fn sha256_file(path: &str) -> Result<String, String> {
    use sha2::{Digest, Sha256};
    use std::io::Read;
    let mut f = std::fs::File::open(path).map_err(|e| format!("open {path}: {e}"))?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 16];
    loop {
        let n = f.read(&mut buf).map_err(|e| format!("read {path}: {e}"))?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(h.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

fn key_header(key: &str) -> String {
    format!("x-apikey: {key}")
}

/// Look `sha256` up.
pub fn lookup(http: &mut dyn Http, key: &str, sha256: &str) -> VtState {
    match http.request(
        "GET",
        &format!("{API}/files/{sha256}"),
        &[key_header(key)],
        None,
    ) {
        Ok((200, body)) => match parse_report(&body) {
            Ok(mut r) => {
                if r.sha256.is_empty() {
                    r.sha256 = sha256.to_string();
                }
                VtState::Report(r)
            }
            Err(e) => VtState::Error(e),
        },
        Ok((404, _)) => VtState::NotFound {
            sha256: sha256.to_string(),
        },
        Ok((status, body)) => VtState::Error(error_message(status, &body)),
        Err(e) => VtState::Error(format!("could not reach VirusTotal: {e}")),
    }
}

/// Upload the file at `path` for analysis.
pub fn upload(http: &mut dyn Http, key: &str, path: &str, sha256: &str) -> VtState {
    let data = match std::fs::metadata(path) {
        Ok(m) if m.len() > UPLOAD_MAX => {
            return VtState::Error("the file is larger than VirusTotal's 650 MB limit".into())
        }
        Ok(_) => match std::fs::read(path) {
            Ok(d) => d,
            Err(e) => return VtState::Error(format!("read {path}: {e}")),
        },
        Err(e) => return VtState::Error(format!("{path}: {e}")),
    };
    let url = if data.len() <= DIRECT_UPLOAD_MAX {
        format!("{API}/files")
    } else {
        match http.request(
            "GET",
            &format!("{API}/files/upload_url"),
            &[key_header(key)],
            None,
        ) {
            Ok((200, body)) => match serde_json::from_slice::<serde_json::Value>(&body)
                .ok()
                .and_then(|v| v["data"].as_str().map(str::to_owned))
            {
                Some(u) if u.starts_with("https://www.virustotal.com/") => u,
                _ => return VtState::Error("VirusTotal sent no usable upload URL".into()),
            },
            Ok((status, body)) => return VtState::Error(error_message(status, &body)),
            Err(e) => return VtState::Error(format!("could not reach VirusTotal: {e}")),
        }
    };
    let name = std::path::Path::new(path)
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file.exe".into());
    let (ctype, body) = multipart(&name, &data);
    match http.request(
        "POST",
        &url,
        &[key_header(key), format!("Content-Type: {ctype}")],
        Some(&body),
    ) {
        Ok((200, _)) => VtState::Queued {
            sha256: sha256.to_string(),
        },
        Ok((status, body)) => VtState::Error(error_message(status, &body)),
        Err(e) => VtState::Error(format!("upload failed: {e}")),
    }
}

/// VirusTotal results per app key, shared by the background jobs and the UI.
#[derive(Clone, Default)]
pub struct VtJobs(Arc<Mutex<HashMap<String, VtState>>>);

impl VtJobs {
    pub fn get(&self, app: &str) -> Option<VtState> {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(app)
            .cloned()
    }

    fn set(&self, app: &str, s: VtState) {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(app.to_string(), s);
    }

    fn busy(&self, app: &str) -> bool {
        matches!(self.get(app), Some(VtState::Working(_)))
    }

    /// Hash (unless known) and look up `app` in the background.
    pub fn analyse(
        &self,
        app: &str,
        known_sha: Option<String>,
        key: String,
        demo: bool,
        repaint: impl Fn() + Send + 'static,
    ) {
        if self.busy(app) {
            return;
        }
        self.set(app, VtState::Working("Hashing the file\u{2026}"));
        let (jobs, app) = (self.clone(), app.to_string());
        std::thread::spawn(move || {
            let sha = match known_sha.filter(|s| s.len() == 64) {
                Some(s) => Ok(s),
                None if demo => Ok("0".repeat(64)),
                None => sha256_file(&app),
            };
            let state = match sha {
                Ok(sha) => {
                    jobs.set(&app, VtState::Working("Asking VirusTotal\u{2026}"));
                    repaint();
                    lookup(crate::web::client(demo).as_mut(), &key, &sha)
                }
                Err(e) => VtState::Error(e),
            };
            jobs.set(&app, state);
            repaint();
        });
    }

    /// Upload `app` (after a [`VtState::NotFound`]) in the background.
    pub fn upload(
        &self,
        app: &str,
        sha256: String,
        key: String,
        demo: bool,
        repaint: impl Fn() + Send + 'static,
    ) {
        if self.busy(app) {
            return;
        }
        self.set(app, VtState::Working("Uploading to VirusTotal\u{2026}"));
        let (jobs, app) = (self.clone(), app.to_string());
        std::thread::spawn(move || {
            let state = if demo {
                VtState::Queued { sha256 }
            } else {
                upload(crate::web::client(false).as_mut(), &key, &app, &sha256)
            };
            jobs.set(&app, state);
            repaint();
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Trimmed from a real `GET /api/v3/files/{sha256}` answer.
    const SAMPLE: &str = r#"{
      "data": {
        "id": "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f",
        "type": "file",
        "links": {"self": "https://www.virustotal.com/api/v3/files/275a021b"},
        "attributes": {
          "meaningful_name": "eicar.com",
          "sha256": "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f",
          "last_analysis_date": 1796515200,
          "last_analysis_stats": {
            "malicious": 62, "suspicious": 1, "undetected": 7, "harmless": 0,
            "timeout": 0, "confirmed-timeout": 0, "failure": 0, "type-unsupported": 6
          }
        }
      }
    }"#;

    #[test]
    fn parses_a_v3_file_report() {
        let r = parse_report(SAMPLE.as_bytes()).unwrap();
        assert_eq!(
            r,
            VtReport {
                sha256: "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f".into(),
                malicious: 62,
                suspicious: 1,
                harmless: 0,
                undetected: 7,
                last_analysis: Some(1796515200),
            }
        );
        assert!(parse_report(br#"{"error":{"code":"NotFoundError"}}"#).is_err());
        assert_eq!(
            gui_link(&r.sha256),
            "https://www.virustotal.com/gui/file/275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
        );
    }

    #[test]
    fn errors_say_what_to_do() {
        assert!(error_message(401, b"{}").contains("API key"));
        assert!(error_message(429, b"{}").contains("4 lookups a minute"));
        assert_eq!(
            error_message(
                400,
                br#"{"error":{"code":"BadRequestError","message":"bad hash"}}"#
            ),
            "VirusTotal answered HTTP 400: bad hash"
        );
    }

    /// Expected (method, url, header prefixes) and the canned (status, body).
    type Exchange = (String, String, Vec<String>, (u16, Vec<u8>));
    struct Fake(Vec<Exchange>);
    impl Http for Fake {
        fn request(
            &mut self,
            method: &str,
            url: &str,
            headers: &[String],
            _body: Option<&[u8]>,
        ) -> Result<(u16, Vec<u8>), String> {
            let (m, u, h, r) = self.0.remove(0);
            assert_eq!((method, url), (m.as_str(), u.as_str()));
            for want in h {
                assert!(headers.iter().any(|x| x.starts_with(&want)), "{want}");
            }
            Ok(r)
        }
    }

    #[test]
    fn lookup_maps_404_to_an_upload_offer_and_uploads_small_files_directly() {
        let sha = "ab".repeat(32);
        let mut h = Fake(vec![(
            "GET".into(),
            format!("{API}/files/{sha}"),
            vec!["x-apikey: k".into()],
            (404, br#"{"error":{"code":"NotFoundError"}}"#.to_vec()),
        )]);
        assert_eq!(
            lookup(&mut h, "k", &sha),
            VtState::NotFound {
                sha256: sha.clone()
            }
        );
        let dir = tempfile_dir();
        let f = dir.join("tool.exe");
        std::fs::write(&f, b"MZ demo").unwrap();
        let mut h = Fake(vec![(
            "POST".into(),
            format!("{API}/files"),
            vec![
                "x-apikey: k".into(),
                "Content-Type: multipart/form-data; boundary=".into(),
            ],
            (200, br#"{"data":{"type":"analysis","id":"x"}}"#.to_vec()),
        )]);
        assert_eq!(
            upload(&mut h, "k", &f.to_string_lossy(), &sha),
            VtState::Queued { sha256: sha }
        );
        assert_eq!(
            sha256_file(&f.to_string_lossy()).unwrap().len(),
            64,
            "hex digest"
        );
    }

    #[test]
    fn multipart_body_has_one_file_part() {
        let (ct, body) = multipart("a\"b.exe", b"DATA");
        let boundary = ct.split("boundary=").nth(1).unwrap();
        let text = String::from_utf8(body).unwrap();
        assert!(text.starts_with(&format!("--{boundary}\r\n")));
        assert!(text.contains("filename=\"a_b.exe\""));
        assert!(text.contains("\r\n\r\nDATA\r\n"));
        assert!(text.ends_with(&format!("--{boundary}--\r\n")));
    }

    fn tempfile_dir() -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("kraxwire-vt-test-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        d
    }
}
