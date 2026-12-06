//! The release server's base URL (`https://kraxwire.kruxsys.com`, or a staging/mirror URL).
//!
//! Only plain `http(s)://host[:port][/base]` is accepted: no user info, query or fragment. Every
//! request the updater makes is a path under this origin; the manifest's download URL must be a
//! site-relative `/downloads/...` path, so the setup always comes from the same server as the
//! manifest that vouches for its SHA-256.

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Site {
    pub https: bool,
    pub host: String,
    pub port: u16,
    /// Path prefix without a trailing slash ("" for the root).
    pub base: String,
}

impl Site {
    pub fn parse(url: &str) -> Result<Site, String> {
        let url = url.trim();
        let (https, rest) = if let Some(r) = url.strip_prefix("https://") {
            (true, r)
        } else if let Some(r) = url.strip_prefix("http://") {
            (false, r)
        } else {
            return Err(format!(
                "site URL must start with https:// or http:// ({url})"
            ));
        };
        if rest.contains(['?', '#', '@', '\\', ' ']) {
            return Err(format!(
                "site URL must not have a query, fragment, user or spaces ({url})"
            ));
        }
        let (authority, path) = match rest.find('/') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, ""),
        };
        let (host, port) = if let Some(h) = authority.strip_prefix('[') {
            // [IPv6]:port
            let (h, after) = h
                .split_once(']')
                .ok_or("bad IPv6 literal in the site URL")?;
            let port = match after.strip_prefix(':') {
                Some(p) => Some(p),
                None if after.is_empty() => None,
                None => return Err(format!("bad site URL ({url})")),
            };
            (format!("[{h}]"), port)
        } else {
            match authority.rsplit_once(':') {
                Some((h, p)) => (h.to_string(), Some(p)),
                None => (authority.to_string(), None),
            }
        };
        let valid_host = !host.is_empty()
            && host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-.[]:".contains(&b));
        if !valid_host {
            return Err(format!("bad host in the site URL ({url})"));
        }
        let port = match port {
            Some(p) => p
                .parse::<u16>()
                .ok()
                .filter(|p| *p > 0)
                .ok_or_else(|| format!("bad port in the site URL ({url})"))?,
            None if https => 443,
            None => 80,
        };
        let base = path.trim_end_matches('/').to_string();
        if base.split('/').any(|seg| seg == "..") {
            return Err(format!("bad path in the site URL ({url})"));
        }
        Ok(Site {
            https,
            host: host.to_ascii_lowercase(),
            port,
            base,
        })
    }

    /// `scheme://host[:port]` (the port only when it is not the default).
    pub fn origin(&self) -> String {
        let default = if self.https { 443 } else { 80 };
        let scheme = if self.https { "https" } else { "http" };
        if self.port == default {
            format!("{scheme}://{}", self.host)
        } else {
            format!("{scheme}://{}:{}", self.host, self.port)
        }
    }

    /// The site as a URL (for logs and messages).
    pub fn url(&self) -> String {
        format!("{}{}", self.origin(), self.base)
    }

    /// Request path for a site-relative path ("/api/v1/version?...").
    pub fn path(&self, rel: &str) -> String {
        format!("{}{}", self.base, rel)
    }

    /// Host name for the HTTP connection (IPv6 without brackets).
    pub fn connect_host(&self) -> &str {
        self.host.trim_start_matches('[').trim_end_matches(']')
    }

    pub fn manifest_path(&self, channel: &str) -> String {
        self.path(&format!("/api/v1/version?channel={channel}&arch=x64-setup"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_sites() {
        let s = Site::parse("https://kraxwire.kruxsys.com").unwrap();
        assert_eq!(
            (s.https, s.host.as_str(), s.port, s.base.as_str()),
            (true, "kraxwire.kruxsys.com", 443, "")
        );
        assert_eq!(s.url(), "https://kraxwire.kruxsys.com");
        assert_eq!(
            s.manifest_path("stable"),
            "/api/v1/version?channel=stable&arch=x64-setup"
        );

        let s = Site::parse("http://127.0.0.1:18080/").unwrap();
        assert_eq!((s.https, s.port, s.base.as_str()), (false, 18080, ""));
        assert_eq!(s.url(), "http://127.0.0.1:18080");

        let s = Site::parse("https://Mirror.Example/kraxwire/").unwrap();
        assert_eq!(s.host, "mirror.example");
        assert_eq!(s.path("/downloads/x"), "/kraxwire/downloads/x");

        let s = Site::parse("http://[::1]:8080").unwrap();
        assert_eq!((s.connect_host(), s.port), ("::1", 8080));
    }

    #[test]
    fn rejects_bad_sites() {
        for bad in [
            "kraxwire.kruxsys.com",
            "ftp://x",
            "https://",
            "https://user@host",
            "https://host/?a=b",
            "https://host/#x",
            "https://host:0",
            "https://host:99999",
            "https://ho st",
            "https://host/../x",
            "file:///C:/x",
        ] {
            assert!(Site::parse(bad).is_err(), "{bad}");
        }
    }
}
