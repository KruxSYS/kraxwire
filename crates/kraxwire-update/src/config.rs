//! `%ProgramData%\Kraxwire\updates\updater.json`: the release server and channel the updater uses.
//!
//! Written by the installer (`kraxwire-update.exe --configure [--site URL]`) into the protected
//! updates folder; read only when it is admin-only (see [`crate::sddl`]). Command-line flags win
//! over the file, and the file wins over the build-time default.

use serde::{Deserialize, Serialize};

use crate::site::Site;

/// The default release server (overridable at build time with `KRAXWIRE_UPDATE_SITE`).
pub const DEFAULT_SITE: &str = match option_env!("KRAXWIRE_UPDATE_SITE") {
    Some(s) => s,
    None => "https://kraxwire.kruxsys.com",
};

pub const CHANNELS: &[&str] = &["stable", "beta"];

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Config {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub site: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel: Option<String>,
}

impl Config {
    pub fn parse(bytes: &[u8]) -> Result<Config, String> {
        let c: Config =
            serde_json::from_slice(bytes).map_err(|e| format!("updater.json is not valid: {e}"))?;
        if let Some(s) = &c.site {
            Site::parse(s)?;
        }
        if let Some(ch) = &c.channel {
            check_channel(ch)?;
        }
        Ok(c)
    }

    pub fn to_json(&self) -> String {
        let mut s = serde_json::to_string_pretty(self).expect("config serialises");
        s.push('\n');
        s
    }
}

pub fn check_channel(ch: &str) -> Result<(), String> {
    if CHANNELS.contains(&ch) {
        Ok(())
    } else {
        Err(format!("channel must be stable or beta, not '{ch}'"))
    }
}

/// Where a setting came from (for the log).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    Flag,
    File,
    Default,
}

impl Source {
    pub fn label(self) -> &'static str {
        match self {
            Source::Flag => "command line",
            Source::File => "updater.json",
            Source::Default => "built-in default",
        }
    }
}

/// The effective site and channel: flag, else config file, else default.
pub fn resolve(
    flag_site: Option<&str>,
    flag_channel: Option<&str>,
    file: Option<&Config>,
) -> Result<(Site, Source, String), String> {
    let (site, src) = match (flag_site, file.and_then(|c| c.site.as_deref())) {
        (Some(s), _) => (s, Source::Flag),
        (None, Some(s)) => (s, Source::File),
        (None, None) => (DEFAULT_SITE, Source::Default),
    };
    let channel = flag_channel
        .or_else(|| file.and_then(|c| c.channel.as_deref()))
        .unwrap_or("stable");
    check_channel(channel)?;
    Ok((Site::parse(site)?, src, channel.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_writes() {
        let c = Config::parse(br#"{"site":"http://127.0.0.1:18080","channel":"stable"}"#).unwrap();
        assert_eq!(c.site.as_deref(), Some("http://127.0.0.1:18080"));
        assert_eq!(Config::parse(c.to_json().as_bytes()).unwrap(), c);
        assert_eq!(Config::parse(b"{}").unwrap(), Config::default());
        assert!(Config::parse(br#"{"site":"ftp://x"}"#).is_err());
        assert!(Config::parse(br#"{"channel":"nightly"}"#).is_err());
        assert!(Config::parse(b"site=x").is_err());
    }

    #[test]
    fn flags_win_over_the_file_and_the_file_over_the_default() {
        let file = Config {
            site: Some("http://127.0.0.1:18080".into()),
            channel: Some("beta".into()),
        };
        let (s, src, ch) = resolve(None, None, Some(&file)).unwrap();
        assert_eq!(
            (s.url(), src, ch.as_str()),
            ("http://127.0.0.1:18080".into(), Source::File, "beta")
        );
        let (s, src, ch) = resolve(Some("https://m.example"), Some("stable"), Some(&file)).unwrap();
        assert_eq!(
            (s.url(), src, ch.as_str()),
            ("https://m.example".into(), Source::Flag, "stable")
        );
        let (s, src, ch) = resolve(None, None, None).unwrap();
        assert_eq!(
            (s.url(), src, ch.as_str()),
            (DEFAULT_SITE.to_string(), Source::Default, "stable")
        );
        assert!(resolve(None, Some("alpha"), None).is_err());
    }
}
