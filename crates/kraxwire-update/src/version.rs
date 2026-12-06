//! Semantic versions, ordered like `scripts/release_manifest.py` (`semver_key`): a release sorts
//! after its pre-releases, numeric pre-release identifiers compare as numbers, build metadata is
//! ignored.

use std::cmp::Ordering;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Version {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
    pub pre: Vec<String>,
}

fn number(s: &str) -> Option<u64> {
    // No leading zeros (semver), digits only.
    if s.is_empty() || (s.len() > 1 && s.starts_with('0')) || !s.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    s.parse().ok()
}

impl Version {
    pub fn parse(s: &str) -> Option<Version> {
        let s = s.trim();
        let core_pre = s.split('+').next()?;
        if s.matches('+').count() > 1 {
            return None;
        }
        let (core, pre) = match core_pre.split_once('-') {
            Some((c, p)) => (c, Some(p)),
            None => (core_pre, None),
        };
        let mut it = core.split('.');
        let major = number(it.next()?)?;
        let minor = number(it.next()?)?;
        let patch = number(it.next()?)?;
        if it.next().is_some() {
            return None;
        }
        let pre = match pre {
            None => Vec::new(),
            Some(p) => {
                let ids: Vec<String> = p.split('.').map(str::to_string).collect();
                let ok = ids.iter().all(|i| {
                    !i.is_empty() && i.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                });
                if !ok {
                    return None;
                }
                ids
            }
        };
        Some(Version {
            major,
            minor,
            patch,
            pre,
        })
    }
}

impl Ord for Version {
    fn cmp(&self, other: &Self) -> Ordering {
        (self.major, self.minor, self.patch)
            .cmp(&(other.major, other.minor, other.patch))
            .then_with(|| match (self.pre.is_empty(), other.pre.is_empty()) {
                (true, true) => Ordering::Equal,
                (true, false) => Ordering::Greater,
                (false, true) => Ordering::Less,
                (false, false) => {
                    for (a, b) in self.pre.iter().zip(&other.pre) {
                        let o = match (a.parse::<u64>(), b.parse::<u64>()) {
                            (Ok(x), Ok(y)) => x.cmp(&y),
                            (Ok(_), Err(_)) => Ordering::Less,
                            (Err(_), Ok(_)) => Ordering::Greater,
                            (Err(_), Err(_)) => a.cmp(b),
                        };
                        if o != Ordering::Equal {
                            return o;
                        }
                    }
                    self.pre.len().cmp(&other.pre.len())
                }
            })
    }
}

impl PartialOrd for Version {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(s: &str) -> Version {
        Version::parse(s).unwrap()
    }

    #[test]
    fn parses_and_rejects() {
        assert_eq!(v("1.1.0").minor, 1);
        assert_eq!(v("1.1.0-beta.2+build.5").pre, vec!["beta", "2"]);
        for bad in [
            "",
            "1.1",
            "1.1.0.0",
            "01.1.0",
            "1.x.0",
            "1.1.0-",
            "1.1.0-a..b",
            "v1.1.0",
            "1.1.0+a+b",
        ] {
            assert!(Version::parse(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn orders_like_release_manifest() {
        assert!(v("1.1.0") > v("1.0.1"));
        assert!(v("1.10.0") > v("1.9.9"));
        assert!(v("1.1.0") > v("1.1.0-rc.1"));
        assert!(v("1.1.0-rc.2") > v("1.1.0-rc.1"));
        assert!(v("1.1.0-rc.10") > v("1.1.0-rc.9"));
        assert!(v("1.1.0-rc") > v("1.1.0-1"));
        assert!(v("1.1.0-rc.1.1") > v("1.1.0-rc.1"));
        assert_eq!(v("1.1.0+x").cmp(&v("1.1.0")), Ordering::Equal);
    }
}
