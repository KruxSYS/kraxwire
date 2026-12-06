//! What to do, given the installed version and the published manifest.

use crate::exitcode;
use crate::manifest::Manifest;
use crate::version::Version;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    /// No release is published for this channel (the server answered 404).
    NothingPublished,
    /// The installed version is the newest (or newer).
    UpToDate { installed: String, latest: String },
    /// Run the setup of `to`.
    Update {
        from: String,
        to: String,
        forced: bool,
    },
}

pub fn decide(installed: &str, latest: Option<&Manifest>, force: bool) -> Result<Decision, String> {
    let Some(m) = latest else {
        return Ok(Decision::NothingPublished);
    };
    let have = Version::parse(installed)
        .ok_or_else(|| format!("the installed version '{installed}' is not a semantic version"))?;
    let want = Version::parse(&m.version).ok_or_else(|| {
        format!(
            "the published version '{}' is not a semantic version",
            m.version
        )
    })?;
    if want > have || force {
        Ok(Decision::Update {
            from: installed.to_string(),
            to: m.version.clone(),
            forced: want <= have,
        })
    } else {
        Ok(Decision::UpToDate {
            installed: installed.to_string(),
            latest: m.version.clone(),
        })
    }
}

/// Exit code of `--check` for a decision.
pub fn check_exit(d: &Decision) -> i32 {
    match d {
        Decision::NothingPublished => exitcode::NOTHING_PUBLISHED,
        Decision::UpToDate { .. } => exitcode::OK,
        Decision::Update { .. } => exitcode::UPDATE_AVAILABLE,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn m(v: &str) -> Manifest {
        Manifest {
            version: v.into(),
            channel: Some("stable".into()),
            released_at: None,
            download_path: format!("/downloads/{v}/Kraxwire-{v}-setup.exe"),
            file_name: format!("Kraxwire-{v}-setup.exe"),
            sha256: "0".repeat(64),
            size: 1,
        }
    }

    #[test]
    fn decision_table() {
        assert_eq!(
            decide("1.1.0", None, false).unwrap(),
            Decision::NothingPublished
        );
        assert_eq!(
            decide("1.1.0", Some(&m("1.1.1")), false).unwrap(),
            Decision::Update {
                from: "1.1.0".into(),
                to: "1.1.1".into(),
                forced: false
            }
        );
        assert_eq!(
            decide("1.1.1", Some(&m("1.1.1")), false).unwrap(),
            Decision::UpToDate {
                installed: "1.1.1".into(),
                latest: "1.1.1".into()
            }
        );
        // A newer installed build (e.g. a beta) is never downgraded without --force.
        assert!(matches!(
            decide("1.2.0", Some(&m("1.1.1")), false).unwrap(),
            Decision::UpToDate { .. }
        ));
        assert_eq!(
            decide("1.1.1", Some(&m("1.1.1")), true).unwrap(),
            Decision::Update {
                from: "1.1.1".into(),
                to: "1.1.1".into(),
                forced: true
            }
        );
        assert!(matches!(
            decide("1.1.0-rc.1", Some(&m("1.1.0")), false).unwrap(),
            Decision::Update { .. }
        ));
        assert!(decide("unknown", Some(&m("1.1.1")), false).is_err());
    }

    #[test]
    fn check_exit_codes() {
        assert_eq!(check_exit(&Decision::NothingPublished), 11);
        assert_eq!(
            check_exit(&decide("1.1.1", Some(&m("1.1.1")), false).unwrap()),
            0
        );
        assert_eq!(
            check_exit(&decide("1.1.0", Some(&m("1.1.1")), false).unwrap()),
            10
        );
    }
}
