//! Command line of `kraxwire-update`.

pub const USAGE: &str =
    "usage: kraxwire-update [--check] [--force] [--site URL] [--channel stable|beta] [--scheduled]
       kraxwire-update --configure [--site URL]     (run by the installer)
       kraxwire-update --help | --version

Checks the Kraxwire release server for a newer setup.exe, verifies its size and SHA-256 against the
manifest, runs it silently and checks that the service runs the new version. Any failure leaves the
installed version as it was. Log: %ProgramData%\\Kraxwire\\logs\\update.log

  --check        only report the installed and the available version (exit 0 or 10/11)
  --force        run the newest setup even when it is not newer than the installed version
  --site URL     release server (default: updater.json, written by the installer, else the
                 built-in https://kraxwire.kruxsys.com)
  --channel C    stable (default) or beta
  --scheduled    set by the daily task \"Kraxwire update\" (only changes the log line)
  --configure    secure the updates and logs folders and write updater.json (site and channel);
                 keeps a trusted existing site unless --site is given";

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Args {
    pub check: bool,
    pub force: bool,
    pub scheduled: bool,
    pub configure: bool,
    pub help: bool,
    pub version: bool,
    pub site: Option<String>,
    pub channel: Option<String>,
}

pub fn parse(argv: &[String]) -> Result<Args, String> {
    let mut a = Args::default();
    let mut it = argv.iter();
    while let Some(arg) = it.next() {
        let (name, inline) = match arg.split_once('=') {
            Some((n, v)) if n.starts_with("--") => (n, Some(v.to_string())),
            _ => (arg.as_str(), None),
        };
        let mut value = |what: &str| -> Result<String, String> {
            match inline.clone().or_else(|| it.next().cloned()) {
                Some(v) if !v.is_empty() => Ok(v),
                _ => Err(format!("{what} needs a value")),
            }
        };
        match name {
            "--check" => a.check = true,
            "--force" => a.force = true,
            "--scheduled" => a.scheduled = true,
            "--configure" => a.configure = true,
            "--help" | "-h" | "/?" => a.help = true,
            "--version" | "-V" => a.version = true,
            "--site" => a.site = Some(value("--site")?),
            "--channel" => a.channel = Some(value("--channel")?),
            other => return Err(format!("unknown argument: {other}")),
        }
        if inline.is_some() && !matches!(name, "--site" | "--channel") {
            return Err(format!("{name} takes no value"));
        }
    }
    if a.configure && (a.check || a.force || a.scheduled) {
        return Err("--configure cannot be combined with --check, --force or --scheduled".into());
    }
    if a.check && a.force {
        return Err("--check and --force cannot be combined".into());
    }
    Ok(a)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> Result<Args, String> {
        parse(&s.split_whitespace().map(String::from).collect::<Vec<_>>())
    }

    #[test]
    fn parses_flags() {
        assert_eq!(p("").unwrap(), Args::default());
        let a = p("--check --site http://127.0.0.1:18080 --channel=beta").unwrap();
        assert!(a.check);
        assert_eq!(a.site.as_deref(), Some("http://127.0.0.1:18080"));
        assert_eq!(a.channel.as_deref(), Some("beta"));
        let a = p("--configure --site=https://kraxwire.kruxsys.com").unwrap();
        assert!(a.configure && a.site.is_some());
        assert!(p("--scheduled").unwrap().scheduled);
        assert!(p("--force").unwrap().force);
        assert!(p("/?").unwrap().help);
    }

    #[test]
    fn rejects_bad_command_lines() {
        for bad in [
            "--site",
            "--site=",
            "--bogus",
            "--check=1",
            "--configure --check",
            "--check --force",
            "update",
        ] {
            assert!(p(bad).is_err(), "{bad}");
        }
    }
}
