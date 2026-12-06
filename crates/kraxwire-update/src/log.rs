//! `update.log`: one line per step, UTC timestamps, rotated to `update.log.1` past 1 MB. Every
//! line is also printed (stdout, or stderr for errors). Logging never fails the update: when the
//! file cannot be written the run continues with console output only.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub const MAX_LOG_BYTES: u64 = 1024 * 1024;

pub struct Logger {
    file: Option<File>,
    pub path: Option<PathBuf>,
    pub quiet: bool,
}

/// Rename `path` to `<path>.1` (replacing an older one) when it is larger than `max`.
pub fn rotate(path: &Path, max: u64) {
    if let Ok(md) = fs::metadata(path) {
        if md.len() > max {
            let old = path.with_extension("log.1");
            let _ = fs::remove_file(&old);
            let _ = fs::rename(path, &old);
        }
    }
}

/// `YYYY-MM-DDTHH:MM:SSZ` for a Unix time (civil-from-days, proleptic Gregorian).
pub fn utc(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

fn now() -> String {
    utc(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0))
}

impl Logger {
    /// Console only.
    pub fn console() -> Logger {
        Logger {
            file: None,
            path: None,
            quiet: false,
        }
    }

    /// Append to `path` (rotating first). Falls back to console only, returning why.
    pub fn open(path: &Path) -> (Logger, Option<String>) {
        rotate(path, MAX_LOG_BYTES);
        match OpenOptions::new().create(true).append(true).open(path) {
            Ok(f) => (
                Logger {
                    file: Some(f),
                    path: Some(path.to_path_buf()),
                    quiet: false,
                },
                None,
            ),
            Err(e) => (
                Logger::console(),
                Some(format!("cannot write {}: {e}", path.display())),
            ),
        }
    }

    fn line(&mut self, level: &str, msg: &str) {
        let text = format!("{} [{level}] {msg}", now());
        if let Some(f) = self.file.as_mut() {
            let _ = writeln!(f, "{text}");
            let _ = f.flush();
        }
        if !self.quiet {
            if level == "ERROR" {
                eprintln!("{msg}");
            } else {
                println!("{msg}");
            }
        }
    }

    pub fn info(&mut self, msg: impl AsRef<str>) {
        self.line("INFO", msg.as_ref());
    }

    pub fn warn(&mut self, msg: impl AsRef<str>) {
        self.line("WARN", msg.as_ref());
    }

    pub fn error(&mut self, msg: impl AsRef<str>) {
        self.line("ERROR", msg.as_ref());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_utc() {
        assert_eq!(utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(utc(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(utc(1_796_558_400), "2026-12-06T12:00:00Z");
    }

    #[test]
    fn appends_and_rotates() {
        let dir = std::env::temp_dir().join(format!("kraxwire-update-log-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("update.log");
        {
            let (mut l, err) = Logger::open(&path);
            assert!(err.is_none());
            l.quiet = true;
            l.info("first");
            l.error("second");
        }
        let text = fs::read_to_string(&path).unwrap();
        assert!(text.contains("[INFO] first") && text.contains("[ERROR] second"));
        // Past the limit the old log moves to update.log.1 and a new one starts.
        fs::write(&path, vec![b'x'; (MAX_LOG_BYTES + 1) as usize]).unwrap();
        {
            let (mut l, _) = Logger::open(&path);
            l.quiet = true;
            l.info("after rotation");
        }
        assert_eq!(
            fs::metadata(dir.join("update.log.1")).unwrap().len(),
            MAX_LOG_BYTES + 1
        );
        assert!(fs::read_to_string(&path)
            .unwrap()
            .contains("after rotation"));
        fs::remove_dir_all(&dir).unwrap();
    }
}
