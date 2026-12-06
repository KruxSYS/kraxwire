//! The update run on Windows: `--configure`, `--check` and the update itself.
//!
//! Order of an update (every check happens before anything changes):
//!  1. take `Global\KraxwireUpdate` (exit 6 if another update runs; also if a setup runs);
//!  2. read the installed version (`kraxwire-service.exe --version`);
//!  3. GET the manifest, validate it, decide;
//!  4. download into `%ProgramData%\Kraxwire\updates\<ver>\` (a protected, admin-only folder),
//!     hashing while streaming; check size and SHA-256;
//!  5. reopen the setup denying other writers, hash it again, run `setup.exe /S /UPDATE` while the
//!     handle is held, wait up to 10 minutes;
//!  6. check that the service runs and reports the new version over IPC;
//!  7. delete the download.
//!
//! The setup itself never leaves a half-installed state (exit 3 = nothing changed, 4 = rolled
//! back). If it is still running after the wait it is left alone (it may be copying files) and the
//! updater exits 7 without touching its folder.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use super::{http, sys};
use crate::cli::Args;
use crate::config::{self, Config, Source};
use crate::log::Logger;
use crate::manifest::{self, Manifest};
use crate::plan::{self, Decision};
use crate::site::Site;
use crate::{exitcode, verify};

const SETUP_WAIT: Duration = Duration::from_secs(600);
const SERVICE_WAIT: Duration = Duration::from_secs(60);

fn user_agent() -> String {
    format!("kraxwire-update/{}", env!("CARGO_PKG_VERSION"))
}

struct Ctx {
    log: Logger,
    data: PathBuf,
    updates: PathBuf,
}

impl Ctx {
    fn config_path(&self) -> PathBuf {
        self.updates.join("updater.json")
    }
}

/// Read updater.json when it exists and only administrators can change it.
fn read_trusted_config(ctx: &mut Ctx) -> Option<Config> {
    let path = ctx.config_path();
    if !path.exists() {
        return None;
    }
    if let Err(why) = sys::check_admin_only(&ctx.updates).and_then(|_| sys::check_admin_only(&path))
    {
        ctx.log.warn(format!(
            "ignoring {} (not admin-only: {why})",
            path.display()
        ));
        return None;
    }
    match fs::read(&path)
        .map_err(|e| e.to_string())
        .and_then(|b| Config::parse(&b))
    {
        Ok(c) => Some(c),
        Err(e) => {
            ctx.log.warn(format!("ignoring {}: {e}", path.display()));
            None
        }
    }
}

fn fetch_manifest(site: &Site, channel: &str) -> Result<Option<Manifest>, String> {
    let mut body = Vec::new();
    let status = http::get(
        site,
        &site.manifest_path(channel),
        &user_agent(),
        &mut |c| {
            body.extend_from_slice(c);
            if body.len() > 256 * 1024 {
                return Err("the manifest is larger than 256 KB".into());
            }
            Ok(())
        },
    )?;
    match status {
        200 => manifest::parse(&body).map(Some),
        404 => Ok(None),
        s => Err(format!(
            "{}{} answered HTTP {s}",
            site.origin(),
            site.manifest_path(channel)
        )),
    }
}

fn open_log(ctx_data: &Path, elevated: bool) -> (Logger, Vec<String>) {
    let mut notes = Vec::new();
    if !elevated {
        return (Logger::console(), notes);
    }
    let logs = ctx_data.join("logs");
    if let Err(e) = sys::secure_dir(&logs) {
        notes.push(format!("logging to the console only: {e}"));
        return (Logger::console(), notes);
    }
    let path = logs.join("update.log");
    // update.log is appended to as SYSTEM: never through a link or a file a user owns.
    if path.exists() {
        if let Err(why) = sys::check_admin_only(&path) {
            notes.push(format!("replaced an untrusted update.log ({why})"));
            let _ = fs::remove_file(&path);
        }
    }
    let (log, err) = Logger::open(&path);
    if let Some(e) = err {
        notes.push(e);
    }
    (log, notes)
}

pub fn run(args: &Args) -> i32 {
    let elevated = kraxwire_win::security::is_elevated();
    let data = sys::data_dir();
    let (log, notes) = open_log(&data, elevated);
    let mut ctx = Ctx {
        log,
        updates: data.join("updates"),
        data,
    };
    for n in notes {
        ctx.log.warn(n);
    }
    if args.configure {
        return configure(&mut ctx, args, elevated);
    }
    let code = update(&mut ctx, args, elevated);
    ctx.log.info(format!("exit {code}"));
    code
}

/// `--configure [--site URL]`: run by the installer after it copied the files.
fn configure(ctx: &mut Ctx, args: &Args, elevated: bool) -> i32 {
    if !elevated {
        ctx.log
            .error("--configure needs an elevated (administrator) prompt");
        return exitcode::USAGE;
    }
    if sys::is_reparse_point(&ctx.data) {
        ctx.log.error(format!(
            "{} is a link (reparse point); refusing to configure",
            ctx.data.display()
        ));
        return exitcode::USAGE;
    }
    if let Err(e) = sys::secure_dir(&ctx.updates) {
        ctx.log.error(e);
        return exitcode::USAGE;
    }
    let existing = read_trusted_config(ctx);
    let (site, source) = match (&args.site, existing.as_ref().and_then(|c| c.site.clone())) {
        (Some(s), _) => (s.clone(), "/SITE"),
        (None, Some(s)) => (s, "kept from the existing updater.json"),
        (None, None) => (config::DEFAULT_SITE.to_string(), "built-in default"),
    };
    let site = match Site::parse(&site) {
        Ok(s) => s,
        Err(e) => {
            ctx.log.error(e);
            return exitcode::USAGE;
        }
    };
    let channel = args
        .channel
        .clone()
        .or_else(|| existing.and_then(|c| c.channel))
        .unwrap_or_else(|| "stable".into());
    if let Err(e) = config::check_channel(&channel) {
        ctx.log.error(e);
        return exitcode::USAGE;
    }
    let cfg = Config {
        site: Some(site.url()),
        channel: Some(channel.clone()),
    };
    let path = ctx.config_path();
    let tmp = ctx.updates.join("updater.json.tmp");
    let _ = fs::remove_file(&tmp);
    // An untrusted file in the way is deleted, not overwritten in place.
    if path.exists() && sys::check_admin_only(&path).is_err() {
        let _ = fs::remove_file(&path);
    }
    let write = fs::File::create_new(&tmp)
        .and_then(|mut f| {
            f.write_all(cfg.to_json().as_bytes())
                .and_then(|_| f.sync_all())
        })
        .and_then(|_| fs::rename(&tmp, &path));
    if let Err(e) = write {
        ctx.log.error(format!("write {}: {e}", path.display()));
        return exitcode::USAGE;
    }
    ctx.log.info(format!(
        "configured the updater: site {} ({source}), channel {channel}",
        site.url()
    ));
    exitcode::OK
}

fn update(ctx: &mut Ctx, args: &Args, elevated: bool) -> i32 {
    let mode = if args.check {
        "check"
    } else if args.scheduled {
        "scheduled run"
    } else {
        "run"
    };
    ctx.log.info(format!(
        "kraxwire-update {} ({mode})",
        env!("CARGO_PKG_VERSION")
    ));
    if !args.check && !elevated {
        ctx.log.error(
            "updating needs an elevated (administrator) prompt; the daily task 'Kraxwire update' runs it as SYSTEM",
        );
        return exitcode::USAGE;
    }
    let file_cfg = read_trusted_config(ctx);
    let (site, source, channel) = match config::resolve(
        args.site.as_deref(),
        args.channel.as_deref(),
        file_cfg.as_ref(),
    ) {
        Ok(x) => x,
        Err(e) => {
            ctx.log.error(e);
            return exitcode::USAGE;
        }
    };
    let install_dir = sys::install_dir();
    let installed = match sys::installed_version(&install_dir) {
        Ok(v) => v,
        Err(e) => {
            ctx.log.error(e);
            return exitcode::USAGE;
        }
    };
    ctx.log.info(format!(
        "installed: {installed} ({}); site {} ({}), channel {channel}",
        install_dir.display(),
        site.url(),
        source.label()
    ));
    if source == Source::Default && file_cfg.is_none() && ctx.config_path().exists() {
        ctx.log
            .warn("updater.json was not used; using the built-in site");
    }

    // Only one update at a time, and never while a setup runs.
    let _guard = if args.check {
        None
    } else {
        match sys::take_mutex(sys::UPDATE_MUTEX) {
            Ok(Some(g)) => Some(g),
            Ok(None) => {
                ctx.log.error("another kraxwire-update is running");
                return exitcode::BUSY;
            }
            Err(e) => {
                ctx.log.error(e);
                return exitcode::USAGE;
            }
        }
    };
    if !args.check && sys::mutex_exists(sys::SETUP_MUTEX) {
        ctx.log
            .error("a Kraxwire setup is running; try again when it has finished");
        return exitcode::BUSY;
    }
    if !args.check {
        // The previous update's setup moved the then-running kraxwire-update.exe aside (an in-use
        // image cannot be overwritten, only renamed); it is no longer running now: remove it on
        // every run, also when there is nothing to update.
        let n = sys::remove_moved_aside(&install_dir);
        if n > 0 {
            ctx.log.info(format!(
                "removed {n} file(s) an earlier setup moved aside (*.old-kraxwire)"
            ));
        }
    }

    let manifest = match fetch_manifest(&site, &channel) {
        Ok(m) => m,
        Err(e) => {
            ctx.log.error(format!("manifest: {e}"));
            return exitcode::NETWORK;
        }
    };
    let decision = match plan::decide(&installed, manifest.as_ref(), args.force) {
        Ok(d) => d,
        Err(e) => {
            ctx.log.error(e);
            return exitcode::USAGE;
        }
    };
    match &decision {
        Decision::NothingPublished => {
            ctx.log
                .info(format!("nothing is published on the {channel} channel"));
        }
        Decision::UpToDate { latest, .. } => {
            ctx.log.info(format!(
                "available: {latest}; Kraxwire {installed} is up to date"
            ));
        }
        Decision::Update { to, forced, .. } => {
            ctx.log.info(format!(
                "available: {to}{}",
                if *forced { " (--force)" } else { " (newer)" }
            ));
        }
    }
    if args.check {
        return plan::check_exit(&decision);
    }
    let (Decision::Update { to, .. }, Some(m)) = (&decision, manifest.as_ref()) else {
        return exitcode::OK;
    };
    apply(ctx, &site, m, to, &installed)
}

fn remove_stale_downloads(updates: &Path) {
    if let Ok(rd) = fs::read_dir(updates) {
        for e in rd.flatten() {
            let p = e.path();
            if sys::is_reparse_point(&p) {
                let _ = fs::remove_dir(&p).or_else(|_| fs::remove_file(&p));
            } else if p.is_dir() {
                let _ = fs::remove_dir_all(&p);
            }
        }
    }
}

fn apply(ctx: &mut Ctx, site: &Site, m: &Manifest, to: &str, installed: &str) -> i32 {
    if let Err(e) = sys::secure_dir(&ctx.updates) {
        ctx.log.error(e);
        return exitcode::USAGE;
    }
    remove_stale_downloads(&ctx.updates);
    let dir = ctx.updates.join(to);
    if let Err(e) = fs::create_dir(&dir) {
        ctx.log.error(format!("create {}: {e}", dir.display()));
        return exitcode::USAGE;
    }
    let code = download_and_run(ctx, site, m, to, installed, &dir);
    if code != exitcode::SETUP_TIMEOUT {
        let _ = fs::remove_dir_all(&dir);
        if !dir.exists() {
            ctx.log.info(format!("removed {}", dir.display()));
        }
    }
    code
}

fn download_and_run(
    ctx: &mut Ctx,
    site: &Site,
    m: &Manifest,
    to: &str,
    installed: &str,
    dir: &Path,
) -> i32 {
    let partial = dir.join(format!("{}.partial", m.file_name));
    let setup = dir.join(&m.file_name);
    let url = format!("{}{}", site.origin(), site.path(&m.download_path));
    ctx.log
        .info(format!("downloading {url} ({} bytes)", m.size));
    let t0 = Instant::now();
    let mut file = match fs::File::create_new(&partial) {
        Ok(f) => f,
        Err(e) => {
            ctx.log.error(format!("create {}: {e}", partial.display()));
            return exitcode::USAGE;
        }
    };
    let mut hasher = verify::Hasher::new(m.size);
    let status = http::get(
        site,
        &site.path(&m.download_path),
        &user_agent(),
        &mut |c| {
            hasher.update(c)?;
            file.write_all(c)
                .map_err(|e| format!("write {}: {e}", partial.display()))
        },
    );
    match status {
        Ok(200) => {}
        Ok(s) => {
            ctx.log.error(format!("{url} answered HTTP {s}"));
            return exitcode::NETWORK;
        }
        Err(e) if e.contains("larger than the manifest") => {
            ctx.log.error(e);
            return exitcode::VERIFY;
        }
        Err(e) => {
            ctx.log.error(e);
            return exitcode::NETWORK;
        }
    }
    if let Err(e) = file.sync_all() {
        ctx.log.error(format!("write {}: {e}", partial.display()));
        return exitcode::USAGE;
    }
    drop(file);
    let (sha, size) = hasher.finish();
    if let Err(e) = verify::check(&sha, size, &m.sha256, m.size) {
        ctx.log.error(format!("refusing the download: {e}"));
        return exitcode::VERIFY;
    }
    ctx.log.info(format!(
        "downloaded {size} bytes in {:.1} s; size and SHA-256 match the manifest ({sha})",
        t0.elapsed().as_secs_f32()
    ));
    if let Err(e) = fs::rename(&partial, &setup) {
        ctx.log.error(format!("rename {}: {e}", partial.display()));
        return exitcode::USAGE;
    }
    // Hold the file open (no other writers) from the last hash until the setup has finished.
    let locked = match sys::open_locked(&setup) {
        Ok(f) => f,
        Err(e) => {
            ctx.log.error(e);
            return exitcode::USAGE;
        }
    };
    match verify::hash_reader(&locked, m.size) {
        Ok((sha2, size2)) if verify::check(&sha2, size2, &m.sha256, m.size).is_ok() => {}
        Ok((sha2, size2)) => {
            ctx.log.error(format!(
                "the setup changed on disk after the check ({size2} bytes, {sha2})"
            ));
            return exitcode::VERIFY;
        }
        Err(e) => {
            ctx.log.error(e);
            return exitcode::VERIFY;
        }
    }

    ctx.log
        .info(format!("running {} /S /UPDATE", setup.display()));
    let mut child = match Command::new(&setup).args(["/S", "/UPDATE"]).spawn() {
        Ok(c) => c,
        Err(e) => {
            ctx.log.error(format!("start the setup: {e}"));
            return exitcode::SETUP_FAILED;
        }
    };
    let t0 = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break s,
            Ok(None) if t0.elapsed() > SETUP_WAIT => {
                ctx.log.error(format!(
                    "the setup is still running after {} min (PID {}); not interrupted. It finishes or rolls back on its own; {} stays until the next run.",
                    SETUP_WAIT.as_secs() / 60,
                    child.id(),
                    dir.display()
                ));
                return exitcode::SETUP_TIMEOUT;
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(500)),
            Err(e) => {
                ctx.log.error(format!("wait for the setup: {e}"));
                return exitcode::SETUP_TIMEOUT;
            }
        }
    };
    drop(locked);
    let setup_code = status.code().unwrap_or(-1);
    ctx.log.info(format!(
        "the setup exited with {setup_code} after {:.1} s",
        t0.elapsed().as_secs_f32()
    ));
    if setup_code != 0 {
        let now = sys::installed_version(&sys::install_dir()).unwrap_or_else(|e| e);
        ctx.log.error(format!(
            "the setup failed (exit {setup_code}: {}); installed version: {now}",
            setup_exit_meaning(setup_code)
        ));
        return if now == installed {
            exitcode::SETUP_FAILED
        } else {
            exitcode::POST_CHECK
        };
    }
    match sys::wait_for_service(to, SERVICE_WAIT) {
        Ok(v) => {
            ctx.log.info(format!(
                "updated: Kraxwire {installed} -> {v}; the service is running {v}"
            ));
            exitcode::OK
        }
        Err(last) => {
            ctx.log.error(format!(
                "the setup finished but the service is not running {to} after {} s ({last})",
                SERVICE_WAIT.as_secs()
            ));
            exitcode::POST_CHECK
        }
    }
}

/// The installer's exit codes (scripts/installer/kraxwire.nsi).
fn setup_exit_meaning(code: i32) -> &'static str {
    match code {
        1 => "cancelled",
        2 => "a precondition failed",
        3 => "a file is in use; nothing was changed",
        4 => "the new service did not start; the previous version was restored",
        _ => "unexpected exit code",
    }
}
