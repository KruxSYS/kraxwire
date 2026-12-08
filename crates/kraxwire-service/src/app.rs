//! The running service: ETW capture, storage, pipe servers and request dispatch.
//!
//! Threads:
//! - one per pipe kind (accept loop) plus one per client session,
//! - the ETW consumer (`etw-consumer`, in `kraxwire-win`),
//! - a capture loop that folds `CaptureMsg`s into the aggregator and stores DNS names,
//! - a 250 ms tick that emits live samples, flushes minute rows, samples adapter totals and
//!   snapshots the connection tables,
//! - a metadata worker that signs/hashes new executables without stalling capture.

use std::collections::HashMap;
use std::fs::File;
use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use crossbeam_channel::{unbounded, Receiver, Sender};
use kraxwire_core::aggregate::{graph_points, DirFilter, Tier, UsageGroup, UsageQuery};
use kraxwire_core::alerts::{app_changes, needs_rehash, Alert, AlertEngine};
use kraxwire_core::ask::{ask_for_drop, AskQueue};
use kraxwire_core::capture::{Capture, ProcCache};
use kraxwire_core::clock::{SharedClock, SystemClock};
use kraxwire_core::dataplan::period_bounds;
use kraxwire_core::db::Db;
use kraxwire_core::dnsdiag;
use kraxwire_core::ipc::{
    read_frame, write_frame, ClientMsg, Connection, ErrorCode, Event, FirewallMode, Handler,
    IpcError, PipeKind, Request, Response, ServerMsg, ServerSession, Settings, Status, Topic,
    MAX_FRAME, PROTO_VERSION,
};
use kraxwire_core::model::{app_file_name, AppInfo, Direction, ResolvedProc};
use kraxwire_core::monitors::{self, Snapshot};
use kraxwire_core::netclass::NetFilter;
use kraxwire_core::rules::{Origin, Rule, RuleAction, RulesEngine};
use kraxwire_win::etw::{CaptureMsg, CaptureSession};
use kraxwire_win::netinfo;
use kraxwire_win::pipe::{self, PipeServer, ServerConn};
use kraxwire_win::procinfo::{self, WindowsResolver};
use kraxwire_win::wfp::{Wfp, WfpEvent};

const RING_SECONDS: usize = 900;
const TICK: Duration = Duration::from_millis(250);
const ADAPTER_EVERY_S: i64 = 30;
const CONNECTIONS_EVERY_S: i64 = 30;
const ROLLUP_EVERY_S: i64 = 60;
const PRUNE_EVERY_S: i64 = 3600;
/// A known app's file is re-checked (stat; re-hash only if size/mtime changed) this often.
const RECHECK_EVERY_S: i64 = 60;
const DATA_PLAN_EVERY_S: i64 = 10;
const MONITOR_EVERY: Duration = Duration::from_secs(5);
/// DB state key of the fired data-plan levels.
const PLAN_STATE: &str = "dataplan_fired";

/// `%ProgramData%\Kraxwire`
pub fn data_dir() -> PathBuf {
    let base = std::env::var_os("ProgramData")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
    base.join("Kraxwire")
}

/// File logger in `%ProgramData%\Kraxwire\logs\service.log` (+ stderr when `console`).
pub fn init_logging(console: bool) {
    use simplelog::{
        ColorChoice, CombinedLogger, Config, LevelFilter, SharedLogger, TermLogger, TerminalMode,
        WriteLogger,
    };
    let dir = data_dir().join("logs");
    let mut loggers: Vec<Box<dyn SharedLogger>> = Vec::new();
    if std::fs::create_dir_all(&dir).is_ok() {
        if let Ok(f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(dir.join("service.log"))
        {
            loggers.push(WriteLogger::new(LevelFilter::Info, Config::default(), f));
        }
    }
    if console {
        loggers.push(TermLogger::new(
            LevelFilter::Debug,
            Config::default(),
            TerminalMode::Stderr,
            ColorChoice::Never,
        ));
    }
    let _ = CombinedLogger::init(loggers);
    // A panic in a worker thread is otherwise silent in service mode (no stderr), which
    // makes a stalled tick loop very hard to diagnose.
    std::panic::set_hook(Box::new(|info| {
        log::error!("thread panic: {info}");
    }));
}

struct Subscriber {
    id: u64,
    tx: Sender<Event>,
}

struct Inner {
    db: Db,
    settings: Settings,
    capture: Capture,
    /// PID→app cache for the connection-table snapshot (separate from the capture “seen” cache).
    proc_cache: ProcCache,
    connections: Vec<Connection>,
    /// App key → last time it was handed to the metadata worker.
    meta_seen: HashMap<String, i64>,
    /// (app key, first remote IP of this flush) to the metadata worker.
    meta_tx: Sender<(String, String)>,
    alerts: AlertEngine,
    last_plan_ts: i64,
    last_sample_ts: i64,
    last_adapter_ts: i64,
    last_adapter: Option<(u64, u64)>,
    last_connections_ts: i64,
    last_rollup_ts: i64,
    last_prune_ts: i64,
    /// Firewall rules and mode (DB is the source of truth; this mirrors it).
    rules: RulesEngine,
    /// Pending Ask-to-connect prompts.
    ask: AskQueue,
    /// WFP engine; `None` when WFP could not be opened (status says why).
    fw: Option<Wfp>,
    fw_status: String,
    last_expire_ts: i64,
    /// Remote hosts already classified for the DNS diagnostics (named or not).
    dns_checked: std::collections::HashSet<String>,
    /// Detects the wall clock going back (see [`on_clock_back`]).
    clock_watch: kraxwire_core::clock::ClockWatch,
}

/// State shared by all sessions and worker threads.
pub struct Shared {
    started: Instant,
    stop: AtomicBool,
    clock: SharedClock,
    inner: Mutex<Inner>,
    subs: Mutex<Vec<Subscriber>>,
    next_sub: AtomicU64,
    capture_status: Mutex<String>,
}

impl Shared {
    fn inner(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn register(&self, tx: Sender<Event>) -> u64 {
        let id = self.next_sub.fetch_add(1, Ordering::SeqCst);
        self.subs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(Subscriber { id, tx });
        id
    }

    fn unregister(&self, id: u64) {
        self.subs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|s| s.id != id);
    }

    fn broadcast(&self, ev: Event) {
        let subs = self.subs.lock().unwrap_or_else(|e| e.into_inner());
        for s in subs.iter() {
            let _ = s.tx.send(ev.clone());
        }
    }

    fn stopping(&self) -> bool {
        self.stop.load(Ordering::SeqCst)
    }
}

pub struct App {
    shared: Arc<Shared>,
    acceptors: Vec<(PipeKind, JoinHandle<()>)>,
    workers: Vec<JoinHandle<()>>,
    capture: Option<CaptureSession>,
}

impl App {
    pub fn start() -> anyhow::Result<App> {
        let dir = data_dir();
        std::fs::create_dir_all(&dir).ok();
        let db_path = dir.join("kraxwire.db");
        let mut db = Db::open(&db_path)?;
        db.migrate()?;
        let settings = db.load_settings().unwrap_or_default();

        let clock: SharedClock = Arc::new(SystemClock);
        // The DB is the source of truth for the firewall. `%systemroot%` in the default
        // essentials list is expanded here; the rules engine works with app keys.
        let mut fw_state = db.load_fw_state().unwrap_or_default();
        for e in &mut fw_state.essentials {
            *e = expand_env(e);
        }
        let rules = db.load_rules().unwrap_or_default();
        let mut rules = RulesEngine::new(clock.clone(), fw_state, rules, self_paths());
        rules.set_allow_local(settings.allow_local);
        // Startup gate (1.2.0): armed from start until the rules are reconciled below.
        rules.set_gate_enabled(settings.startup_gate);
        rules.set_gate_armed(true);
        // Kill switch (1.3.0): engaged only when the service stops.
        rules.set_kill_enabled(settings.kill_switch);
        // Before 1.1.1 System was prompted in Ask to connect, and answering stored a `system`
        // rule; System is always permitted now, so such a rule is stale.
        for r in rules.purge_system_rules() {
            log::info!(
                "removed stale rule for system (in {:?}, out {:?}, origin {})",
                r.inbound,
                r.outbound,
                r.origin.as_str()
            );
            if let Err(e) = db.delete_rule(&r.app) {
                log::warn!("deleting the stale system rule failed: {e}");
            }
        }
        let ask = AskQueue::new(clock.clone());
        let (meta_tx, meta_rx) = unbounded::<(String, String)>();
        let mut alerts = AlertEngine::new(
            clock.clone(),
            settings.alerts.clone(),
            settings.connectivity_debounce_s,
        );
        if let Ok(Some(marks)) = db.get_state::<Vec<(i64, u32)>>(PLAN_STATE) {
            alerts.restore_plan_fired(&marks);
        }
        let shared = Arc::new(Shared {
            started: Instant::now(),
            stop: AtomicBool::new(false),
            clock: clock.clone(),
            inner: Mutex::new(Inner {
                db,
                settings,
                capture: Capture::new(clock, RING_SECONDS),
                proc_cache: ProcCache::default(),
                connections: Vec::new(),
                meta_seen: HashMap::new(),
                meta_tx,
                alerts,
                last_plan_ts: 0,
                last_sample_ts: i64::MIN,
                last_adapter_ts: 0,
                last_adapter: None,
                last_connections_ts: 0,
                last_rollup_ts: 0,
                last_prune_ts: 0,
                rules,
                ask,
                fw: None,
                fw_status: "starting".into(),
                last_expire_ts: 0,
                clock_watch: Default::default(),
                dns_checked: Default::default(),
            }),
            subs: Mutex::new(Vec::new()),
            next_sub: AtomicU64::new(1),
            capture_status: Mutex::new("starting".into()),
        });

        // Firewall: open WFP, install provider/sublayer and reconcile the persistent filters
        // with the rules DB. A failure is not fatal (monitoring keeps working) but is
        // reported in GetStatus. Persistent filters from a previous run stay active even if
        // this fails, which is the fail-closed behaviour we want.
        let (fw_tx, fw_rx) = unbounded::<WfpEvent>();
        let fw_status = match Wfp::open(fw_tx) {
            Ok(mut fw) => {
                let desired = shared.inner().rules.desired_filters();
                let status = match fw.reconcile(&desired) {
                    Ok(()) => format!("wfp ({} filters)", fw.active()),
                    Err(e) => {
                        log::error!("WFP reconcile failed: {e}");
                        format!("wfp (reconcile error: {e})")
                    }
                };
                let mut inner = shared.inner();
                inner.fw = Some(fw);
                inner.fw_status = status.clone();
                // The rules are in place: Kraxwire is ready, so the startup gate's persistent
                // filters go (its boot-time filters stay; they only act before BFE starts).
                inner.rules.set_gate_armed(false);
                if inner.rules.gate_enabled() {
                    reconcile_filters(&mut inner);
                    log::info!("startup gate lifted: rules reconciled, service ready");
                }
                inner.fw_status.clone()
            }
            Err(e) => {
                log::error!("WFP unavailable: {e}");
                let status = format!("unavailable: {e}");
                shared.inner().fw_status = status.clone();
                status
            }
        };
        log::info!("firewall: {fw_status}");

        let mut acceptors = Vec::new();
        for kind in [PipeKind::Ctl, PipeKind::View] {
            let server = PipeServer::new(kind.pipe_name(), kind.sddl())?;
            let sh = shared.clone();
            let h = std::thread::Builder::new()
                .name(format!("pipe-{kind:?}"))
                .spawn(move || accept_loop(kind, server, sh))?;
            acceptors.push((kind, h));
        }

        // ETW capture. A failure is not fatal: the service keeps serving stored data and
        // reports the reason in GetStatus.
        let (ctx, crx) = unbounded::<CaptureMsg>();
        let capture = match CaptureSession::start(ctx) {
            Ok(s) => {
                log::info!(
                    "ETW capture started (session {})",
                    kraxwire_win::etw::SESSION_NAME
                );
                *shared.capture_status.lock().unwrap() =
                    "etw (Kernel-Network, Kernel-Process, DNS-Client)".into();
                Some(s)
            }
            Err(e) => {
                log::error!("ETW capture unavailable: {e}");
                *shared.capture_status.lock().unwrap() = format!("unavailable: {e}");
                None
            }
        };

        let mut workers = Vec::new();
        workers.push(std::thread::Builder::new().name("capture".into()).spawn({
            let sh = shared.clone();
            move || capture_loop(sh, crx)
        })?);
        workers.push(std::thread::Builder::new().name("tick".into()).spawn({
            let sh = shared.clone();
            move || tick_loop(sh)
        })?);
        workers.push(std::thread::Builder::new().name("metadata".into()).spawn({
            let sh = shared.clone();
            move || metadata_loop(sh, meta_rx)
        })?);
        workers.push(std::thread::Builder::new().name("monitors".into()).spawn({
            let sh = shared.clone();
            move || monitor_loop(sh)
        })?);
        workers.push(
            std::thread::Builder::new()
                .name("connectivity".into())
                .spawn({
                    let sh = shared.clone();
                    move || connectivity_loop(sh)
                })?,
        );
        workers.push(
            std::thread::Builder::new()
                .name("firewall-events".into())
                .spawn({
                    let sh = shared.clone();
                    move || firewall_event_loop(sh, fw_rx)
                })?,
        );

        log::info!(
            "Kraxwire service {} started (protocol {PROTO_VERSION}, db {})",
            kraxwire_core::VERSION,
            db_path.display()
        );
        Ok(App {
            shared,
            acceptors,
            workers,
            capture,
        })
    }

    pub fn stop(self) {
        // Startup gate (1.2.0): re-arm before anything stops, so the next boot is covered
        // from BFE start until the service is ready again (the boot-time half is already in).
        {
            let mut inner = self.shared.inner();
            if inner.rules.gate_enabled() {
                inner.rules.set_gate_armed(true);
                reconcile_filters(&mut inner);
                log::info!("startup gate armed for the next start");
            }
            // Kill switch (1.3.0): only loopback until the service runs again. The filters
            // are persistent, so this also holds across a reboot until the service starts.
            if inner.rules.engage_kill() {
                reconcile_filters(&mut inner);
                log::info!("kill switch engaged: all connections blocked while stopped");
            }
        }
        self.shared.stop.store(true, Ordering::SeqCst);
        self.shared.broadcast(Event::ServiceStopping);
        // Wake the acceptors blocked in ConnectNamedPipe by connecting once to each pipe.
        for (kind, _) in &self.acceptors {
            let _ = pipe::connect(kind.pipe_name());
        }
        for (_, h) in self.acceptors {
            let _ = h.join();
        }
        // Stop ETW first: dropping the session releases the callbacks and the channel sender.
        if let Some(c) = self.capture {
            c.stop();
        }
        for h in self.workers {
            let _ = h.join();
        }
        // Final flush of anything accumulated since the last tick.
        {
            let mut inner = self.shared.inner();
            let now = self.shared.clock.now();
            let rows = inner.capture.drain_minutes();
            if !rows.is_empty() && !inner.settings.incognito {
                if let Err(e) = inner.db.add_traffic(&rows, now) {
                    log::error!("final traffic flush failed: {e}");
                }
            }
            let settings = inner.settings.clone();
            if let Err(e) = inner.db.save_settings(&settings) {
                log::error!("saving settings failed: {e}");
            }
        }
        log::info!("Kraxwire service stopped");
    }
}

fn accept_loop(kind: PipeKind, mut server: PipeServer, shared: Arc<Shared>) {
    let mut failures = 0u32;
    while !shared.stopping() {
        match server.accept() {
            Ok(conn) => {
                failures = 0;
                if shared.stopping() {
                    break;
                }
                let sh = shared.clone();
                let _ = std::thread::Builder::new()
                    .name(format!("session-{kind:?}"))
                    .spawn(move || serve(kind, conn, sh));
            }
            Err(e) => {
                failures += 1;
                log::error!("{kind:?} pipe accept failed: {e}");
                std::thread::sleep(Duration::from_millis(200 * failures.min(25) as u64));
            }
        }
    }
}

/// Read one frame without leaving a blocking read pending between frames.
///
/// A synchronous named-pipe handle serialises I/O on its file object: while the session thread
/// waits in `ReadFile`, the event-writer thread's `WriteFile` on the same connection blocks too,
/// and the service deadlocks the moment it pushes an event. So peek until a whole frame is
/// buffered and only then read it; the read cannot block because the bytes are already there.
fn read_client_msg(file: &mut File, shared: &Shared) -> io::Result<Option<ClientMsg>> {
    loop {
        if shared.stopping() {
            return Ok(None);
        }
        match pipe::peek(file) {
            Ok((avail, header)) => {
                if avail >= 4 {
                    let len = u32::from_le_bytes(header) as usize;
                    if len > MAX_FRAME {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("frame of {len} bytes exceeds limit"),
                        ));
                    }
                    if avail as usize >= 4 + len {
                        return read_frame(file);
                    }
                }
            }
            Err(e) if pipe::is_disconnected(&e) => return Ok(None),
            Err(e) => return Err(e),
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn serve(kind: PipeKind, conn: ServerConn, shared: Arc<Shared>) {
    let ServerConn {
        mut file,
        client_pid,
    } = conn;
    log::debug!("{kind:?} client connected, pid {client_pid}");

    let write_file = match file.try_clone() {
        Ok(f) => f,
        Err(e) => {
            log::error!("{kind:?} pid {client_pid}: cannot clone pipe handle: {e}");
            return;
        }
    };
    let wlock = Arc::new(Mutex::new(write_file));
    let (ev_tx, ev_rx) = unbounded::<Event>();
    let sub_id = shared.register(ev_tx);
    let topics: Arc<Mutex<Vec<Topic>>> = Arc::new(Mutex::new(Vec::new()));

    let writer = {
        let wlock = wlock.clone();
        let topics = topics.clone();
        std::thread::Builder::new()
            .name("session-events".into())
            .spawn(move || {
                while let Ok(ev) = ev_rx.recv() {
                    let allowed = match ev.topic() {
                        None => true,
                        Some(t) => topics
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .contains(&t),
                    };
                    if !allowed {
                        continue;
                    }
                    let mut w = wlock.lock().unwrap_or_else(|e| e.into_inner());
                    if write_frame(&mut *w, &ServerMsg::Event { ev }).is_err() {
                        break;
                    }
                }
            })
            .ok()
    };

    let mut session = ServerSession::new(kind, kraxwire_core::VERSION);
    let mut handler = SvcHandler {
        shared: shared.clone(),
        topics: topics.clone(),
    };
    loop {
        let msg: ClientMsg = match read_client_msg(&mut file, &shared) {
            Ok(Some(m)) => m,
            Ok(None) => break,
            Err(e) => {
                log::debug!("{kind:?} pid {client_pid}: read error {e}");
                break;
            }
        };
        let mutating = msg.req.is_mutating().then(|| msg.req.name());
        let reply = session.on_message(msg, &mut handler);
        if let Some(name) = mutating {
            let outcome = match &reply.msg {
                ServerMsg::Response { result: Ok(_), .. } => "ok".to_string(),
                ServerMsg::Response { result: Err(e), .. } => format!("{:?}", e.code),
                _ => "?".to_string(),
            };
            log::info!(
                "{kind:?} pipe, client pid {client_pid}: mutating request {name} -> {outcome}"
            );
        }
        {
            let mut w = wlock.lock().unwrap_or_else(|e| e.into_inner());
            if write_frame(&mut *w, &reply.msg).is_err() {
                break;
            }
        }
        if reply.close {
            break;
        }
    }

    shared.unregister(sub_id);
    if let Some(h) = writer {
        let _ = h.join();
    }
    // Make sure the last reply reaches the client before the handle closes.
    let _ = file.sync_all();
}

// ---------------------------------------------------------------------------------------------
// Firewall helpers
// ---------------------------------------------------------------------------------------------

/// Expand `%NAME%` references (used for `%systemroot%` in the essentials list).
fn expand_env(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.char_indices().peekable();
    while let Some((i, c)) = chars.next() {
        if c == '%' {
            if let Some(k) = s[i + 1..].find('%') {
                let j = i + 1 + k;
                let name = &s[i + 1..j];
                if !name.is_empty() {
                    if let Some(v) = std::env::var_os(name) {
                        out.push_str(&v.to_string_lossy());
                        while let Some((k, _)) = chars.peek() {
                            if *k <= j {
                                chars.next();
                            } else {
                                break;
                            }
                        }
                        continue;
                    }
                }
            }
        }
        out.push(c);
    }
    out
}

/// Kraxwire's own executables: never blocked, always permitted.
fn self_paths() -> Vec<String> {
    let mut v = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            // kraxwire-update.exe too: the GUI's "Install" and the daily task download the
            // update with it, which Ask to connect / Block all must never stop.
            for name in [
                "kraxwire-service.exe",
                "kraxctl.exe",
                "kraxwire.exe",
                "kraxwire-update.exe",
            ] {
                let p = dir.join(name);
                if p.exists() {
                    v.push(p.to_string_lossy().into_owned());
                }
            }
        }
        v.push(exe.to_string_lossy().into_owned());
    }
    v
}

/// Strip the port from `ip:port` / `[v6]:port`.
fn remote_ip(remote: &str) -> &str {
    if let Some(rest) = remote.strip_prefix('[') {
        return rest.split(']').next().unwrap_or(remote);
    }
    remote.rsplit_once(':').map(|(ip, _)| ip).unwrap_or(remote)
}

/// Push the current desired filter set to WFP (no-op when WFP is unavailable).
fn reconcile_filters(inner: &mut Inner) {
    let desired = inner.rules.desired_filters();
    if let Some(fw) = &mut inner.fw {
        let status = match fw.reconcile(&desired) {
            Ok(()) => format!("wfp ({} filters)", fw.active()),
            Err(e) => {
                log::error!("WFP reconcile failed: {e}");
                format!("wfp ({} filters, reconcile error: {e})", fw.active())
            }
        };
        inner.fw_status = status;
    }
}

/// The wall clock went back by `back` seconds (e.g. NTP fixing an RTC that ran ahead).
/// Every "last done at" throttle would otherwise stall, the live ring would drop every new
/// sample, and deadlines computed from the old clock would last `back` seconds longer, so all
/// of them move back by the jump. Stored traffic keeps its old timestamps.
fn on_clock_back(inner: &mut Inner, back: i64) {
    log::warn!("the system clock went back by {back} s; shifting timers and deadlines");
    for t in [
        &mut inner.last_plan_ts,
        &mut inner.last_adapter_ts,
        &mut inner.last_connections_ts,
        &mut inner.last_rollup_ts,
        &mut inner.last_prune_ts,
        &mut inner.last_expire_ts,
    ] {
        *t -= back;
    }
    inner.last_sample_ts = i64::MIN;
    inner.meta_seen.values_mut().for_each(|t| *t -= back);
    inner.capture.clock_went_back();
    for r in inner.rules.shift_deadlines(back) {
        if let Err(e) = inner.db.save_rule(&r) {
            log::warn!("storing rule {} failed: {e}", r.app);
        }
    }
    inner.ask.shift_deadlines(back);
    inner.alerts.shift_deadlines(back);
    if inner.settings.shift_deadlines(back) {
        let s = inner.settings.clone();
        if let Err(e) = inner.db.save_settings(&s) {
            log::warn!("storing settings failed: {e}");
        }
    }
}

/// Pending Ask prompts only make sense while Ask to connect is in force: leaving the mode or
/// turning the firewall off unblocks those apps, so their prompts are dropped (found on the
/// VM: a prompt from Ask mode reappeared in Click to Block, where answering it made no sense).
fn drop_stale_asks(inner: &mut Inner) -> Vec<kraxwire_core::ask::AskRequest> {
    let st = inner.rules.state();
    if st.enabled && st.mode == FirewallMode::AskToConnect {
        return Vec::new();
    }
    let gone = inner.ask.clear();
    if !gone.is_empty() {
        log::info!(
            "{} pending Ask prompts dropped (left Ask to connect)",
            gone.len()
        );
    }
    gone
}

/// Drop expired rules and Ask cooldowns; returns whether filters changed.
fn expire_rules(inner: &mut Inner) -> bool {
    let gone: Vec<Rule> = inner.rules.expire();
    for r in &gone {
        if let Err(e) = inner.db.delete_rule(&r.app) {
            log::warn!("deleting expired rule {} failed: {e}", r.app);
        }
    }
    inner.ask.tick();
    !gone.is_empty()
}

/// Response for a firewall mutation: tell subscribers, report rules created as a side effect.
fn firewall_changed(shared: &Shared, created: Vec<Rule>) -> Response {
    let (enabled, mode) = {
        let inner = shared.inner();
        (inner.rules.state().enabled, inner.rules.state().mode)
    };
    shared.broadcast(Event::FirewallChanged { enabled, mode });
    Response::Changed { created }
}

/// Usage in the current data-plan period and the resulting A3 alerts (marks persisted).
fn check_data_plan(inner: &mut Inner, now: i64) -> Vec<Alert> {
    let plan = inner.settings.data_plan.clone();
    let tz = kraxwire_win::monitors::local_utc_offset_s();
    let (from, to) = period_bounds(&plan, now, tz);
    let q = UsageQuery {
        from,
        to,
        group: UsageGroup::App,
        direction: DirFilter::Both,
        net: if plan.exclude_lan {
            NetFilter::Wan
        } else {
            NetFilter::Both
        },
        app: None,
    };
    let used = match inner.db.usage(&q) {
        Ok(u) => match plan.direction {
            DirFilter::In => u.total_in,
            DirFilter::Out => u.total_out,
            DirFilter::Both => u.total_in + u.total_out,
        },
        Err(e) => {
            log::warn!("data plan usage query failed: {e}");
            return Vec::new();
        }
    };
    let alerts = inner.alerts.data_plan(&plan, used, tz);
    if !alerts.is_empty() {
        let marks = inner.alerts.plan_fired();
        if let Err(e) = inner.db.set_state(PLAN_STATE, &marks) {
            log::warn!("saving data plan marks failed: {e}");
        }
    }
    alerts
}

/// A6–A12: poll the system monitors and raise alerts for changes.
fn monitor_loop(shared: Arc<Shared>) {
    let mut baseline = Snapshot::default();
    while !shared.stopping() {
        // Readings happen without the state lock (registry, IP Helper, WTS calls).
        let snap = kraxwire_win::monitors::snapshot();
        let alerts = {
            let inner = shared.inner();
            monitors::diff(&inner.alerts, &baseline, &snap)
        };
        baseline = monitors::merge(&baseline, snap);
        raise(&shared, alerts);
        let until = Instant::now() + MONITOR_EVERY;
        while Instant::now() < until && !shared.stopping() {
            std::thread::sleep(Duration::from_millis(200));
        }
    }
}

/// A4: Internet access via INetworkListManager, woken by IP interface changes and checked at
/// least every second so the debounce can complete.
fn connectivity_loop(shared: Arc<Shared>) {
    let conn = match kraxwire_win::monitors::Connectivity::new() {
        Ok(c) => c,
        Err(e) => {
            log::error!("connectivity monitor unavailable: {e}");
            return;
        }
    };
    let (tx, rx) = crossbeam_channel::bounded::<()>(1);
    let _notifier = match kraxwire_win::monitors::IfChangeNotifier::new(tx) {
        Ok(n) => Some(n),
        Err(e) => {
            log::warn!("{e}; connectivity falls back to polling");
            None
        }
    };
    let mut last: Option<bool> = None;
    while !shared.stopping() {
        let woke = rx.recv_timeout(Duration::from_secs(1)).is_ok();
        let Some(connected) = conn.internet() else {
            continue;
        };
        if last != Some(connected) {
            log::info!(
                "connectivity: internet {} ({})",
                if connected {
                    "available"
                } else {
                    "unavailable"
                },
                if woke { "interface change" } else { "poll" }
            );
            last = Some(connected);
        }
        let alerts: Vec<Alert> = shared
            .inner()
            .alerts
            .observe_connectivity(connected)
            .into_iter()
            .collect();
        raise(&shared, alerts);
    }
}

/// End temporary Ask answers whose app has exited; returns whether rules changed.
fn sweep_temporary(inner: &mut Inner) -> bool {
    let temps = inner.rules.temporary_apps();
    if temps.is_empty() {
        return false;
    }
    let names: Vec<&str> = temps.iter().map(|a| app_file_name(a)).collect();
    let running = procinfo::running_apps(&names);
    let ended = inner.rules.sweep_temporary(&|a| running.contains(a));
    for r in &ended {
        let _ = inner.db.delete_rule(&r.app);
        log::info!("temporary answer for {} ended (app exited)", r.app);
    }
    !ended.is_empty()
}

// ---------------------------------------------------------------------------------------------
// Workers
// ---------------------------------------------------------------------------------------------

fn capture_loop(shared: Arc<Shared>, rx: Receiver<CaptureMsg>) {
    let mut resolver = WindowsResolver;
    while !shared.stopping() {
        let msg = match rx.recv_timeout(Duration::from_millis(200)) {
            Ok(m) => m,
            Err(crossbeam_channel::RecvTimeoutError::Timeout) => continue,
            Err(crossbeam_channel::RecvTimeoutError::Disconnected) => break,
        };
        let now = shared.clock.now();
        let mut inner = shared.inner();
        match msg {
            CaptureMsg::Net(ev) => inner.capture.on_net_event(&ev, &mut resolver),
            CaptureMsg::ProcessStart { pid, image } => {
                // Remember the image now: a short-lived process (a one-shot curl) is often
                // gone before its first network event is processed.
                let resolved = image.filter(|p| p.contains(':')).map(|p| {
                    let app = kraxwire_core::model::app_key(&p);
                    ResolvedProc {
                        name: app_file_name(&app).to_string(),
                        app,
                        start_time: now,
                    }
                });
                inner.capture.on_process_start(pid, resolved);
                inner.proc_cache.forget(pid);
            }
            CaptureMsg::ProcessStop(pid) => {
                inner.capture.on_process_stop(pid);
                inner.proc_cache.forget(pid);
            }
            CaptureMsg::Dns(answer) => {
                dnsdiag::inc(&dnsdiag::c::SERVICE_ANSWERS);
                inner.capture.on_dns(&answer);
                kraxwire_core::dnsdiag::c::CACHE_INSERTS.fetch_add(
                    answer.ips.len() as u64,
                    std::sync::atomic::Ordering::Relaxed,
                );
                match inner.db.store_dns_answer(&answer, now) {
                    Ok(n) => {
                        kraxwire_core::dnsdiag::c::DB_WRITES
                            .fetch_add(n as u64, std::sync::atomic::Ordering::Relaxed);
                    }
                    Err(e) => {
                        dnsdiag::inc(&dnsdiag::c::DB_WRITE_FAILURES);
                        log::warn!("storing DNS name for {} failed: {e}", answer.name);
                    }
                }
            }
        }
    }
}

fn tick_loop(shared: Arc<Shared>) {
    while !shared.stopping() {
        std::thread::sleep(TICK);
        if shared.stopping() {
            break;
        }
        let now = shared.clock.now();
        let mut events: Vec<Event> = Vec::new();
        {
            let mut inner = shared.inner();
            if let Some(back) = inner.clock_watch.check(now) {
                on_clock_back(&mut inner, back);
            }

            // Live sample for the last complete second.
            let ts = now - 1;
            if ts > inner.last_sample_ts {
                inner.last_sample_ts = ts;
                events.push(Event::Live(inner.capture.sample(ts)));
            }

            // Flush partial minute rows (upsert-add, so flushing often is safe).
            let mut rows = inner.capture.drain_minutes();
            if inner.settings.incognito {
                // "Pause recording" (GlassWire's Incognito): live samples keep flowing, but
                // nothing is written to the history.
                rows.clear();
            }
            if !rows.is_empty() {
                // Host-name diagnostics: is each new remote host named when its traffic is
                // first stored? (in-memory DNS cache or an earlier name in the DB)
                for r in &rows {
                    let host = r.key.host.as_str();
                    if inner.dns_checked.contains(host)
                        || kraxwire_core::netclass::classify_str(host)
                            == kraxwire_core::netclass::NetClass::Loopback
                        || host == "0.0.0.0"
                    {
                        continue;
                    }
                    let named = host
                        .parse()
                        .ok()
                        .and_then(|ip| inner.capture.dns().get(ip).map(str::to_string))
                        .or_else(|| inner.db.hostname(host).ok().flatten())
                        .is_some();
                    if named {
                        dnsdiag::inc(&dnsdiag::c::LOOKUP_HITS);
                    } else {
                        dnsdiag::inc(&dnsdiag::c::LOOKUP_MISSES);
                        dnsdiag::miss_sample(host);
                    }
                    let host = host.to_string();
                    inner.dns_checked.insert(host);
                }
                // Per app, the remote that best describes "connected to": the busiest
                // non-loopback host (curl, for one, also talks to itself over loopback).
                let mut best: HashMap<&str, (bool, u64, &str)> = HashMap::new();
                for r in &rows {
                    if !kraxwire_core::rules::is_file_key(&r.key.app) {
                        continue;
                    }
                    let wan = kraxwire_core::netclass::classify_str(&r.key.host)
                        != kraxwire_core::netclass::NetClass::Loopback;
                    let score = (wan, r.bytes_in + r.bytes_out, r.key.host.as_str());
                    let e = best.entry(r.key.app.as_str()).or_insert(score);
                    if (score.0, score.1) > (e.0, e.1) {
                        *e = score;
                    }
                }
                let mut due = Vec::new();
                for (app, (wan, _, host)) in best {
                    // Loopback only (e.g. curl's internal socketpair while its real
                    // connection is blocked in Ask mode): A1 names no host rather than
                    // "localhost".
                    let host = if wan { host } else { "" };
                    // First sight in this run, then a periodic re-check for A2.
                    if inner
                        .meta_seen
                        .get(app)
                        .is_none_or(|t| now - t >= RECHECK_EVERY_S)
                    {
                        due.push((app.to_string(), host.to_string()));
                    }
                }
                for (app, host) in due {
                    inner.meta_seen.insert(app.clone(), now);
                    let _ = inner.meta_tx.send((app, host));
                }
                if let Err(e) = inner.db.add_traffic(&rows, now) {
                    log::error!("writing traffic failed: {e}");
                }
            }

            // Adapter totals (GetIfTable2 deltas) for the ±10 % reference.
            if now - inner.last_adapter_ts >= ADAPTER_EVERY_S {
                inner.last_adapter_ts = now;
                let cur = netinfo::adapter_totals();
                if let Some((pi, po)) = inner.last_adapter {
                    let din = cur.0.saturating_sub(pi);
                    let dout = cur.1.saturating_sub(po);
                    if din + dout > 0 {
                        if let Err(e) = inner.db.add_adapter(now, din, dout) {
                            log::warn!("writing adapter totals failed: {e}");
                        }
                    }
                }
                inner.last_adapter = Some(cur);
            }

            // Connection tables.
            if now - inner.last_connections_ts >= CONNECTIONS_EVERY_S {
                inner.last_connections_ts = now;
                let mut resolver = WindowsResolver;
                let mut conns = netinfo::connections();
                for c in &mut conns {
                    if c.pid != 0 {
                        c.app = inner.proc_cache.get(c.pid, &mut resolver);
                    }
                }
                inner.connections = conns;
            }

            // Rollups and pruning.
            if now - inner.last_rollup_ts >= ROLLUP_EVERY_S {
                inner.last_rollup_ts = now;
                match inner.db.rollup(now) {
                    Ok((m, h)) if m + h > 0 => {
                        log::debug!("rollup: {m} minute rows, {h} hour rows")
                    }
                    Ok(_) => {}
                    Err(e) => log::error!("rollup failed: {e}"),
                }
            }
            if now - inner.last_prune_ts >= PRUNE_EVERY_S {
                inner.last_prune_ts = now;
                let ret = inner.settings.retention;
                match inner.db.prune(now, &ret) {
                    Ok((a, b, c, d)) if a + b + c + d > 0 => {
                        log::info!("retention prune: minute {a}, hour {b}, day {c}, alert {d}")
                    }
                    Ok(_) => {}
                    Err(e) => log::error!("prune failed: {e}"),
                }
            }

            // A3: data plan thresholds.
            if inner.settings.data_plan.enabled && now - inner.last_plan_ts >= DATA_PLAN_EVERY_S {
                inner.last_plan_ts = now;
                let alerts = check_data_plan(&mut inner, now);
                events.extend(store_alerts(&mut inner, alerts, now));
            }

            // Temporary Ask answers expire after their TTL.
            if now - inner.last_expire_ts >= 5 {
                inner.last_expire_ts = now;
                let expired = expire_rules(&mut inner);
                let ended = sweep_temporary(&mut inner);
                if expired || ended {
                    reconcile_filters(&mut inner);
                }
            }
        }
        for ev in events {
            shared.broadcast(ev);
        }
    }
}

/// Store alerts and build their events. Call with the state lock held; broadcast the returned
/// events after releasing it ([`Shared::broadcast`] takes another lock).
fn store_alerts(inner: &mut Inner, alerts: Vec<Alert>, now: i64) -> Vec<Event> {
    let mut events = Vec::new();
    for mut a in alerts {
        if let Err(e) = inner.db.insert_alert(&mut a) {
            log::error!("storing alert {:?} failed: {e}", a.kind);
            continue;
        }
        let notify = inner.settings.notify_alert(&a, now);
        log::info!(
            "alert #{} {:?}: {}{}",
            a.id,
            a.kind,
            a.body,
            if notify { "" } else { " (no notification)" }
        );
        events.push(Event::AlertRaised { alert: a, notify });
    }
    events
}

/// Raise alerts from a worker thread (takes the lock itself).
fn raise(shared: &Shared, alerts: Vec<Alert>) {
    if alerts.is_empty() {
        return;
    }
    let now = shared.clock.now();
    let events = store_alerts(&mut shared.inner(), alerts, now);
    for ev in events {
        shared.broadcast(ev);
    }
}

/// Signs/hashes executables off the capture path, and raises A1 (first network activity) and
/// A2 (executable changed: hash, signer or version).
fn metadata_loop(shared: Arc<Shared>, rx: Receiver<(String, String)>) {
    while !shared.stopping() {
        let (path, remote) = match rx.recv_timeout(Duration::from_millis(200)) {
            Ok(p) => p,
            Err(crossbeam_channel::RecvTimeoutError::Timeout) => continue,
            Err(crossbeam_channel::RecvTimeoutError::Disconnected) => break,
        };
        let now = shared.clock.now();
        let p = std::path::Path::new(&path);
        // Traffic rows create a bare `apps` row (path only); "analysed" means we stored the
        // file's identity at least once.
        let stored = shared
            .inner()
            .db
            .get_app(&path)
            .ok()
            .flatten()
            .filter(|a| a.sha256.is_some() || a.size.is_some() || a.mtime.is_some());
        let (size, mtime) = procinfo::file_stat(p);
        if let Some(old) = &stored {
            if !needs_rehash(old, size, mtime) {
                continue;
            }
        }
        let info = procinfo::collect(p, true);
        let app = AppInfo {
            path: path.clone(),
            name: app_file_name(&path).to_string(),
            publisher: info.publisher,
            version: info.version,
            sha256: info.sha256,
            size: info.size,
            mtime: info.mtime,
            first_seen: now,
            last_seen: now,
        };
        let (stored_ok, alerts) = {
            let mut inner = shared.inner();
            let alerts = match &stored {
                None => {
                    let remote = (!remote.is_empty()).then_some(remote.as_str());
                    let host = remote.and_then(|ip| inner.db.hostname(ip).ok().flatten());
                    inner
                        .alerts
                        .first_activity(&app, remote, host.as_deref())
                        .into_iter()
                        .collect()
                }
                Some(old) => inner.alerts.app_changed(old, &app),
            };
            let ok = inner.db.upsert_app(&app).map_err(|e| e.to_string());
            (ok, alerts)
        };
        match stored_ok {
            Ok(_) => {
                if let Some(old) = &stored {
                    let changes = app_changes(old, &app);
                    if changes.is_empty() {
                        log::info!(
                            "app re-checked: {} ({})",
                            app.path,
                            app.publisher.as_deref().unwrap_or("unsigned")
                        );
                    } else {
                        log::info!("app changed: {} ({changes:?})", app.path);
                    }
                } else {
                    log::info!(
                        "app seen: {} ({} , {})",
                        app.path,
                        app.publisher.as_deref().unwrap_or("unsigned"),
                        app.version.as_deref().unwrap_or("no version")
                    );
                }
                raise(&shared, alerts);
                shared.broadcast(Event::AppSeen { app });
            }
            Err(e) => {
                log::error!("storing app {} failed: {e}", app.path);
                // Allow a retry on the next flush.
                shared.inner().meta_seen.remove(&path);
            }
        }
    }
}

/// WFP drop events from the Ask catch-all → deduplicated prompt queue → GUI subscribers.
fn firewall_event_loop(shared: Arc<Shared>, rx: Receiver<WfpEvent>) {
    while !shared.stopping() {
        let ev = match rx.recv_timeout(Duration::from_millis(200)) {
            Ok(e) => e,
            Err(crossbeam_channel::RecvTimeoutError::Timeout) => continue,
            Err(crossbeam_channel::RecvTimeoutError::Disconnected) => break,
        };
        match ev {
            WfpEvent::AskDrop {
                app,
                direction,
                remote,
            } => {
                let (request, alert_events) = {
                    let mut inner = shared.inner();
                    if !inner.rules.state().enabled
                        || inner.rules.state().mode != FirewallMode::AskToConnect
                    {
                        continue;
                    }
                    let ip = remote_ip(&remote);
                    let host = inner.db.hostname(ip).ok().flatten();
                    let inner = &mut *inner;
                    // System, essentials and Kraxwire itself never prompt (see ask_for_drop).
                    let (request, alert) = ask_for_drop(
                        &mut inner.ask,
                        &inner.rules,
                        &inner.alerts,
                        &app,
                        direction,
                        &remote,
                        host.as_deref(),
                    );
                    let alerts: Vec<Alert> = alert.into_iter().collect();
                    let now = shared.clock.now();
                    let events = store_alerts(inner, alerts, now);
                    (request, events)
                };
                if let Some(request) = request {
                    log::info!(
                        "ask to connect: {} {} (request {})",
                        request.app,
                        request.remote,
                        request.id
                    );
                    shared.broadcast(Event::AskRequested { request });
                }
                for ev in alert_events {
                    shared.broadcast(ev);
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Request dispatch
// ---------------------------------------------------------------------------------------------

fn db_err(e: impl std::fmt::Display) -> IpcError {
    IpcError::new(ErrorCode::Internal, e.to_string())
}

struct SvcHandler {
    shared: Arc<Shared>,
    topics: Arc<Mutex<Vec<Topic>>>,
}

impl SvcHandler {
    /// Tell the GUIs that these prompts are gone (no decision: they were dropped).
    fn broadcast_resolved(&self, gone: Vec<kraxwire_core::ask::AskRequest>) {
        for r in gone {
            self.shared.broadcast(Event::AskResolved {
                ask_id: r.id,
                decision: None,
            });
        }
    }
}

impl Handler for SvcHandler {
    fn handle(&mut self, kind: PipeKind, req: Request) -> Result<Response, IpcError> {
        match req {
            Request::Subscribe { topics } => {
                log::info!("{kind:?} client subscribed to {topics:?}");
                *self.topics.lock().unwrap_or_else(|e| e.into_inner()) = topics;
                Ok(Response::Ok)
            }
            Request::GetStatus => {
                // One lock for the whole read: `inner()` is not re-entrant, and taking it twice
                // in one expression deadlocks the session (and with it the service).
                let (firewall_enabled, mode, firewall) = {
                    let inner = self.shared.inner();
                    let st = inner.rules.state();
                    (st.enabled, st.mode, inner.fw_status.clone())
                };
                let capture = self
                    .shared
                    .capture_status
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone();
                Ok(Response::Status(Status {
                    service_version: kraxwire_core::VERSION.into(),
                    proto: PROTO_VERSION,
                    uptime_s: self.shared.started.elapsed().as_secs(),
                    pipe_kind: kind,
                    firewall_enabled,
                    mode,
                    capture,
                    firewall,
                    dns: Some(kraxwire_core::dnsdiag::snapshot()),
                }))
            }
            Request::GetGraph { scale, filter, end } => {
                let inner = self.shared.inner();
                let end = end.unwrap_or_else(|| self.shared.clock.now());
                let points = if scale.spec().tier == Tier::Live {
                    let spec = scale.spec();
                    let rows = inner.capture.rows(end - spec.span + 1, end + 1);
                    graph_points(&rows, end, scale, &filter)
                } else {
                    inner.db.graph(scale, end, &filter).map_err(db_err)?
                };
                Ok(Response::Graph { points })
            }
            Request::GetUsage { query } => {
                let inner = self.shared.inner();
                Ok(Response::Usage(inner.db.usage(&query).map_err(db_err)?))
            }
            Request::GetApps { .. } => {
                let inner = self.shared.inner();
                Ok(Response::Apps {
                    apps: inner.db.list_apps().map_err(db_err)?,
                })
            }
            Request::GetAppHistory { app, from, to } => {
                let inner = self.shared.inner();
                Ok(Response::AppHistory {
                    peers: inner.db.app_history(&app, from, to).map_err(db_err)?,
                })
            }
            Request::GetConnHistory { filter, from, to } => {
                let inner = self.shared.inner();
                Ok(Response::ConnHistory {
                    rows: inner.db.conn_history(&filter, from, to).map_err(db_err)?,
                })
            }
            Request::GetHostHistory { host, from, to } => {
                let inner = self.shared.inner();
                Ok(Response::HostHistory {
                    apps: inner.db.host_history(&host, from, to).map_err(db_err)?,
                })
            }
            Request::GetConnections { app } => {
                let inner = self.shared.inner();
                let mut conns: Vec<Connection> = inner
                    .connections
                    .iter()
                    .filter(|c| app.as_ref().is_none_or(|a| &c.app == a))
                    .cloned()
                    .collect();
                conns.sort_by(|a, b| {
                    a.app
                        .cmp(&b.app)
                        .then_with(|| a.remote.cmp(&b.remote))
                        .then_with(|| a.local.cmp(&b.local))
                });
                Ok(Response::Connections { connections: conns })
            }
            Request::GetRules => {
                let inner = self.shared.inner();
                Ok(Response::Rules {
                    state: inner.db.load_fw_state().map_err(db_err)?,
                    rules: inner.db.load_rules().map_err(db_err)?,
                })
            }
            Request::GetAlerts { query } => {
                let inner = self.shared.inner();
                let alerts = inner.db.list_alerts(&query).map_err(db_err)?;
                let unread = inner.db.unread_alerts().map_err(db_err)?;
                Ok(Response::Alerts { alerts, unread })
            }
            Request::GetAdapterTotals { from, to } => {
                let inner = self.shared.inner();
                let (bytes_in, bytes_out) = inner.db.adapter_total(from, to).map_err(db_err)?;
                Ok(Response::AdapterTotals {
                    bytes_in,
                    bytes_out,
                })
            }
            Request::GetSettings => {
                let inner = self.shared.inner();
                Ok(Response::Settings(inner.settings.clone()))
            }
            Request::GetAskQueue => {
                let inner = self.shared.inner();
                let mut pending = inner.ask.pending().to_vec();
                // The DNS answer can be stored after the drop event: fill names late.
                for r in pending.iter_mut().filter(|r| r.host.is_none()) {
                    r.host = inner.db.hostname(remote_ip(&r.remote)).ok().flatten();
                }
                Ok(Response::AskQueue { pending })
            }
            Request::MarkAlerts { sel, read } => {
                let mut inner = self.shared.inner();
                let n = inner.db.mark_alerts(&sel, read).map_err(db_err)?;
                log::debug!("marked {n} alerts read={read}");
                Ok(Response::Ok)
            }
            Request::SetMode { mode, keep_rules } => {
                let mut inner = self.shared.inner();
                if !keep_rules {
                    let gone = inner.rules.reset();
                    if !gone.is_empty() {
                        inner.db.delete_all_rules().map_err(db_err)?;
                    }
                    log::info!("firewall reset ({mode:?} switch without keeping rules)");
                }
                let known = inner.db.known_app_paths().map_err(db_err)?;
                let change = inner.rules.set_mode(mode, &known);
                for r in &change.created {
                    inner.db.save_rule(r).map_err(db_err)?;
                }
                let state = inner.rules.state().clone();
                inner.db.save_fw_state(&state).map_err(db_err)?;
                reconcile_filters(&mut inner);
                let dropped = drop_stale_asks(&mut inner);
                if !change.created.is_empty() {
                    log::info!(
                        "mode {mode:?}: {} known apps permitted automatically",
                        change.created.len()
                    );
                }
                log::info!("firewall mode set to {mode:?}");
                drop(inner);
                self.broadcast_resolved(dropped);
                Ok(firewall_changed(&self.shared, change.created))
            }
            Request::SetFirewallEnabled { on } => {
                let mut inner = self.shared.inner();
                inner.rules.set_enabled(on);
                let state = inner.rules.state().clone();
                inner.db.save_fw_state(&state).map_err(db_err)?;
                reconcile_filters(&mut inner);
                let dropped = drop_stale_asks(&mut inner);
                log::info!("firewall {}", if on { "enabled" } else { "disabled" });
                drop(inner);
                self.broadcast_resolved(dropped);
                Ok(firewall_changed(&self.shared, vec![]))
            }
            Request::SetRule {
                app,
                inbound,
                outbound,
            } => {
                let mut inner = self.shared.inner();
                let rule = inner
                    .rules
                    .set_rule(&app, inbound, outbound, Origin::User)
                    .map_err(|e| IpcError::new(ErrorCode::BadRequest, e.to_string()))?;
                inner.db.save_rule(&rule).map_err(db_err)?;
                let resolved = inner.ask.resolve_app(&app);
                reconcile_filters(&mut inner);
                log::info!(
                    "rule for {}: in {:?}, out {:?}",
                    rule.app,
                    rule.inbound,
                    rule.outbound
                );
                drop(inner);
                for r in resolved {
                    self.shared.broadcast(Event::AskResolved {
                        ask_id: r.id,
                        decision: None,
                    });
                }
                Ok(firewall_changed(&self.shared, vec![rule]))
            }
            Request::RemoveRule { app } => {
                let mut inner = self.shared.inner();
                let rule = inner
                    .rules
                    .remove_rule(&app)
                    .map_err(|e| IpcError::new(ErrorCode::BadRequest, e.to_string()))?;
                inner.db.delete_rule(&rule.app).map_err(db_err)?;
                let resolved = inner.ask.resolve_app(&app);
                reconcile_filters(&mut inner);
                log::info!("rule for {} removed", rule.app);
                drop(inner);
                for r in resolved {
                    self.shared.broadcast(Event::AskResolved {
                        ask_id: r.id,
                        decision: None,
                    });
                }
                Ok(firewall_changed(&self.shared, vec![]))
            }
            Request::ResetFirewall => {
                let mut inner = self.shared.inner();
                let gone = inner.rules.reset();
                let n = inner.db.delete_all_rules().map_err(db_err)?;
                let mut resolved = Vec::new();
                for r in &gone {
                    resolved.extend(inner.ask.resolve_app(&r.app));
                }
                reconcile_filters(&mut inner);
                log::info!("firewall rules reset ({n} rules removed)");
                drop(inner);
                for r in resolved {
                    self.shared.broadcast(Event::AskResolved {
                        ask_id: r.id,
                        decision: None,
                    });
                }
                Ok(firewall_changed(&self.shared, vec![]))
            }
            Request::AnswerAsk {
                ask_id,
                decision,
                remember,
            } => {
                let mut inner = self.shared.inner();
                let outcome = inner
                    .ask
                    .answer(ask_id, decision, remember)
                    .map_err(|e| IpcError::new(ErrorCode::BadRequest, e.to_string()))?;
                let app = outcome.request.app.clone();
                let dir = outcome.request.direction;
                if let Some((action, ttl)) = outcome.rule {
                    if outcome.remember {
                        // Remembered answers are permanent and only for the asked direction;
                        // the other direction keeps whatever rule it had.
                        let cur = inner.rules.rule(&app).cloned();
                        let (inb, outb) = match dir {
                            Direction::In => (
                                action,
                                cur.as_ref()
                                    .map(|r| r.outbound)
                                    .unwrap_or(RuleAction::Default),
                            ),
                            Direction::Out => (
                                cur.as_ref()
                                    .map(|r| r.inbound)
                                    .unwrap_or(RuleAction::Default),
                                action,
                            ),
                        };
                        let rule = inner
                            .rules
                            .set_rule(&app, inb, outb, Origin::Ask)
                            .map_err(|e| IpcError::new(ErrorCode::BadRequest, e.to_string()))?;
                        inner.db.save_rule(&rule).map_err(db_err)?;
                    } else {
                        let rule = inner
                            .rules
                            .set_temporary(&app, dir, action, ttl.unwrap_or(0))
                            .map_err(|e| IpcError::new(ErrorCode::BadRequest, e.to_string()))?;
                        inner.db.save_rule(&rule).map_err(db_err)?;
                    }
                    reconcile_filters(&mut inner);
                }
                log::info!(
                    "ask {ask_id} answered {decision:?} for {app} ({dir:?}), remember={remember}"
                );
                drop(inner);
                self.shared.broadcast(Event::AskResolved {
                    ask_id,
                    decision: Some(decision),
                });
                Ok(firewall_changed(&self.shared, vec![]))
            }
            Request::SetEssentials { paths } => {
                let mut inner = self.shared.inner();
                inner.rules.set_essentials(&paths);
                let state = inner.rules.state().clone();
                inner.db.save_fw_state(&state).map_err(db_err)?;
                reconcile_filters(&mut inner);
                log::info!("essentials updated ({} entries)", paths.len());
                drop(inner);
                Ok(firewall_changed(&self.shared, vec![]))
            }
            Request::DeleteApp { app } => {
                let key = kraxwire_core::model::app_key(&app);
                let mut inner = self.shared.inner();
                let rule = inner.rules.delete_app(&key);
                if rule.is_some() {
                    inner.db.delete_rule(&key).map_err(db_err)?;
                }
                let hidden = inner.db.hide_app(&key).map_err(db_err)?;
                if rule.is_none() && !hidden {
                    return Err(IpcError::new(
                        ErrorCode::BadRequest,
                        format!("no app {key}"),
                    ));
                }
                // Its next traffic is a first sighting again (A1, Ask prompt).
                inner.meta_seen.remove(&key);
                let resolved = inner.ask.resolve_app(&key);
                reconcile_filters(&mut inner);
                log::info!(
                    "app {key} deleted from the firewall (rule {}, usage kept)",
                    if rule.is_some() { "removed" } else { "none" }
                );
                drop(inner);
                for r in resolved {
                    self.shared.broadcast(Event::AskResolved {
                        ask_id: r.id,
                        decision: None,
                    });
                }
                Ok(firewall_changed(&self.shared, vec![]))
            }
            Request::DeleteAlerts { sel } => {
                let n = self.shared.inner().db.delete_alerts(&sel).map_err(db_err)?;
                log::info!("deleted {n} alerts");
                Ok(Response::Ok)
            }
            Request::SetSettings { settings } => {
                let mut inner = self.shared.inner();
                let plan_changed = inner.settings.data_plan != settings.data_plan;
                let local_changed = inner.settings.allow_local != settings.allow_local;
                let gate_changed = inner.settings.startup_gate != settings.startup_gate;
                inner
                    .alerts
                    .set_settings(settings.alerts.clone(), settings.connectivity_debounce_s);
                if plan_changed {
                    // A new limit/period/direction is evaluated afresh in the current period.
                    inner.alerts.reset_plan();
                    inner.last_plan_ts = 0;
                    let marks = inner.alerts.plan_fired();
                    inner.db.set_state(PLAN_STATE, &marks).map_err(db_err)?;
                }
                inner.settings = settings;
                let s = inner.settings.clone();
                inner.db.save_settings(&s).map_err(db_err)?;
                if gate_changed {
                    // On: its boot-time filters go in now (inactive while BFE runs); the
                    // persistent half is added when the service stops. Off: both go.
                    inner.rules.set_gate_enabled(s.startup_gate);
                    log::info!(
                        "startup gate: {}",
                        if s.startup_gate { "on" } else { "off" }
                    );
                }
                if inner.rules.kill_enabled() != s.kill_switch {
                    inner.rules.set_kill_enabled(s.kill_switch);
                    log::info!("kill switch: {}", if s.kill_switch { "on" } else { "off" });
                }
                if local_changed || gate_changed {
                    inner.rules.set_allow_local(s.allow_local);
                    reconcile_filters(&mut inner);
                    log::info!(
                        "allow all local connections: {}",
                        if s.allow_local { "on" } else { "off" }
                    );
                }
                log::info!(
                    "settings updated (disabled alert types: {:?}, data plan {})",
                    s.alerts.disabled,
                    if s.data_plan.enabled {
                        format!("{} B per {:?}", s.data_plan.limit_bytes, s.data_plan.period)
                    } else {
                        "off".into()
                    }
                );
                Ok(Response::Ok)
            }
            Request::SetSnooze { until } => {
                let mut inner = self.shared.inner();
                inner.settings.snooze_until = until;
                let s = inner.settings.clone();
                inner.db.save_settings(&s).map_err(db_err)?;
                log::info!("snooze until {until:?}");
                Ok(Response::Ok)
            }
            Request::SetIncognito { on } => {
                let mut inner = self.shared.inner();
                inner.settings.incognito = on;
                let s = inner.settings.clone();
                inner.db.save_settings(&s).map_err(db_err)?;
                log::info!(
                    "recording {}",
                    if on { "paused (incognito)" } else { "resumed" }
                );
                Ok(Response::Ok)
            }
            Request::ClearHistory { before } => {
                self.shared
                    .inner()
                    .db
                    .clear_history(before)
                    .map_err(db_err)?;
                log::info!("history before {before} cleared");
                Ok(Response::Ok)
            }
            r if r.is_mutating() => Err(IpcError::new(
                ErrorCode::NotImplemented,
                format!("{} is not implemented yet", r.name()),
            )),
            r => Err(IpcError::new(
                ErrorCode::NotImplemented,
                format!("{} not implemented yet", r.name()),
            )),
        }
    }
}
