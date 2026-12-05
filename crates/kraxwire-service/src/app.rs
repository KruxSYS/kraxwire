//! The running service: ETW capture, storage, pipe servers and request dispatch.
//!
//! Threads:
//! - one per pipe kind (accept loop) plus one per client session,
//! - the ETW consumer (`etw-consumer`, in `kraxwire-win`),
//! - a capture loop that folds `CaptureMsg`s into the aggregator and stores DNS names,
//! - a 250 ms tick that emits live samples, flushes minute rows, samples adapter totals and
//!   snapshots the connection tables,
//! - a metadata worker that signs/hashes new executables without stalling capture.

use std::collections::HashSet;
use std::fs::File;
use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use crossbeam_channel::{unbounded, Receiver, Sender};
use kraxwire_core::aggregate::{graph_points, Tier};
use kraxwire_core::ask::AskQueue;
use kraxwire_core::capture::{Capture, ProcCache};
use kraxwire_core::clock::{SharedClock, SystemClock};
use kraxwire_core::db::Db;
use kraxwire_core::ipc::{
    read_frame, write_frame, ClientMsg, Connection, ErrorCode, Event, FirewallMode, Handler,
    IpcError, PipeKind, Request, Response, ServerMsg, ServerSession, Settings, Status, Topic,
    MAX_FRAME, PROTO_VERSION,
};
use kraxwire_core::model::{app_file_name, AppInfo, Direction};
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
    /// App keys already handed to the metadata worker.
    meta_seen: HashSet<String>,
    meta_tx: Sender<String>,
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
        let rules = RulesEngine::new(clock.clone(), fw_state, rules, self_paths());
        let ask = AskQueue::new(clock.clone());
        let (meta_tx, meta_rx) = unbounded::<String>();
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
                meta_seen: HashSet::new(),
                meta_tx,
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
                status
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
            if !rows.is_empty() {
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
            for name in ["kraxwire-service.exe", "kraxctl.exe", "kraxwire.exe"] {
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
            CaptureMsg::ProcessStart(pid) => {
                inner.capture.on_process_start(pid);
                inner.proc_cache.forget(pid);
            }
            CaptureMsg::ProcessStop(pid) => {
                inner.capture.on_process_stop(pid);
                inner.proc_cache.forget(pid);
            }
            CaptureMsg::Dns(answer) => {
                inner.capture.on_dns(&answer);
                for ip in &answer.ips {
                    if let Err(e) = inner
                        .db
                        .set_hostname(&ip.to_string(), &answer.name, "dns", now)
                    {
                        log::warn!("storing DNS name for {ip} failed: {e}");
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

            // Live sample for the last complete second.
            let ts = now - 1;
            if ts > inner.last_sample_ts {
                inner.last_sample_ts = ts;
                events.push(Event::Live(inner.capture.sample(ts)));
            }

            // Flush partial minute rows (upsert-add, so flushing often is safe).
            let rows = inner.capture.drain_minutes();
            if !rows.is_empty() {
                for r in &rows {
                    let app = &r.key.app;
                    if app != "unknown"
                        && app != kraxwire_core::model::SYSTEM_APP
                        && inner.meta_seen.insert(app.clone())
                    {
                        let _ = inner.meta_tx.send(app.clone());
                    }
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

fn metadata_loop(shared: Arc<Shared>, rx: Receiver<String>) {
    while !shared.stopping() {
        let path = match rx.recv_timeout(Duration::from_millis(200)) {
            Ok(p) => p,
            Err(crossbeam_channel::RecvTimeoutError::Timeout) => continue,
            Err(crossbeam_channel::RecvTimeoutError::Disconnected) => break,
        };
        let now = shared.clock.now();
        let p = std::path::Path::new(&path);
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
        let stored = {
            let mut inner = shared.inner();
            inner
                .db
                .upsert_app(&app)
                .map(|_| ())
                .map_err(|e| e.to_string())
        };
        match stored {
            Ok(()) => {
                log::info!(
                    "app seen: {} ({} , {})",
                    app.path,
                    app.publisher.as_deref().unwrap_or("unsigned"),
                    app.version.as_deref().unwrap_or("no version")
                );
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
                let request = {
                    let mut inner = shared.inner();
                    if !inner.rules.state().enabled
                        || inner.rules.state().mode != FirewallMode::AskToConnect
                    {
                        continue;
                    }
                    let ip = remote_ip(&remote);
                    let host = inner.db.hostname(ip).ok().flatten();
                    inner.ask.on_drop(&app, direction, &remote, host.as_deref())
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
                if !change.created.is_empty() {
                    log::info!(
                        "mode {mode:?}: {} known apps permitted automatically",
                        change.created.len()
                    );
                }
                log::info!("firewall mode set to {mode:?}");
                drop(inner);
                Ok(firewall_changed(&self.shared, change.created))
            }
            Request::SetFirewallEnabled { on } => {
                let mut inner = self.shared.inner();
                inner.rules.set_enabled(on);
                let state = inner.rules.state().clone();
                inner.db.save_fw_state(&state).map_err(db_err)?;
                reconcile_filters(&mut inner);
                log::info!("firewall {}", if on { "enabled" } else { "disabled" });
                drop(inner);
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
