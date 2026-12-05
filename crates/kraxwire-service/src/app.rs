//! The running service: pipe servers and request dispatch. Capture, firewall, storage and
//! alerts are added in M6–M8.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use kraxwire_core::ipc::{
    read_frame, write_frame, ClientMsg, ErrorCode, FirewallMode, Handler, IpcError, PipeKind,
    Request, Response, ServerSession, Status, PROTO_VERSION,
};
use kraxwire_win::pipe::{self, PipeServer, ServerConn};

/// State shared by all sessions.
pub struct Shared {
    started: Instant,
    stop: AtomicBool,
}

pub struct App {
    shared: Arc<Shared>,
    acceptors: Vec<(PipeKind, JoinHandle<()>)>,
}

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
    let mut loggers: Vec<Box<dyn SharedLogger>> = Vec::new();
    let dir = data_dir().join("logs");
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
}

impl App {
    pub fn start() -> anyhow::Result<App> {
        let shared = Arc::new(Shared {
            started: Instant::now(),
            stop: AtomicBool::new(false),
        });
        let mut acceptors = Vec::new();
        for kind in [PipeKind::Ctl, PipeKind::View] {
            let server = PipeServer::new(kind.pipe_name(), kind.sddl())?;
            let sh = shared.clone();
            let h = std::thread::Builder::new()
                .name(format!("pipe-{kind:?}"))
                .spawn(move || accept_loop(kind, server, sh))?;
            acceptors.push((kind, h));
        }
        log::info!(
            "Kraxwire service {} started (protocol {PROTO_VERSION})",
            kraxwire_core::VERSION
        );
        Ok(App { shared, acceptors })
    }

    pub fn stop(self) {
        self.shared.stop.store(true, Ordering::SeqCst);
        // Wake the acceptors blocked in ConnectNamedPipe by connecting once to each pipe.
        for (kind, h) in self.acceptors {
            let _ = pipe::connect(kind.pipe_name());
            let _ = h.join();
        }
        log::info!("Kraxwire service stopped");
    }
}

fn accept_loop(kind: PipeKind, mut server: PipeServer, shared: Arc<Shared>) {
    let mut failures = 0u32;
    while !shared.stop.load(Ordering::SeqCst) {
        match server.accept() {
            Ok(conn) => {
                failures = 0;
                if shared.stop.load(Ordering::SeqCst) {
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

fn serve(kind: PipeKind, conn: ServerConn, shared: Arc<Shared>) {
    let ServerConn {
        mut file,
        client_pid,
    } = conn;
    log::debug!("{kind:?} client connected, pid {client_pid}");
    let mut session = ServerSession::new(kind, kraxwire_core::VERSION);
    let mut handler = SvcHandler { shared };
    loop {
        let msg: ClientMsg = match read_frame(&mut file) {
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
                kraxwire_core::ipc::ServerMsg::Response { result: Ok(_), .. } => "ok".to_string(),
                kraxwire_core::ipc::ServerMsg::Response { result: Err(e), .. } => {
                    format!("{:?}", e.code)
                }
                _ => "?".to_string(),
            };
            log::info!(
                "{kind:?} pipe, client pid {client_pid}: mutating request {name} -> {outcome}"
            );
        }
        if write_frame(&mut file, &reply.msg).is_err() {
            break;
        }
        if reply.close {
            break;
        }
    }
    // Make sure the last reply reaches the client before the handle closes.
    let _ = file.sync_all();
}

struct SvcHandler {
    shared: Arc<Shared>,
}

impl Handler for SvcHandler {
    fn handle(&mut self, kind: PipeKind, req: Request) -> Result<Response, IpcError> {
        match req {
            Request::GetStatus => Ok(Response::Status(Status {
                service_version: kraxwire_core::VERSION.into(),
                proto: PROTO_VERSION,
                uptime_s: self.shared.started.elapsed().as_secs(),
                pipe_kind: kind,
                firewall_enabled: false,
                mode: FirewallMode::ClickToBlock,
                capture: "not started (capture arrives in M6)".into(),
            })),
            r if r.is_mutating() => Err(IpcError::new(
                ErrorCode::NotImplemented,
                format!("{} is accepted on this pipe but not implemented yet (firewall control arrives in M7)", r.name()),
            )),
            r => Err(IpcError::new(ErrorCode::NotImplemented, format!("{} not implemented yet", r.name()))),
        }
    }
}
