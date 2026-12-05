//! Connection to the service (Windows) or the demo backend (`--demo`, and on other OSes).
//! A background thread polls `GetStatus` so the UI thread never blocks on the pipe.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use kraxwire_core::ipc::Status;

#[derive(Clone, Debug, PartialEq)]
#[cfg_attr(not(windows), allow(dead_code))]
pub enum Conn {
    Connecting,
    Connected(Status),
    ServiceNotRunning,
    Error(String),
    Demo,
}

#[derive(Clone)]
pub struct Backend {
    state: Arc<Mutex<Conn>>,
    pub demo: bool,
    pub elevated: bool,
}

impl Backend {
    pub fn start(demo: bool, repaint: impl Fn() + Send + 'static) -> Backend {
        let elevated = is_elevated();
        let state = Arc::new(Mutex::new(if demo { Conn::Demo } else { Conn::Connecting }));
        if !demo {
            let st = state.clone();
            std::thread::Builder::new()
                .name("backend-poll".into())
                .spawn(move || loop {
                    let next = poll_status();
                    let changed = {
                        let mut g = st.lock().unwrap();
                        let changed = *g != next;
                        *g = next;
                        changed
                    };
                    if changed {
                        repaint();
                    }
                    std::thread::sleep(Duration::from_secs(2));
                })
                .expect("spawn backend thread");
        }
        Backend {
            state,
            demo,
            elevated,
        }
    }

    pub fn conn(&self) -> Conn {
        self.state.lock().unwrap().clone()
    }
}

#[cfg(windows)]
fn is_elevated() -> bool {
    kraxwire_win::security::is_elevated()
}
#[cfg(not(windows))]
fn is_elevated() -> bool {
    false
}

#[cfg(windows)]
fn poll_status() -> Conn {
    use kraxwire_core::ipc::{Client, PipeKind, Request, Response};
    let pipe = match kraxwire_win::pipe::connect(PipeKind::View.pipe_name()) {
        Ok(p) => p,
        Err(e) if e.raw_os_error() == Some(2) => return Conn::ServiceNotRunning,
        Err(e) => return Conn::Error(format!("connect: {e}")),
    };
    let mut c = match Client::handshake(pipe, "kraxwire-gui", kraxwire_core::VERSION) {
        Ok(c) => c,
        Err(e) => return Conn::Error(format!("handshake: {e}")),
    };
    match c.request(Request::GetStatus) {
        Ok(Response::Status(s)) => Conn::Connected(s),
        Ok(other) => Conn::Error(format!("unexpected {other:?}")),
        Err(e) => Conn::Error(e.to_string()),
    }
}

#[cfg(not(windows))]
fn poll_status() -> Conn {
    Conn::Demo
}

/// Start the service through UAC (`kraxwire-service.exe start` next to this exe).
#[cfg(windows)]
pub fn start_service_elevated() -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let svc = exe.with_file_name("kraxwire-service.exe");
    kraxwire_win::security::run_elevated(&svc.to_string_lossy(), "start").map_err(|e| e.to_string())
}

/// Relaunch the GUI elevated, then the caller exits.
#[cfg(windows)]
pub fn relaunch_elevated() -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    kraxwire_win::security::run_elevated(&exe.to_string_lossy(), "").map_err(|e| e.to_string())
}

#[cfg(not(windows))]
pub fn start_service_elevated() -> Result<(), String> {
    Err("only available on Windows".into())
}
#[cfg(not(windows))]
pub fn relaunch_elevated() -> Result<(), String> {
    Err("only available on Windows".into())
}
