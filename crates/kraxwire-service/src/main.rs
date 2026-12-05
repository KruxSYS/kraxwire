//! `kraxwire-service.exe`: the Kraxwire Windows service and its management CLI.
//!
//! ```text
//! kraxwire-service install     register KraxwireSvc (LocalSystem, auto start)
//! kraxwire-service uninstall   stop and remove the service
//! kraxwire-service start|stop  control the service
//! kraxwire-service status      SCM state + a GetStatus round-trip over the view pipe
//! kraxwire-service run         run in the console (debugging), Enter stops
//! kraxwire-service wfp-cleanup remove all Kraxwire WFP objects (emergency revert)
//! kraxwire-service --service   entry point used by the SCM
//! ```

#[cfg(windows)]
mod app;
#[cfg(windows)]
mod cli;
#[cfg(windows)]
mod svc;

#[cfg(windows)]
fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let code = match cli::main(&args) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("error: {e:#}");
            1
        }
    };
    std::process::exit(code);
}

#[cfg(not(windows))]
fn main() {
    eprintln!(
        "kraxwire-service runs on Windows only (version {})",
        kraxwire_core::VERSION
    );
    std::process::exit(1);
}
