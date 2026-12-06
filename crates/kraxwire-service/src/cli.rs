//! Service management subcommands.

use std::ffi::{OsStr, OsString};
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Context};
use kraxwire_core::ipc::{Client, PipeKind, Request, Response};
use kraxwire_core::{SERVICE_DISPLAY_NAME, SERVICE_NAME, VERSION};
use windows_service::service::{
    ServiceAccess, ServiceAction, ServiceActionType, ServiceErrorControl, ServiceFailureActions,
    ServiceFailureResetPeriod, ServiceInfo, ServiceStartType, ServiceState, ServiceType,
};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

use crate::app::{self, App};

const USAGE: &str =
    "usage: kraxwire-service <install|uninstall|start|stop|status|run|wfp-cleanup|version>";
const DESCRIPTION: &str =
    "Kraxwire network monitor and firewall: traffic capture, usage history, alerts and per-app firewall rules.";
const ERROR_SERVICE_EXISTS: i32 = 1073;
const ERROR_SERVICE_DOES_NOT_EXIST: i32 = 1060;
const ERROR_ACCESS_DENIED: i32 = 5;

pub fn main(args: &[String]) -> anyhow::Result<()> {
    match args.first().map(String::as_str) {
        Some("--service") => crate::svc::run_dispatcher().context("service dispatcher"),
        Some("install") => install(),
        Some("uninstall") => uninstall(),
        Some("start") => start(),
        Some("stop") => stop(),
        Some("status") => status(),
        Some("run") => run_console(),
        Some("wfp-cleanup") => {
            // Emergency revert: delete every Kraxwire WFP filter, the sublayer and the
            // provider without the service. A running service re-installs them from the DB
            // on its next change, so stop it first if the rules themselves are the problem.
            kraxwire_win::wfp::Wfp::cleanup_all().map_err(|e| anyhow!(e))?;
            println!("removed Kraxwire WFP filters, sublayer and provider");
            Ok(())
        }
        Some("version") | Some("--version") => {
            println!("kraxwire-service {VERSION}");
            Ok(())
        }
        _ => {
            println!("{USAGE}");
            Ok(())
        }
    }
}

fn os_code(e: &windows_service::Error) -> Option<i32> {
    match e {
        windows_service::Error::Winapi(io) => io.raw_os_error(),
        _ => None,
    }
}

fn friendly(e: windows_service::Error, what: &str) -> anyhow::Error {
    if os_code(&e) == Some(ERROR_ACCESS_DENIED) {
        anyhow!("{what}: access denied, run this from an elevated (administrator) prompt")
    } else {
        anyhow!("{what}: {e}")
    }
}

fn manager(access: ServiceManagerAccess) -> anyhow::Result<ServiceManager> {
    ServiceManager::local_computer(None::<&str>, access)
        .map_err(|e| friendly(e, "open service manager"))
}

fn install() -> anyhow::Result<()> {
    let exe = std::env::current_exe().context("current exe")?;
    let mgr = manager(ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE)?;
    let info = ServiceInfo {
        name: OsString::from(SERVICE_NAME),
        display_name: OsString::from(SERVICE_DISPLAY_NAME),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: exe.clone(),
        launch_arguments: vec![OsString::from("--service")],
        dependencies: vec![],
        account_name: None, // LocalSystem
        account_password: None,
    };
    let (svc, verb) =
        match mgr.create_service(&info, ServiceAccess::CHANGE_CONFIG | ServiceAccess::START) {
            Ok(s) => (s, "installed"),
            Err(e) if os_code(&e) == Some(ERROR_SERVICE_EXISTS) => {
                // Upgrade or a move to another folder: the existing service must run *this*
                // exe, so rewrite its configuration (path, start type, account) in place.
                let s = mgr
                    // START too: failure actions that restart the service require it.
                    .open_service(
                        SERVICE_NAME,
                        ServiceAccess::CHANGE_CONFIG | ServiceAccess::START,
                    )
                    .map_err(|e| friendly(e, "open service"))?;
                s.change_config(&info)
                    .map_err(|e| friendly(e, "update service configuration"))?;
                (s, "updated")
            }
            Err(e) => return Err(friendly(e, "create service")),
        };
    svc.set_description(DESCRIPTION)
        .map_err(|e| friendly(e, "set description"))?;
    let actions = ServiceFailureActions {
        reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(24 * 3600)),
        reboot_msg: None,
        command: None,
        actions: Some(vec![
            ServiceAction {
                action_type: ServiceActionType::Restart,
                delay: Duration::from_secs(5),
            },
            ServiceAction {
                action_type: ServiceActionType::Restart,
                delay: Duration::from_secs(30),
            },
            ServiceAction {
                action_type: ServiceActionType::None,
                delay: Duration::default(),
            },
        ]),
    };
    svc.update_failure_actions(actions)
        .map_err(|e| friendly(e, "set failure actions"))?;
    std::fs::create_dir_all(app::data_dir()).context("create data directory")?;
    println!(
        "{verb} {SERVICE_NAME} ({SERVICE_DISPLAY_NAME}) -> {} --service",
        exe.display()
    );
    Ok(())
}

fn wait_for(
    svc: &windows_service::service::Service,
    want: ServiceState,
    timeout: Duration,
) -> anyhow::Result<()> {
    let t0 = Instant::now();
    loop {
        let st = svc
            .query_status()
            .map_err(|e| friendly(e, "query status"))?;
        if st.current_state == want {
            return Ok(());
        }
        if t0.elapsed() > timeout {
            bail!(
                "timed out waiting for {want:?} (now {:?})",
                st.current_state
            );
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

fn uninstall() -> anyhow::Result<()> {
    let mgr = manager(ServiceManagerAccess::CONNECT)?;
    let svc = match mgr.open_service(
        SERVICE_NAME,
        ServiceAccess::QUERY_STATUS | ServiceAccess::STOP | ServiceAccess::DELETE,
    ) {
        Ok(s) => s,
        Err(e) if os_code(&e) == Some(ERROR_SERVICE_DOES_NOT_EXIST) => {
            println!("{SERVICE_NAME} is not installed");
            return Ok(());
        }
        Err(e) => return Err(friendly(e, "open service")),
    };
    let st = svc
        .query_status()
        .map_err(|e| friendly(e, "query status"))?;
    if st.current_state != ServiceState::Stopped {
        svc.stop().map_err(|e| friendly(e, "stop service"))?;
        wait_for(&svc, ServiceState::Stopped, Duration::from_secs(20))?;
        println!("stopped {SERVICE_NAME}");
    }
    if let Err(e) = kraxwire_win::wfp::Wfp::cleanup_all() {
        eprintln!("warning: removing Kraxwire WFP objects failed: {e}");
    }
    svc.delete().map_err(|e| friendly(e, "delete service"))?;
    println!(
        "uninstalled {SERVICE_NAME} (data in {} kept)",
        app::data_dir().display()
    );
    Ok(())
}

fn start() -> anyhow::Result<()> {
    let mgr = manager(ServiceManagerAccess::CONNECT)?;
    let svc = mgr
        .open_service(
            SERVICE_NAME,
            ServiceAccess::QUERY_STATUS | ServiceAccess::START,
        )
        .map_err(|e| friendly(e, "open service (is it installed?)"))?;
    if svc
        .query_status()
        .map_err(|e| friendly(e, "query status"))?
        .current_state
        == ServiceState::Running
    {
        println!("{SERVICE_NAME} is already running");
        return Ok(());
    }
    svc.start(&[] as &[&OsStr])
        .map_err(|e| friendly(e, "start service"))?;
    wait_for(&svc, ServiceState::Running, Duration::from_secs(20))?;
    println!("started {SERVICE_NAME}");
    Ok(())
}

fn stop() -> anyhow::Result<()> {
    let mgr = manager(ServiceManagerAccess::CONNECT)?;
    let svc = mgr
        .open_service(
            SERVICE_NAME,
            ServiceAccess::QUERY_STATUS | ServiceAccess::STOP,
        )
        .map_err(|e| friendly(e, "open service (is it installed?)"))?;
    if svc
        .query_status()
        .map_err(|e| friendly(e, "query status"))?
        .current_state
        == ServiceState::Stopped
    {
        println!("{SERVICE_NAME} is already stopped");
        return Ok(());
    }
    svc.stop().map_err(|e| friendly(e, "stop service"))?;
    wait_for(&svc, ServiceState::Stopped, Duration::from_secs(20))?;
    println!("stopped {SERVICE_NAME}");
    Ok(())
}

fn status() -> anyhow::Result<()> {
    let mgr = manager(ServiceManagerAccess::CONNECT)?;
    match mgr.open_service(SERVICE_NAME, ServiceAccess::QUERY_STATUS) {
        Ok(svc) => {
            let st = svc
                .query_status()
                .map_err(|e| friendly(e, "query status"))?;
            println!(
                "{SERVICE_NAME}: {:?} (pid {:?})",
                st.current_state, st.process_id
            );
            if st.current_state != ServiceState::Running {
                return Ok(());
            }
        }
        Err(e) if os_code(&e) == Some(ERROR_SERVICE_DOES_NOT_EXIST) => {
            println!("{SERVICE_NAME}: not installed");
            return Ok(());
        }
        Err(e) => return Err(friendly(e, "open service")),
    }
    let pipe =
        kraxwire_win::pipe::connect(PipeKind::View.pipe_name()).context("connect to view pipe")?;
    let mut c = Client::handshake(pipe, "kraxwire-service", VERSION)?;
    match c.request(Request::GetStatus)? {
        Response::Status(s) => println!(
            "service {} protocol {} uptime {}s, firewall {} ({}), mode {:?}, capture: {}",
            s.service_version,
            s.proto,
            s.uptime_s,
            if s.firewall_enabled { "on" } else { "off" },
            s.firewall,
            s.mode,
            s.capture
        ),
        other => println!("unexpected reply {other:?}"),
    }
    Ok(())
}

fn run_console() -> anyhow::Result<()> {
    app::init_logging(true);
    let app = App::start()?;
    println!("Kraxwire service running in the console. Press Enter to stop.");
    let mut line = String::new();
    let _ = std::io::stdin().read_line(&mut line);
    app.stop();
    Ok(())
}
