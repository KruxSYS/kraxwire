//! `kraxctl`: command-line client for the Kraxwire service.
//!
//! ```text
//! kraxctl [--pipe ctl|view] status
//! kraxctl [--pipe ctl|view] mode <click|ask|blockall>
//! ```
//! Read-only commands use the view pipe by default, changes use the control pipe.
//! Exit codes: 0 ok, 1 error, 2 refused by the service (Forbidden), 3 pipe access denied,
//! 4 service not running.

use kraxwire_core::ipc::{FirewallMode, PipeKind, Request};

const USAGE: &str = "usage: kraxctl [--pipe ctl|view] <status | mode <click|ask|blockall>>";

#[cfg_attr(not(windows), allow(dead_code))]
struct Cmd {
    pipe: Option<PipeKind>,
    req: Request,
}

fn parse(args: &[String]) -> Result<Cmd, String> {
    let mut pipe = None;
    let mut rest = Vec::new();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--pipe" => {
                pipe = Some(match it.next().map(String::as_str) {
                    Some("ctl") => PipeKind::Ctl,
                    Some("view") => PipeKind::View,
                    other => return Err(format!("bad --pipe value {other:?}")),
                })
            }
            _ => rest.push(a.as_str()),
        }
    }
    let req = match rest.as_slice() {
        ["status"] => Request::GetStatus,
        ["mode", m] => Request::SetMode {
            mode: match *m {
                "click" => FirewallMode::ClickToBlock,
                "ask" => FirewallMode::AskToConnect,
                "blockall" => FirewallMode::BlockAll,
                other => return Err(format!("unknown mode {other}")),
            },
            keep_rules: true,
        },
        _ => return Err(USAGE.into()),
    };
    Ok(Cmd { pipe, req })
}

#[cfg(windows)]
fn run(cmd: Cmd) -> i32 {
    use kraxwire_core::ipc::{Client, ClientError, ErrorCode, Response};
    let kind = cmd.pipe.unwrap_or(if cmd.req.is_mutating() {
        PipeKind::Ctl
    } else {
        PipeKind::View
    });
    let pipe = match kraxwire_win::pipe::connect(kind.pipe_name()) {
        Ok(p) => p,
        Err(e) if e.raw_os_error() == Some(5) => {
            eprintln!(
                "{kind:?} pipe: access denied ({}); this needs an elevated administrator",
                kind.pipe_name()
            );
            return 3;
        }
        Err(e) if e.raw_os_error() == Some(2) => {
            eprintln!(
                "Kraxwire service is not running ({} not found)",
                kind.pipe_name()
            );
            return 4;
        }
        Err(e) => {
            eprintln!("connect {}: {e}", kind.pipe_name());
            return 1;
        }
    };
    let mut c = match Client::handshake(pipe, "kraxctl", kraxwire_core::VERSION) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("handshake: {e}");
            return 1;
        }
    };
    println!(
        "connected to {:?} pipe, service {}",
        c.pipe_kind, c.service_version
    );
    match c.request(cmd.req) {
        Ok(Response::Status(s)) => {
            println!("{}", serde_json::to_string_pretty(&s).unwrap_or_default());
            0
        }
        Ok(other) => {
            println!(
                "{}",
                serde_json::to_string_pretty(&other).unwrap_or_default()
            );
            0
        }
        Err(ClientError::Service(e)) if e.code == ErrorCode::Forbidden => {
            eprintln!("refused: {}", e.message);
            2
        }
        Err(e) => {
            eprintln!("error: {e}");
            1
        }
    }
}

#[cfg(not(windows))]
fn run(_cmd: Cmd) -> i32 {
    eprintln!("kraxctl talks to the Windows service and runs on Windows only");
    1
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let code = match parse(&args) {
        Ok(cmd) => run(cmd),
        Err(e) => {
            eprintln!("{e}");
            1
        }
    };
    std::process::exit(code);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn a(s: &str) -> Vec<String> {
        s.split_whitespace().map(String::from).collect()
    }

    #[test]
    fn parses_commands() {
        let c = parse(&a("status")).unwrap();
        assert!(c.pipe.is_none() && c.req == Request::GetStatus);
        let c = parse(&a("--pipe view mode blockall")).unwrap();
        assert_eq!(c.pipe, Some(PipeKind::View));
        assert!(c.req.is_mutating());
        assert!(parse(&a("mode nope")).is_err());
        assert!(parse(&a("")).is_err());
    }
}
