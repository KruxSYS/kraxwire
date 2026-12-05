//! `kraxctl`: command-line client for the Kraxwire service.
//!
//! ```text
//! kraxctl [--pipe ctl|view] status
//! kraxctl [--pipe ctl|view] live [--seconds N]
//! kraxctl [--pipe ctl|view] usage [--last 1h|30m|7d] [--group app|host|type]
//!                                  [--dir in|out|both] [--net wan|lan|both] [--app PATH]
//! kraxctl [--pipe ctl|view] apps
//! kraxctl [--pipe ctl|view] graph [--scale min5|h3|h24|week|month] [--app PATH]
//!                                  [--host IP] [--type NAME]
//! kraxctl [--pipe ctl|view] connections [--app PATH]
//! kraxctl [--pipe ctl|view] alerts [--unread] [--limit N]
//! kraxctl [--pipe ctl|view] adapters [--last 10m]
//! kraxctl [--pipe ctl|view] mode <click|ask|blockall>
//! ```
//! Read-only commands use the view pipe by default, changes use the control pipe.
//! Exit codes: 0 ok, 1 error, 2 refused by the service (Forbidden), 3 pipe access denied,
//! 4 service not running.

use kraxwire_core::aggregate::{DirFilter, GraphFilter, GraphScale, UsageGroup, UsageQuery};
use kraxwire_core::ipc::{
    AlertQuery, AskDecision, FirewallMode, NetFilter, PipeKind, Request, RuleAction,
};
use kraxwire_core::traffic_type::TrafficType;

const USAGE: &str = "usage: kraxctl [--pipe ctl|view] <status|live|usage|apps|graph|connections|alerts|adapters|mode|firewall|rule|rules|ask|reset>
  mode <click|ask|blockall|on|off>
  firewall <on|off>
  rule <allow|block|default|remove> <path> [in|out|both]
  ask [<id> <allow|block|later> [remember]]
  essentials <path>...   (replaces the list)
  events [--seconds N]   (Ask/Firewall/Alerts/Apps events as JSON lines)";

enum Action {
    One(Request),
    #[cfg_attr(not(windows), allow(dead_code))]
    Live {
        seconds: u64,
    },
    /// Print Ask/Firewall/Alerts/Apps events as JSON lines.
    #[cfg_attr(not(windows), allow(dead_code))]
    Events {
        seconds: u64,
    },
}

#[cfg_attr(not(windows), allow(dead_code))]
struct Cmd {
    pipe: Option<PipeKind>,
    action: Action,
}

/// "90", "30m", "1h", "2d" → seconds.
fn parse_seconds(s: &str) -> Result<i64, String> {
    if let Some(rest) = s.strip_suffix('d') {
        return rest
            .parse::<i64>()
            .map(|n| n * 86_400)
            .map_err(|_| format!("bad duration {s:?}"));
    }
    if let Some(rest) = s.strip_suffix('h') {
        return rest
            .parse::<i64>()
            .map(|n| n * 3_600)
            .map_err(|_| format!("bad duration {s:?}"));
    }
    if let Some(rest) = s.strip_suffix('m') {
        return rest
            .parse::<i64>()
            .map(|n| n * 60)
            .map_err(|_| format!("bad duration {s:?}"));
    }
    s.parse::<i64>().map_err(|_| format!("bad duration {s:?}"))
}

fn usage_query_at(
    last_s: i64,
    group: UsageGroup,
    dir: DirFilter,
    net: NetFilter,
    app: Option<String>,
    since: Option<i64>,
    until: Option<i64>,
) -> UsageQuery {
    let to = until.unwrap_or_else(now_s);
    UsageQuery {
        from: since.unwrap_or(to - last_s),
        to,
        group,
        direction: dir,
        net,
        app,
    }
}

fn now_s() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn parse(args: &[String]) -> Result<Cmd, String> {
    let mut pipe = None;
    let mut rest: Vec<&str> = Vec::new();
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

    let mut action = None;
    let mut i = 0;
    // Defaults for `usage`.
    let mut last = 3600i64;
    let mut group = UsageGroup::App;
    let mut dir = DirFilter::Both;
    let mut net = NetFilter::Both;
    let mut app_filter = None;
    let mut scale = GraphScale::Min5;
    let mut host_filter = None;
    let mut type_filter = None;
    let mut unread = false;
    let mut limit = 200u32;
    let mut seconds = 30u64;
    let mut since: Option<i64> = None;
    let mut until: Option<i64> = None;

    while i < rest.len() {
        match rest[i] {
            "status" => action = Some(Action::One(Request::GetStatus)),
            "apps" => {
                action = Some(Action::One(Request::GetApps {
                    include_inactive: false,
                }))
            }
            "live" => action = Some(Action::Live { seconds }),
            "events" => action = Some(Action::Events { seconds }),
            "usage" => {
                action = Some(Action::One(Request::GetUsage {
                    query: usage_query_at(last, group, dir, net, app_filter.clone(), since, until),
                }))
            }
            "graph" => {
                action = Some(Action::One(Request::GetGraph {
                    scale,
                    filter: GraphFilter {
                        app: app_filter.clone(),
                        host: host_filter.clone(),
                        traffic_type: type_filter,
                    },
                    end: None,
                }))
            }
            "connections" => {
                action = Some(Action::One(Request::GetConnections {
                    app: app_filter.clone(),
                }))
            }
            "alerts" => {
                action = Some(Action::One(Request::GetAlerts {
                    query: AlertQuery {
                        limit,
                        unread_only: unread,
                        ..Default::default()
                    },
                }))
            }
            "adapters" => {
                action = Some(Action::One(Request::GetAdapterTotals {
                    from: now_s() - last,
                    to: now_s(),
                }))
            }
            "mode" => {
                i += 1;
                let m = rest
                    .get(i)
                    .ok_or_else(|| "mode needs click|ask|blockall|on|off".to_string())?;
                action = Some(Action::One(match *m {
                    "off" | "disabled" => Request::SetFirewallEnabled { on: false },
                    "on" | "enabled" => Request::SetFirewallEnabled { on: true },
                    other => {
                        let mode = match other {
                            "click" => FirewallMode::ClickToBlock,
                            "ask" => FirewallMode::AskToConnect,
                            "blockall" => FirewallMode::BlockAll,
                            _ => return Err(format!("unknown mode {other}")),
                        };
                        Request::SetMode {
                            mode,
                            keep_rules: true,
                        }
                    }
                }));
            }
            "firewall" => {
                i += 1;
                let on = match *rest.get(i).ok_or("firewall needs on|off")? {
                    "on" => true,
                    "off" => false,
                    other => return Err(format!("firewall needs on|off, not {other}")),
                };
                action = Some(Action::One(Request::SetFirewallEnabled { on }));
            }
            "rules" => action = Some(Action::One(Request::GetRules)),
            "essentials" => {
                // Replaces the whole list: `essentials system c:\x\a.exe ...`.
                let paths: Vec<String> = rest[i + 1..].iter().map(|s| s.to_string()).collect();
                if paths.is_empty() {
                    return Err("essentials needs the full list of paths".into());
                }
                i = rest.len();
                action = Some(Action::One(Request::SetEssentials { paths }));
            }
            "reset" => action = Some(Action::One(Request::ResetFirewall)),
            "rule" => {
                let act = *rest
                    .get(i + 1)
                    .ok_or("rule needs <allow|block|default|remove> <path> [in|out|both]")?;
                let path = rest
                    .get(i + 2)
                    .ok_or("rule needs an executable path")?
                    .to_string();
                let dir = rest
                    .get(i + 3)
                    .copied()
                    .filter(|d| matches!(*d, "in" | "out" | "both"));
                i += 2 + usize::from(dir.is_some());
                action = Some(Action::One(if act == "remove" {
                    Request::RemoveRule { app: path }
                } else {
                    let a = match act {
                        "allow" => RuleAction::Allow,
                        "block" => RuleAction::Block,
                        "default" => RuleAction::Default,
                        other => {
                            return Err(format!(
                                "unknown rule action {other} (allow|block|default|remove)"
                            ))
                        }
                    };
                    let (inbound, outbound) = match dir.unwrap_or("both") {
                        "in" => (a, RuleAction::Default),
                        "out" => (RuleAction::Default, a),
                        _ => (a, a),
                    };
                    Request::SetRule {
                        app: path,
                        inbound,
                        outbound,
                    }
                }));
            }
            "ask" => {
                // `ask` lists the queue; `ask <id> <allow|block|later> [remember]` answers.
                let id = rest.get(i + 1).and_then(|s| s.parse::<u64>().ok());
                match id {
                    Some(id) => {
                        let word = *rest
                            .get(i + 2)
                            .ok_or("ask needs <id> <allow|block|later>")?;
                        let decision = match word {
                            "allow" => AskDecision::Allow,
                            "block" => AskDecision::Block,
                            "later" | "asklater" => AskDecision::AskLater,
                            other => return Err(format!("unknown ask answer {other}")),
                        };
                        let remember =
                            matches!(rest.get(i + 3), Some(&"remember") | Some(&"--remember"));
                        i += 2 + usize::from(remember);
                        action = Some(Action::One(Request::AnswerAsk {
                            ask_id: id,
                            decision,
                            remember,
                        }));
                    }
                    None => action = Some(Action::One(Request::GetAskQueue)),
                }
            }
            "--since" | "--until" => {
                i += 1;
                let v = rest
                    .get(i)
                    .ok_or("--since/--until needs a Unix timestamp")?
                    .parse::<i64>()
                    .map_err(|_| "--since/--until needs a Unix timestamp".to_string())?;
                if rest[i - 1] == "--since" {
                    since = Some(v);
                } else {
                    until = Some(v);
                }
                if let Some(Action::One(Request::GetUsage { .. })) = action {
                    action = Some(Action::One(Request::GetUsage {
                        query: usage_query_at(
                            last,
                            group,
                            dir,
                            net,
                            app_filter.clone(),
                            since,
                            until,
                        ),
                    }));
                }
            }
            "--last" | "--from" => {
                i += 1;
                last = parse_seconds(rest.get(i).ok_or("--last needs a value")?)?;
                app_filter = app_filter.or(None);
                if let Some(Action::One(Request::GetUsage { .. })) = action {
                    action = Some(Action::One(Request::GetUsage {
                        query: usage_query_at(
                            last,
                            group,
                            dir,
                            net,
                            app_filter.clone(),
                            since,
                            until,
                        ),
                    }));
                }
            }
            "--seconds" => {
                i += 1;
                seconds = rest
                    .get(i)
                    .ok_or("--seconds needs a value")?
                    .parse()
                    .map_err(|_| "--seconds needs a number".to_string())?;
                if matches!(action, Some(Action::Live { .. })) {
                    action = Some(Action::Live { seconds });
                }
                if matches!(action, Some(Action::Events { .. })) {
                    action = Some(Action::Events { seconds });
                }
            }
            "--group" => {
                i += 1;
                group = match *rest.get(i).ok_or("--group needs a value")? {
                    "app" => UsageGroup::App,
                    "host" => UsageGroup::Host,
                    "type" | "traffic" => UsageGroup::TrafficType,
                    other => return Err(format!("unknown group {other}")),
                };
                if let Some(Action::One(Request::GetUsage { .. })) = action {
                    action = Some(Action::One(Request::GetUsage {
                        query: usage_query_at(
                            last,
                            group,
                            dir,
                            net,
                            app_filter.clone(),
                            since,
                            until,
                        ),
                    }));
                }
            }
            "--dir" => {
                i += 1;
                dir = match *rest.get(i).ok_or("--dir needs a value")? {
                    "in" => DirFilter::In,
                    "out" => DirFilter::Out,
                    "both" => DirFilter::Both,
                    other => return Err(format!("unknown direction {other}")),
                };
                if let Some(Action::One(Request::GetUsage { .. })) = action {
                    action = Some(Action::One(Request::GetUsage {
                        query: usage_query_at(
                            last,
                            group,
                            dir,
                            net,
                            app_filter.clone(),
                            since,
                            until,
                        ),
                    }));
                }
            }
            "--net" => {
                i += 1;
                net = match *rest.get(i).ok_or("--net needs a value")? {
                    "wan" => NetFilter::Wan,
                    "lan" => NetFilter::Lan,
                    "both" => NetFilter::Both,
                    other => return Err(format!("unknown connection type {other}")),
                };
                if let Some(Action::One(Request::GetUsage { .. })) = action {
                    action = Some(Action::One(Request::GetUsage {
                        query: usage_query_at(
                            last,
                            group,
                            dir,
                            net,
                            app_filter.clone(),
                            since,
                            until,
                        ),
                    }));
                }
            }
            "--app" => {
                i += 1;
                app_filter = Some(rest.get(i).ok_or("--app needs a path")?.to_string());
                if let Some(Action::One(Request::GetUsage { .. })) = action {
                    action = Some(Action::One(Request::GetUsage {
                        query: usage_query_at(
                            last,
                            group,
                            dir,
                            net,
                            app_filter.clone(),
                            since,
                            until,
                        ),
                    }));
                }
            }
            "--host" => {
                i += 1;
                host_filter = Some(rest.get(i).ok_or("--host needs an address")?.to_string());
            }
            "--type" => {
                i += 1;
                let name = rest.get(i).ok_or("--type needs a name")?;
                type_filter = Some(
                    TrafficType::from_name(name)
                        .ok_or_else(|| format!("unknown traffic type {name}"))?,
                );
            }
            "--scale" => {
                i += 1;
                scale = match *rest.get(i).ok_or("--scale needs a value")? {
                    "min5" | "5m" => GraphScale::Min5,
                    "h3" | "3h" => GraphScale::Hours3,
                    "h24" | "24h" => GraphScale::Hours24,
                    "week" => GraphScale::Week,
                    "month" => GraphScale::Month,
                    other => return Err(format!("unknown scale {other}")),
                };
            }
            "--unread" => unread = true,
            "--limit" => {
                i += 1;
                limit = rest
                    .get(i)
                    .ok_or("--limit needs a value")?
                    .parse()
                    .map_err(|_| "--limit needs a number".to_string())?;
            }
            other => return Err(format!("unknown argument {other}\n{USAGE}")),
        }
        i += 1;
    }
    // Rebuild requests whose options may have appeared before or after the subcommand.
    let action = match action {
        Some(Action::One(Request::GetGraph { .. })) => Action::One(Request::GetGraph {
            scale,
            filter: GraphFilter {
                app: app_filter.clone(),
                host: host_filter.clone(),
                traffic_type: type_filter,
            },
            end: None,
        }),
        Some(Action::One(Request::GetUsage { .. })) => Action::One(Request::GetUsage {
            query: usage_query_at(last, group, dir, net, app_filter.clone(), since, until),
        }),
        Some(Action::One(Request::GetAlerts { .. })) => Action::One(Request::GetAlerts {
            query: AlertQuery {
                limit,
                unread_only: unread,
                ..Default::default()
            },
        }),
        Some(Action::One(Request::GetConnections { .. })) => Action::One(Request::GetConnections {
            app: app_filter.clone(),
        }),
        Some(Action::One(Request::GetAdapterTotals { .. })) => {
            Action::One(Request::GetAdapterTotals {
                from: since.unwrap_or_else(|| now_s() - last),
                to: until.unwrap_or_else(now_s),
            })
        }
        Some(Action::Live { .. }) => Action::Live { seconds },
        Some(Action::Events { .. }) => Action::Events { seconds },
        Some(other) => other,
        None => return Err(USAGE.to_string()),
    };
    Ok(Cmd { pipe, action })
}

#[cfg(windows)]
fn connect(kind: PipeKind) -> Result<kraxwire_core::ipc::Client<std::fs::File>, i32> {
    use kraxwire_core::ipc::Client;
    let pipe = match kraxwire_win::pipe::connect(kind.pipe_name()) {
        Ok(p) => p,
        Err(e) if e.raw_os_error() == Some(5) => {
            eprintln!(
                "{kind:?} pipe: access denied ({}); this needs an elevated administrator",
                kind.pipe_name()
            );
            return Err(3);
        }
        Err(e) if e.raw_os_error() == Some(2) => {
            eprintln!(
                "Kraxwire service is not running ({} not found)",
                kind.pipe_name()
            );
            return Err(4);
        }
        Err(e) => {
            eprintln!("connect {}: {e}", kind.pipe_name());
            return Err(1);
        }
    };
    match Client::handshake(pipe, "kraxctl", kraxwire_core::VERSION) {
        Ok(c) => Ok(c),
        Err(e) => {
            eprintln!("handshake: {e}");
            Err(1)
        }
    }
}

#[cfg(windows)]
fn run(cmd: Cmd) -> i32 {
    use kraxwire_core::alerts::human_bytes;
    use kraxwire_core::ipc::Topic;
    use kraxwire_core::ipc::{ClientError, ErrorCode, Response};

    let pipe_kind = match &cmd.action {
        Action::One(r) => cmd.pipe.unwrap_or(if r.is_mutating() {
            PipeKind::Ctl
        } else {
            PipeKind::View
        }),
        Action::Live { .. } | Action::Events { .. } => cmd.pipe.unwrap_or(PipeKind::View),
    };
    let mut c = match connect(pipe_kind) {
        Ok(c) => c,
        Err(code) => return code,
    };
    match cmd.action {
        Action::One(req) => match c.request(req) {
            Ok(Response::Status(s)) => {
                println!("{}", serde_json::to_string_pretty(&s).unwrap_or_default());
                0
            }
            Ok(Response::Usage(u)) => {
                println!(
                    "usage {} .. {}: in {} / out {}",
                    u.from,
                    u.to,
                    human_bytes(u.total_in),
                    human_bytes(u.total_out)
                );
                for e in &u.entries {
                    println!(
                        "{:>10}  in {:>10}  out {:>10}  {}",
                        human_bytes(e.bytes_in + e.bytes_out),
                        human_bytes(e.bytes_in),
                        human_bytes(e.bytes_out),
                        e.label.as_deref().unwrap_or(&e.key)
                    );
                }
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
        },
        Action::Live { seconds } => {
            if let Err(e) = c.request(Request::Subscribe {
                topics: vec![Topic::Live],
            }) {
                eprintln!("subscribe: {e}");
                return 1;
            }
            println!("{:>12}  {:>12}  {:>12}  app", "time", "down/s", "up/s");
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(seconds);
            while std::time::Instant::now() < deadline {
                match c.recv_event() {
                    Ok(kraxwire_core::ipc::Event::Live(s)) => {
                        let top = s.per_app.first().map(|(a, _, _)| a.as_str()).unwrap_or("");
                        println!(
                            "{:>12}  {:>12}  {:>12}  {}",
                            s.ts,
                            human_bytes(s.total_in),
                            human_bytes(s.total_out),
                            top
                        );
                    }
                    Ok(_) => {}
                    Err(e) => {
                        eprintln!("event stream: {e}");
                        return 1;
                    }
                }
            }
            0
        }
        Action::Events { seconds } => {
            if let Err(e) = c.request(Request::Subscribe {
                topics: vec![Topic::Ask, Topic::Firewall, Topic::Alerts, Topic::Apps],
            }) {
                eprintln!("subscribe: {e}");
                return 1;
            }
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(seconds);
            while std::time::Instant::now() < deadline {
                match c.recv_event() {
                    Ok(ev) => {
                        println!("{}", serde_json::to_string(&ev).unwrap_or_default());
                    }
                    Err(e) => {
                        eprintln!("event stream: {e}");
                        return 1;
                    }
                }
            }
            0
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

    fn one(args: &[String]) -> Request {
        match parse(args).unwrap().action {
            Action::One(r) => r,
            _ => panic!("expected a request"),
        }
    }

    #[test]
    fn parses_commands() {
        let c = parse(&a("status")).unwrap();
        assert!(c.pipe.is_none());
        assert_eq!(one(&a("status")), Request::GetStatus);
        let c = parse(&a("--pipe view mode blockall")).unwrap();
        assert_eq!(c.pipe, Some(PipeKind::View));
        assert!(one(&a("mode blockall")).is_mutating());
        assert!(parse(&a("mode nope")).is_err());
        assert!(parse(&a("")).is_err());
    }

    #[test]
    fn parses_usage_filters() {
        let r = one(&a("usage --last 2h"));
        match r {
            Request::GetUsage { query } => {
                assert_eq!(query.to - query.from, 7200);
                assert_eq!(query.group, UsageGroup::App);
            }
            other => panic!("{other:?}"),
        }
        let r = one(&a("usage --group host --dir in --net lan --app c:\\a.exe"));
        match r {
            Request::GetUsage { query } => {
                assert_eq!(query.group, UsageGroup::Host);
                assert_eq!(query.direction, DirFilter::In);
                assert_eq!(query.net, NetFilter::Lan);
                assert_eq!(query.app.as_deref(), Some(r"c:\a.exe"));
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn parses_graph_and_alert_filters() {
        match one(&a("graph --scale h3 --type https --host 1.1.1.1")) {
            Request::GetGraph { scale, filter, .. } => {
                assert_eq!(scale, GraphScale::Hours3);
                assert_eq!(filter.traffic_type, Some(TrafficType::Https));
                assert_eq!(filter.host.as_deref(), Some("1.1.1.1"));
            }
            other => panic!("{other:?}"),
        }
        match one(&a("alerts --unread --limit 10")) {
            Request::GetAlerts { query } => {
                assert!(query.unread_only);
                assert_eq!(query.limit, 10);
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn parses_durations() {
        assert_eq!(parse_seconds("90").unwrap(), 90);
        assert_eq!(parse_seconds("30m").unwrap(), 1800);
        assert_eq!(parse_seconds("2h").unwrap(), 7200);
        assert_eq!(parse_seconds("1d").unwrap(), 86400);
        assert!(parse_seconds("x").is_err());
    }
}
