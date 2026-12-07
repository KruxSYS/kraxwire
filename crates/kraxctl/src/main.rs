//! `kraxctl`: command-line client for the Kraxwire service.
//!
//! ```text
//! kraxctl [--pipe ctl|view] status
//! kraxctl [--pipe ctl|view] live [--seconds N]
//! kraxctl [--pipe ctl|view] usage [--last 1h|30m|7d] [--group app|host|type]
//!                                  [--dir in|out|both] [--net wan|lan|both] [--app PATH]
//! kraxctl [--pipe ctl|view] apps
//! kraxctl [--pipe ctl|view] graph [--scale min5|h3|h24|week|month] [--app PATH] [--net wan|lan|both]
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
use kraxwire_core::dataplan::PlanPeriod;
use kraxwire_core::ipc::{
    AlertKind, AlertQuery, AlertSel, AskDecision, FirewallMode, NetFilter, PipeKind, Request,
    RuleAction, Severity,
};
use kraxwire_core::traffic_type::TrafficType;

const USAGE: &str = "usage: kraxctl [--pipe ctl|view] <status|live|usage|apps|graph|connections|alerts|adapters|mode|firewall|rule|rules|ask|reset>
  mode <click|ask|blockall|on|off>
  firewall <on|off>
  rule <allow|block|default|remove> <path> [in|out|both]
  delete-app <path>      (removes its rules and filters, hides it until it connects again)
  settings local on|off  (allow all local connections)
  settings gate on|off   (block connections at startup until Kraxwire is ready)
  ask [<id> <allow|block|later> [remember]]
  essentials <path>...   (replaces the list)
  events [--seconds N]   (Ask/Firewall/Alerts/Apps events as JSON lines)
  alerts [list] [--unread] [--type T] [--severity important|log] [--limit N] [--offset N]
  alerts read|unread|delete <id,...|all>
  settings [show] | settings alert <type> on|off | settings notifications on|off
  settings plan <1MB|off> [--period day|week|month] [--dir in|out|both] [--lan include|exclude]
  snooze <30m|1h|1d|off>
  recording pause|resume (GlassWire's Incognito: live graph only, no history)";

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
    /// Read the settings, change them, write them back (control pipe).
    #[cfg_attr(not(windows), allow(dead_code))]
    EditSettings(SettingsEdit),
}

#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(not(windows), allow(dead_code))]
enum SettingsEdit {
    Alert {
        kind: AlertKind,
        on: bool,
    },
    PlanOff,
    Plan {
        limit: u64,
        period: PlanPeriod,
        direction: DirFilter,
        exclude_lan: bool,
    },
    Notifications(bool),
    Debounce(u32),
    /// 1.2.0 "Allow all local connections".
    Local(bool),
    /// 1.2.0 "Block connections at startup until Kraxwire is ready".
    Gate(bool),
}

/// Alert type by short name, settings label or variant name (case-insensitive).
fn parse_kind(s: &str) -> Result<AlertKind, String> {
    let l = s.to_lowercase();
    let short = match l.as_str() {
        "new-app" | "first" | "a1" => Some(AlertKind::FirstNetworkActivity),
        "app-changed" | "exe" | "a2" => Some(AlertKind::AppInfoChanged),
        "data-plan" | "plan" | "a3" => Some(AlertKind::DataPlan),
        "internet" | "connectivity" | "a4" => Some(AlertKind::InternetAccess),
        "ask" | "a5" => Some(AlertKind::AskToConnect),
        "hosts" | "system-file" | "a6" => Some(AlertKind::SystemFileChanged),
        "dns" | "a7" => Some(AlertKind::DnsServersChanged),
        "proxy" | "a8" => Some(AlertKind::ProxyChanged),
        "arp" | "a9" => Some(AlertKind::ArpChanged),
        "devices" | "adapters" | "a10" => Some(AlertKind::DeviceListChanged),
        "rdp" | "a11" => Some(AlertKind::RdpSession),
        "security" | "firewall" | "a12" => Some(AlertKind::SecuritySettings),
        "away" | "a19" => Some(AlertKind::AwayReport),
        _ => None,
    };
    short
        .or_else(|| {
            AlertKind::ALL.into_iter().find(|k| {
                format!("{k:?}").to_lowercase() == l || k.label().to_lowercase() == l
            })
        })
        .ok_or_else(|| {
            format!(
                "unknown alert type {s}; use new-app, app-changed, data-plan, internet, ask, hosts, dns, proxy, arp, devices, rdp, security, away"
            )
        })
}

/// "1MB", "500KB", "2GB", "1048576" → bytes (binary units).
fn parse_bytes(s: &str) -> Result<u64, String> {
    let u = s.to_uppercase();
    let (num, mul) = [
        ("TB", 1u64 << 40),
        ("GB", 1 << 30),
        ("MB", 1 << 20),
        ("KB", 1 << 10),
        ("B", 1),
    ]
    .iter()
    .find_map(|(suf, m)| u.strip_suffix(suf).map(|n| (n.trim().to_string(), *m)))
    .unwrap_or((u.clone(), 1));
    let v: f64 = num.parse().map_err(|_| format!("bad size {s:?}"))?;
    if v < 0.0 {
        return Err(format!("bad size {s:?}"));
    }
    Ok((v * mul as f64).round() as u64)
}

/// `alerts …`, `settings …`, `snooze …`.
fn parse_alerts_settings(rest: &[&str], pipe: Option<PipeKind>) -> Result<Cmd, String> {
    let ids = |args: &[&str]| -> Result<AlertSel, String> {
        match args {
            [] => Err("give alert ids or `all`".into()),
            ["all"] => Ok(AlertSel::All),
            v => v
                .iter()
                .flat_map(|x| x.split(','))
                .filter(|x| !x.is_empty())
                .map(|x| x.parse::<i64>().map_err(|_| format!("bad alert id {x}")))
                .collect::<Result<Vec<_>, _>>()
                .map(AlertSel::Ids),
        }
    };
    let action = match rest {
        ["alerts", "read", args @ ..] => Action::One(Request::MarkAlerts {
            sel: ids(args)?,
            read: true,
        }),
        ["alerts", "unread", args @ ..] => Action::One(Request::MarkAlerts {
            sel: ids(args)?,
            read: false,
        }),
        ["alerts", "delete", args @ ..] => Action::One(Request::DeleteAlerts { sel: ids(args)? }),
        ["alerts", args @ ..] => {
            let args = match args {
                ["list", a @ ..] => a,
                a => a,
            };
            let mut q = AlertQuery::default();
            let mut i = 0;
            while i < args.len() {
                let val = || {
                    args.get(i + 1)
                        .copied()
                        .ok_or(format!("{} needs a value", args[i]))
                };
                match args[i] {
                    "--unread" => {
                        q.unread_only = true;
                        i += 1;
                        continue;
                    }
                    "--limit" => q.limit = val()?.parse().map_err(|_| "--limit needs a number")?,
                    "--offset" => {
                        q.offset = val()?.parse().map_err(|_| "--offset needs a number")?
                    }
                    "--type" => q.kind = Some(parse_kind(val()?)?),
                    "--severity" => {
                        q.severity = Some(match val()? {
                            "important" => Severity::Important,
                            "log" | "logs" => Severity::Log,
                            o => return Err(format!("unknown severity {o}")),
                        })
                    }
                    o => return Err(format!("unknown alerts option {o}")),
                }
                i += 2;
            }
            Action::One(Request::GetAlerts { query: q })
        }
        ["settings"] | ["settings", "show"] => Action::One(Request::GetSettings),
        ["settings", "alert", kind, onoff] => Action::EditSettings(SettingsEdit::Alert {
            kind: parse_kind(kind)?,
            on: match *onoff {
                "on" => true,
                "off" => false,
                o => return Err(format!("alert type needs on|off, not {o}")),
            },
        }),
        ["settings", "notifications", onoff] => {
            Action::EditSettings(SettingsEdit::Notifications(*onoff == "on"))
        }
        ["settings", which @ ("local" | "gate"), onoff] => {
            let on = match *onoff {
                "on" => true,
                "off" => false,
                o => return Err(format!("settings {which} needs on|off, not {o}")),
            };
            Action::EditSettings(if *which == "local" {
                SettingsEdit::Local(on)
            } else {
                SettingsEdit::Gate(on)
            })
        }
        ["settings", "debounce", secs] => Action::EditSettings(SettingsEdit::Debounce(
            secs.parse().map_err(|_| "debounce needs seconds")?,
        )),
        ["settings", "plan", "off"] => Action::EditSettings(SettingsEdit::PlanOff),
        ["settings", "plan", limit, args @ ..] => {
            let mut period = PlanPeriod::Month;
            let mut direction = DirFilter::Both;
            let mut exclude_lan = true;
            let mut i = 0;
            while i < args.len() {
                let v = args.get(i + 1).copied().ok_or("option needs a value")?;
                match args[i] {
                    "--period" => {
                        period = match v {
                            "day" => PlanPeriod::Day,
                            "week" => PlanPeriod::Week,
                            "month" => PlanPeriod::Month,
                            o => return Err(format!("unknown period {o}")),
                        }
                    }
                    "--dir" => {
                        direction = match v {
                            "in" => DirFilter::In,
                            "out" => DirFilter::Out,
                            "both" => DirFilter::Both,
                            o => return Err(format!("unknown direction {o}")),
                        }
                    }
                    "--lan" => exclude_lan = v != "include",
                    o => return Err(format!("unknown plan option {o}")),
                }
                i += 2;
            }
            Action::EditSettings(SettingsEdit::Plan {
                limit: parse_bytes(limit)?,
                period,
                direction,
                exclude_lan,
            })
        }
        ["recording", "pause"] => Action::One(Request::SetIncognito { on: true }),
        ["recording", "resume"] => Action::One(Request::SetIncognito { on: false }),
        ["snooze", "off"] => Action::One(Request::SetSnooze { until: None }),
        ["snooze", d] => Action::One(Request::SetSnooze {
            until: Some(now_s() + parse_seconds(d)?),
        }),
        _ => return Err(USAGE.to_string()),
    };
    Ok(Cmd { pipe, action })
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

    if matches!(
        rest.first(),
        Some(&"alerts" | &"settings" | &"snooze" | &"recording")
    ) {
        return parse_alerts_settings(&rest, pipe);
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
                        net,
                    },
                    end: None,
                }))
            }
            "connections" => {
                action = Some(Action::One(Request::GetConnections {
                    app: app_filter.clone(),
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
            "delete-app" => {
                i += 1;
                let app = rest.get(i).ok_or("delete-app needs an executable path")?;
                action = Some(Action::One(Request::DeleteApp {
                    app: app.to_string(),
                }));
            }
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
                net,
            },
            end: None,
        }),
        Some(Action::One(Request::GetUsage { .. })) => Action::One(Request::GetUsage {
            query: usage_query_at(last, group, dir, net, app_filter.clone(), since, until),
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
        Action::EditSettings(_) => cmd.pipe.unwrap_or(PipeKind::Ctl),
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
            Ok(Response::Alerts { alerts, unread }) => {
                println!("{} shown, {unread} unread", alerts.len());
                for a in &alerts {
                    println!(
                        "#{:<5} {}  {}  {:<20} {:<9} {} — {}",
                        a.id,
                        a.ts,
                        if a.read { " " } else { "*" },
                        format!("{:?}", a.kind),
                        format!("{:?}", a.severity),
                        a.title,
                        a.body
                    );
                }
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
        Action::EditSettings(edit) => {
            let mut s = match c.request(Request::GetSettings) {
                Ok(Response::Settings(s)) => s,
                Ok(other) => {
                    eprintln!("unexpected reply {other:?}");
                    return 1;
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    return 1;
                }
            };
            match edit {
                SettingsEdit::Alert { kind, on } => s.alerts.set(kind, on),
                SettingsEdit::PlanOff => s.data_plan.enabled = false,
                SettingsEdit::Plan {
                    limit,
                    period,
                    direction,
                    exclude_lan,
                } => {
                    s.data_plan.enabled = true;
                    s.data_plan.limit_bytes = limit;
                    s.data_plan.period = period;
                    s.data_plan.direction = direction;
                    s.data_plan.exclude_lan = exclude_lan;
                }
                SettingsEdit::Notifications(on) => s.notifications = on,
                SettingsEdit::Debounce(v) => s.connectivity_debounce_s = v,
                SettingsEdit::Local(on) => s.allow_local = on,
                SettingsEdit::Gate(on) => s.startup_gate = on,
            }
            match c.request(Request::SetSettings {
                settings: s.clone(),
            }) {
                Ok(_) => {
                    let disabled: Vec<String> =
                        s.alerts.disabled.iter().map(|k| format!("{k:?}")).collect();
                    println!(
                        "settings saved: disabled alert types [{}]; data plan {}; notifications {}",
                        disabled.join(", "),
                        if s.data_plan.enabled {
                            format!(
                                "{} per {:?} ({:?}{})",
                                human_bytes(s.data_plan.limit_bytes),
                                s.data_plan.period,
                                s.data_plan.direction,
                                if s.data_plan.exclude_lan {
                                    ", LAN excluded"
                                } else {
                                    ""
                                }
                            )
                        } else {
                            "off".into()
                        },
                        if s.notifications { "on" } else { "off" }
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

    fn args(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn alert_commands_parse() {
        match parse(&args(&[
            "alerts", "--unread", "--type", "hosts", "--limit", "5",
        ]))
        .unwrap()
        .action
        {
            Action::One(Request::GetAlerts { query }) => {
                assert!(query.unread_only);
                assert_eq!(query.kind, Some(AlertKind::SystemFileChanged));
                assert_eq!(query.limit, 5);
            }
            _ => panic!("expected GetAlerts"),
        }
        match parse(&args(&["alerts", "read", "3,4", "7"]))
            .unwrap()
            .action
        {
            Action::One(Request::MarkAlerts { sel, read }) => {
                assert_eq!(sel, AlertSel::Ids(vec![3, 4, 7]));
                assert!(read);
            }
            _ => panic!("expected MarkAlerts"),
        }
        assert!(matches!(
            parse(&args(&["alerts", "delete", "all"])).unwrap().action,
            Action::One(Request::DeleteAlerts { sel: AlertSel::All })
        ));
        assert!(parse(&args(&["alerts", "delete"])).is_err());
    }

    #[test]
    fn settings_commands_parse() {
        assert_eq!(parse_bytes("1MB").unwrap(), 1 << 20);
        assert_eq!(parse_bytes("1.5 kb").unwrap(), 1536);
        assert_eq!(parse_bytes("42").unwrap(), 42);
        assert!(parse_bytes("lots").is_err());
        assert_eq!(
            parse_kind("new-app").unwrap(),
            AlertKind::FirstNetworkActivity
        );
        assert_eq!(parse_kind("DataPlan").unwrap(), AlertKind::DataPlan);
        assert_eq!(
            parse_kind("System file monitor").unwrap(),
            AlertKind::SystemFileChanged
        );
        assert!(parse_kind("nope").is_err());
        match parse(&args(&["settings", "plan", "1MB", "--period", "day"]))
            .unwrap()
            .action
        {
            Action::EditSettings(SettingsEdit::Plan { limit, period, .. }) => {
                assert_eq!(limit, 1 << 20);
                assert_eq!(period, PlanPeriod::Day);
            }
            _ => panic!("expected plan edit"),
        }
        assert!(matches!(
            parse(&args(&["settings", "alert", "hosts", "off"]))
                .unwrap()
                .action,
            Action::EditSettings(SettingsEdit::Alert {
                kind: AlertKind::SystemFileChanged,
                on: false
            })
        ));
        assert!(matches!(
            parse(&args(&["snooze", "off"])).unwrap().action,
            Action::One(Request::SetSnooze { until: None })
        ));
        assert!(matches!(
            parse(&args(&["recording", "pause"])).unwrap().action,
            Action::One(Request::SetIncognito { on: true })
        ));
    }
}
