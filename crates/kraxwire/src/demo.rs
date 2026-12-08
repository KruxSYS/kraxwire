//! In-process demo backend (`--demo`, and the default on non-Windows systems).
//!
//! It runs the real core logic: an in-memory SQLite DB with eight days of synthetic history,
//! the live ring fed by synthetic per-second network events through [`Capture`], the rules
//! engine, the Ask queue and sample alerts of every type. Screenshots made with it therefore
//! exercise the same graph, usage and alert code paths as the service.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Instant;

use kraxwire_core::aggregate::{graph_points, Tier};
use kraxwire_core::alerts::{Alert, AlertEngine};
use kraxwire_core::ask::AskQueue;
use kraxwire_core::capture::NetEvent;
use kraxwire_core::capture::{Capture, ProcResolver};
use kraxwire_core::clock::{SharedClock, SystemClock};
use kraxwire_core::db::Db;
use kraxwire_core::ipc::{
    Connection, ErrorCode, Event, IpcError, PipeKind, Request, Response, Status, PROTO_VERSION,
};
use kraxwire_core::model::{AppInfo, Direction, Proto, ResolvedProc, Row, RowKey};
use kraxwire_core::rules::{FirewallState, Origin, RuleAction, RulesEngine};

use crate::backend::{now_s, Service, ServiceError};

/// (path, publisher, version, relative traffic weight)
const APPS: [(&str, Option<&str>, &str, f64); 12] = [
    (
        r"c:\program files\google\chrome\application\chrome.exe",
        Some("Google LLC"),
        "131.0.6778.86",
        1.0,
    ),
    (
        r"c:\program files (x86)\microsoft\edge\application\msedge.exe",
        Some("Microsoft Corporation"),
        "131.0.2903.70",
        0.45,
    ),
    (
        r"c:\users\pipe\appdata\roaming\spotify\spotify.exe",
        Some("Spotify AB"),
        "1.2.52.442",
        0.35,
    ),
    (
        r"c:\program files (x86)\steam\steam.exe",
        Some("Valve Corp."),
        "8.73.21.57",
        0.6,
    ),
    (
        r"c:\users\pipe\appdata\local\microsoft\onedrive\onedrive.exe",
        Some("Microsoft Corporation"),
        "24.226.1110.4",
        0.25,
    ),
    (
        r"c:\windows\system32\svchost.exe",
        Some("Microsoft Windows Publisher"),
        "10.0.26100.1",
        0.18,
    ),
    (
        r"c:\users\pipe\appdata\local\discord\app-1.0.9173\discord.exe",
        Some("Discord Inc."),
        "1.0.9173",
        0.2,
    ),
    (
        r"c:\program files\mozilla firefox\firefox.exe",
        Some("Mozilla Corporation"),
        "133.0.0",
        0.3,
    ),
    (
        r"c:\windows\system32\curl.exe",
        Some("Microsoft Corporation"),
        "8.9.1.0",
        0.05,
    ),
    (
        r"c:\programdata\microsoft\windows defender\platform\4.18.24090.11-0\msmpeng.exe",
        Some("Microsoft Corporation"),
        "4.18.24090.11",
        0.08,
    ),
    (r"c:\tools\syncthing\syncthing.exe", None, "1.28.1", 0.12),
    ("system", None, "", 0.04),
];

const HOSTS: [(&str, &str, u16); 12] = [
    ("142.250.185.78", "www.google.com", 443),
    ("104.16.132.229", "cdn.cloudflare.com", 443),
    ("35.186.224.25", "spclient.wg.spotify.com", 443),
    ("23.40.13.24", "steamcdn-a.akamaihd.net", 443),
    ("13.107.42.12", "onedrive.live.com", 443),
    ("20.190.159.4", "login.microsoftonline.com", 443),
    ("162.159.135.232", "gateway.discord.gg", 443),
    ("34.120.208.123", "push.services.mozilla.com", 443),
    ("93.184.215.14", "example.com", 443),
    ("192.168.1.1", "router.lan", 53),
    ("192.168.1.20", "nas.lan", 22000),
    ("151.101.1.140", "reddit.com", 443),
];

/// Deterministic pseudo-random numbers (xorshift).
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> f64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 11) as f64 / (1u64 << 53) as f64
    }
}

/// Daily rhythm: quiet at night, busy in the evening.
fn diurnal(ts: i64) -> f64 {
    let h = ((ts.rem_euclid(86_400)) as f64) / 3600.0;
    let x = ((h - 20.0) / 24.0 * std::f64::consts::TAU).cos();
    0.15 + 0.85 * (0.5 + 0.5 * x).powf(1.5)
}

struct DemoResolver;
impl ProcResolver for DemoResolver {
    fn resolve(&mut self, pid: u32) -> Option<ResolvedProc> {
        let (path, ..) = APPS.get((pid / 100) as usize)?;
        Some(ResolvedProc {
            app: path.to_string(),
            name: kraxwire_core::model::app_file_name(path).to_string(),
            start_time: 0,
        })
    }
}

pub struct DemoService {
    clock: SharedClock,
    db: Db,
    capture: Capture,
    rules: RulesEngine,
    ask: AskQueue,
    alerts: AlertEngine,
    settings: kraxwire_core::settings::Settings,
    rng: Rng,
    started: Instant,
    last_sec: i64,
    pending: Vec<Event>,
    /// Burst in progress: (app index, seconds left, bytes/s).
    burst: Option<(usize, u32, f64)>,
    /// Scripted demo events already emitted (toast at +3 s, second Ask request at +6 s).
    script_step: u8,
    /// Behave like a non-elevated View connection (`--read-only`): changes are refused.
    read_only: bool,
}

impl DemoService {
    pub fn new() -> DemoService {
        let clock: SharedClock = Arc::new(SystemClock);
        let now = now_s();
        let mut db = Db::open_in_memory().expect("in-memory db");
        let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
        for (i, (path, publisher, version, _)) in APPS.iter().enumerate() {
            if *path == "system" {
                continue;
            }
            let _ = db.upsert_app(&AppInfo {
                path: path.to_string(),
                name: kraxwire_core::model::app_file_name(path).to_string(),
                publisher: publisher.map(str::to_owned),
                version: Some(version.to_string()),
                sha256: Some(format!("{:064x}", i * 7919 + 17)),
                size: Some(1_000_000 + i as u64 * 4096),
                mtime: Some(now - 86_400 * 30),
                first_seen: now - 86_400 * 8 + i as i64 * 3_600,
                last_seen: now,
            });
        }
        // `KRAXWIRE_DEMO_EXTRA_APPS=N`: N more (quiet) apps, to check long lists at the
        // minimum window size.
        let extra: usize = std::env::var("KRAXWIRE_DEMO_EXTRA_APPS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        for i in 0..extra.min(500) {
            let path = format!(r"c:\program files\demo tools\tool-{i:03}.exe");
            let _ = db.upsert_app(&AppInfo {
                name: kraxwire_core::model::app_file_name(&path).to_string(),
                path,
                publisher: (i % 3 != 0).then(|| "Demo Tools Ltd".to_string()),
                version: Some(format!("1.{i}.0")),
                sha256: None,
                size: Some(200_000),
                mtime: Some(now - 86_400 * 60),
                first_seen: now - 86_400 * 20,
                last_seen: now - 86_400 * 2,
            });
        }
        for (ip, name, _) in HOSTS {
            let _ = db.set_hostname(ip, name, "dns", now);
        }
        // Eight days of minute history.
        let mut rows = Vec::new();
        let start = (now - 8 * 86_400) / 60 * 60;
        let mut ts = start;
        while ts < now / 60 * 60 {
            let d = diurnal(ts);
            for (i, (path, _, _, w)) in APPS.iter().enumerate() {
                if rng.next() > 0.35 * d + 0.05 {
                    continue;
                }
                let h = HOSTS[(i + (rng.next() * 3.0) as usize) % HOSTS.len()];
                let vol = w * d * (0.3 + rng.next() * 1.7) * 9_000_000.0;
                rows.push(Row {
                    ts,
                    key: RowKey::new(
                        path,
                        h.0,
                        if h.2 == 53 { Proto::Udp } else { Proto::Tcp },
                        h.2,
                    ),
                    bytes_in: vol as u64,
                    bytes_out: (vol * (0.04 + rng.next() * 0.12)) as u64,
                });
            }
            ts += 60;
        }
        let _ = db.add_traffic(&rows, now);
        let _ = db.rollup(now);

        let state = FirewallState::default();
        let mut rules = RulesEngine::new(clock.clone(), state.clone(), vec![], vec![]);
        let _ = rules.set_rule(
            APPS[8].0,
            RuleAction::Default,
            RuleAction::Block,
            Origin::User,
        );
        let _ = rules.set_rule(
            APPS[10].0,
            RuleAction::Block,
            RuleAction::Block,
            Origin::User,
        );
        for r in rules.rules() {
            let _ = db.save_rule(r);
        }
        let _ = db.save_fw_state(rules.state());
        let mut ask = AskQueue::new(clock.clone());
        ask.on_drop(
            r"c:\users\pipe\downloads\setup_tool.exe",
            Direction::Out,
            "185.199.108.133:443",
            Some("objects.githubusercontent.com"),
        );

        let mut demo = DemoService {
            alerts: AlertEngine::new(clock.clone(), Default::default(), 5),
            clock: clock.clone(),
            capture: Capture::new(clock, 900),
            db,
            rules,
            ask,
            settings: Default::default(),
            rng,
            started: Instant::now(),
            last_sec: now - 1,
            pending: Vec::new(),
            burst: None,
            script_step: 0,
            read_only: std::env::args().any(|a| a == "--read-only"),
        };
        demo.sample_alerts(now);
        // A daily plan so the Usage page shows its data-plan card.
        demo.settings.data_plan = kraxwire_core::dataplan::DataPlan {
            enabled: true,
            period: kraxwire_core::dataplan::PlanPeriod::Day,
            limit_bytes: 3 << 30,
            ..Default::default()
        };
        if std::env::args().any(|a| a == "--snoozed") {
            demo.settings.snooze_until = Some(now + 3_600);
        }
        // Pre-fill the 5-minute ring so the live graph is not empty at start.
        for t in (now - 300)..now {
            demo.generate_second(t);
        }
        demo.pending.clear();
        demo
    }

    fn sample_alerts(&mut self, now: i64) {
        let chrome = self
            .db
            .get_app(APPS[0].0)
            .ok()
            .flatten()
            .unwrap_or_default();
        let mut tool = chrome.clone();
        tool.path = r"c:\users\pipe\downloads\setup_tool.exe".into();
        tool.name = "setup_tool.exe".into();
        tool.publisher = None;
        let mut old = chrome.clone();
        old.version = Some("130.0.6723.117".into());
        // A long path and hash, as Windows Defender's (seen on the VM): the detail pane must
        // keep them inside the pane (ellipsized, Copy) and the status bar visible.
        let mut defender = chrome.clone();
        defender.path = r"c:\programdata\microsoft\windows defender\platform\4.18.26100.4-0\mpdefendercoreservice.exe".into();
        defender.name = "mpdefendercoreservice.exe".into();
        defender.publisher = Some("Microsoft Windows Publisher".into());
        defender.version = Some("4.18.26100.4".into());
        defender.sha256 =
            Some("dc06eb9cbe5a1ab4fe825441fa347e8a72ba14179c6edaf163830dbc4e987ad9".into());
        let e = &self.alerts;
        let mut list: Vec<(i64, Option<Alert>)> = vec![
            (
                now - 60,
                e.first_activity(&defender, Some("52.123.129.14"), None),
            ),
            (
                now - 120,
                e.first_activity(
                    &tool,
                    Some("185.199.108.133"),
                    Some("objects.githubusercontent.com"),
                ),
            ),
            (now - 900, e.app_changed(&old, &chrome).into_iter().next()),
            (
                now - 3_000,
                e.system_file_changed(r"c:\windows\system32\drivers\etc\hosts"),
            ),
            (
                now - 5_400,
                e.dns_servers_changed("Ethernet", &["1.1.1.1".into()], &["192.168.1.1".into()]),
            ),
            (
                now - 86_400 - 3_600,
                e.proxy_changed("user S-1-5-21-…: proxy 10.0.0.8:3128"),
            ),
            (
                now - 86_400 - 7_200,
                e.arp_changed("192.168.1.1", "a4-91-b1-0c-22-10", "02-11-32-aa-bc-01"),
            ),
            (
                now - 86_400 - 9_000,
                e.device_changed("Wi-Fi (Intel AX211)", true),
            ),
            (
                now - 2 * 86_400,
                e.rdp_session("pipe", Some("LAPTOP-7"), true),
            ),
            (
                now - 3 * 86_400,
                e.security_setting("Windows Firewall (Public)", false),
            ),
        ];
        let mut ab = AlertEngine::new(self.clock.clone(), Default::default(), 0);
        ab.observe_connectivity(true);
        list.push((now - 4 * 86_400, ab.observe_connectivity(false)));
        let plan = kraxwire_core::dataplan::DataPlan {
            enabled: true,
            limit_bytes: 50 << 30,
            ..Default::default()
        };
        let mut pe = AlertEngine::new(self.clock.clone(), Default::default(), 0);
        for a in pe.data_plan(&plan, 40 << 30, 0).into_iter().take(1) {
            list.push((now - 2 * 86_400 - 600, Some(a)));
        }
        if let Some(r) = self.ask.pending().first().cloned() {
            list.push((now - 30, e.ask_request(&r)));
        }
        for (ts, a) in list {
            if let Some(mut a) = a {
                a.ts = ts;
                if ts < now - 2 * 86_400 {
                    a.read = true;
                }
                let _ = self.db.insert_alert(&mut a);
            }
        }
    }

    /// One second of synthetic traffic through the real capture path.
    fn generate_second(&mut self, ts: i64) {
        let d = diurnal(ts).max(0.35);
        if self.burst.is_none() && self.rng.next() < 0.02 {
            let app = [0usize, 3, 4, 8][(self.rng.next() * 4.0) as usize];
            self.burst = Some((
                app,
                8 + (self.rng.next() * 25.0) as u32,
                2e6 + self.rng.next() * 9e6,
            ));
        }
        for (i, (path, _, _, w)) in APPS.iter().enumerate() {
            let blocked = self
                .rules
                .rule(path)
                .is_some_and(|r| r.outbound == RuleAction::Block);
            let bursting = self.burst.is_some_and(|(a, _, _)| a == i);
            if blocked || (!bursting && self.rng.next() > 0.55 * d) {
                continue;
            }
            let h = HOSTS[(i + (self.rng.next() * 2.0) as usize) % HOSTS.len()];
            let mut vol = w * d * (0.2 + self.rng.next() * 1.8) * 120_000.0;
            if let Some((app, left, rate)) = self.burst {
                if app == i {
                    // ramp up and down like a real download, with some jitter
                    let ramp = (left as f64 / 4.0).min(1.0);
                    vol += rate * ramp * (0.8 + 0.4 * self.rng.next());
                }
            }
            let ip: Ipv4Addr = h.0.parse().unwrap_or(Ipv4Addr::LOCALHOST);
            for (dir, size) in [
                (Direction::In, vol),
                (Direction::Out, vol * (0.05 + self.rng.next() * 0.2)),
            ] {
                self.capture.on_net_event(
                    &NetEvent {
                        ts,
                        pid: (i as u32) * 100 + 4,
                        proto: if h.2 == 53 { Proto::Udp } else { Proto::Tcp },
                        direction: dir,
                        remote: Some(IpAddr::V4(ip)),
                        remote_port: h.2,
                        size: size as u64,
                    },
                    &mut DemoResolver,
                );
            }
        }
        if let Some((app, left, rate)) = self.burst {
            self.burst = (left > 1).then_some((app, left - 1, rate));
        }
        self.pending.push(Event::Live(self.capture.sample(ts)));
        let rows = self.capture.drain_minutes();
        if !rows.is_empty() {
            let _ = self.db.add_traffic(&rows, ts);
        }
    }

    /// Live popups for the demo: a "first network activity" toast, then a second Ask request
    /// (so the popup shows "1 of 2").
    fn script(&mut self) {
        let t = self.started.elapsed().as_secs_f64();
        if self.script_step == 0 && t >= 3.0 {
            self.script_step = 1;
            let app = AppInfo {
                path: r"c:\users\pipe\appdata\roaming\zoom\bin\zoom.exe".into(),
                name: "zoom.exe".into(),
                publisher: Some("Zoom Video Communications, Inc.".into()),
                version: Some("6.3.0".into()),
                ..Default::default()
            };
            if let Some(mut a) =
                self.alerts
                    .first_activity(&app, Some("170.114.52.2"), Some("zoom.us"))
            {
                let _ = self.db.insert_alert(&mut a);
                self.pending.push(Event::AlertRaised {
                    alert: a,
                    notify: self.settings.notify_now(now_s()),
                });
            }
        }
        if self.script_step == 1 && t >= 6.0 {
            self.script_step = 2;
            if let Some(r) = self.ask.on_drop(
                r"c:\tools\nmap\nmap.exe",
                Direction::Out,
                "45.33.32.156:443",
                Some("scanme.nmap.org"),
            ) {
                if let Some(mut a) = self.alerts.ask_request(&r) {
                    let _ = self.db.insert_alert(&mut a);
                    let notify = self.settings.notify_alert(&a, now_s());
                    self.pending.push(Event::AlertRaised { alert: a, notify });
                }
                self.pending.push(Event::AskRequested { request: r });
            }
        }
    }

    fn connections(&self) -> Vec<Connection> {
        let mut v = Vec::new();
        for (i, (path, ..)) in APPS.iter().enumerate().take(10) {
            for k in 0..(1 + i % 3) {
                let h = HOSTS[(i + k) % HOSTS.len()];
                v.push(Connection {
                    app: path.to_string(),
                    pid: i as u32 * 100 + 4,
                    proto: Proto::Tcp,
                    local: format!("192.168.1.42:{}", 50_000 + i * 10 + k),
                    remote: format!("{}:{}", h.0, h.2),
                    state: "Established".into(),
                    direction: Some(Direction::Out),
                });
            }
        }
        // A listening port and a bound UDP endpoint (Inspector's open ports).
        if let Some((path, ..)) = APPS.first() {
            v.push(Connection {
                app: path.to_string(),
                pid: 4,
                proto: Proto::Tcp,
                local: "0.0.0.0:27036".into(),
                remote: "0.0.0.0:0".into(),
                state: "Listen".into(),
                direction: None,
            });
            v.push(Connection {
                app: path.to_string(),
                pid: 4,
                proto: Proto::Udp,
                local: "0.0.0.0:27036".into(),
                remote: String::new(),
                state: String::new(),
                direction: None,
            });
        }
        v
    }

    fn handle(&mut self, req: Request) -> Result<Response, IpcError> {
        let now = now_s();
        let err = |e: String| IpcError::new(ErrorCode::Internal, e);
        let bad = |e: String| IpcError::new(ErrorCode::BadRequest, e);
        Ok(match req {
            Request::Subscribe { .. } => Response::Ok,
            Request::GetStatus => Response::Status(Status {
                service_version: kraxwire_core::VERSION.into(),
                proto: PROTO_VERSION,
                uptime_s: self.started.elapsed().as_secs(),
                pipe_kind: PipeKind::Ctl,
                firewall_enabled: self.rules.state().enabled,
                mode: self.rules.state().mode,
                capture: "demo (synthetic traffic)".into(),
                firewall: format!("demo ({} filters)", self.rules.desired_filters().len()),
                dns: None,
            }),
            Request::GetGraph { scale, filter, end } => {
                let end = end.unwrap_or(now - 1);
                let points = if scale.spec().tier == Tier::Live {
                    let rows = self.capture.rows(end - scale.spec().span + 1, end + 1);
                    graph_points(&rows, end, scale, &filter)
                } else {
                    self.db
                        .graph(scale, end, &filter)
                        .map_err(|e| err(e.to_string()))?
                };
                Response::Graph { points }
            }
            Request::GetUsage { query } => {
                Response::Usage(self.db.usage(&query).map_err(|e| err(e.to_string()))?)
            }
            Request::GetApps { .. } => Response::Apps {
                apps: self.db.list_apps().map_err(|e| err(e.to_string()))?,
            },
            Request::GetAppHistory { app, from, to } => Response::AppHistory {
                peers: self
                    .db
                    .app_history(&app, from, to)
                    .map_err(|e| err(e.to_string()))?,
            },
            Request::GetConnHistory { filter, from, to } => Response::ConnHistory {
                rows: self
                    .db
                    .conn_history(&filter, from, to)
                    .map_err(|e| err(e.to_string()))?,
            },
            Request::GetHostHistory { host, from, to } => Response::HostHistory {
                apps: self
                    .db
                    .host_history(&host, from, to)
                    .map_err(|e| err(e.to_string()))?,
            },
            Request::GetConnections { app } => Response::Connections {
                connections: self
                    .connections()
                    .into_iter()
                    .filter(|c| app.as_ref().is_none_or(|a| &c.app == a))
                    .collect(),
            },
            Request::GetRules => Response::Rules {
                state: self.rules.state().clone(),
                rules: self.rules.rules().cloned().collect(),
            },
            Request::GetAlerts { query } => Response::Alerts {
                alerts: self
                    .db
                    .list_alerts(&query)
                    .map_err(|e| err(e.to_string()))?,
                unread: self.db.unread_alerts().map_err(|e| err(e.to_string()))?,
            },
            Request::GetAdapterTotals { from, to } => {
                let (bytes_in, bytes_out) = self
                    .db
                    .adapter_total(from, to)
                    .map_err(|e| err(e.to_string()))?;
                Response::AdapterTotals {
                    bytes_in,
                    bytes_out,
                }
            }
            Request::GetSettings => Response::Settings(self.settings.clone()),
            Request::GetAskQueue => Response::AskQueue {
                pending: self.ask.pending().to_vec(),
            },
            Request::MarkAlerts { sel, read } => {
                self.db
                    .mark_alerts(&sel, read)
                    .map_err(|e| err(e.to_string()))?;
                Response::Ok
            }
            Request::DeleteAlerts { sel } => {
                self.db
                    .delete_alerts(&sel)
                    .map_err(|e| err(e.to_string()))?;
                Response::Ok
            }
            Request::SetMode { mode, keep_rules } => {
                if !keep_rules {
                    self.rules.reset();
                }
                let known = self.db.known_app_paths().unwrap_or_default();
                let ch = self.rules.set_mode(mode, &known);
                self.pending.push(Event::FirewallChanged {
                    enabled: self.rules.state().enabled,
                    mode,
                });
                Response::Changed {
                    created: ch.created,
                }
            }
            Request::SetFirewallEnabled { on } => {
                self.rules.set_enabled(on);
                Response::Ok
            }
            Request::SetRule {
                app,
                inbound,
                outbound,
            } => {
                let r = self
                    .rules
                    .set_rule(&app, inbound, outbound, Origin::User)
                    .map_err(|e| bad(e.to_string()))?;
                self.ask.resolve_app(&app);
                Response::Changed { created: vec![r] }
            }
            Request::RemoveRule { app } => {
                self.rules
                    .remove_rule(&app)
                    .map_err(|e| bad(e.to_string()))?;
                Response::Ok
            }
            Request::DeleteApp { app } => {
                let k = kraxwire_core::model::app_key(&app);
                self.rules.delete_app(&k);
                self.db.hide_app(&k).map_err(|e| err(e.to_string()))?;
                Response::Changed { created: vec![] }
            }
            Request::ResetFirewall => {
                self.rules.reset();
                Response::Ok
            }
            Request::AnswerAsk {
                ask_id,
                decision,
                remember,
            } => {
                let out = self
                    .ask
                    .answer(ask_id, decision, remember)
                    .map_err(|e| bad(e.to_string()))?;
                if let Some((action, ttl)) = out.rule {
                    let r = match (remember, out.request.direction) {
                        (true, Direction::Out) => self.rules.set_rule(
                            &out.request.app,
                            RuleAction::Default,
                            action,
                            Origin::Ask,
                        ),
                        (true, Direction::In) => self.rules.set_rule(
                            &out.request.app,
                            action,
                            RuleAction::Default,
                            Origin::Ask,
                        ),
                        (false, d) => self.rules.set_temporary(
                            &out.request.app,
                            d,
                            action,
                            ttl.unwrap_or(3600),
                        ),
                    };
                    r.map_err(|e| bad(e.to_string()))?;
                }
                self.pending.push(Event::AskResolved {
                    ask_id,
                    decision: Some(decision),
                });
                Response::Ok
            }
            Request::SetSettings { settings } => {
                self.rules.set_allow_local(settings.allow_local);
                self.settings = settings;
                Response::Ok
            }
            Request::SetSnooze { until } => {
                self.settings.snooze_until = until;
                Response::Ok
            }
            Request::SetEssentials { paths } => {
                self.rules.set_essentials(&paths);
                Response::Ok
            }
            Request::ClearHistory { before } => {
                self.db
                    .clear_history(before)
                    .map_err(|e| err(e.to_string()))?;
                Response::Ok
            }
            other => {
                return Err(IpcError::new(
                    ErrorCode::NotImplemented,
                    format!("{} is not part of the demo", other.name()),
                ))
            }
        })
    }

    #[cfg(test)]
    fn alert_kinds(&self) -> Vec<kraxwire_core::alerts::AlertKind> {
        self.db
            .list_alerts(&Default::default())
            .unwrap_or_default()
            .iter()
            .map(|a| a.kind)
            .collect()
    }
}

impl Service for DemoService {
    fn request(&mut self, req: Request) -> Result<Response, ServiceError> {
        if self.read_only && req.is_mutating() {
            return Err(ServiceError::Forbidden(format!(
                "{} needs the control pipe (administrator)",
                req.name()
            )));
        }
        self.handle(req).map_err(|e| ServiceError::Other(e.message))
    }

    fn events(&mut self) -> Vec<Event> {
        self.script();
        let now = now_s() - 1;
        if now > self.last_sec {
            for t in (self.last_sec + 1).max(now - 5)..=now {
                self.generate_second(t);
            }
            self.last_sec = now;
        }
        std::mem::take(&mut self.pending)
    }

    fn can_change(&self) -> bool {
        !self.read_only
    }

    fn app_meta(&mut self, path: &str) -> crate::backend::AppMeta {
        match self.db.get_app(path).ok().flatten() {
            Some(a) => crate::backend::AppMeta {
                publisher: a.publisher,
                version: a.version,
            },
            None => crate::backend::AppMeta {
                publisher: None,
                version: Some("2.4.1".into()),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kraxwire_core::aggregate::{DirFilter, GraphFilter, GraphScale, UsageGroup, UsageQuery};
    use kraxwire_core::netclass::NetFilter;

    #[test]
    fn demo_serves_every_view() {
        let mut d = DemoService::new();
        let now = now_s();
        for scale in [
            GraphScale::Min5,
            GraphScale::Hours3,
            GraphScale::Hours24,
            GraphScale::Week,
            GraphScale::Month,
        ] {
            match d
                .request(Request::GetGraph {
                    scale,
                    filter: GraphFilter::default(),
                    end: None,
                })
                .unwrap()
            {
                Response::Graph { points } => {
                    assert_eq!(points.len(), scale.spec().buckets(), "{scale:?}");
                    assert!(
                        points.iter().any(|p| p.bytes_in > 0),
                        "{scale:?} has traffic"
                    );
                }
                r => panic!("{r:?}"),
            }
        }
        match d
            .request(Request::GetUsage {
                query: UsageQuery {
                    from: now - 7 * 86_400,
                    to: now,
                    group: UsageGroup::Host,
                    direction: DirFilter::Both,
                    net: NetFilter::Both,
                    app: None,
                },
            })
            .unwrap()
        {
            Response::Usage(u) => {
                assert!(u.total_in > u.total_out && u.total_out > 0);
                assert!(u
                    .entries
                    .iter()
                    .any(|e| e.label.as_deref() == Some("www.google.com")));
            }
            r => panic!("{r:?}"),
        }
        let kinds = d.alert_kinds();
        assert!(kinds.len() >= 10, "{kinds:?}");
        assert!(kinds.contains(&kraxwire_core::alerts::AlertKind::AskToConnect));
        assert!(
            d.events()
                .iter()
                .filter(|e| matches!(e, Event::Live(_)))
                .count()
                <= 6
        );
    }
}
