//! Alerts (features.md A1–A12, A19–A23). Trigger logic is pure; inputs come from the service.
//!
//! IDs follow GlassWire's Event Log manifest where an equivalent exists (analysis.md §6).

use std::collections::{BTreeSet, HashSet};

use serde::{Deserialize, Serialize};

use crate::ask::AskRequest;
use crate::clock::SharedClock;
use crate::dataplan::{percent_used, period_bounds, DataPlan};
use crate::model::{AppInfo, Direction};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum AlertKind {
    /// A1, GlassWire ID 1.
    FirstNetworkActivity,
    /// A6, ID 2 (hosts / lmhosts).
    SystemFileChanged,
    /// A10, ID 3.
    DeviceListChanged,
    /// A2, ID 4.
    AppInfoChanged,
    /// A19, ID 5.
    AwayReport,
    /// A9, ID 6.
    ArpChanged,
    /// A3, ID 7 (bandwidth / data-plan limit).
    DataPlan,
    /// A8, ID 8.
    ProxyChanged,
    /// A7, ID 9.
    DnsServersChanged,
    /// A4, ID 10.
    InternetAccess,
    /// A11, ID 16.
    RdpSession,
    /// A12 ("Security Settings monitor").
    SecuritySettings,
    /// A5, the Ask-to-connect request itself.
    AskToConnect,
    /// 1.2.0: "Internet connection lost" / "restored" (with the outage length), a toast each.
    /// Replaces the A4 log entry while it is enabled.
    InternetState,
}

impl AlertKind {
    pub const ALL: [AlertKind; 14] = [
        AlertKind::FirstNetworkActivity,
        AlertKind::SystemFileChanged,
        AlertKind::DeviceListChanged,
        AlertKind::AppInfoChanged,
        AlertKind::AwayReport,
        AlertKind::ArpChanged,
        AlertKind::DataPlan,
        AlertKind::ProxyChanged,
        AlertKind::DnsServersChanged,
        AlertKind::InternetAccess,
        AlertKind::RdpSession,
        AlertKind::SecuritySettings,
        AlertKind::AskToConnect,
        AlertKind::InternetState,
    ];

    /// Stable numeric id (DB column). GlassWire's ID where one exists.
    pub fn id(self) -> i64 {
        match self {
            AlertKind::FirstNetworkActivity => 1,
            AlertKind::SystemFileChanged => 2,
            AlertKind::DeviceListChanged => 3,
            AlertKind::AppInfoChanged => 4,
            AlertKind::AwayReport => 5,
            AlertKind::ArpChanged => 6,
            AlertKind::DataPlan => 7,
            AlertKind::ProxyChanged => 8,
            AlertKind::DnsServersChanged => 9,
            AlertKind::InternetAccess => 10,
            AlertKind::RdpSession => 16,
            AlertKind::SecuritySettings => 100,
            AlertKind::AskToConnect => 101,
            AlertKind::InternetState => 102,
        }
    }

    pub fn from_id(id: i64) -> Option<AlertKind> {
        AlertKind::ALL.into_iter().find(|k| k.id() == id)
    }

    /// Settings label (GlassWire wording).
    pub fn label(self) -> &'static str {
        match self {
            AlertKind::FirstNetworkActivity => "First network activity",
            AlertKind::SystemFileChanged => "System file monitor",
            AlertKind::DeviceListChanged => "Device list monitor",
            AlertKind::AppInfoChanged => "Application info monitor",
            AlertKind::AwayReport => "While you were away",
            AlertKind::ArpChanged => "ARP spoofing detection",
            AlertKind::DataPlan => "Bandwidth overage monitor",
            AlertKind::ProxyChanged => "Proxy settings monitor",
            AlertKind::DnsServersChanged => "DNS server settings monitor",
            AlertKind::InternetAccess => "Internet access monitor",
            AlertKind::RdpSession => "RDP detection",
            AlertKind::SecuritySettings => "Security settings monitor",
            AlertKind::AskToConnect => "Ask to connect",
            AlertKind::InternetState => "Internet connection lost / restored",
        }
    }

    /// "Important" alerts are unread by default; "Logs" are read by default (GlassWire).
    pub fn default_severity(self) -> Severity {
        match self {
            AlertKind::InternetAccess
            | AlertKind::DeviceListChanged
            | AlertKind::AwayReport
            | AlertKind::RdpSession => Severity::Log,
            _ => Severity::Important,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Severity {
    Important,
    Log,
}

impl Severity {
    pub fn id(self) -> i64 {
        match self {
            Severity::Important => 1,
            Severity::Log => 0,
        }
    }
    pub fn from_id(v: i64) -> Severity {
        if v == 1 {
            Severity::Important
        } else {
            Severity::Log
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Alert {
    /// DB row id; 0 until stored.
    pub id: i64,
    pub ts: i64,
    pub kind: AlertKind,
    pub severity: Severity,
    pub app: Option<String>,
    pub host: Option<String>,
    pub title: String,
    pub body: String,
    #[serde(default)]
    pub data: serde_json::Value,
    pub read: bool,
}

/// Selection of alerts for bulk operations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AlertSel {
    All,
    Ids(Vec<i64>),
}

/// Alert list query (A20–A22).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AlertQuery {
    pub offset: u32,
    pub limit: u32,
    pub kind: Option<AlertKind>,
    pub severity: Option<Severity>,
    pub unread_only: bool,
}

impl Default for AlertQuery {
    fn default() -> Self {
        AlertQuery {
            offset: 0,
            limit: 200,
            kind: None,
            severity: None,
            unread_only: false,
        }
    }
}

/// Per-type toggles (A23). Stored as the set of disabled kinds so new kinds default to on.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AlertSettings {
    pub disabled: BTreeSet<AlertKind>,
}

impl AlertSettings {
    pub fn enabled(&self, k: AlertKind) -> bool {
        !self.disabled.contains(&k)
    }
    pub fn set(&mut self, k: AlertKind, on: bool) {
        if on {
            self.disabled.remove(&k);
        } else {
            self.disabled.insert(k);
        }
    }
}

/// One detected change of an app's identity (A2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AppChange {
    BinaryChanged { old: String, new: String },
    PublisherChanged { old: String, new: String },
    Unsigned,
    VersionChanged { old: String, new: String },
}

/// Compare a stored app record with a fresh one. Fields that are unknown on either side are
/// not compared.
pub fn app_changes(old: &AppInfo, new: &AppInfo) -> Vec<AppChange> {
    let mut v = Vec::new();
    if let (Some(a), Some(b)) = (&old.sha256, &new.sha256) {
        if a != b {
            v.push(AppChange::BinaryChanged {
                old: a.clone(),
                new: b.clone(),
            });
        }
    }
    match (&old.publisher, &new.publisher) {
        (Some(_), None) => v.push(AppChange::Unsigned),
        (Some(a), Some(b)) if a != b => v.push(AppChange::PublisherChanged {
            old: a.clone(),
            new: b.clone(),
        }),
        _ => {}
    }
    if let (Some(a), Some(b)) = (&old.version, &new.version) {
        if a != b {
            v.push(AppChange::VersionChanged {
                old: a.clone(),
                new: b.clone(),
            });
        }
    }
    v
}

/// A2: re-hash (and re-read signer/version) only when the file's size or mtime differs from
/// the stored record, or the record has no hash yet. Unknown current stats (file vanished,
/// access denied) never trigger a re-hash.
pub fn needs_rehash(stored: &AppInfo, size: Option<u64>, mtime: Option<i64>) -> bool {
    if size.is_none() && mtime.is_none() {
        return false;
    }
    stored.sha256.is_none() || stored.size != size || stored.mtime != mtime
}

#[derive(Debug, Clone, Copy, Default)]
struct ConnState {
    reported: Option<bool>,
    candidate: Option<(bool, i64)>,
}

/// Debounce of the 1.2.0 internet state alerts: a change must hold this long.
pub const INTERNET_DEBOUNCE_S: i64 = 10;

/// A debounced internet state change (see [`InternetWatch`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InternetChange {
    /// Offline since `since` (the first offline observation).
    Lost { since: i64 },
    /// Back online; offline for `outage_s` seconds (first offline to first online
    /// observation). `None` when the loss itself was never reported (offline at start).
    Restored { outage_s: Option<i64> },
}

/// State machine behind [`AlertKind::InternetState`]: the first observation is the baseline;
/// a different state is reported once it has held for [`INTERNET_DEBOUNCE_S`]; shorter flaps
/// are ignored. Pure, driven by the caller's clock.
#[derive(Debug, Default, Clone)]
pub struct InternetWatch {
    reported: Option<bool>,
    candidate: Option<(bool, i64)>,
    down_since: Option<i64>,
}

impl InternetWatch {
    pub fn observe(&mut self, connected: bool, now: i64) -> Option<InternetChange> {
        let Some(reported) = self.reported else {
            self.reported = Some(connected);
            return None;
        };
        if connected == reported {
            self.candidate = None;
            return None;
        }
        let since = match self.candidate {
            Some((c, since)) if c == connected => since,
            _ => {
                self.candidate = Some((connected, now));
                now
            }
        };
        if now - since < INTERNET_DEBOUNCE_S {
            return None;
        }
        self.reported = Some(connected);
        self.candidate = None;
        if connected {
            let outage_s = self.down_since.take().map(|d| (since - d).max(0));
            Some(InternetChange::Restored { outage_s })
        } else {
            self.down_since = Some(since);
            Some(InternetChange::Lost { since })
        }
    }

    /// The wall clock went back by `secs`.
    pub fn shift_deadlines(&mut self, secs: i64) {
        if let Some((_, since)) = &mut self.candidate {
            *since -= secs;
        }
        if let Some(d) = &mut self.down_since {
            *d -= secs;
        }
    }
}

/// "45 s", "3 min 12 s", "2 h 5 min", "3 d 4 h".
pub fn fmt_outage(secs: i64) -> String {
    let s = secs.max(0);
    match s {
        0..=59 => format!("{s} s"),
        60..=3_599 => match s % 60 {
            0 => format!("{} min", s / 60),
            r => format!("{} min {r} s", s / 60),
        },
        3_600..=86_399 => match (s % 3_600) / 60 {
            0 => format!("{} h", s / 3_600),
            m => format!("{} h {m} min", s / 3_600),
        },
        _ => match (s % 86_400) / 3_600 {
            0 => format!("{} d", s / 86_400),
            h => format!("{} d {h} h", s / 86_400),
        },
    }
}

/// Generates alerts from service observations.
pub struct AlertEngine {
    clock: SharedClock,
    settings: AlertSettings,
    debounce_s: i64,
    conn: ConnState,
    internet: InternetWatch,
    plan_fired: HashSet<(i64, u32)>,
}

impl AlertEngine {
    pub fn new(
        clock: SharedClock,
        settings: AlertSettings,
        connectivity_debounce_s: u32,
    ) -> AlertEngine {
        AlertEngine {
            clock,
            settings,
            debounce_s: connectivity_debounce_s as i64,
            conn: ConnState::default(),
            internet: InternetWatch::default(),
            plan_fired: HashSet::new(),
        }
    }

    pub fn set_settings(&mut self, s: AlertSettings, connectivity_debounce_s: u32) {
        self.settings = s;
        self.debounce_s = connectivity_debounce_s as i64;
    }

    fn emit(
        &self,
        kind: AlertKind,
        app: Option<&str>,
        host: Option<&str>,
        title: String,
        body: String,
        data: serde_json::Value,
    ) -> Option<Alert> {
        if !self.settings.enabled(kind) {
            return None;
        }
        let severity = kind.default_severity();
        Some(Alert {
            id: 0,
            ts: self.clock.now(),
            kind,
            severity,
            app: app.map(str::to_owned),
            host: host.map(str::to_owned),
            title,
            body,
            data,
            read: severity == Severity::Log,
        })
    }

    /// A1: an app used the network for the first time.
    pub fn first_activity(
        &self,
        app: &AppInfo,
        remote: Option<&str>,
        host: Option<&str>,
    ) -> Option<Alert> {
        let to = host.or(remote).unwrap_or("the network");
        self.emit(
            AlertKind::FirstNetworkActivity,
            Some(&app.path),
            host.or(remote),
            "First network activity".into(),
            format!(
                "{} initiated its first network connection to {to}",
                app.name
            ),
            serde_json::json!({
                "path": app.path, "publisher": app.publisher, "version": app.version,
                "sha256": app.sha256, "remote": remote,
            }),
        )
    }

    /// A2: hash, signer or version changed (one alert per change).
    pub fn app_changed(&self, old: &AppInfo, new: &AppInfo) -> Vec<Alert> {
        app_changes(old, new)
            .into_iter()
            .filter_map(|c| {
                let body = match &c {
                    AppChange::BinaryChanged { .. } => format!("{} executable changed.", new.name),
                    AppChange::PublisherChanged { old, new: n } => {
                        format!("{} publisher changed from {old} to {n}.", new.name)
                    }
                    AppChange::Unsigned => format!("{} is no longer signed.", new.name),
                    AppChange::VersionChanged { old, new: n } => {
                        format!("{} version changed from {old} to {n}.", new.name)
                    }
                };
                self.emit(
                    AlertKind::AppInfoChanged,
                    Some(&new.path),
                    None,
                    "Application info changed".into(),
                    body,
                    serde_json::to_value(&c).unwrap_or_default(),
                )
            })
            .collect()
    }

    /// The wall clock went back by `secs`: a pending connectivity change keeps its debounce
    /// progress.
    pub fn shift_deadlines(&mut self, secs: i64) {
        if let Some((_, since)) = &mut self.conn.candidate {
            *since -= secs;
        }
        self.internet.shift_deadlines(secs);
    }

    /// A4: feed connectivity observations (on change and periodically). An alert is raised
    /// once a new state has been stable for the debounce time. The first observation only
    /// sets the baseline.
    ///
    /// 1.2.0: while [`AlertKind::InternetState`] is enabled it is raised instead (10 s
    /// debounce, with the outage length), and the A4 log entry is not.
    pub fn observe_connectivity(&mut self, connected: bool) -> Option<Alert> {
        let now = self.clock.now();
        let change = self.internet.observe(connected, now);
        let a4 = self.observe_a4(connected, now);
        if self.settings.enabled(AlertKind::InternetState) {
            return change.and_then(|c| self.internet_alert(c));
        }
        a4
    }

    fn internet_alert(&self, c: InternetChange) -> Option<Alert> {
        let (title, body, data) = match c {
            InternetChange::Lost { since } => (
                "Internet connection lost",
                "This PC has no internet access. Kraxwire tells you when it is back.".to_string(),
                serde_json::json!({ "connected": false, "since": since }),
            ),
            InternetChange::Restored { outage_s } => (
                "Internet connection restored",
                match outage_s {
                    Some(s) => format!("Internet access is back after {}.", fmt_outage(s)),
                    None => "Internet access is back.".to_string(),
                },
                serde_json::json!({ "connected": true, "outage_s": outage_s }),
            ),
        };
        self.emit(
            AlertKind::InternetState,
            None,
            None,
            title.into(),
            body,
            data,
        )
    }

    /// The A4 (GlassWire "Internet access monitor") state machine.
    fn observe_a4(&mut self, connected: bool, now: i64) -> Option<Alert> {
        let Some(reported) = self.conn.reported else {
            self.conn.reported = Some(connected);
            return None;
        };
        if connected == reported {
            self.conn.candidate = None;
            return None;
        }
        match self.conn.candidate {
            Some((c, since)) if c == connected => {
                if now - since < self.debounce_s {
                    return None;
                }
            }
            _ => {
                self.conn.candidate = Some((connected, now));
                if self.debounce_s > 0 {
                    return None;
                }
            }
        }
        self.conn.reported = Some(connected);
        self.conn.candidate = None;
        let (title, body) = if connected {
            (
                "Internet access changed",
                "Internet connection now available.",
            )
        } else {
            ("Internet access changed", "Internet connection was lost.")
        };
        self.emit(
            AlertKind::InternetAccess,
            None,
            None,
            title.into(),
            body.into(),
            serde_json::json!({ "connected": connected }),
        )
    }

    /// A3: check usage against the data plan. 75 % and 100 % each fire once per period; a
    /// check that crosses both at once returns both, 75 % first, so the history always shows
    /// "Nearing traffic limit" before "Traffic limit reached".
    pub fn data_plan(&mut self, plan: &DataPlan, used: u64, tz_offset_s: i32) -> Vec<Alert> {
        let mut out = Vec::new();
        if !plan.enabled {
            return out;
        }
        let (start, end) = period_bounds(plan, self.clock.now(), tz_offset_s);
        // A new period forgets the marks of older ones.
        self.plan_fired.retain(|(s, _)| *s >= start);
        let pct = percent_used(plan, used);
        for level in [75u32, 100] {
            if pct < level || !self.plan_fired.insert((start, level)) {
                continue;
            }
            let (title, body) = if level == 100 {
                (
                    "Traffic limit reached",
                    format!(
                        "You just hit your {} traffic limit.",
                        human_bytes(plan.limit_bytes)
                    ),
                )
            } else {
                (
                    "Nearing traffic limit",
                    format!(
                        "You used 75% of your {} traffic limit.",
                        human_bytes(plan.limit_bytes)
                    ),
                )
            };
            out.extend(self.emit(
                AlertKind::DataPlan,
                None,
                None,
                title.into(),
                body,
                serde_json::json!({ "level": level, "used": used, "limit": plan.limit_bytes, "period_start": start, "period_end": end }),
            ));
        }
        out
    }

    /// Data-plan levels already fired, as `(period_start, level)`, for persisting across
    /// service restarts.
    pub fn plan_fired(&self) -> Vec<(i64, u32)> {
        let mut v: Vec<_> = self.plan_fired.iter().copied().collect();
        v.sort();
        v
    }

    /// Restore persisted data-plan marks (see [`AlertEngine::plan_fired`]).
    pub fn restore_plan_fired(&mut self, marks: &[(i64, u32)]) {
        self.plan_fired = marks.iter().copied().collect();
    }

    /// The plan itself changed (limit, period, direction…): thresholds are evaluated afresh.
    pub fn reset_plan(&mut self) {
        self.plan_fired.clear();
    }

    /// Whether alerts of this kind are generated at all.
    pub fn enabled(&self, k: AlertKind) -> bool {
        self.settings.enabled(k)
    }

    /// A5: an Ask-to-connect prompt was raised.
    pub fn ask_request(&self, req: &AskRequest) -> Option<Alert> {
        let dir = match req.direction {
            Direction::Out => "Outgoing connection",
            Direction::In => "Incoming connection",
        };
        let target = req.host.clone().unwrap_or_else(|| req.remote.clone());
        self.emit(
            AlertKind::AskToConnect,
            Some(&req.app),
            Some(&target),
            dir.into(),
            format!("{} wants to connect to {target}. It is blocked until you decide.", crate::model::app_file_name(&req.app)),
            serde_json::json!({ "ask_id": req.id, "remote": req.remote, "direction": req.direction }),
        )
    }

    /// A6: hosts / lmhosts changed.
    pub fn system_file_changed(&self, path: &str) -> Option<Alert> {
        self.emit(
            AlertKind::SystemFileChanged,
            None,
            None,
            "System file changed".into(),
            format!("System file \"{path}\" changed."),
            serde_json::json!({ "path": path }),
        )
    }

    /// A7: DNS servers of an interface changed.
    pub fn dns_servers_changed(
        &self,
        iface: &str,
        added: &[String],
        removed: &[String],
    ) -> Option<Alert> {
        self.emit(
            AlertKind::DnsServersChanged,
            None,
            None,
            "DNS server settings changed".into(),
            format!(
                "DNS servers of {iface} changed. New: {}. Removed: {}.",
                list(added),
                list(removed)
            ),
            serde_json::json!({ "interface": iface, "added": added, "removed": removed }),
        )
    }

    /// A8: system proxy changed.
    pub fn proxy_changed(&self, description: &str) -> Option<Alert> {
        self.emit(
            AlertKind::ProxyChanged,
            None,
            None,
            "Proxy settings changed".into(),
            format!("System proxy server settings were changed: {description}"),
            serde_json::json!({ "proxy": description }),
        )
    }

    /// A9: an ARP entry's MAC changed.
    pub fn arp_changed(&self, ip: &str, old_mac: &str, new_mac: &str) -> Option<Alert> {
        self.emit(
            AlertKind::ArpChanged,
            None,
            Some(ip),
            "ARP table content changed".into(),
            format!("IP: {ip}, Old MAC: {old_mac}, New MAC: {new_mac}"),
            serde_json::json!({ "ip": ip, "old": old_mac, "new": new_mac }),
        )
    }

    /// A10: a network adapter appeared or disappeared.
    pub fn device_changed(&self, name: &str, added: bool) -> Option<Alert> {
        let verb = if added { "added" } else { "removed" };
        self.emit(
            AlertKind::DeviceListChanged,
            None,
            None,
            "Device list changed".into(),
            format!("Device \"{name}\" was {verb}."),
            serde_json::json!({ "device": name, "added": added }),
        )
    }

    /// A11: RDP login / logout.
    pub fn rdp_session(&self, user: &str, client: Option<&str>, login: bool) -> Option<Alert> {
        let (t, b) = if login {
            ("RDP connected", "Remote Desktop connection initiated.")
        } else {
            ("RDP disconnected", "Remote Desktop connection terminated.")
        };
        self.emit(
            AlertKind::RdpSession,
            None,
            client,
            t.into(),
            format!("{b} User: {user}"),
            serde_json::json!({ "user": user, "client": client, "login": login }),
        )
    }

    /// A12: a security setting (e.g. Windows Firewall profile) turned on or off.
    pub fn security_setting(&self, name: &str, on: bool) -> Option<Alert> {
        let state = if on { "on" } else { "off" };
        self.emit(
            AlertKind::SecuritySettings,
            None,
            None,
            "Security settings changed".into(),
            format!("\"{name}\" is now {state}."),
            serde_json::json!({ "setting": name, "on": on }),
        )
    }

    /// A19: summary after the user was idle.
    pub fn away_report(&self, from: i64, to: i64, apps: usize, alerts: usize) -> Option<Alert> {
        self.emit(
            AlertKind::AwayReport,
            None,
            None,
            "While you were away".into(),
            format!("While you were away {apps} apps accessed the network. {alerts} alerts were received."),
            serde_json::json!({ "from": from, "to": to, "apps": apps, "alerts": alerts }),
        )
    }
}

fn list(v: &[String]) -> String {
    if v.is_empty() {
        "none".into()
    } else {
        v.join(", ")
    }
}

/// 1536 → "1.5 KB" (binary units, GlassWire style).
pub fn human_bytes(b: u64) -> String {
    const U: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut v = b as f64;
    let mut i = 0;
    while v >= 1024.0 && i < U.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{b} B")
    } else if v.fract() == 0.0 {
        format!("{v:.0} {}", U[i])
    } else {
        format!("{v:.1} {}", U[i])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::{Clock, FakeClock};
    use crate::dataplan::PlanPeriod;
    use std::sync::Arc;

    fn engine() -> (AlertEngine, Arc<FakeClock>) {
        let c = FakeClock::at(1_796_515_200); // 2026-12-05 00:00 UTC
        (AlertEngine::new(c.clone(), AlertSettings::default(), 10), c)
    }

    fn app(path: &str) -> AppInfo {
        AppInfo {
            path: path.into(),
            name: "curl".into(),
            publisher: Some("Microsoft Windows".into()),
            version: Some("8.4.0".into()),
            sha256: Some("aa".into()),
            ..Default::default()
        }
    }

    fn disabled(k: AlertKind) -> AlertSettings {
        let mut s = AlertSettings::default();
        s.set(k, false);
        s
    }

    #[test]
    fn a1_first_network_activity() {
        let (e, c) = engine();
        let a = e
            .first_activity(
                &app(r"c:\curl.exe"),
                Some("93.184.216.34:443"),
                Some("example.com"),
            )
            .unwrap();
        assert_eq!(a.kind, AlertKind::FirstNetworkActivity);
        assert_eq!(a.ts, c.now());
        assert!(a
            .body
            .contains("curl initiated its first network connection to example.com"));
        assert_eq!(a.severity, Severity::Important);
        assert!(!a.read, "important alerts start unread");
        let e2 = AlertEngine::new(c.clone(), disabled(AlertKind::FirstNetworkActivity), 10);
        assert!(e2.first_activity(&app("x"), None, None).is_none());
    }

    #[test]
    fn a2_app_changed_hash_signer_version() {
        let (e, c) = engine();
        let old = app(r"c:\tool.exe");
        let mut new = old.clone();
        new.sha256 = Some("bb".into());
        let a = e.app_changed(&old, &new);
        assert_eq!(a.len(), 1);
        assert!(a[0].body.contains("executable changed"));
        new.publisher = Some("Evil Corp".into());
        new.version = Some("9.0".into());
        let kinds: Vec<_> = app_changes(&old, &new);
        assert_eq!(kinds.len(), 3);
        assert_eq!(e.app_changed(&old, &new).len(), 3);
        new.publisher = None;
        assert!(app_changes(&old, &new).contains(&AppChange::Unsigned));
        // unknown fields are not compared
        let mut partial = old.clone();
        partial.sha256 = None;
        partial.version = None;
        assert!(app_changes(&old, &partial).is_empty());
        assert!(app_changes(&old, &old).is_empty());
        let e2 = AlertEngine::new(c, disabled(AlertKind::AppInfoChanged), 10);
        assert!(e2.app_changed(&old, &new).is_empty());
    }

    #[test]
    fn a2_rehash_only_when_size_or_mtime_changes() {
        let mut stored = app("c:\\t\\a.exe");
        stored.size = Some(100);
        stored.mtime = Some(5);
        assert!(!needs_rehash(&stored, Some(100), Some(5)));
        assert!(needs_rehash(&stored, Some(101), Some(5)));
        assert!(needs_rehash(&stored, Some(100), Some(6)));
        assert!(!needs_rehash(&stored, None, None), "unreadable file: keep");
        stored.sha256 = None;
        assert!(needs_rehash(&stored, Some(100), Some(5)), "never hashed");
    }

    #[test]
    fn a3_data_plan_75_and_100_once_per_period() {
        let (mut e, c) = engine();
        let plan = DataPlan {
            enabled: true,
            period: PlanPeriod::Day,
            limit_bytes: 1000,
            ..Default::default()
        };
        assert!(e.data_plan(&plan, 500, 0).is_empty());
        let a = e.data_plan(&plan, 760, 0);
        assert_eq!(a.len(), 1);
        assert_eq!(a[0].data["level"], 75);
        assert_eq!(a[0].title, "Nearing traffic limit");
        assert!(e.data_plan(&plan, 800, 0).is_empty(), "75 % only once");
        let a = e.data_plan(&plan, 1000, 0);
        assert_eq!(a.len(), 1);
        assert_eq!(a[0].data["level"], 100);
        assert!(a[0].body.contains("traffic limit"));
        assert!(e.data_plan(&plan, 5000, 0).is_empty(), "100 % only once");
        assert!(e
            .data_plan(
                &DataPlan {
                    enabled: false,
                    ..plan.clone()
                },
                99999,
                0
            )
            .is_empty());
        let mut e2 = AlertEngine::new(c, disabled(AlertKind::DataPlan), 10);
        assert!(e2.data_plan(&plan, 5000, 0).is_empty());
    }

    #[test]
    fn a3_crossing_both_levels_at_once_fires_75_then_100() {
        let (mut e, _) = engine();
        let plan = DataPlan {
            enabled: true,
            period: PlanPeriod::Day,
            limit_bytes: 1000,
            ..Default::default()
        };
        let a = e.data_plan(&plan, 3000, 0);
        let levels: Vec<_> = a.iter().map(|x| x.data["level"].clone()).collect();
        assert_eq!(levels, vec![75, 100]);
        assert!(e.data_plan(&plan, 9000, 0).is_empty());
    }

    #[test]
    fn a3_period_rollover_and_restart_persistence() {
        let (mut e, c) = engine();
        let plan = DataPlan {
            enabled: true,
            period: PlanPeriod::Day,
            limit_bytes: 1000,
            ..Default::default()
        };
        assert_eq!(e.data_plan(&plan, 800, 0).len(), 1);
        // A restarted service restores the marks: nothing fires twice in the same period.
        let marks = e.plan_fired();
        let mut e2 = AlertEngine::new(c.clone(), AlertSettings::default(), 10);
        e2.restore_plan_fired(&marks);
        assert!(e2.data_plan(&plan, 800, 0).is_empty());
        assert_eq!(e2.data_plan(&plan, 1000, 0).len(), 1, "100 % still pending");
        // Next day (local midnight with a +1 h offset is 23:00 UTC): fires again from 75 %.
        c.advance(86_400 - 3_600);
        assert_eq!(e2.data_plan(&plan, 800, 3_600).len(), 1);
        assert_eq!(e2.plan_fired().len(), 1, "old period marks dropped");
        // A changed plan re-evaluates in the same period.
        e2.reset_plan();
        assert_eq!(e2.data_plan(&plan, 800, 3_600).len(), 1);
    }

    #[test]
    fn v120_internet_state_debounce_flaps_and_outage_length() {
        let mut w = InternetWatch::default();
        let t0 = 10_000;
        assert_eq!(w.observe(true, t0), None, "baseline");
        // flaps shorter than 10 s are ignored
        assert_eq!(w.observe(false, t0 + 1), None);
        assert_eq!(w.observe(false, t0 + 10), None, "9 s offline");
        assert_eq!(w.observe(true, t0 + 11), None, "back: candidate dropped");
        // a stable loss, sampled every second
        let mut got = Vec::new();
        for t in 100..=200 {
            if let Some(c) = w.observe(!(120..170).contains(&t), t0 + t) {
                got.push((t, c));
            }
        }
        assert_eq!(
            got,
            vec![
                (130, InternetChange::Lost { since: t0 + 120 }),
                (180, InternetChange::Restored { outage_s: Some(50) }),
            ]
        );
        // offline at start: the restore has no length
        let mut w = InternetWatch::default();
        w.observe(false, 0);
        assert_eq!(w.observe(true, 1), None, "debounced restore needs 10 s");
        assert_eq!(
            w.observe(true, 11),
            Some(InternetChange::Restored { outage_s: None })
        );
        // the clock going back keeps the outage length
        let mut w = InternetWatch::default();
        w.observe(true, 50_000);
        w.observe(false, 50_010);
        assert!(w.observe(false, 50_020).is_some());
        w.shift_deadlines(28_800);
        w.observe(true, 50_100 - 28_800);
        assert_eq!(
            w.observe(true, 50_110 - 28_800),
            Some(InternetChange::Restored { outage_s: Some(90) })
        );
    }

    #[test]
    fn v120_internet_state_alerts_are_important_and_replace_a4() {
        let (mut e, c) = engine();
        assert!(e.observe_connectivity(true).is_none());
        e.observe_connectivity(false);
        c.advance(10);
        let lost = e.observe_connectivity(false).unwrap();
        assert_eq!(lost.kind, AlertKind::InternetState);
        assert_eq!(lost.title, "Internet connection lost");
        assert_eq!(lost.severity, Severity::Important);
        assert!(!lost.read);
        c.advance(182); // offline from the first sample: 10 + 182 = 192 s
        e.observe_connectivity(true);
        c.advance(10);
        let back = e.observe_connectivity(true).unwrap();
        assert_eq!(back.title, "Internet connection restored");
        assert_eq!(back.body, "Internet access is back after 3 min 12 s.");
        assert_eq!(fmt_outage(45), "45 s");
        assert_eq!(fmt_outage(3_600 + 300), "1 h 5 min");
        assert_eq!(fmt_outage(2 * 86_400), "2 d");
        // turned off: the A4 log entry comes back
        e.set_settings(disabled(AlertKind::InternetState), 10);
        e.observe_connectivity(false);
        c.advance(10);
        assert_eq!(
            e.observe_connectivity(false).unwrap().kind,
            AlertKind::InternetAccess
        );
    }

    #[test]
    fn a4_connectivity_lost_and_restored_with_debounce() {
        let (mut e, c) = engine();
        e.set_settings(disabled(AlertKind::InternetState), 10);
        assert!(e.observe_connectivity(true).is_none(), "baseline");
        // a 5 s flap is ignored
        assert!(e.observe_connectivity(false).is_none());
        c.advance(5);
        assert!(e.observe_connectivity(true).is_none());
        c.advance(20);
        assert!(e.observe_connectivity(true).is_none());
        // a stable loss is reported after 10 s
        assert!(e.observe_connectivity(false).is_none());
        c.advance(9);
        assert!(e.observe_connectivity(false).is_none());
        c.advance(1);
        let a = e.observe_connectivity(false).unwrap();
        assert_eq!(a.body, "Internet connection was lost.");
        assert_eq!(a.severity, Severity::Log);
        assert!(a.read, "log alerts start read");
        c.advance(30);
        assert!(e.observe_connectivity(false).is_none(), "no repeat");
        assert!(e.observe_connectivity(true).is_none());
        c.advance(10);
        assert_eq!(
            e.observe_connectivity(true).unwrap().body,
            "Internet connection now available."
        );
        // disabled type: state still tracked, nothing emitted
        let mut off = disabled(AlertKind::InternetAccess);
        off.set(AlertKind::InternetState, false);
        e.set_settings(off, 10);
        e.observe_connectivity(false);
        c.advance(10);
        assert!(e.observe_connectivity(false).is_none());
    }

    #[test]
    fn a4_debounce_completes_after_the_clock_went_back() {
        let c = FakeClock::at(100_000);
        let mut e = AlertEngine::new(c.clone(), disabled(AlertKind::InternetState), 5);
        assert!(e.observe_connectivity(true).is_none(), "baseline");
        assert!(e.observe_connectivity(false).is_none(), "candidate");
        c.advance(2);
        c.advance(-28_800);
        e.shift_deadlines(28_800);
        assert!(e.observe_connectivity(false).is_none());
        c.advance(3);
        assert_eq!(
            e.observe_connectivity(false).map(|a| a.body).as_deref(),
            Some("Internet connection was lost.")
        );
    }

    #[test]
    fn a4_vm_scenario_20s_outage_polled_every_second() {
        // The deferred VM test: the NIC is off for 20 s; the service samples every second
        // with the default 5 s debounce. Exactly one "lost" and one "restored" alert.
        let c = FakeClock::at(1_000);
        let mut e = AlertEngine::new(c.clone(), disabled(AlertKind::InternetState), 5);
        let mut alerts = Vec::new();
        let mut sample = |e: &mut AlertEngine, up: bool| {
            if let Some(a) = e.observe_connectivity(up) {
                alerts.push((c.now(), a.body));
            }
            c.advance(1);
        };
        for _ in 0..10 {
            sample(&mut e, true);
        }
        let off_at = c.now();
        for _ in 0..20 {
            sample(&mut e, false);
        }
        // NCSI needs a few seconds after the NIC is back before it reports Internet again.
        for _ in 0..3 {
            sample(&mut e, false);
        }
        let on_at = c.now();
        for _ in 0..15 {
            sample(&mut e, true);
        }
        assert_eq!(alerts.len(), 2, "{alerts:?}");
        assert_eq!(alerts[0].1, "Internet connection was lost.");
        assert_eq!(alerts[0].0, off_at + 5);
        assert_eq!(alerts[1].1, "Internet connection now available.");
        assert_eq!(alerts[1].0, on_at + 5);
    }

    #[test]
    fn a5_one_alert_per_deduplicated_prompt() {
        use crate::ask::{AskDecision, AskQueue, ASK_LATER_COOLDOWN};
        let (e, c) = engine();
        let mut q = AskQueue::new(c.clone());
        let app = r"c:\pipeline\kraxwire\a5test.exe";
        // The service raises an alert only when on_drop returns a new request.
        let raise = |q: &mut AskQueue, dir: Direction, remote: &str| {
            q.on_drop(app, dir, remote, None)
                .and_then(|r| e.ask_request(&r))
        };
        let mut alerts: Vec<Alert> = Vec::new();
        for remote in [
            "104.20.23.154:443",
            "104.20.23.154:443",
            "172.66.147.243:443",
        ] {
            alerts.extend(raise(&mut q, Direction::Out, remote));
        }
        assert_eq!(alerts.len(), 1, "three dropped runs, one prompt, one alert");
        assert_eq!(q.pending()[0].attempts, 3);
        alerts.extend(raise(&mut q, Direction::In, "10.0.0.5:5000"));
        assert_eq!(alerts.len(), 2, "other direction is a new prompt");
        // Ask later: no prompt and no alert during the cooldown, then again.
        let id = q.pending()[0].id;
        q.answer(id, AskDecision::AskLater, false).unwrap();
        alerts.extend(raise(&mut q, Direction::Out, "104.20.23.154:443"));
        assert_eq!(alerts.len(), 2);
        c.advance(ASK_LATER_COOLDOWN);
        q.tick();
        alerts.extend(raise(&mut q, Direction::Out, "104.20.23.154:443"));
        assert_eq!(alerts.len(), 3);
        assert!(alerts.iter().all(|a| a.kind == AlertKind::AskToConnect));
    }

    #[test]
    fn a5_ask_request_alert() {
        let (e, c) = engine();
        let req = AskRequest {
            id: 7,
            app: r"c:\tools\curl_new.exe".into(),
            direction: Direction::Out,
            remote: "93.184.216.34:443".into(),
            host: Some("example.com".into()),
            more_remotes: vec![],
            attempts: 1,
            first_seen: 0,
            last_seen: 0,
        };
        let a = e.ask_request(&req).unwrap();
        assert_eq!(a.kind, AlertKind::AskToConnect);
        assert_eq!(a.title, "Outgoing connection");
        assert!(a
            .body
            .contains("curl_new.exe wants to connect to example.com"));
        assert_eq!(a.data["ask_id"], 7);
        let e2 = AlertEngine::new(c, disabled(AlertKind::AskToConnect), 10);
        assert!(e2.ask_request(&req).is_none());
    }

    #[test]
    fn a23_every_kind_is_suppressed_when_disabled() {
        let c = FakeClock::at(1_000);
        for k in AlertKind::ALL {
            // A4 only fires while the 1.2.0 internet state alert is off.
            let mut base = AlertSettings::default();
            if k == AlertKind::InternetAccess {
                base.set(AlertKind::InternetState, false);
            }
            let mut off_s = base.clone();
            off_s.set(k, false);
            let mut on = AlertEngine::new(c.clone(), base, 0);
            let mut off = AlertEngine::new(c.clone(), off_s, 0);
            let fire = |e: &mut AlertEngine| -> Option<Alert> {
                match k {
                    AlertKind::FirstNetworkActivity => e.first_activity(&app("a"), None, None),
                    AlertKind::SystemFileChanged => {
                        e.system_file_changed(r"c:\windows\system32\drivers\etc\hosts")
                    }
                    AlertKind::DeviceListChanged => e.device_changed("Ethernet 2", true),
                    AlertKind::AppInfoChanged => {
                        let mut n = app("a");
                        n.sha256 = Some("zz".into());
                        e.app_changed(&app("a"), &n).pop()
                    }
                    AlertKind::AwayReport => e.away_report(0, 100, 3, 1),
                    AlertKind::ArpChanged => e.arp_changed("192.168.1.1", "aa", "bb"),
                    AlertKind::DataPlan => e
                        .data_plan(
                            &DataPlan {
                                enabled: true,
                                limit_bytes: 10,
                                ..Default::default()
                            },
                            100,
                            0,
                        )
                        .into_iter()
                        .next(),
                    AlertKind::ProxyChanged => e.proxy_changed("http=proxy:8080"),
                    AlertKind::DnsServersChanged => {
                        e.dns_servers_changed("Ethernet", &["1.1.1.1".into()], &[])
                    }
                    AlertKind::InternetAccess => {
                        e.observe_connectivity(true);
                        e.observe_connectivity(false)
                    }
                    AlertKind::InternetState => {
                        e.observe_connectivity(true);
                        e.observe_connectivity(false);
                        c.advance(INTERNET_DEBOUNCE_S);
                        let a = e.observe_connectivity(false);
                        c.advance(-INTERNET_DEBOUNCE_S);
                        a
                    }
                    AlertKind::RdpSession => e.rdp_session("bob", Some("10.0.0.9"), true),
                    AlertKind::SecuritySettings => e.security_setting("Windows Firewall", false),
                    AlertKind::AskToConnect => e.ask_request(&AskRequest {
                        id: 1,
                        app: "a".into(),
                        direction: Direction::In,
                        remote: "1.1.1.1:1".into(),
                        host: None,
                        more_remotes: vec![],
                        attempts: 1,
                        first_seen: 0,
                        last_seen: 0,
                    }),
                }
            };
            let a = fire(&mut on).unwrap_or_else(|| panic!("{k:?} did not fire"));
            assert_eq!(a.kind, k);
            assert_eq!(a.read, k.default_severity() == Severity::Log);
            assert!(fire(&mut off).is_none(), "{k:?} fired while disabled");
        }
    }

    #[test]
    fn kind_ids_round_trip_and_match_glasswire() {
        for k in AlertKind::ALL {
            assert_eq!(AlertKind::from_id(k.id()), Some(k));
        }
        assert_eq!(AlertKind::FirstNetworkActivity.id(), 1);
        assert_eq!(AlertKind::AppInfoChanged.id(), 4);
        assert_eq!(AlertKind::DataPlan.id(), 7);
        assert_eq!(AlertKind::InternetAccess.id(), 10);
        assert_eq!(AlertKind::RdpSession.id(), 16);
        assert_eq!(human_bytes(1536), "1.5 KB");
        assert_eq!(human_bytes(10 * 1024 * 1024 * 1024), "10 GB");
        assert_eq!(human_bytes(12), "12 B");
    }
}
