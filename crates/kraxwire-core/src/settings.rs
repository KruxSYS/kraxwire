//! User settings (stored as JSON in the `settings` table).

use serde::{Deserialize, Serialize};

use crate::aggregate::GraphScale;
use crate::alerts::{Alert, AlertSettings, Severity};
use crate::dataplan::DataPlan;
use crate::retention::Retention;

/// GlassWire "Bandwidth Speed Units".
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SpeedUnits {
    Bits,
    Bytes,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub speed_units: SpeedUnits,
    /// "Look up DNS names for hosts" (PTR fallback; DNS-Client ETW names are always used).
    pub resolve_hostnames: bool,
    /// "Show connected ports on the Firewall tab".
    pub show_ports: bool,
    /// "Enable tray notifications".
    pub notifications: bool,
    /// Snooze: notifications suppressed until this time (alerts are still recorded).
    pub snooze_until: Option<i64>,
    /// Incognito: traffic is not recorded.
    pub incognito: bool,
    pub retention: Retention,
    pub alerts: AlertSettings,
    pub data_plan: DataPlan,
    /// Connectivity changes must be stable this long before an alert.
    pub connectivity_debounce_s: u32,
    /// Scale the graph opens with.
    pub graph_scale: GraphScale,
    /// Auto-scale the graph's value axis by default.
    pub graph_auto_scale: bool,
    /// Notification popups disappear after this many seconds (0 = stay until closed).
    pub popup_seconds: u32,
    /// 1.2.0 "Allow all local connections": local remotes are never prompted or blocked.
    pub allow_local: bool,
    /// 1.2.0 "Block connections at startup until Kraxwire is ready" (the startup gate).
    pub startup_gate: bool,
    /// 1.3.0 kill switch: while the Kraxwire service is stopped, every connection except
    /// loopback is blocked (persistent WFP filters added on stop, removed on start).
    pub kill_switch: bool,
    /// 1.2.0 VirusTotal API key, encrypted with DPAPI for the Windows user who entered it
    /// (hex). Never logged: `Debug` prints only whether it is set.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vt_key_dpapi: Option<String>,
}

impl std::fmt::Debug for Settings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Settings")
            .field("speed_units", &self.speed_units)
            .field("resolve_hostnames", &self.resolve_hostnames)
            .field("show_ports", &self.show_ports)
            .field("notifications", &self.notifications)
            .field("snooze_until", &self.snooze_until)
            .field("incognito", &self.incognito)
            .field("retention", &self.retention)
            .field("alerts", &self.alerts)
            .field("data_plan", &self.data_plan)
            .field("connectivity_debounce_s", &self.connectivity_debounce_s)
            .field("graph_scale", &self.graph_scale)
            .field("graph_auto_scale", &self.graph_auto_scale)
            .field("popup_seconds", &self.popup_seconds)
            .field("allow_local", &self.allow_local)
            .field("startup_gate", &self.startup_gate)
            .field("kill_switch", &self.kill_switch)
            .field("vt_key_dpapi", &self.vt_key_dpapi.as_ref().map(|_| "<set>"))
            .finish()
    }
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            speed_units: SpeedUnits::Bytes,
            resolve_hostnames: true,
            show_ports: false,
            notifications: true,
            snooze_until: None,
            incognito: false,
            retention: Retention::default(),
            alerts: AlertSettings::default(),
            data_plan: DataPlan::default(),
            connectivity_debounce_s: 5,
            graph_scale: GraphScale::Min5,
            graph_auto_scale: true,
            popup_seconds: 8,
            allow_local: false,
            startup_gate: false,
            kill_switch: false,
            vt_key_dpapi: None,
        }
    }
}

impl Settings {
    /// Notifications shown now? (Alerts are recorded regardless.)
    pub fn notify_now(&self, now: i64) -> bool {
        self.notifications && self.snooze_until.is_none_or(|u| u <= now)
    }

    /// Snooze active at `now`?
    pub fn snoozed(&self, now: i64) -> bool {
        self.snooze_until.is_some_and(|u| u > now)
    }

    /// The wall clock went back by `secs`: an active snooze keeps its remaining time.
    /// Returns whether anything changed.
    pub fn shift_deadlines(&mut self, secs: i64) -> bool {
        match &mut self.snooze_until {
            Some(u) => {
                *u -= secs;
                true
            }
            None => false,
        }
    }

    /// Should this stored alert be shown as a notification (toast / tray popup)?
    ///
    /// Decision (A23/A25): a *disabled* type is never generated or stored. A *snoozed* alert
    /// is still stored (unread, so it is waiting in the list when the snooze ends) and still
    /// pushed to the GUI's list, but with `notify = false`: no toast, no popup. "Logs"
    /// severity alerts never pop up.
    pub fn notify_alert(&self, alert: &Alert, now: i64) -> bool {
        self.alerts.enabled(alert.kind)
            && alert.severity == Severity::Important
            && self.notify_now(now)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn defaults_and_partial_json() {
        let s: Settings = serde_json::from_str(r#"{"speed_units":"Bits"}"#).unwrap();
        assert_eq!(s.speed_units, SpeedUnits::Bits);
        assert!(s.resolve_hostnames && s.notifications);
        assert_eq!(s.retention.minute_days, 7);
        let back: Settings = serde_json::from_str(&serde_json::to_string(&s).unwrap()).unwrap();
        assert_eq!(back, s);
    }
    #[test]
    fn snooze_keeps_its_remaining_time_when_the_clock_goes_back() {
        let mut s = Settings::default();
        assert!(!s.shift_deadlines(28_800), "not snoozed: nothing to shift");
        s.snooze_until = Some(30_000 + 3_600);
        assert!(s.shift_deadlines(28_800));
        assert!(s.snoozed(30_000 - 28_800 + 3_599));
        assert!(!s.snoozed(30_000 - 28_800 + 3_600));
    }

    #[test]
    fn a25_snoozed_alert_is_stored_but_not_notified() {
        use crate::alerts::{AlertEngine, AlertKind};
        use crate::clock::FakeClock;
        let clock = FakeClock::at(1_000);
        let mut s = Settings::default();
        let e = AlertEngine::new(clock, s.alerts.clone(), 5);
        let a = e
            .system_file_changed(r"c:\windows\system32\drivers\etc\hosts")
            .unwrap();
        assert!(s.notify_alert(&a, 1_000));
        s.snooze_until = Some(2_000);
        assert!(s.snoozed(1_000));
        assert!(!s.notify_alert(&a, 1_000), "snoozed: no notification");
        assert!(
            !a.read,
            "but the alert itself is generated (and stored) unread"
        );
        assert!(s.notify_alert(&a, 2_000), "snooze over");
        // A disabled type is not generated at all.
        s.alerts.set(AlertKind::SystemFileChanged, false);
        let e = AlertEngine::new(FakeClock::at(1_000), s.alerts.clone(), 5);
        assert!(e.system_file_changed("hosts").is_none());
        // Logs-severity alerts never pop up.
        s.snooze_until = None;
        let mut only_a4 = crate::alerts::AlertSettings::default();
        only_a4.set(AlertKind::InternetState, false);
        let mut e = AlertEngine::new(FakeClock::at(1_000), only_a4, 0);
        e.observe_connectivity(true);
        let lost = e.observe_connectivity(false).unwrap();
        assert!(!s.notify_alert(&lost, 1_000));
    }

    #[test]
    fn settings_from_older_versions_get_new_defaults() {
        use crate::alerts::AlertKind;
        // M8-era settings JSON (no graph/popup fields) still loads.
        let old = r#"{"speed_units":"Bytes","notifications":false,"connectivity_debounce_s":10}"#;
        let s: Settings = serde_json::from_str(old).unwrap();
        assert!(!s.notifications);
        assert_eq!(s.connectivity_debounce_s, 10);
        assert_eq!(s.graph_scale, GraphScale::Min5);
        assert!(s.graph_auto_scale);
        assert_eq!(s.popup_seconds, 8);
        // 1.2.0 settings get their defaults.
        assert!(!s.allow_local && !s.startup_gate && !s.kill_switch && s.vt_key_dpapi.is_none());
        assert!(s.alerts.enabled(AlertKind::InternetState));
    }

    #[test]
    fn the_virustotal_key_never_shows_in_debug_output() {
        let s = Settings {
            vt_key_dpapi: Some("01000000d08c9ddf0115d1118c7a00c04fc297eb".into()),
            ..Settings::default()
        };
        let d = format!("{s:?}");
        assert!(d.contains("<set>") && !d.contains("d08c9ddf"), "{d}");
    }

    #[test]
    fn a25_snooze_suppresses_notifications() {
        let mut s = Settings::default();
        assert!(s.notify_now(100));
        s.snooze_until = Some(200);
        assert!(!s.notify_now(100));
        assert!(s.notify_now(200));
        s.notifications = false;
        assert!(!s.notify_now(500));
    }
}
