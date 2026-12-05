//! User settings (stored as JSON in the `settings` table).

use serde::{Deserialize, Serialize};

use crate::alerts::AlertSettings;
use crate::dataplan::DataPlan;
use crate::retention::Retention;

/// GlassWire "Bandwidth Speed Units".
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SpeedUnits {
    Bits,
    Bytes,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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
            connectivity_debounce_s: 10,
        }
    }
}

impl Settings {
    /// Notifications shown now? (Alerts are recorded regardless.)
    pub fn notify_now(&self, now: i64) -> bool {
        self.notifications && self.snooze_until.is_none_or(|u| u <= now)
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
