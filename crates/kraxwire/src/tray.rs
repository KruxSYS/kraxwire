//! Notification-area icon and menu (Windows; other systems have no tray here).
//!
//! The menu follows GlassWire's tray menu (analysis.md §7, `Strings::TrayMenu`): Show/Hide,
//! the firewall On/Off and mode, Snooze (1 hour … 1 month, Off), Incognito (here "Pause
//! recording"), Settings…, Exit. The icon shows the state: normal, unread alerts, firewall
//! off, Block all, recording paused.

use kraxwire_core::ipc::FirewallMode;

use crate::icons::TrayState;

#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(not(windows), allow(dead_code))]
pub enum TrayAction {
    ToggleWindow,
    ShowWindow,
    Firewall(bool),
    Mode(FirewallMode),
    /// Snooze alerts for this many seconds; `None` ends the snooze.
    Snooze(Option<i64>),
    /// Pause (true) or resume (false) recording.
    PauseRecording(bool),
    Settings,
    Exit,
}

/// Snapshot of what the tray reflects.
#[derive(Debug, Clone, PartialEq)]
pub struct TrayView {
    pub state: TrayState,
    pub enabled: bool,
    pub mode: FirewallMode,
    pub paused: bool,
    pub snoozed: bool,
    pub can_change: bool,
    pub tooltip: String,
}

pub const SNOOZE_CHOICES: [(&str, i64); 5] = [
    ("1 hour", 3_600),
    ("3 hours", 3 * 3_600),
    ("12 hours", 12 * 3_600),
    ("1 day", 86_400),
    ("1 month", 30 * 86_400),
];

#[cfg(windows)]
mod imp {
    use crossbeam_channel::{unbounded, Receiver};
    use eframe::egui;
    use kraxwire_core::ipc::FirewallMode;
    use tray_icon::menu::{
        CheckMenuItem, Menu, MenuEvent, MenuId, MenuItem, PredefinedMenuItem, Submenu,
    };
    use tray_icon::{
        Icon, MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent,
    };

    use super::{TrayAction, TrayView, SNOOZE_CHOICES};
    use crate::icons::{tray_icon_rgba, TrayState, TRAY_SIZE};

    pub struct Tray {
        icon: TrayIcon,
        rx: Receiver<TrayAction>,
        fw_on: CheckMenuItem,
        fw_off: CheckMenuItem,
        modes: Vec<(FirewallMode, CheckMenuItem)>,
        snooze_off: CheckMenuItem,
        pause: CheckMenuItem,
        last: Option<TrayView>,
    }

    /// `KRAXWIRE_DEBUG_TRAY=1`: append tray/menu events to `%TEMP%\\kraxwire-tray.log`.
    fn debug_log(line: &str) {
        use std::io::Write;
        let path = std::env::temp_dir().join("kraxwire-tray.log");
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
        {
            let _ = writeln!(f, "{line}");
        }
    }

    fn icon(state: TrayState) -> Option<Icon> {
        Icon::from_rgba(tray_icon_rgba(state), TRAY_SIZE, TRAY_SIZE).ok()
    }

    fn action_for(id: &MenuId) -> Option<TrayAction> {
        let s = id.as_ref();
        Some(match s {
            "toggle" => TrayAction::ToggleWindow,
            "fw-on" => TrayAction::Firewall(true),
            "fw-off" => TrayAction::Firewall(false),
            "mode-click" => TrayAction::Mode(FirewallMode::ClickToBlock),
            "mode-ask" => TrayAction::Mode(FirewallMode::AskToConnect),
            "mode-block" => TrayAction::Mode(FirewallMode::BlockAll),
            "snooze-off" => TrayAction::Snooze(None),
            "pause" => TrayAction::PauseRecording(true),
            "resume" => TrayAction::PauseRecording(false),
            "settings" => TrayAction::Settings,
            "exit" => TrayAction::Exit,
            other => {
                let secs = other.strip_prefix("snooze-")?.parse().ok()?;
                TrayAction::Snooze(Some(secs))
            }
        })
    }

    impl Tray {
        pub fn new(ctx: &egui::Context) -> Option<Tray> {
            let (tx, rx) = unbounded::<TrayAction>();
            let fw_on = CheckMenuItem::with_id("fw-on", "On", true, true, None);
            let fw_off = CheckMenuItem::with_id("fw-off", "Off", true, false, None);
            // Same order as FirewallMode::ORDER: Ask to connect first (1.2.0).
            let modes = vec![
                (
                    FirewallMode::AskToConnect,
                    CheckMenuItem::with_id("mode-ask", "Ask to Connect", true, true, None),
                ),
                (
                    FirewallMode::ClickToBlock,
                    CheckMenuItem::with_id("mode-click", "Click to Block", true, false, None),
                ),
                (
                    FirewallMode::BlockAll,
                    CheckMenuItem::with_id("mode-block", "Block All\u{2026}", true, false, None),
                ),
            ];
            let firewall = Submenu::with_items(
                "Firewall",
                true,
                &[
                    &fw_on,
                    &fw_off,
                    &PredefinedMenuItem::separator(),
                    &modes[0].1,
                    &modes[1].1,
                    &modes[2].1,
                ],
            )
            .ok()?;
            let snooze_items: Vec<MenuItem> = SNOOZE_CHOICES
                .iter()
                .map(|(l, s)| MenuItem::with_id(format!("snooze-{s}"), *l, true, None))
                .collect();
            let snooze_off = CheckMenuItem::with_id("snooze-off", "Off", true, true, None);
            let snooze = Submenu::new("Snooze alerts", true);
            for i in &snooze_items {
                snooze.append(i).ok()?;
            }
            snooze.append(&PredefinedMenuItem::separator()).ok()?;
            snooze.append(&snooze_off).ok()?;
            let pause = CheckMenuItem::with_id("pause", "Pause recording", true, false, None);
            let menu = Menu::new();
            menu.append_items(&[
                &MenuItem::with_id("toggle", "Show/Hide Kraxwire", true, None),
                &PredefinedMenuItem::separator(),
                &firewall,
                &snooze,
                &pause,
                &PredefinedMenuItem::separator(),
                &MenuItem::with_id("settings", "Settings\u{2026}", true, None),
                &MenuItem::with_id("exit", "Exit", true, None),
            ])
            .ok()?;

            {
                let tx = tx.clone();
                let ctx = ctx.clone();
                let debug = std::env::var_os("KRAXWIRE_DEBUG_TRAY").is_some();
                MenuEvent::set_event_handler(Some(std::sync::Arc::new(move |e: MenuEvent| {
                    if debug {
                        debug_log(&format!("menu event: {:?}", e.id));
                    }
                    if let Some(a) = action_for(&e.id) {
                        let _ = tx.send(a);
                        ctx.request_repaint();
                    }
                })));
            }
            {
                let ctx = ctx.clone();
                let debug = std::env::var_os("KRAXWIRE_DEBUG_TRAY").is_some();
                TrayIconEvent::set_event_handler(Some(move |e: TrayIconEvent| {
                    if debug {
                        debug_log(&format!("tray event: {e:?}"));
                    }
                    let a = match e {
                        TrayIconEvent::Click {
                            button: MouseButton::Left,
                            button_state: MouseButtonState::Up,
                            ..
                        } => Some(TrayAction::ShowWindow),
                        TrayIconEvent::DoubleClick {
                            button: MouseButton::Left,
                            ..
                        } => Some(TrayAction::ShowWindow),
                        _ => None,
                    };
                    if let Some(a) = a {
                        let _ = tx.send(a);
                        ctx.request_repaint();
                    }
                }));
            }
            let icon = TrayIconBuilder::new()
                .with_id("kraxwire")
                .with_menu(Box::new(menu))
                .with_menu_on_left_click(false)
                .with_tooltip("Kraxwire")
                .with_icon(icon(TrayState::Normal)?)
                .build()
                .map_err(|e| eprintln!("tray icon: {e}"))
                .ok()?;
            Some(Tray {
                icon,
                rx,
                fw_on,
                fw_off,
                modes,
                snooze_off,
                pause,
                last: None,
            })
        }

        pub fn update(&mut self, v: &TrayView) {
            if self.last.as_ref() == Some(v) {
                return;
            }
            if self.last.as_ref().map(|l| l.state) != Some(v.state) {
                let _ = self.icon.set_icon(icon(v.state));
            }
            let _ = self.icon.set_tooltip(Some(&v.tooltip));
            self.fw_on.set_checked(v.enabled);
            self.fw_off.set_checked(!v.enabled);
            for (m, item) in &self.modes {
                item.set_checked(*m == v.mode);
                item.set_enabled(v.can_change && v.enabled);
            }
            self.fw_on.set_enabled(v.can_change);
            self.fw_off.set_enabled(v.can_change);
            self.snooze_off.set_checked(!v.snoozed);
            self.pause.set_checked(v.paused);
            self.pause.set_enabled(v.can_change);
            self.last = Some(v.clone());
        }

        pub fn poll(&mut self) -> Vec<TrayAction> {
            let mut out: Vec<TrayAction> = self
                .rx
                .try_iter()
                .map(|a| match a {
                    // The check mark has already toggled: its new state is the request.
                    TrayAction::PauseRecording(_) => {
                        TrayAction::PauseRecording(self.pause.is_checked())
                    }
                    a => a,
                })
                .collect();
            // The OS toggles the check mark on click; the service state is the truth, so
            // re-apply it on the next update.
            if !out.is_empty() {
                self.last = None;
            }
            out.dedup();
            out
        }
    }
}

#[cfg(not(windows))]
mod imp {
    use eframe::egui;

    use super::{TrayAction, TrayView};

    /// No notification area on this platform build: the window closes normally.
    pub struct Tray;

    impl Tray {
        pub fn new(_ctx: &egui::Context) -> Option<Tray> {
            None
        }
        pub fn update(&mut self, _v: &TrayView) {}
        pub fn poll(&mut self) -> Vec<TrayAction> {
            Vec::new()
        }
    }
}

pub use imp::Tray;

/// Tray icon state from the service state: Block all and Off win over unread alerts, which
/// win over "recording paused".
pub fn tray_state(enabled: bool, mode: FirewallMode, unread: u64, paused: bool) -> TrayState {
    if enabled && mode == FirewallMode::BlockAll {
        TrayState::BlockAll
    } else if !enabled {
        TrayState::FirewallOff
    } else if unread > 0 {
        TrayState::Unread
    } else if paused {
        TrayState::RecordingPaused
    } else {
        TrayState::Normal
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tray_state_priority() {
        assert_eq!(
            tray_state(true, FirewallMode::ClickToBlock, 0, false),
            TrayState::Normal
        );
        assert_eq!(
            tray_state(true, FirewallMode::AskToConnect, 3, false),
            TrayState::Unread
        );
        assert_eq!(
            tray_state(false, FirewallMode::BlockAll, 3, true),
            TrayState::FirewallOff
        );
        assert_eq!(
            tray_state(true, FirewallMode::BlockAll, 3, true),
            TrayState::BlockAll
        );
        assert_eq!(
            tray_state(true, FirewallMode::ClickToBlock, 0, true),
            TrayState::RecordingPaused
        );
        assert_eq!(
            tray_state(true, FirewallMode::ClickToBlock, 2, true),
            TrayState::Unread
        );
    }
}
