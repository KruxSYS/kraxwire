//! Settings page (features.md: SettingsDialog items in scope): general, graph defaults,
//! notifications and snooze, alert type toggles, data plan, history retention, firewall
//! essentials and start with Windows. Read-only (with "Restart as administrator") on a View
//! connection.

use eframe::egui::{self, Align, Layout, RichText, Vec2};
use kraxwire_core::aggregate::{DirFilter, GraphScale};
use kraxwire_core::alerts::AlertKind;
use kraxwire_core::dataplan::PlanPeriod;
use kraxwire_core::ipc::Request;
use kraxwire_core::settings::{Settings, SpeedUnits};

use crate::backend::{now_s, Backend};
use crate::theme;
use crate::tray::SNOOZE_CHOICES;
use crate::views::{card, empty};

#[derive(Default)]
pub struct SettingsView {
    /// Settings as last received from the service.
    base: Option<Settings>,
    /// Edited copy.
    draft: Option<Settings>,
    essentials_base: Vec<String>,
    essentials: Vec<String>,
    new_essential: String,
    /// `Some(state)` once queried (Windows only).
    autostart: Option<Option<bool>>,
    notice: Option<(String, bool)>,
    confirm_clear: Option<(i64, &'static str)>,
}

const UNITS: [(&str, u64); 3] = [("MB", 1 << 20), ("GB", 1 << 30), ("TB", 1 << 40)];

fn section(ui: &mut egui::Ui, title: &str, add: impl FnOnce(&mut egui::Ui)) {
    card(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.label(RichText::new(title).font(theme::heading(17.0)));
        ui.add_space(4.0);
        add(ui);
    });
    ui.add_space(8.0);
}

impl SettingsView {
    fn sync(&mut self, be: &Backend) {
        let (server, ess) = {
            let m = be.model();
            (
                m.settings.clone(),
                m.fw_state.as_ref().map(|s| s.essentials.clone()),
            )
        };
        if let Some(s) = server {
            // Adopt server changes unless the user has unsaved edits.
            if self.draft.is_none() || self.draft == self.base {
                self.draft = Some(s.clone());
            }
            self.base = Some(s);
        }
        if let Some(e) = ess {
            if self.essentials == self.essentials_base {
                self.essentials = e.clone();
            }
            self.essentials_base = e;
        }
        if self.autostart.is_none() {
            self.autostart = Some(crate::autostart::query());
        }
    }

    pub fn ui(&mut self, ui: &mut egui::Ui, be: &Backend) {
        self.sync(be);
        let can_change = be.model().can_change;
        let Some(mut d) = self.draft.clone() else {
            empty(ui, "Loading settings\u{2026}");
            return;
        };
        let dirty = self.draft != self.base;
        let ess_dirty = self.essentials != self.essentials_base;

        // ---- header with save / revert
        ui.horizontal(|ui| {
            ui.label(RichText::new("Settings").font(theme::heading(22.0)));
            if !can_change {
                ui.label(
                    RichText::new("Read-only: saving needs administrator rights.")
                        .color(theme::WARN),
                );
                if ui.button("Restart as administrator").clicked() {
                    match crate::backend::relaunch_elevated() {
                        Ok(()) => ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close),
                        Err(e) => self.notice = Some((e, true)),
                    }
                }
            }
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if ui
                    .add_enabled(
                        can_change && (dirty || ess_dirty),
                        egui::Button::new(RichText::new("Save").color(theme::BG))
                            .fill(theme::ACCENT)
                            .min_size(Vec2::new(80.0, 26.0)),
                    )
                    .clicked()
                {
                    if dirty {
                        let mut s = d.clone();
                        // Snooze and recording are changed directly; keep the server's.
                        if let Some(b) = &self.base {
                            s.snooze_until = b.snooze_until;
                            s.incognito = b.incognito;
                        }
                        be.send(Request::SetSettings {
                            settings: s.clone(),
                        });
                        self.base = Some(s.clone());
                        self.draft = Some(s);
                    }
                    if ess_dirty {
                        be.send(Request::SetEssentials {
                            paths: self.essentials.clone(),
                        });
                        self.essentials_base = self.essentials.clone();
                    }
                    self.notice = Some(("Settings saved.".into(), false));
                }
                if ui
                    .add_enabled(dirty || ess_dirty, egui::Button::new("Revert"))
                    .clicked()
                {
                    self.draft = self.base.clone();
                    self.essentials = self.essentials_base.clone();
                }
            });
        });
        if let Some((n, err)) = self.notice.clone() {
            ui.horizontal(|ui| {
                ui.label(RichText::new(n).color(if err { theme::DANGER } else { theme::ACCENT }));
                if ui.small_button("\u{2715}").clicked() {
                    self.notice = None;
                }
            });
        }
        ui.add_space(6.0);

        egui::ScrollArea::vertical()
            .id_salt("settings")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                ui.add_enabled_ui(can_change, |ui| {
                    let half = (ui.available_width() - 12.0) / 2.0;
                    ui.horizontal_top(|ui| {
                        ui.allocate_ui_with_layout(
                            Vec2::new(half, 0.0),
                            Layout::top_down(Align::Min),
                            |ui| {
                                self.general(ui, &mut d);
                                self.graph(ui, &mut d);
                                self.notifications(ui, be, &mut d);
                                self.alerts(ui, &mut d);
                            },
                        );
                        ui.add_space(12.0);
                        ui.allocate_ui_with_layout(
                            Vec2::new(half, 0.0),
                            Layout::top_down(Align::Min),
                            |ui| {
                                self.data_plan(ui, &mut d);
                                self.history(ui, &mut d);
                                self.essentials(ui);
                            },
                        );
                    });
                });
            });
        if Some(&d) != self.draft.as_ref() {
            self.draft = Some(d);
        }
        self.dialogs(ui, be);
    }

    fn general(&mut self, ui: &mut egui::Ui, d: &mut Settings) {
        section(ui, "General", |ui| {
            match self.autostart {
                Some(Some(on)) => {
                    let mut v = on;
                    if ui
                        .checkbox(&mut v, "Start with Windows (minimised to the tray)")
                        .changed()
                    {
                        match crate::autostart::set(v) {
                            Ok(()) => self.autostart = Some(Some(v)),
                            Err(e) => {
                                self.notice = Some((format!("Start with Windows: {e}"), true))
                            }
                        }
                    }
                }
                _ => {
                    ui.add_enabled(
                        false,
                        egui::Checkbox::new(&mut false, "Start with Windows (Windows only)"),
                    );
                }
            }
            ui.horizontal(|ui| {
                ui.label("Bandwidth speed units");
                ui.radio_value(&mut d.speed_units, SpeedUnits::Bytes, "Bytes per second");
                ui.radio_value(&mut d.speed_units, SpeedUnits::Bits, "Bits per second");
            });
            ui.checkbox(&mut d.resolve_hostnames, "Look up DNS names for hosts");
            ui.checkbox(
                &mut d.show_ports,
                "Show connected ports on the Firewall tab",
            );
        });
    }

    fn graph(&mut self, ui: &mut egui::Ui, d: &mut Settings) {
        section(ui, "Graph", |ui| {
            ui.horizontal(|ui| {
                ui.label("Open the graph at");
                egui::ComboBox::from_id_salt("graph-scale")
                    .selected_text(scale_label(d.graph_scale))
                    .show_ui(ui, |ui| {
                        for s in [
                            GraphScale::Min5,
                            GraphScale::Hours3,
                            GraphScale::Hours24,
                            GraphScale::Week,
                            GraphScale::Month,
                        ] {
                            ui.selectable_value(&mut d.graph_scale, s, scale_label(s));
                        }
                    });
            });
            ui.checkbox(&mut d.graph_auto_scale, "Auto-Scale the graph");
        });
    }

    fn notifications(&mut self, ui: &mut egui::Ui, be: &Backend, d: &mut Settings) {
        section(ui, "Notifications", |ui| {
            ui.checkbox(
                &mut d.notifications,
                "Show alert popups (tray notifications)",
            );
            ui.horizontal(|ui| {
                ui.label("Popups disappear after");
                ui.add(
                    egui::DragValue::new(&mut d.popup_seconds)
                        .range(0..=120)
                        .suffix(" s"),
                );
                ui.label(
                    RichText::new("(0 = stay until closed)")
                        .small()
                        .color(theme::TEXT_DIM),
                );
            });
            let snooze = self
                .base
                .as_ref()
                .and_then(|b| b.snooze_until)
                .filter(|u| *u > now_s());
            ui.horizontal_wrapped(|ui| {
                ui.label("Snooze alerts:");
                for (label, secs) in SNOOZE_CHOICES {
                    if ui.small_button(label).clicked() {
                        be.send(Request::SetSnooze {
                            until: Some(now_s() + secs),
                        });
                    }
                }
                if ui
                    .add_enabled(snooze.is_some(), egui::Button::new("Off").small())
                    .clicked()
                {
                    be.send(Request::SetSnooze { until: None });
                }
            });
            if let Some(u) = snooze {
                ui.label(
                    RichText::new(format!("Snoozed until {}", theme::date_time(u)))
                        .color(theme::WARN),
                );
            }
        });
    }

    fn alerts(&mut self, ui: &mut egui::Ui, d: &mut Settings) {
        section(ui, "Alerts", |ui| {
            ui.label(
                RichText::new("Notify me about")
                    .small()
                    .color(theme::TEXT_DIM),
            );
            egui::Grid::new("alert-kinds")
                .num_columns(2)
                .show(ui, |ui| {
                    for (i, k) in AlertKind::ALL.iter().enumerate() {
                        let mut on = d.alerts.enabled(*k);
                        if ui.checkbox(&mut on, k.label()).changed() {
                            d.alerts.set(*k, on);
                        }
                        if i % 2 == 1 {
                            ui.end_row();
                        }
                    }
                });
            ui.horizontal(|ui| {
                ui.label("Connectivity must be stable for");
                ui.add(
                    egui::DragValue::new(&mut d.connectivity_debounce_s)
                        .range(0..=120)
                        .suffix(" s"),
                );
            });
        });
    }

    fn data_plan(&mut self, ui: &mut egui::Ui, d: &mut Settings) {
        section(ui, "Data plan", |ui| {
            let p = &mut d.data_plan;
            ui.checkbox(
                &mut p.enabled,
                "Warn me at 75 % and 100 % of a traffic limit",
            );
            ui.add_enabled_ui(p.enabled, |ui| {
                egui::Grid::new("plan")
                    .num_columns(2)
                    .spacing(Vec2::new(12.0, 6.0))
                    .show(ui, |ui| {
                        ui.label("Time period");
                        ui.horizontal(|ui| {
                            ui.radio_value(&mut p.period, PlanPeriod::Day, "Day");
                            ui.radio_value(&mut p.period, PlanPeriod::Week, "Week");
                            ui.radio_value(&mut p.period, PlanPeriod::Month, "Month");
                        });
                        ui.end_row();
                        match p.period {
                            PlanPeriod::Month => {
                                ui.label("Starts on day");
                                ui.add(egui::DragValue::new(&mut p.start_day).range(1..=31));
                                ui.end_row();
                            }
                            PlanPeriod::Week => {
                                ui.label("Starts on");
                                let days = [
                                    "Monday",
                                    "Tuesday",
                                    "Wednesday",
                                    "Thursday",
                                    "Friday",
                                    "Saturday",
                                    "Sunday",
                                ];
                                let cur = (p.start_day.clamp(1, 7) - 1) as usize;
                                egui::ComboBox::from_id_salt("week-start")
                                    .selected_text(days[cur])
                                    .show_ui(ui, |ui| {
                                        for (i, n) in days.iter().enumerate() {
                                            ui.selectable_value(&mut p.start_day, i as u8 + 1, *n);
                                        }
                                    });
                                ui.end_row();
                            }
                            PlanPeriod::Day => {}
                        }
                        ui.label("Traffic amount");
                        ui.horizontal(|ui| {
                            let (unit_name, unit) = if p.limit_bytes >= UNITS[2].1 {
                                UNITS[2]
                            } else if p.limit_bytes >= UNITS[1].1 {
                                UNITS[1]
                            } else {
                                UNITS[0]
                            };
                            let mut v = p.limit_bytes as f64 / unit as f64;
                            if ui
                                .add(
                                    egui::DragValue::new(&mut v)
                                        .range(0.0..=1_000_000.0)
                                        .speed(0.5)
                                        .max_decimals(2),
                                )
                                .changed()
                            {
                                p.limit_bytes = (v * unit as f64).round().max(1.0) as u64;
                            }
                            egui::ComboBox::from_id_salt("plan-unit")
                                .selected_text(unit_name)
                                .width(60.0)
                                .show_ui(ui, |ui| {
                                    for (n, u) in UNITS {
                                        if ui.selectable_label(n == unit_name, n).clicked() {
                                            p.limit_bytes = (v * u as f64).round().max(1.0) as u64;
                                        }
                                    }
                                });
                        });
                        ui.end_row();
                        ui.label("Traffic type");
                        ui.horizontal(|ui| {
                            ui.radio_value(&mut p.direction, DirFilter::In, "In");
                            ui.radio_value(&mut p.direction, DirFilter::Out, "Out");
                            ui.radio_value(&mut p.direction, DirFilter::Both, "In & Out");
                        });
                        ui.end_row();
                    });
                ui.checkbox(&mut p.exclude_lan, "Exclude local network traffic");
            });
        });
    }

    fn history(&mut self, ui: &mut egui::Ui, d: &mut Settings) {
        section(ui, "History", |ui| {
            let r = &mut d.retention;
            egui::Grid::new("retention")
                .num_columns(2)
                .spacing(Vec2::new(12.0, 6.0))
                .show(ui, |ui| {
                    ui.label("Keep per-minute detail");
                    ui.add(
                        egui::DragValue::new(&mut r.minute_days)
                            .range(1..=90)
                            .suffix(" days"),
                    );
                    ui.end_row();
                    ui.label("Keep hourly history");
                    ui.add(
                        egui::DragValue::new(&mut r.hour_days)
                            .range(1..=3650)
                            .suffix(" days"),
                    );
                    ui.end_row();
                    ui.label("Keep daily history");
                    ui.horizontal(|ui| {
                        let mut forever = r.day_days.is_none();
                        if ui.checkbox(&mut forever, "forever").changed() {
                            r.day_days = if forever { None } else { Some(3650) };
                        }
                        if let Some(days) = r.day_days.as_mut() {
                            ui.add(egui::DragValue::new(days).range(30..=36500).suffix(" days"));
                        }
                    });
                    ui.end_row();
                    ui.label("Keep alerts");
                    ui.add(
                        egui::DragValue::new(&mut r.alert_days)
                            .range(1..=3650)
                            .suffix(" days"),
                    );
                    ui.end_row();
                });
            ui.horizontal(|ui| {
                ui.label("Clear history:");
                if ui.button("Keep last day").clicked() {
                    self.confirm_clear = Some((now_s() - 86_400, "older than one day"));
                }
                if ui.button("Keep last week").clicked() {
                    self.confirm_clear = Some((now_s() - 7 * 86_400, "older than one week"));
                }
            });
        });
    }

    fn essentials(&mut self, ui: &mut egui::Ui) {
        section(ui, "Firewall essentials", |ui| {
            ui.label(
                RichText::new(
                    "Always allowed in Ask to Connect and Block All (DNS, DHCP and network detection run in svchost).",
                )
                .small()
                .color(theme::TEXT_DIM),
            );
            let mut remove = None;
            for (i, e) in self.essentials.iter().enumerate() {
                ui.horizontal(|ui| {
                    theme::app_chip(ui, e, 18.0);
                    ui.label(e);
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui.small_button("Remove").clicked() {
                            remove = Some(i);
                        }
                    });
                });
            }
            if let Some(i) = remove {
                self.essentials.remove(i);
            }
            ui.horizontal(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut self.new_essential)
                        .hint_text(r"C:\Path\to\app.exe")
                        .desired_width(ui.available_width() - 70.0),
                );
                let p = self.new_essential.trim().to_string();
                if ui
                    .add_enabled(!p.is_empty(), egui::Button::new("Add"))
                    .clicked()
                {
                    let k = kraxwire_core::model::app_key(&p);
                    if !self.essentials.contains(&k) {
                        self.essentials.push(k);
                    }
                    self.new_essential.clear();
                }
            });
        });
    }

    fn dialogs(&mut self, ui: &mut egui::Ui, be: &Backend) {
        let Some((before, what)) = self.confirm_clear else {
            return;
        };
        let mut close = false;
        egui::Window::new("Clear history?")
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
            .show(ui.ctx(), |ui| {
                ui.label(format!("All traffic history {what} will be deleted."));
                ui.horizontal(|ui| {
                    if ui.button("Clear").clicked() {
                        be.send(Request::ClearHistory { before });
                        self.notice = Some(("History cleared.".into(), false));
                        close = true;
                    }
                    if ui.button("Cancel").clicked() {
                        close = true;
                    }
                });
            });
        if close {
            self.confirm_clear = None;
        }
    }
}

fn scale_label(s: GraphScale) -> &'static str {
    match s {
        GraphScale::Min5 => "5 Minutes",
        GraphScale::Hours3 => "3 Hours",
        GraphScale::Hours24 => "24 Hours",
        GraphScale::Week => "Week",
        GraphScale::Month => "Month",
    }
}
