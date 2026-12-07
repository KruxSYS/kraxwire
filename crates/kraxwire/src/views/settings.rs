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
use crate::views::{card, empty_state};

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
    /// Renderer in use (window), shown in About.
    pub renderer: String,
    /// Essentials "Browse…": the dialog runs on its own thread; its answer lands here.
    browse: std::sync::Arc<std::sync::Mutex<Option<BrowseResult>>>,
    browsing: bool,
    /// "Check for updates" result (written by its thread).
    update: std::sync::Arc<std::sync::Mutex<Option<crate::update::UpdateState>>>,
    /// The VirusTotal key being typed (never stored in plain text).
    vt_key_input: String,
    /// Height of each section last frame (balances the two columns).
    heights: [f32; SECTIONS],
}

/// Settings sections: 01 General … 10 VirusTotal, then About.
const SECTIONS: usize = 11;

/// Where the left column ends: the first `k` sections go left, so that the taller column is
/// as short as possible. Before anything is measured, the first half go left.
fn split_point(heights: &[f32; SECTIONS]) -> usize {
    let total: f32 = heights.iter().sum();
    if total <= 0.0 {
        return SECTIONS / 2;
    }
    let mut best = (f32::MAX, SECTIONS / 2);
    let mut left = 0.0;
    for (k, h) in heights.iter().enumerate().take(SECTIONS - 1) {
        left += h;
        let tallest = left.max(total - left);
        if tallest < best.0 {
            best = (tallest, k + 1);
        }
    }
    best.1
}

/// What the Browse dialog returned: a path, cancelled, or an error.
type BrowseResult = Result<Option<String>, String>;

const UNITS: [(&str, u64); 3] = [("MB", 1 << 20), ("GB", 1 << 30), ("TB", 1 << 40)];

/// A numbered settings section (`01  General - - -`) in a square card.
fn section(ui: &mut egui::Ui, idx: &str, title: &str, add: impl FnOnce(&mut egui::Ui)) {
    card(ui, |ui| {
        ui.set_width(ui.available_width());
        crate::views::section_title(ui, idx, title);
        ui.add_space(6.0);
        add(ui);
    });
    ui.add_space(12.0);
}

/// One choice out of a few, as the shared segmented control.
fn choice<T: PartialEq + Copy>(ui: &mut egui::Ui, value: &mut T, opts: &[(T, &str)]) {
    let labels: Vec<&str> = opts.iter().map(|(_, l)| *l).collect();
    let active = opts.iter().position(|(v, _)| v == value).unwrap_or(0);
    if let Some(i) = crate::views::segmented(ui, &labels, active) {
        *value = opts[i].0;
    }
}

/// Label column of the settings grids (same width everywhere, so controls line up).
const LABEL_W: f32 = 190.0;

fn row_label(ui: &mut egui::Ui, text: &str) {
    crate::views::cell(ui, LABEL_W, Align::Min, |ui| {
        ui.add(
            egui::Label::new(text)
                .truncate()
                .show_tooltip_when_elided(false),
        )
        .on_hover_text(text);
    });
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
        if let Some(r) = self.browse.lock().unwrap_or_else(|e| e.into_inner()).take() {
            self.browsing = false;
            match r {
                Ok(Some(p)) => self.new_essential = p,
                Ok(None) => {}
                Err(e) => self.notice = Some((format!("Browse: {e}"), true)),
            }
        }
    }

    fn autostart_on(&self) -> bool {
        self.autostart == Some(Some(true))
    }

    pub fn ui(&mut self, ui: &mut egui::Ui, be: &Backend) {
        self.sync(be);
        let can_change = be.model().can_change;
        let Some(mut d) = self.draft.clone() else {
            empty_state(ui, "STATE / LOADING", "Loading settings\u{2026}", "", &[]);
            return;
        };
        let dirty = self.draft != self.base;
        let ess_dirty = self.essentials != self.essentials_base;

        // ---- save bar: title, state badges, Revert / Save (stays above the scrolled sections)
        // Save and Revert replace the draft; `d` (this frame's working copy) follows below, or
        // the end of the frame would write the old edits back (Revert did nothing before 1.2.0).
        let mut replaced = false;
        ui.horizontal(|ui| {
            ui.label(theme::label("SYS / CONFIG").color(theme::ACCENT));
            ui.label(RichText::new("Settings").font(theme::semibold(20.0)));
            ui.add_space(8.0);
            if !can_change {
                crate::views::badge(ui, "Read-only", crate::views::Tone::Warn)
                    .on_hover_text("Saving needs administrator rights.");
                if ui
                    .add(crate::views::tone_button(
                        "Restart as administrator",
                        crate::views::Tone::Warn,
                    ))
                    .clicked()
                {
                    match crate::backend::relaunch_elevated() {
                        Ok(()) => ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close),
                        Err(e) => self.notice = Some((e, true)),
                    }
                }
            } else if dirty || ess_dirty {
                crate::views::badge(ui, "Unsaved changes", crate::views::Tone::Warn);
            } else if let Some((n, err)) = self.notice.clone() {
                crate::views::badge(
                    ui,
                    if err { "Error" } else { "Saved" },
                    if err {
                        crate::views::Tone::Danger
                    } else {
                        crate::views::Tone::Ok
                    },
                )
                .on_hover_text(&n);
            }
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if ui
                    .add_enabled(
                        can_change && (dirty || ess_dirty),
                        crate::views::primary_button("Save"),
                    )
                    .on_disabled_hover_text(if can_change {
                        "Nothing to save"
                    } else {
                        "Needs administrator rights"
                    })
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
                        replaced = true;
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
                    .add_enabled(
                        dirty || ess_dirty,
                        egui::Button::new("Revert").min_size(Vec2::new(80.0, 28.0)),
                    )
                    .clicked()
                {
                    self.draft = self.base.clone();
                    self.essentials = self.essentials_base.clone();
                    replaced = true;
                }
            });
        });
        if replaced {
            if let Some(dr) = self.draft.clone() {
                d = dr;
            }
        }
        let hint = be.model().settings_hint.clone();
        if let Some(h) = hint {
            ui.horizontal(|ui| {
                ui.label(RichText::new(format!("\u{2139} {h}")).color(theme::WARN));
                if ui
                    .add(egui::Button::new("\u{2715}").frame(false))
                    .on_hover_text("Dismiss")
                    .clicked()
                {
                    be.model().settings_hint = None;
                }
            });
        }
        if let Some((n, true)) = self.notice.clone() {
            ui.horizontal(|ui| {
                ui.label(RichText::new(format!("\u{2715} {n}")).color(theme::DANGER));
                if ui
                    .add(egui::Button::new("\u{2715}").frame(false))
                    .on_hover_text("Dismiss")
                    .clicked()
                {
                    self.notice = None;
                }
            });
        }
        ui.add_space(8.0);

        egui::ScrollArea::vertical()
            .id_salt("settings")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                let two = ui.available_width() >= 1040.0;
                if two {
                    // Two columns, sections in order: the left one takes sections until it
                    // holds about half the total height (measured last frame), the right one
                    // the rest, so neither side runs much longer than the other.
                    let k = split_point(&self.heights);
                    // leave room for the scroll bar on the right
                    let half = (ui.available_width() - 12.0 - 12.0) / 2.0;
                    ui.horizontal_top(|ui| {
                        for (range, gap) in [(0..k, true), (k..SECTIONS, false)] {
                            ui.allocate_ui_with_layout(
                                Vec2::new(half, 0.0),
                                Layout::top_down(Align::Min),
                                |ui| {
                                    for i in range {
                                        self.block(i, ui, be, &mut d, can_change);
                                    }
                                },
                            );
                            if gap {
                                ui.add_space(12.0);
                            }
                        }
                    });
                } else {
                    for i in 0..SECTIONS {
                        self.block(i, ui, be, &mut d, can_change);
                    }
                }
            });
        if Some(&d) != self.draft.as_ref() {
            self.draft = Some(d);
        }
        self.dialogs(ui, be);
    }

    /// Section `i` (0-based, in display order), recording its height for the column split.
    fn block(
        &mut self,
        i: usize,
        ui: &mut egui::Ui,
        be: &Backend,
        d: &mut Settings,
        can_change: bool,
    ) {
        let y0 = ui.cursor().top();
        match i {
            8 => self.updates(ui, be),
            10 => self.about(ui, can_change),
            _ => {
                ui.add_enabled_ui(can_change, |ui| match i {
                    0 => self.general(ui, d),
                    1 => self.graph(ui, d),
                    2 => self.notifications(ui, be, d),
                    3 => self.alerts(ui, d),
                    4 => self.data_plan(ui, d),
                    5 => self.history(ui, d),
                    6 => self.essentials(ui),
                    7 => self.protection(ui, d),
                    _ => self.virustotal(ui, d),
                });
            }
        }
        self.heights[i] = ui.cursor().top() - y0;
    }

    fn general(&mut self, ui: &mut egui::Ui, d: &mut Settings) {
        section(ui, "01", "General", |ui| {
            match self.autostart {
                Some(Some(on)) => {
                    let mut v = on;
                    if crate::views::toggle(
                        ui,
                        &mut v,
                        "Start with Windows (minimised to the tray)",
                    )
                    .changed()
                    {
                        match crate::autostart::set(v) {
                            Ok(()) => {
                                self.autostart = Some(Some(v));
                                // The startup gate needs Start with Windows (save to apply).
                                if !v {
                                    d.startup_gate = false;
                                }
                            }
                            Err(e) => {
                                self.notice = Some((format!("Start with Windows: {e}"), true))
                            }
                        }
                    }
                }
                _ => {
                    ui.add_enabled_ui(false, |ui| {
                        crate::views::toggle(ui, &mut false, "Start with Windows (Windows only)")
                    });
                }
            }
            ui.horizontal(|ui| {
                row_label(ui, "Bandwidth speed units");
                choice(
                    ui,
                    &mut d.speed_units,
                    &[(SpeedUnits::Bytes, "Bytes/s"), (SpeedUnits::Bits, "Bits/s")],
                );
            });
            crate::views::toggle(ui, &mut d.resolve_hostnames, "Look up DNS names for hosts");
            crate::views::toggle(
                ui,
                &mut d.show_ports,
                "Show connected ports on the Firewall tab",
            );
        });
    }

    fn graph(&mut self, ui: &mut egui::Ui, d: &mut Settings) {
        section(ui, "02", "Graph", |ui| {
            ui.horizontal(|ui| {
                row_label(ui, "Open the graph at");
                egui::ComboBox::from_id_salt("graph-scale")
                    .width(140.0)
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
            crate::views::toggle(ui, &mut d.graph_auto_scale, "Auto-Scale the graph");
        });
    }

    fn notifications(&mut self, ui: &mut egui::Ui, be: &Backend, d: &mut Settings) {
        section(ui, "03", "Notifications", |ui| {
            crate::views::toggle(
                ui,
                &mut d.notifications,
                "Show alert popups (tray notifications)",
            );
            ui.horizontal(|ui| {
                row_label(ui, "Popups disappear after");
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
                row_label(ui, "Snooze alerts for");
                for (label, secs) in SNOOZE_CHOICES {
                    if ui.button(label).clicked() {
                        be.send(Request::SetSnooze {
                            until: Some(now_s() + secs),
                        });
                    }
                }
                if ui
                    .add_enabled(snooze.is_some(), egui::Button::new("Off"))
                    .clicked()
                {
                    be.send(Request::SetSnooze { until: None });
                }
            });
            if let Some(u) = snooze {
                crate::views::badge(
                    ui,
                    &format!("Snoozed until {}", theme::date_time(u)),
                    crate::views::Tone::Warn,
                );
            }
        });
    }

    fn alerts(&mut self, ui: &mut egui::Ui, d: &mut Settings) {
        section(ui, "04", "Alerts", |ui| {
            ui.label(theme::label("Notify me about"));
            egui::Grid::new("alert-kinds")
                .num_columns(2)
                .show(ui, |ui| {
                    for (i, k) in AlertKind::ALL.iter().enumerate() {
                        let mut on = d.alerts.enabled(*k);
                        if crate::views::toggle(ui, &mut on, k.label()).changed() {
                            d.alerts.set(*k, on);
                        }
                        if i % 2 == 1 {
                            ui.end_row();
                        }
                    }
                });
            ui.horizontal(|ui| {
                row_label(ui, "Connectivity must be stable for");
                ui.add(
                    egui::DragValue::new(&mut d.connectivity_debounce_s)
                        .range(0..=120)
                        .suffix(" s"),
                );
            });
        });
    }

    fn data_plan(&mut self, ui: &mut egui::Ui, d: &mut Settings) {
        section(ui, "05", "Data plan", |ui| {
            let p = &mut d.data_plan;
            crate::views::toggle(
                ui,
                &mut p.enabled,
                "Warn me at 75 % and 100 % of a traffic limit",
            );
            ui.add_enabled_ui(p.enabled, |ui| {
                egui::Grid::new("plan")
                    .num_columns(2)
                    .spacing(Vec2::new(12.0, 6.0))
                    .show(ui, |ui| {
                        row_label(ui, "Time period");
                        choice(
                            ui,
                            &mut p.period,
                            &[
                                (PlanPeriod::Day, "Day"),
                                (PlanPeriod::Week, "Week"),
                                (PlanPeriod::Month, "Month"),
                            ],
                        );
                        ui.end_row();
                        match p.period {
                            PlanPeriod::Month => {
                                row_label(ui, "Starts on day");
                                ui.add(egui::DragValue::new(&mut p.start_day).range(1..=31));
                                ui.end_row();
                            }
                            PlanPeriod::Week => {
                                row_label(ui, "Starts on");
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
                        row_label(ui, "Traffic amount");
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
                        row_label(ui, "Traffic type");
                        choice(
                            ui,
                            &mut p.direction,
                            &[
                                (DirFilter::In, "In"),
                                (DirFilter::Out, "Out"),
                                (DirFilter::Both, "In & Out"),
                            ],
                        );
                        ui.end_row();
                    });
                crate::views::toggle(ui, &mut p.exclude_lan, "Exclude local network traffic");
            });
        });
    }

    fn history(&mut self, ui: &mut egui::Ui, d: &mut Settings) {
        section(ui, "06", "History", |ui| {
            let r = &mut d.retention;
            egui::Grid::new("retention")
                .num_columns(2)
                .spacing(Vec2::new(12.0, 6.0))
                .show(ui, |ui| {
                    row_label(ui, "Keep per-minute detail");
                    ui.add(
                        egui::DragValue::new(&mut r.minute_days)
                            .range(1..=90)
                            .suffix(" days"),
                    );
                    ui.end_row();
                    row_label(ui, "Keep hourly history");
                    ui.add(
                        egui::DragValue::new(&mut r.hour_days)
                            .range(1..=3650)
                            .suffix(" days"),
                    );
                    ui.end_row();
                    row_label(ui, "Keep daily history");
                    ui.horizontal(|ui| {
                        let mut forever = r.day_days.is_none();
                        if crate::views::toggle(ui, &mut forever, "Forever").changed() {
                            r.day_days = if forever { None } else { Some(3650) };
                        }
                        if let Some(days) = r.day_days.as_mut() {
                            ui.add(egui::DragValue::new(days).range(30..=36500).suffix(" days"));
                        }
                    });
                    ui.end_row();
                    row_label(ui, "Keep alerts");
                    ui.add(
                        egui::DragValue::new(&mut r.alert_days)
                            .range(1..=3650)
                            .suffix(" days"),
                    );
                    ui.end_row();
                });
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                row_label(ui, "Clear history");
                if ui
                    .add(crate::views::tone_button(
                        "Keep last day",
                        crate::views::Tone::Danger,
                    ))
                    .clicked()
                {
                    self.confirm_clear = Some((now_s() - 86_400, "older than one day"));
                }
                if ui
                    .add(crate::views::tone_button(
                        "Keep last week",
                        crate::views::Tone::Danger,
                    ))
                    .clicked()
                {
                    self.confirm_clear = Some((now_s() - 7 * 86_400, "older than one week"));
                }
            });
        });
    }

    fn essentials(&mut self, ui: &mut egui::Ui) {
        section(ui, "07", "Firewall essentials", |ui| {
            ui.add(
                egui::Label::new(
                    RichText::new(
                        "Always allowed in Ask to Connect and Block All (DNS, DHCP and network detection run in svchost).",
                    )
                    .color(theme::TEXT_SOFT),
                )
                .wrap(),
            );
            let mut remove = None;
            for (i, e) in self.essentials.iter().enumerate() {
                ui.horizontal(|ui| {
                    theme::app_chip(ui, e, 18.0);
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui.button("Remove").clicked() {
                            remove = Some(i);
                        }
                        ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                            ui.add(
                                egui::Label::new(RichText::new(e).font(theme::mono(12.0)))
                                    .truncate()
                                    .show_tooltip_when_elided(false),
                            )
                            .on_hover_text(e);
                        });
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
                        .desired_width(ui.available_width() - 150.0),
                );
                let p = self.new_essential.trim().to_string();
                if ui
                    .add_enabled(
                        cfg!(windows) && !self.browsing,
                        egui::Button::new("Browse\u{2026}"),
                    )
                    .on_hover_text("Pick a program (.exe)")
                    .on_disabled_hover_text("Windows only")
                    .clicked()
                {
                    self.browsing = true;
                    let slot = self.browse.clone();
                    let ctx = ui.ctx().clone();
                    std::thread::spawn(move || {
                        let r = pick_exe();
                        *slot.lock().unwrap_or_else(|e| e.into_inner()) = Some(r);
                        ctx.request_repaint();
                    });
                }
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

    /// 08 Firewall protection (1.2.0): local connections and the startup gate.
    fn protection(&mut self, ui: &mut egui::Ui, d: &mut Settings) {
        let autostart = self.autostart_on();
        section(ui, "08", "Firewall protection", |ui| {
            crate::views::toggle(ui, &mut d.allow_local, "Allow all local connections");
            note(
                ui,
                "Never prompt for or block traffic to this PC, the local network (10/8, \
                 172.16/12, 192.168/16, link-local), multicast and broadcast, in every mode and \
                 even for blocked apps.",
            );
            ui.add_space(6.0);
            ui.add_enabled_ui(autostart, |ui| {
                crate::views::toggle(
                    ui,
                    &mut d.startup_gate,
                    "Block connections at startup until Kraxwire is ready",
                )
                .on_disabled_hover_text("Needs Start with Windows (General).");
            });
            note(
                ui,
                "While Windows starts, and while the Kraxwire service is stopped, only \
                 loopback, DNS, DHCP, Kraxwire and your firewall essentials (and local traffic \
                 if allowed above) may connect, until the service has applied your rules. If \
                 the service cannot start, only that essential traffic works until it does.",
            );
            if !autostart {
                note(ui, "Turn on Start with Windows to use it.");
            }
            ui.add_space(6.0);
            crate::views::toggle(
                ui,
                &mut d.kill_switch,
                "Kill switch: block all connections while the service is stopped",
            );
            note(
                ui,
                "When the Kraxwire service stops (or Windows shuts down with it running), every \
                 connection except loopback is blocked, in every mode and even with the \
                 firewall off, until the service starts again. Uninstalling removes the block.",
            );
        });
    }

    /// 09 Updates (1.2.0): ask the release server for a newer version; Install runs the updater.
    fn updates(&mut self, ui: &mut egui::Ui, be: &Backend) {
        use crate::update::UpdateState;
        let state = self
            .update
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        section(ui, "09", "Updates", |ui| {
            ui.horizontal(|ui| {
                let busy = state == Some(UpdateState::Checking);
                if ui
                    .add_enabled(!busy, egui::Button::new("Check for updates"))
                    .clicked()
                {
                    *self.update.lock().unwrap_or_else(|e| e.into_inner()) =
                        Some(UpdateState::Checking);
                    let slot = self.update.clone();
                    let ctx = ui.ctx().clone();
                    let demo = be.demo();
                    std::thread::spawn(move || {
                        let site = crate::update::site();
                        let r = crate::update::check(crate::web::client(demo).as_mut(), &site);
                        *slot.lock().unwrap_or_else(|e| e.into_inner()) = Some(r);
                        ctx.request_repaint();
                    });
                }
                if busy {
                    ui.spinner();
                }
                if let Some(st) = &state {
                    let c = match st {
                        UpdateState::Available(_) => theme::ACCENT,
                        UpdateState::Error(_) => theme::DANGER,
                        UpdateState::UpToDate(_) => theme::OK,
                        UpdateState::Checking => theme::TEXT_DIM,
                    };
                    ui.label(RichText::new(st.text()).color(c));
                }
            });
            if let Some(UpdateState::Available(v)) = &state {
                if ui
                    .add(crate::views::primary_button(&format!("Install {v}")))
                    .on_hover_text(
                        "Runs kraxwire-update.exe (administrator): it downloads the setup, \
                         checks its SHA-256 and installs it silently, then restarts Kraxwire.",
                    )
                    .clicked()
                {
                    if let Err(e) = crate::update::install() {
                        self.notice = Some((e, true));
                    }
                }
            }
            note(ui, &format!("Release server: {}", crate::update::site()));
        });
    }

    /// 10 VirusTotal (1.2.0): the API key, stored DPAPI-encrypted for this Windows user.
    fn virustotal(&mut self, ui: &mut egui::Ui, d: &mut Settings) {
        section(ui, "10", "VirusTotal", |ui| {
            note(
                ui,
                "Right-click an app (Firewall or Usage) and choose Analyse on VirusTotal. The \
                 free API key from your virustotal.com profile allows 4 lookups a minute.",
            );
            let stored = d
                .vt_key_dpapi
                .as_deref()
                .and_then(crate::secret::unprotect)
                .is_some();
            ui.horizontal(|ui| {
                row_label(
                    ui,
                    if stored {
                        "API key (stored, encrypted)"
                    } else if d.vt_key_dpapi.is_some() {
                        "API key (another user's)"
                    } else {
                        "API key"
                    },
                );
                ui.add(
                    egui::TextEdit::singleline(&mut self.vt_key_input)
                        .password(true)
                        .hint_text(if stored {
                            "\u{2022}\u{2022}\u{2022}\u{2022}"
                        } else {
                            "Paste your key"
                        })
                        .desired_width(220.0),
                );
                let k = self.vt_key_input.trim().to_string();
                if ui
                    .add_enabled(k.len() >= 32, egui::Button::new("Set"))
                    .on_hover_text("Then Save")
                    .clicked()
                {
                    match crate::secret::protect(&k) {
                        Ok(blob) => d.vt_key_dpapi = Some(blob),
                        Err(e) => self.notice = Some((e, true)),
                    }
                    self.vt_key_input.clear();
                }
                if ui
                    .add_enabled(d.vt_key_dpapi.is_some(), egui::Button::new("Remove"))
                    .clicked()
                {
                    d.vt_key_dpapi = None;
                }
            });
        });
    }

    /// 11 About: the mark, "Kraxwire by KruxSYS", version and build line, renderer, rights.
    fn about(&mut self, ui: &mut egui::Ui, can_change: bool) {
        crate::views::card_featured(ui, |ui| {
            ui.set_width(ui.available_width());
            crate::views::section_title(ui, "11", "About");
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                theme::logo(ui, 56.0);
                ui.add_space(8.0);
                ui.vertical(|ui| {
                    ui.label(
                        RichText::new("KRAXWIRE")
                            .font(theme::semibold(20.0))
                            .extra_letter_spacing(1.5),
                    );
                    let mut job = egui::text::LayoutJob::default();
                    let f = |c| egui::TextFormat {
                        font_id: theme::mono(12.5),
                        color: c,
                        ..Default::default()
                    };
                    job.append("by Krux", 0.0, f(theme::TEXT_DIM));
                    job.append("SYS", 0.0, f(theme::ACCENT));
                    ui.label(job);
                    ui.label(
                        RichText::new("Network monitor and firewall for Windows")
                            .color(theme::TEXT_SOFT),
                    );
                });
            });
            ui.add_space(6.0);
            let row = theme::kv_row;
            row(ui, "Version", theme::VERSION, false);
            row(ui, "Build", theme::BUILD_DATE, false);
            row(ui, "Revision", theme::GIT_REV, true);
            row(ui, "Renderer", &self.renderer, false);
            row(
                ui,
                "Rights",
                if can_change {
                    "Administrator (changes allowed)"
                } else {
                    "Read-only (no administrator rights)"
                },
                false,
            );
            ui.horizontal(|ui| {
                ui.add_sized(
                    [86.0, 16.0],
                    egui::Label::new(theme::label("Web").size(10.5)),
                );
                ui.hyperlink_to(
                    RichText::new("kruxsys.com").font(theme::mono(12.0)),
                    "https://kruxsys.com/",
                );
            });
        });
        ui.add_space(12.0);
    }

    fn dialogs(&mut self, ui: &mut egui::Ui, be: &Backend) {
        use crate::views::{confirm, Choice, Kind};
        let Some((before, what)) = self.confirm_clear else {
            return;
        };
        if let Some(c) = confirm(
            ui.ctx(),
            "clear-history",
            "CONFIRM / CLEAR HISTORY",
            "Clear history?",
            &format!("All traffic history {what} will be deleted."),
            None,
            &[("Clear", "", Kind::Danger)],
        ) {
            if c == Choice::Button(0) {
                be.send(Request::ClearHistory { before });
                self.notice = Some(("History cleared.".into(), false));
            }
            self.confirm_clear = None;
        }
    }

    /// A confirmation dialog is open.
    pub fn dialog_open(&self) -> bool {
        self.confirm_clear.is_some()
    }
}

/// A small explanatory line under a setting.
fn note(ui: &mut egui::Ui, text: &str) {
    ui.add(egui::Label::new(RichText::new(text).small().color(theme::TEXT_DIM)).wrap());
}

/// The native "Open" dialog for a program (Windows).
#[cfg(windows)]
fn pick_exe() -> Result<Option<String>, String> {
    kraxwire_win::dialog::pick_exe("Choose an essential program")
}

#[cfg(not(windows))]
fn pick_exe() -> Result<Option<String>, String> {
    Ok(None)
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
