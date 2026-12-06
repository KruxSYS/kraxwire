//! Alerts page (features.md A20–A22): list grouped Today / Yesterday / Older with a type icon,
//! unread in bold, filters by type, severity and unread, mark read/unread, mark all read,
//! delete, and a detail pane.

use eframe::egui::{self, Align, Color32, Layout, RichText, Sense, Vec2};
use kraxwire_core::alerts::{Alert, AlertKind, AlertSel, Severity};
use kraxwire_core::ipc::Request;

use crate::backend::{now_s, Backend};
use crate::theme;
use crate::views::{card, Tone};

#[derive(Default)]
pub struct AlertsView {
    selected: Option<i64>,
    /// Scroll the selected row into view on the next frame (set by [`AlertsView::select`]).
    scroll_to_selected: bool,
    confirm_delete_all: bool,
    /// Esc closed the detail pane: do not fall back to the newest alert.
    selection_cleared: bool,
}

/// Colour and short glyph per alert type (stand-in for GlassWire's per-type icons).
pub fn kind_style(k: AlertKind) -> (Color32, &'static str) {
    match k {
        AlertKind::FirstNetworkActivity => (theme::ACCENT, "\u{2605}"),
        AlertKind::AppInfoChanged => (theme::WARN, "\u{21bb}"),
        AlertKind::SystemFileChanged => (theme::DANGER, "\u{2691}"),
        AlertKind::DeviceListChanged => (theme::TEXT_DIM, "\u{2302}"),
        AlertKind::AwayReport => (theme::TEXT_DIM, "\u{263e}"),
        AlertKind::ArpChanged => (theme::DANGER, "\u{26a0}"),
        AlertKind::DataPlan => (theme::WARN, "\u{25d4}"),
        AlertKind::ProxyChanged => (theme::WARN, "\u{21c4}"),
        AlertKind::DnsServersChanged => (theme::WARN, "\u{2261}"),
        AlertKind::InternetAccess => (theme::TEXT_DIM, "\u{25cf}"),
        AlertKind::RdpSession => (theme::WARN, "\u{25a3}"),
        AlertKind::SecuritySettings => (theme::DANGER, "\u{25c6}"),
        AlertKind::AskToConnect => (theme::WARN, "?"),
        AlertKind::InternetState => (theme::ACCENT, "\u{25cf}"),
    }
}

fn icon(ui: &mut egui::Ui, k: AlertKind, size: f32) {
    let (c, g) = kind_style(k);
    let (r, _) = ui.allocate_exact_size(Vec2::splat(size), Sense::hover());
    ui.painter().rect(
        r,
        0,
        c.gamma_multiply(0.16),
        egui::Stroke::new(1.0, c.gamma_multiply(0.45)),
        egui::StrokeKind::Inside,
    );
    ui.painter().text(
        r.center(),
        egui::Align2::CENTER_CENTER,
        g,
        egui::FontId::proportional(size * 0.55),
        c,
    );
}

fn group_of(ts: i64, now: i64) -> &'static str {
    let day = |t: i64| theme::local(t).date_naive();
    let d = day(now) - day(ts);
    match d.num_days() {
        0 => "Today",
        1 => "Yesterday",
        _ => "Older",
    }
}

impl AlertsView {
    pub fn ui(&mut self, ui: &mut egui::Ui, be: &Backend) {
        let (alerts, unread, can_change) = {
            let m = be.model();
            (m.alerts.clone(), m.unread, m.can_change)
        };
        let w = be.wants();
        let q = w.alerts.clone();

        ui.horizontal(|ui| {
            ui.label(theme::label("ALERTS").color(theme::ACCENT));
            ui.label(
                RichText::new(format!("{unread} unread"))
                    .font(theme::mono(13.0))
                    .color(if unread > 0 {
                        theme::TEXT
                    } else {
                        theme::TEXT_DIM
                    }),
            );
            ui.add_space(12.0);
            let kind_label = q.kind.map(|k| k.label()).unwrap_or("All alert types");
            egui::ComboBox::from_id_salt("alert-kind")
                .selected_text(kind_label)
                .width(220.0)
                .show_ui(ui, |ui| {
                    if ui
                        .selectable_label(q.kind.is_none(), "All alert types")
                        .clicked()
                    {
                        be.set_wants(|w| w.alerts.kind = None);
                    }
                    for k in AlertKind::ALL {
                        if ui.selectable_label(q.kind == Some(k), k.label()).clicked() {
                            be.set_wants(|w| w.alerts.kind = Some(k));
                        }
                    }
                });
            let sev_label = match q.severity {
                None => "All severities",
                Some(Severity::Important) => "Important",
                Some(Severity::Log) => "Logs",
            };
            egui::ComboBox::from_id_salt("alert-sev")
                .selected_text(sev_label)
                .show_ui(ui, |ui| {
                    for (s, l) in [
                        (None, "All severities"),
                        (Some(Severity::Important), "Important"),
                        (Some(Severity::Log), "Logs"),
                    ] {
                        if ui.selectable_label(q.severity == s, l).clicked() {
                            be.set_wants(|w| w.alerts.severity = s);
                        }
                    }
                });
            let mut unread_only = q.unread_only;
            if crate::views::toggle(ui, &mut unread_only, "Unread only").changed() {
                be.set_wants(|w| w.alerts.unread_only = unread_only);
            }
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if ui
                    .add_enabled(
                        can_change,
                        crate::views::tone_button("Delete all", Tone::Danger),
                    )
                    .on_disabled_hover_text("Needs administrator rights")
                    .clicked()
                {
                    self.confirm_delete_all = true;
                }
                if ui.button("Mark all as read").clicked() {
                    be.send(Request::MarkAlerts {
                        sel: AlertSel::All,
                        read: true,
                    });
                }
            });
        });
        ui.add_space(6.0);

        if alerts.is_empty() {
            let filtered = q.kind.is_some() || q.severity.is_some() || q.unread_only;
            if filtered {
                if crate::views::empty_state(
                    ui,
                    "STATE / EMPTY",
                    "No alerts match these filters",
                    "Other alerts are hidden by the type, severity or unread filter.",
                    &["Clear filters"],
                ) == Some(0)
                {
                    be.set_wants(|w| {
                        w.alerts.kind = None;
                        w.alerts.severity = None;
                        w.alerts.unread_only = false;
                    });
                }
            } else {
                crate::views::empty_state(
                    ui,
                    "STATE / EMPTY",
                    "No alerts yet",
                    "Kraxwire lists apps that use the network for the first time, changed apps, \
                     data plan warnings and changes to your network and security settings here.",
                    &[],
                );
            }
            self.dialogs(ui, be);
            return;
        }
        let now = now_s();
        // The newest alert is shown (and highlighted) until another is picked or Esc closes it.
        if !self.selection_cleared
            && self
                .selected
                .is_none_or(|id| !alerts.iter().any(|a| a.id == id))
        {
            self.selected = alerts.first().map(|a| a.id);
        }
        // Fixed rectangles (as the Firewall tab since M11): a long path or hash in the detail
        // pane can no longer widen it past the window and push the status bar out of view.
        let full = ui.available_rect_before_wrap();
        let detail_w = (full.width() * 0.38).clamp(280.0, 460.0);
        let list_rect = egui::Rect::from_min_size(
            full.min,
            Vec2::new(full.width() - detail_w - 10.0, full.height()),
        );
        let pane_rect = egui::Rect::from_min_size(
            egui::pos2(full.right() - detail_w, full.top()),
            Vec2::new(detail_w, full.height()),
        );
        ui.allocate_rect(full, Sense::hover());
        {
            ui.scope_builder(
                egui::UiBuilder::new()
                    .max_rect(list_rect)
                    .layout(Layout::top_down(Align::Min)),
                |ui| {
                    egui::ScrollArea::vertical()
                        .id_salt("alerts-list")
                        .auto_shrink([false, false])
                        .show(ui, |ui| {
                            let mut group = "";
                            for a in &alerts {
                                let g = group_of(a.ts, now);
                                if g != group {
                                    group = g;
                                    ui.add_space(6.0);
                                    ui.label(theme::label(g));
                                }
                                if self.row(ui, a) {
                                    self.selected = Some(a.id);
                                    self.selection_cleared = false;
                                    if !a.read {
                                        be.send(Request::MarkAlerts {
                                            sel: AlertSel::Ids(vec![a.id]),
                                            read: true,
                                        });
                                    }
                                }
                            }
                        });
                },
            );
            ui.scope_builder(
                egui::UiBuilder::new()
                    .max_rect(pane_rect)
                    .layout(Layout::top_down(Align::Min)),
                |ui| {
                    ui.set_clip_rect(pane_rect.intersect(ui.clip_rect()));
                    ui.set_max_width(detail_w);
                    let sel = self
                        .selected
                        .and_then(|id| alerts.iter().find(|a| a.id == id))
                        .or_else(|| alerts.first().filter(|_| !self.selection_cleared));
                    if let Some(a) = sel {
                        self.detail(ui, be, a, can_change);
                    } else {
                        crate::views::empty_state(
                            ui,
                            "ALERT / NONE",
                            "No alert selected",
                            "Select an alert in the list to see its details.",
                            &[],
                        );
                    }
                },
            );
        }
        self.dialogs(ui, be);
    }

    /// Select an alert (a clicked toast) and bring its row into view.
    pub fn select(&mut self, id: i64) {
        self.selected = Some(id);
        self.selection_cleared = false;
        self.scroll_to_selected = true;
    }

    fn row(&mut self, ui: &mut egui::Ui, a: &Alert) -> bool {
        let selected = self.selected == Some(a.id);
        let scroll = selected && self.scroll_to_selected;
        let resp = crate::views::list_row(
            ui,
            ui.scope_id().with(("alert-row", a.id)),
            selected,
            |ui| {
                // unread: cyan LED and a SemiBold title (not colour alone)
                if !a.read {
                    crate::views::led(ui, theme::ACCENT);
                } else {
                    // same width as the LED, so read and unread rows line up
                    ui.allocate_exact_size(Vec2::splat(10.0), Sense::hover());
                }
                icon(ui, a.kind, 26.0);
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let when = if group_of(a.ts, now_s()) == "Older" {
                        theme::date_time(a.ts)
                    } else {
                        theme::hm(a.ts)
                    };
                    ui.label(
                        RichText::new(when)
                            .font(theme::mono(11.5))
                            .color(theme::TEXT_DIM),
                    );
                    ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                        ui.vertical(|ui| {
                            ui.spacing_mut().item_spacing.y = 0.0;
                            let title = RichText::new(&a.title).font(if a.read {
                                egui::FontId::proportional(14.0)
                            } else {
                                theme::semibold(14.0)
                            });
                            let mut head = a.title.clone();
                            if let Some(app) = &a.app {
                                head.push_str(" \u{00b7} ");
                                head.push_str(&theme::app_name(app));
                            }
                            ui.horizontal(|ui| {
                                ui.add(
                                    egui::Label::new(if a.read {
                                        title.color(theme::TEXT_SOFT)
                                    } else {
                                        title
                                    })
                                    .truncate()
                                    .show_tooltip_when_elided(false),
                                )
                                .on_hover_text(&head);
                                if let Some(app) = &a.app {
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(theme::app_name(app))
                                                .font(theme::mono(11.5))
                                                .color(theme::TEXT_DIM),
                                        )
                                        .truncate(),
                                    );
                                }
                            });
                            ui.add(
                                egui::Label::new(
                                    RichText::new(&a.body).small().color(theme::TEXT_DIM),
                                )
                                .truncate()
                                .show_tooltip_when_elided(false),
                            )
                            .on_hover_text(&a.body);
                        });
                    });
                });
            },
        );
        if scroll {
            resp.scroll_to_me(Some(Align::Center));
            self.scroll_to_selected = false;
        }
        resp.clicked()
    }

    fn detail(&mut self, ui: &mut egui::Ui, be: &Backend, a: &Alert, can_change: bool) {
        card(ui, |ui| {
            ui.set_min_size(Vec2::new(ui.available_width(), 200.0));
            crate::views::panel_label(ui, "ALERT /", a.kind.label(), None);
            ui.add_space(2.0);
            ui.horizontal(|ui| {
                icon(ui, a.kind, 34.0);
                ui.vertical(|ui| {
                    ui.add(
                        egui::Label::new(RichText::new(&a.title).font(theme::semibold(18.0)))
                            .wrap(),
                    );
                    ui.label(
                        RichText::new(format!(
                            "{} \u{00b7} {} \u{00b7} {}",
                            theme::date_time(a.ts),
                            a.kind.label(),
                            match a.severity {
                                Severity::Important => "Important",
                                Severity::Log => "Log",
                            }
                        ))
                        .font(theme::mono(11.0))
                        .color(theme::TEXT_DIM),
                    );
                });
            });
            ui.add_space(8.0);
            ui.add(egui::Label::new(RichText::new(&a.body).color(theme::TEXT_SOFT)).wrap());
            ui.add_space(8.0);
            if let Some(app) = &a.app {
                ui.horizontal(|ui| {
                    theme::app_chip(ui, app, 20.0);
                    ui.label(RichText::new(theme::app_name(app)).small());
                });
                theme::kv_row(ui, "App", app, kraxwire_core::rules::is_file_key(app));
            }
            if let Some(h) = &a.host {
                theme::kv_row(ui, "Host", h, false);
            }
            if let serde_json::Value::Object(map) = &a.data {
                for (k, v) in map {
                    if v.is_null() || (k == "path" && a.app.is_some()) {
                        continue;
                    }
                    let text = match v {
                        serde_json::Value::String(s) => s.clone(),
                        other => other.to_string(),
                    };
                    let copy = matches!(k.as_str(), "path" | "sha256" | "old" | "new");
                    theme::kv_row(ui, k, &text, copy);
                }
            }
            ui.add_space(10.0);
            ui.horizontal(|ui| {
                if ui
                    .button(if a.read {
                        "Mark as unread"
                    } else {
                        "Mark as read"
                    })
                    .clicked()
                {
                    be.send(Request::MarkAlerts {
                        sel: AlertSel::Ids(vec![a.id]),
                        read: !a.read,
                    });
                }
                if ui
                    .add_enabled(
                        can_change,
                        crate::views::tone_button("Delete alert", Tone::Danger),
                    )
                    .on_disabled_hover_text("Needs administrator rights")
                    .clicked()
                {
                    be.send(Request::DeleteAlerts {
                        sel: AlertSel::Ids(vec![a.id]),
                    });
                    self.selected = None;
                }
            });
        });
    }

    fn dialogs(&mut self, ui: &mut egui::Ui, be: &Backend) {
        use crate::views::{confirm, Choice, Kind};
        if !self.confirm_delete_all {
            return;
        }
        if let Some(c) = confirm(
            ui.ctx(),
            "alerts-delete-all",
            "CONFIRM / DELETE",
            "Delete all alerts?",
            "Every stored alert will be removed.",
            None,
            &[("Delete", "", Kind::Danger)],
        ) {
            if c == Choice::Button(0) {
                be.send(Request::DeleteAlerts { sel: AlertSel::All });
                self.selected = None;
            }
            self.confirm_delete_all = false;
        }
    }

    /// A confirmation dialog is open.
    pub fn dialog_open(&self) -> bool {
        self.confirm_delete_all
    }

    /// An alert is selected (its detail pane is open).
    pub fn has_selection(&self) -> bool {
        self.selected.is_some()
    }

    /// Close the detail pane (Esc); it stays empty until a row is clicked.
    pub fn clear_selection(&mut self) {
        self.selected = None;
        self.selection_cleared = true;
    }
}
