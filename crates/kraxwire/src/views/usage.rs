//! Usage page (features.md U1–U7, U10, U11): Day / Week / Month / Custom periods with ‹ ›
//! navigation, incoming/outgoing/total, Apps / Hosts / Traffic Type breakdowns with bars,
//! direction and WAN/LAN filters, data-plan progress and CSV export.

use eframe::egui::{self, Align, Layout, RichText, Vec2};
use kraxwire_core::aggregate::{DirFilter, UsageGroup};
use kraxwire_core::dataplan::{percent_used, period_bounds};
use kraxwire_core::netclass::NetFilter;

use crate::backend::{now_s, period_range, Backend, Period};
use crate::theme;
use crate::views::{card, empty, in_out_bar, segmented, tabs};

pub struct UsageView {
    pub period: Period,
    pub back: i32,
    pub custom_days: u32,
    pub notice: Option<String>,
}

impl Default for UsageView {
    fn default() -> Self {
        UsageView {
            period: Period::Day,
            back: 0,
            custom_days: 30,
            notice: None,
        }
    }
}

impl UsageView {
    fn apply(&self, be: &Backend) {
        let (from, to) = period_range(self.period, self.back, now_s());
        be.set_wants(|w| {
            w.usage.from = from;
            w.usage.to = to;
        });
    }

    pub fn ui(&mut self, ui: &mut egui::Ui, be: &Backend) {
        let w = be.wants();
        let q = w.usage.clone();
        ui.horizontal(|ui| {
            let idx = match self.period {
                Period::Day => 0,
                Period::Week => 1,
                Period::Month => 2,
                Period::Custom(_) => 3,
            };
            if let Some(i) = segmented(ui, &["Day", "Week", "Month", "Custom"], idx) {
                self.period = [
                    Period::Day,
                    Period::Week,
                    Period::Month,
                    Period::Custom(self.custom_days),
                ][i];
                self.back = 0;
                self.apply(be);
            }
            if let Period::Custom(_) = self.period {
                let mut d = self.custom_days;
                if ui
                    .add(egui::DragValue::new(&mut d).range(1..=365).suffix(" days"))
                    .changed()
                {
                    self.custom_days = d;
                    self.period = Period::Custom(d);
                    self.apply(be);
                }
            }
            ui.add_space(12.0);
            if ui
                .button("\u{2039}")
                .on_hover_text("Previous period")
                .clicked()
            {
                self.back += 1;
                self.apply(be);
            }
            let range = format!("{} \u{2013} {}", theme::date(q.from), theme::date(q.to - 1));
            ui.label(RichText::new(range).font(theme::medium(14.0)));
            if ui
                .add_enabled(self.back > 0, egui::Button::new("\u{203a}"))
                .on_hover_text("Next period")
                .clicked()
            {
                self.back -= 1;
                self.apply(be);
            }
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if ui.button("Export as CSV").clicked() {
                    self.notice = Some(self.export_csv(be));
                }
                let net_idx = match q.net {
                    NetFilter::Both => 0,
                    NetFilter::Wan => 1,
                    NetFilter::Lan => 2,
                };
                egui::ComboBox::from_id_salt("net")
                    .selected_text(["WAN & LAN", "WAN", "LAN"][net_idx])
                    .show_ui(ui, |ui| {
                        for (i, n) in [NetFilter::Both, NetFilter::Wan, NetFilter::Lan]
                            .into_iter()
                            .enumerate()
                        {
                            if ui
                                .selectable_label(i == net_idx, ["WAN & LAN", "WAN", "LAN"][i])
                                .clicked()
                            {
                                be.set_wants(|w| w.usage.net = n);
                            }
                        }
                    });
                let dir_idx = match q.direction {
                    DirFilter::Both => 0,
                    DirFilter::In => 1,
                    DirFilter::Out => 2,
                };
                let dir_labels = ["Incoming & Outgoing", "Incoming", "Outgoing"];
                egui::ComboBox::from_id_salt("dir")
                    .selected_text(dir_labels[dir_idx])
                    .show_ui(ui, |ui| {
                        for (i, d) in [DirFilter::Both, DirFilter::In, DirFilter::Out]
                            .into_iter()
                            .enumerate()
                        {
                            if ui.selectable_label(i == dir_idx, dir_labels[i]).clicked() {
                                be.set_wants(|w| w.usage.direction = d);
                            }
                        }
                    });
            });
        });
        if let Some(n) = self.notice.clone() {
            ui.horizontal(|ui| {
                ui.label(RichText::new(n).color(theme::TEXT_DIM));
                if ui.small_button("\u{2715}").clicked() {
                    self.notice = None;
                }
            });
        }
        ui.add_space(8.0);

        let (usage, settings) = {
            let m = be.model();
            (m.usage.clone(), m.settings.clone())
        };
        // ---- totals
        ui.horizontal(|ui| {
            let (tin, tout) = usage
                .as_ref()
                .map(|u| (u.total_in, u.total_out))
                .unwrap_or((0, 0));
            for (label, v, c) in [
                ("INCOMING", tin, theme::INCOMING),
                ("OUTGOING", tout, theme::OUTGOING),
                ("TOTAL", tin + tout, theme::TEXT),
            ] {
                card(ui, |ui| {
                    ui.vertical(|ui| {
                        ui.set_min_width(170.0);
                        ui.label(
                            RichText::new(label)
                                .font(theme::condensed(12.5))
                                .color(theme::TEXT_DIM),
                        );
                        ui.label(
                            RichText::new(theme::bytes(v))
                                .font(theme::heading(26.0))
                                .color(c),
                        );
                    });
                });
            }
            // data plan (U11)
            if let Some(s) = settings.as_ref().filter(|s| s.data_plan.enabled) {
                let plan = &s.data_plan;
                let (from, _) = period_bounds(
                    plan,
                    now_s(),
                    theme::local(now_s()).offset().local_minus_utc(),
                );
                let used = if q.from <= from {
                    usage
                        .as_ref()
                        .map(|u| u.total_in + u.total_out)
                        .unwrap_or(0)
                } else {
                    0
                };
                card(ui, |ui| {
                    ui.vertical(|ui| {
                        ui.set_min_width(240.0);
                        ui.label(
                            RichText::new(
                                format!("DATA PLAN \u{00b7} {:?}", plan.period).to_uppercase(),
                            )
                            .font(theme::condensed(12.5))
                            .color(theme::TEXT_DIM),
                        );
                        let pct = percent_used(plan, used);
                        let frac = (pct as f32 / 100.0).min(1.0);
                        ui.add(
                            egui::ProgressBar::new(frac)
                                .fill(if pct >= 100 {
                                    theme::DANGER
                                } else if pct >= 75 {
                                    theme::WARN
                                } else {
                                    theme::ACCENT
                                })
                                .text(format!(
                                    "{} of {} ({pct}%)",
                                    theme::bytes(used),
                                    theme::bytes(plan.limit_bytes)
                                )),
                        );
                    })
                });
            }
        });
        ui.add_space(8.0);

        // ---- breakdown
        let gidx = match q.group {
            UsageGroup::App => 0,
            UsageGroup::Host => 1,
            UsageGroup::TrafficType => 2,
        };
        if let Some(i) = tabs(ui, &["Apps", "Hosts", "Traffic Type"], gidx) {
            be.set_wants(|w| {
                w.usage.group = [UsageGroup::App, UsageGroup::Host, UsageGroup::TrafficType][i]
            });
        }
        ui.add_space(4.0);
        let Some(u) = usage else {
            empty(ui, "Loading\u{2026}");
            return;
        };
        if u.entries.is_empty() {
            empty(ui, "No traffic in this period.");
            return;
        }
        let max = u
            .entries
            .iter()
            .map(|e| e.bytes_in + e.bytes_out)
            .max()
            .unwrap_or(1);
        egui::ScrollArea::vertical()
            .id_salt("usage-list")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                egui::Grid::new("usage-grid")
                    .num_columns(5)
                    .striped(true)
                    .spacing(Vec2::new(14.0, 8.0))
                    .show(ui, |ui| {
                        for h in ["", "", "Incoming", "Outgoing", "Total"] {
                            ui.label(RichText::new(h).small().color(theme::TEXT_DIM));
                        }
                        ui.end_row();
                        for e in &u.entries {
                            ui.horizontal(|ui| {
                                ui.set_min_width(280.0);
                                if q.group == UsageGroup::App {
                                    theme::app_chip(ui, &e.key, 20.0);
                                    ui.label(theme::app_name(&e.key)).on_hover_text(&e.key);
                                } else {
                                    let label = e.label.clone().unwrap_or_else(|| e.key.clone());
                                    let r = ui.label(&label);
                                    if label != e.key {
                                        r.on_hover_text(&e.key);
                                    }
                                }
                            });
                            in_out_bar(ui, 260.0, e.bytes_in, e.bytes_out, max);
                            ui.label(
                                RichText::new(theme::bytes(e.bytes_in))
                                    .font(theme::condensed(13.0))
                                    .color(theme::INCOMING),
                            );
                            ui.label(
                                RichText::new(theme::bytes(e.bytes_out))
                                    .font(theme::condensed(13.0))
                                    .color(theme::OUTGOING),
                            );
                            ui.label(
                                RichText::new(theme::bytes(e.bytes_in + e.bytes_out))
                                    .font(theme::condensed(13.0)),
                            );
                            ui.end_row();
                        }
                    });
            });
    }

    /// Write the current breakdown to `Documents\Kraxwire usage <from>.csv` (or the working
    /// directory) and say where.
    fn export_csv(&self, be: &Backend) -> String {
        let (u, q) = {
            let m = be.model();
            (m.usage.clone(), be.wants().usage)
        };
        let Some(u) = u else {
            return "Nothing to export yet.".into();
        };
        let mut out = String::from("key,label,bytes_in,bytes_out,total\n");
        for e in &u.entries {
            let esc = |s: &str| format!("\"{}\"", s.replace('"', "\"\""));
            out.push_str(&format!(
                "{},{},{},{},{}\n",
                esc(&e.key),
                esc(e.label.as_deref().unwrap_or("")),
                e.bytes_in,
                e.bytes_out,
                e.bytes_in + e.bytes_out
            ));
        }
        let dir = std::env::var_os("USERPROFILE")
            .or_else(|| std::env::var_os("HOME"))
            .map(std::path::PathBuf::from)
            .map(|h| {
                let d = h.join("Documents");
                if d.is_dir() {
                    d
                } else {
                    h
                }
            })
            .unwrap_or_else(|| std::path::PathBuf::from("."));
        let name = format!(
            "Kraxwire usage {} {:?}.csv",
            theme::local(q.from).format("%Y-%m-%d"),
            q.group
        );
        let path = dir.join(name);
        match std::fs::write(&path, out) {
            Ok(()) => format!("Exported {} rows to {}", u.entries.len(), path.display()),
            Err(e) => format!("Export failed: {e}"),
        }
    }
}
