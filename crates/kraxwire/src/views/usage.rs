//! Usage page (features.md U1–U7, U10, U11): Day / Week / Month / Custom periods with ‹ ›
//! navigation, incoming/outgoing/total, Apps / Hosts / Traffic Type breakdowns with bars,
//! direction and WAN/LAN filters, data-plan progress and CSV export.

use eframe::egui::{self, Align, Layout, RichText, Stroke, Vec2};
use kraxwire_core::aggregate::{DirFilter, UsageGroup};
use kraxwire_core::dataplan::{percent_used, period_bounds};
use kraxwire_core::netclass::NetFilter;

use crate::backend::{now_s, period_range, Backend, Period};
use crate::theme;
use crate::views::{card, empty_state, in_out_bar, segmented, tabs, Tone};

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
        // Below ~1100 px the filters and Export go to a second row instead of overflowing.
        let narrow = ui.available_width() < 1060.0;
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
            ui.label(RichText::new(range).font(theme::mono(13.0)));
            if ui
                .add_enabled(self.back > 0, egui::Button::new("\u{203a}"))
                .on_hover_text("Next period")
                .clicked()
            {
                self.back -= 1;
                self.apply(be);
            }
            if !narrow {
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    self.filters(ui, be, &q);
                });
            }
        });
        if narrow {
            ui.horizontal(|ui| {
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    self.filters(ui, be, &q);
                });
            });
        }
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
            // The cached result for this exact query draws at once after a switch.
            (m.usage_matching(&q), m.settings.clone())
        };
        // ---- totals: one readout strip (site `.readouts`), then the data plan (U11)
        ui.horizontal_top(|ui| {
            let (tin, tout) = usage
                .as_ref()
                .map(|u| (u.total_in, u.total_out))
                .unwrap_or((0, 0));
            egui::Frame::new()
                .fill(theme::PANEL)
                .stroke(Stroke::new(1.0, theme::LINE))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 0.0;
                        let cells = [
                            ("\u{2193} In", tin, theme::INCOMING),
                            ("\u{2191} Out", tout, theme::OUTGOING),
                            ("Total", tin + tout, theme::TEXT),
                        ];
                        for (i, (label, v, c)) in cells.into_iter().enumerate() {
                            let r = egui::Frame::new()
                                .inner_margin(egui::Margin::symmetric(14, 8))
                                .show(ui, |ui| {
                                    ui.set_min_width(130.0);
                                    ui.vertical(|ui| {
                                        ui.spacing_mut().item_spacing.y = 2.0;
                                        ui.label(theme::label(label).size(10.5));
                                        ui.label(
                                            RichText::new(theme::bytes(v))
                                                .font(theme::semibold(22.0))
                                                .color(c),
                                        );
                                    });
                                });
                            if i < 2 {
                                let x = r.response.rect.right();
                                ui.painter().line_segment(
                                    [
                                        egui::pos2(x, r.response.rect.top()),
                                        egui::pos2(x, r.response.rect.bottom()),
                                    ],
                                    Stroke::new(1.0, theme::LINE),
                                );
                            }
                        }
                    });
                });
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
                ui.add_space(12.0);
                let w = (ui.available_width() - 26.0).clamp(160.0, 320.0);
                card(ui, |ui| {
                    ui.set_width(w);
                    ui.vertical(|ui| {
                        let pct = percent_used(plan, used);
                        let (word, tone) = if pct >= 100 {
                            ("Limit reached", Tone::Danger)
                        } else if pct >= 75 {
                            ("Nearing limit", Tone::Warn)
                        } else {
                            ("On track", Tone::Ok)
                        };
                        ui.horizontal(|ui| {
                            ui.label(
                                theme::label(format!("Data plan \u{00b7} {:?}", plan.period))
                                    .size(10.5),
                            );
                            let bw = crate::views::badge_width(ui, word);
                            ui.add_space((ui.available_width() - bw).max(0.0));
                            crate::views::badge(ui, word, tone);
                        });
                        let (rect, _) = ui.allocate_exact_size(
                            Vec2::new(ui.available_width(), 6.0),
                            egui::Sense::hover(),
                        );
                        ui.painter().rect_filled(rect, 0, theme::CONTROL);
                        let frac = (pct as f32 / 100.0).min(1.0);
                        ui.painter().rect_filled(
                            egui::Rect::from_min_size(
                                rect.min,
                                Vec2::new(rect.width() * frac, rect.height()),
                            ),
                            0,
                            tone.color(),
                        );
                        ui.label(
                            RichText::new(format!(
                                "{} of {} ({pct}%)",
                                theme::bytes(used),
                                theme::bytes(plan.limit_bytes)
                            ))
                            .font(theme::mono(12.5))
                            .color(tone.color()),
                        );
                    });
                });
            }
        });
        ui.add_space(10.0);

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
            empty_state(ui, "STATE / LOADING", "Loading usage\u{2026}", "", &[]);
            return;
        };
        if u.entries.is_empty() {
            let actions: &[&str] = if self.back > 0 {
                &["Go to today"]
            } else if self.period == Period::Day {
                &["Show this month"]
            } else {
                &[]
            };
            if let Some(i) = empty_state(
                ui,
                "STATE / EMPTY",
                "No traffic recorded for this period",
                "Kraxwire records traffic while its service runs and recording is not paused.",
                actions,
            ) {
                if i == 0 {
                    if self.back > 0 {
                        self.back = 0;
                    } else {
                        self.period = Period::Month;
                    }
                    self.apply(be);
                }
            }
            return;
        }
        let max = u
            .entries
            .iter()
            .map(|e| e.bytes_in + e.bytes_out)
            .max()
            .unwrap_or(1);
        // columns: name | bar | in | out | total (the bar shrinks first, then goes)
        let num_w = 92.0;
        let full_w = ui.available_width() - 20.0;
        let bar_w = (full_w - 3.0 * num_w - 220.0 - 4.0 * 8.0).clamp(0.0, 300.0);
        let name_w = full_w - 3.0 * num_w - bar_w - 4.0 * 8.0;
        ui.horizontal(|ui| {
            ui.add_space(10.0);
            crate::views::cell(ui, name_w, Align::Min, |ui| {
                ui.label(theme::label(["App", "Host", "Traffic type"][gidx]).size(10.5));
            });
            if bar_w > 40.0 {
                crate::views::cell(ui, bar_w, Align::Min, |_| {});
            }
            for h in ["\u{2193} In", "\u{2191} Out", "Total"] {
                crate::views::cell(ui, num_w, Align::Max, |ui| {
                    ui.label(theme::label(h).size(10.5));
                });
            }
        });
        egui::ScrollArea::vertical()
            .id_salt("usage-list")
            .auto_shrink([false, false])
            .show_rows(ui, theme::ROW_H, u.entries.len(), |ui, range| {
                for e in &u.entries[range] {
                    let row = crate::views::list_row(
                        ui,
                        ui.scope_id().with(("usage-row", &e.key)),
                        false,
                        |ui| {
                            crate::views::cell(ui, name_w, Align::Min, |ui| {
                                if q.group == UsageGroup::App {
                                    theme::app_chip(ui, &e.key, 20.0);
                                    ui.add(
                                        egui::Label::new(theme::app_name(&e.key))
                                            .truncate()
                                            .show_tooltip_when_elided(false),
                                    )
                                    .on_hover_text(&e.key);
                                } else {
                                    let label = e.label.clone().unwrap_or_else(|| e.key.clone());
                                    let hover = if label != e.key {
                                        format!("{label}\n{}", e.key)
                                    } else {
                                        label.clone()
                                    };
                                    ui.add(
                                        egui::Label::new(&label)
                                            .truncate()
                                            .show_tooltip_when_elided(false),
                                    )
                                    .on_hover_text(hover);
                                }
                            });
                            if bar_w > 40.0 {
                                crate::views::cell(ui, bar_w, Align::Min, |ui| {
                                    in_out_bar(ui, bar_w - 8.0, e.bytes_in, e.bytes_out, max);
                                });
                            }
                            for (v, c) in [
                                (e.bytes_in, theme::INCOMING),
                                (e.bytes_out, theme::OUTGOING),
                                (e.bytes_in + e.bytes_out, theme::TEXT),
                            ] {
                                crate::views::cell(ui, num_w, Align::Max, |ui| {
                                    ui.label(
                                        RichText::new(theme::bytes(v))
                                            .font(theme::mono(12.5))
                                            .color(c),
                                    );
                                });
                            }
                        },
                    );
                    // 1.2.0: an app row can be analysed on VirusTotal (right click); 1.4.0: and
                    // opened in the Inspector (double click or right click).
                    if q.group == UsageGroup::App {
                        if row.double_clicked() {
                            be.inspect(&e.key);
                        }
                        let file = kraxwire_core::rules::is_file_key(&e.key);
                        row.context_menu(|ui| {
                            if ui.button("Inspect connections").clicked() {
                                be.inspect(&e.key);
                                ui.close();
                            }
                            if file && ui.button("Analyse on VirusTotal").clicked() {
                                be.vt_analyse(&e.key);
                                ui.close();
                            }
                        });
                    }
                }
            });
    }

    /// Direction and WAN/LAN filters and Export as CSV (laid out right to left).
    fn filters(
        &mut self,
        ui: &mut egui::Ui,
        be: &Backend,
        q: &kraxwire_core::aggregate::UsageQuery,
    ) {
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
    }

    /// Write the current breakdown to `Documents\Kraxwire usage <from>.csv` (or the working
    /// directory) and say where.
    fn export_csv(&self, be: &Backend) -> String {
        let (u, q) = {
            let m = be.model();
            let q = be.wants().usage;
            (m.usage_matching(&q), q)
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
