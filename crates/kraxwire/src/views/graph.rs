//! Graph page (features.md G1–G11, G15): live and historical incoming/outgoing areas, scale
//! selector, Apps / Traffic / Hosts filters, hover bubble with the active apps, pause,
//! auto-scale and the list of apps with their current rates.

use eframe::egui::{self, Align, Align2, Layout, Pos2, Rect, RichText, Sense, Shape, Stroke, Vec2};
use kraxwire_core::aggregate::{GraphFilter, GraphScale, UsageGroup};
use kraxwire_core::netclass::NetFilter;
use kraxwire_core::traffic_type::TrafficType;

use crate::backend::{now_s, Backend};
use crate::theme;
use crate::views::{segmented, tabs};

pub struct GraphView {
    pub auto_scale: bool,
    /// Manual scale (bytes/s) when auto-scale is off.
    pub manual_max: f64,
}

impl Default for GraphView {
    fn default() -> Self {
        GraphView {
            auto_scale: true,
            manual_max: 1024.0 * 1024.0,
        }
    }
}

const SCALES: [(GraphScale, &str); 5] = [
    (GraphScale::Min5, "5 Minutes"),
    (GraphScale::Hours3, "3 Hours"),
    (GraphScale::Hours24, "24 Hours"),
    (GraphScale::Week, "Week"),
    (GraphScale::Month, "Month"),
];

/// "Nice" axis maximum ≥ v bytes/s: 1, 2, 2.5 or 5 × 10^n in the binary unit the labels use
/// (B, KB, MB, GB), so the four grid lines get round labels.
pub fn nice_max(v: f64) -> f64 {
    if v <= 0.0 {
        return 1024.0;
    }
    let mut unit = 1.0;
    while v / unit >= 1000.0 && unit < 1024f64.powi(4) {
        unit *= 1024.0;
    }
    let m = v / unit;
    let exp = m.log10().floor();
    let base = 10f64.powf(exp);
    for f in [1.0, 2.0, 2.5, 5.0, 10.0] {
        if f * base >= m {
            return f * base * unit;
        }
    }
    10.0 * base * unit
}

impl GraphView {
    pub fn ui(&mut self, ui: &mut egui::Ui, be: &Backend) {
        let wants = be.wants();
        let bits = be
            .model()
            .settings
            .as_ref()
            .is_some_and(|s| s.speed_units == kraxwire_core::settings::SpeedUnits::Bits);

        // ---- toolbar: filter groups (left), scales + pause + auto-scale (right)
        ui.horizontal(|ui| {
            let side_idx = match wants.side {
                UsageGroup::App => 0,
                UsageGroup::TrafficType => 1,
                UsageGroup::Host => 2,
            };
            if let Some(i) = tabs(ui, &["Apps", "Traffic", "Hosts"], side_idx) {
                be.set_wants(|w| {
                    w.side = [UsageGroup::App, UsageGroup::TrafficType, UsageGroup::Host][i];
                    w.filter = GraphFilter::default();
                });
            }
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                crate::views::toggle(ui, &mut self.auto_scale, "Auto-Scale")
                    .on_hover_text("Turn Auto-Scale off to set the desired graph scale manually");
                if !self.auto_scale {
                    let mut mb = self.manual_max / (1024.0 * 1024.0);
                    ui.add(
                        egui::DragValue::new(&mut mb)
                            .range(0.01..=10_000.0)
                            .speed(0.05)
                            .suffix(" MB/s"),
                    );
                    self.manual_max = mb * 1024.0 * 1024.0;
                }
                let paused = wants.paused_at.is_some();
                let label = if paused {
                    "\u{25b6} Resume"
                } else {
                    "\u{2016} Pause"
                };
                // Fixed width: "Resume" is wider than "Pause", and the scale buttons to the
                // left must not jump when the label changes.
                if ui
                    .add(egui::Button::selectable(paused, label).min_size(Vec2::new(84.0, 0.0)))
                    .on_hover_text(if paused {
                        "Unpause the graph"
                    } else {
                        "Pause the graph"
                    })
                    .clicked()
                {
                    be.set_wants(|w| {
                        w.paused_at = if paused { None } else { Some(now_s() - 1) };
                    });
                }
                ui.add_space(12.0);
                let active = SCALES
                    .iter()
                    .position(|(s, _)| *s == wants.scale)
                    .unwrap_or(0);
                let labels: Vec<&str> = SCALES.iter().map(|(_, l)| *l).collect();
                // right_to_left: add the selector as one unit
                ui.allocate_ui_with_layout(
                    Vec2::new(420.0, 26.0),
                    Layout::left_to_right(Align::Center),
                    |ui| {
                        if let Some(i) = segmented(ui, &labels, active) {
                            be.set_wants(|w| {
                                w.scale = SCALES[i].0;
                                if w.paused_at.is_some() {
                                    w.paused_at = Some(now_s() - 1);
                                }
                            });
                        }
                    },
                );
            });
        });
        ui.add_space(6.0);

        let avail = ui.available_size();
        let list_w = 250.0;
        // FIG.02 (the app table) takes about two fifths of the height.
        let rates_h = (avail.y * 0.4).clamp(170.0, 360.0);
        ui.horizontal_top(|ui| {
            // ---- left column: filter list for the visible span
            ui.allocate_ui_with_layout(
                Vec2::new(list_w, avail.y),
                Layout::top_down(Align::Min),
                |ui| {
                    ui.set_min_size(Vec2::new(list_w, avail.y));
                    self.filter_list(ui, be, &wants);
                },
            );
            ui.add_space(8.0);
            ui.vertical(|ui| {
                let graph_size =
                    Vec2::new(ui.available_width(), (avail.y - rates_h - 8.0).max(160.0));
                self.canvas(ui, be, graph_size, &wants, bits);
                ui.add_space(8.0);
                self.app_table(ui, be, &wants, rates_h);
            });
        });
    }

    fn filter_list(&mut self, ui: &mut egui::Ui, be: &Backend, w: &crate::backend::Wants) {
        let (entries, wan, lan) = be
            .model()
            .side_for(w.side)
            .map(|u| (u.entries.clone(), u.wan_bytes, u.lan_bytes))
            .unwrap_or_default();
        let net = w.filter.net;
        let selected_key: Option<String> = match w.side {
            UsageGroup::App => w.filter.app.clone(),
            UsageGroup::Host => w.filter.host.clone(),
            UsageGroup::TrafficType => w.filter.traffic_type.map(|t| t.name().to_string()),
        };
        let all_label = match w.side {
            UsageGroup::App => "All apps",
            UsageGroup::Host => "All hosts",
            UsageGroup::TrafficType => "All traffic",
        };
        egui::Frame::new()
            .fill(theme::PANEL)
            .stroke(Stroke::new(1.0, theme::LINE))
            .inner_margin(egui::Margin::symmetric(0, 4))
            .show(ui, |ui| {
                ui.set_min_height(ui.available_height());
                egui::ScrollArea::vertical()
                    .id_salt("graph-filter")
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        let total: u64 = entries.iter().map(|e| e.bytes_in + e.bytes_out).sum();
                        let all_on = selected_key.is_none() && net == NetFilter::Both;
                        if self
                            .filter_row(ui, None, all_label, total, all_on)
                            .clicked()
                        {
                            be.set_wants(|w| w.filter = GraphFilter::default());
                        }
                        // 1.3.1: internet vs local network, above the per-protocol rows.
                        if w.side == UsageGroup::TrafficType {
                            for (n, label, bytes) in [
                                (NetFilter::Wan, "Internet", wan),
                                (NetFilter::Lan, "Local network", lan),
                            ] {
                                let on = net == n;
                                if self.filter_row(ui, None, label, bytes, on).clicked() {
                                    be.set_wants(|w| {
                                        w.filter = GraphFilter::default();
                                        if !on {
                                            w.filter.net = n;
                                        }
                                    });
                                }
                            }
                            ui.separator();
                        }
                        for e in &entries {
                            let label = match w.side {
                                UsageGroup::App => theme::app_name(&e.key),
                                _ => e.label.clone().unwrap_or_else(|| e.key.clone()),
                            };
                            let on = selected_key.as_deref() == Some(e.key.as_str());
                            let chip = (w.side == UsageGroup::App).then_some(e.key.as_str());
                            let resp =
                                self.filter_row(ui, chip, &label, e.bytes_in + e.bytes_out, on);
                            if w.side == UsageGroup::App {
                                if resp.double_clicked() {
                                    be.inspect(&e.key);
                                }
                                resp.context_menu(|ui| {
                                    if ui.button("Inspect connections").clicked() {
                                        be.inspect(&e.key);
                                        ui.close();
                                    }
                                });
                            }
                            if resp.clicked() && !resp.double_clicked() {
                                let key = e.key.clone();
                                let side = w.side;
                                be.set_wants(|w| {
                                    w.filter = GraphFilter::default();
                                    if !on {
                                        match side {
                                            UsageGroup::App => w.filter.app = Some(key),
                                            UsageGroup::Host => w.filter.host = Some(key),
                                            UsageGroup::TrafficType => {
                                                w.filter.traffic_type = TrafficType::from_name(&key)
                                            }
                                        }
                                    }
                                });
                            }
                        }
                    });
            });
    }

    /// One filter entry (shared list row): optional app chip, name (ellipsized, full name on
    /// hover) and the byte count right-aligned in mono.
    fn filter_row(
        &self,
        ui: &mut egui::Ui,
        chip: Option<&str>,
        label: &str,
        total: u64,
        on: bool,
    ) -> egui::Response {
        let id = ui.scope_id().with(("graph-filter-row", label, chip));
        crate::views::list_row(ui, id, on, |ui| {
            // The byte count first (right-aligned), so a long name is ellipsized before it
            // instead of being drawn underneath it.
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.label(
                    RichText::new(theme::bytes(total))
                        .font(theme::mono(12.0))
                        .color(if on { theme::TEXT } else { theme::TEXT_DIM }),
                );
                ui.add_space(6.0);
                ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                    if let Some(k) = chip {
                        theme::app_chip(ui, k, 18.0);
                    }
                    ui.add(
                        egui::Label::new(RichText::new(label).font(if on {
                            theme::semibold(14.0)
                        } else {
                            egui::FontId::proportional(14.0)
                        }))
                        .truncate()
                        .show_tooltip_when_elided(false),
                    )
                    .on_hover_text(label);
                });
            });
        })
    }

    fn canvas(
        &mut self,
        ui: &mut egui::Ui,
        be: &Backend,
        size: Vec2,
        w: &crate::backend::Wants,
        bits: bool,
    ) {
        let (rect, resp) = ui.allocate_exact_size(size, Sense::hover());
        let p = ui.painter_at(rect);
        p.rect(
            rect,
            0,
            theme::PANEL,
            Stroke::new(1.0, theme::LINE),
            egui::StrokeKind::Inside,
        );
        theme::brackets(&p, rect, theme::ACCENT);
        let (points, end, live) = {
            let m = be.model();
            (
                m.graph.clone(),
                m.graph_end,
                matches!(
                    m.conn,
                    Some(crate::backend::Conn::Connected) | Some(crate::backend::Conn::Demo)
                ),
            )
        };
        let spec = w.scale.spec();
        let bucket = spec.bucket.max(1) as f64;
        let plot = Rect::from_min_max(
            rect.min + Vec2::new(12.0, 40.0),
            rect.max - Vec2::new(78.0, 24.0),
        );

        let rin: Vec<f64> = points.iter().map(|p| p.bytes_in as f64 / bucket).collect();
        let rout: Vec<f64> = points.iter().map(|p| p.bytes_out as f64 / bucket).collect();
        let peak = rin.iter().chain(rout.iter()).cloned().fold(0.0, f64::max);
        let max = if self.auto_scale {
            nice_max(peak * 1.1)
        } else {
            self.manual_max.max(1.0)
        };

        // grid + value axis
        for i in 0..=4 {
            let y = plot.bottom() - plot.height() * i as f32 / 4.0;
            p.line_segment(
                [Pos2::new(plot.left(), y), Pos2::new(plot.right(), y)],
                Stroke::new(1.0, theme::GRID),
            );
            p.text(
                Pos2::new(plot.right() + 8.0, y),
                Align2::LEFT_CENTER,
                theme::rate(max * i as f64 / 4.0, bits),
                theme::mono(11.0),
                theme::TEXT_DIM,
            );
        }
        let n = points.len();
        if n < 2 {
            p.text(
                plot.center(),
                Align2::CENTER_CENTER,
                "Loading the graph\u{2026}",
                egui::FontId::proportional(14.0),
                theme::TEXT_DIM,
            );
            return;
        }
        let x_of = |i: usize| plot.left() + plot.width() * i as f32 / (n - 1) as f32;
        let y_of = |v: f64| plot.bottom() - plot.height() * (v / max).min(1.05) as f32;

        // time axis: ~6 ticks
        let span = spec.span;
        let ticks = 6;
        for t in 0..=ticks {
            let i = (n - 1) * t / ticks;
            let ts = points[i].ts;
            let label = match w.scale {
                GraphScale::Min5 => theme::hms(ts),
                GraphScale::Hours3 | GraphScale::Hours24 => theme::hm(ts),
                GraphScale::Week | GraphScale::Month => theme::date(ts),
            };
            let x = x_of(i);
            p.line_segment(
                [
                    Pos2::new(x, plot.bottom()),
                    Pos2::new(x, plot.bottom() + 4.0),
                ],
                Stroke::new(1.0, theme::LINE),
            );
            p.text(
                Pos2::new(x, plot.bottom() + 6.0),
                if t == 0 {
                    Align2::LEFT_TOP
                } else if t == ticks {
                    Align2::RIGHT_TOP
                } else {
                    Align2::CENTER_TOP
                },
                label,
                theme::mono(11.0),
                theme::TEXT_DIM,
            );
        }
        let _ = span;

        // areas: incoming filled amber, outgoing teal; each segment is a convex quad
        let area = |vals: &[f64], fill: egui::Color32, line: egui::Color32| {
            let pts: Vec<Pos2> = vals
                .iter()
                .enumerate()
                .map(|(i, v)| Pos2::new(x_of(i), y_of(*v)))
                .collect();
            for s in pts.windows(2) {
                if s[0].y >= plot.bottom() && s[1].y >= plot.bottom() {
                    continue;
                }
                p.add(Shape::convex_polygon(
                    vec![
                        s[0],
                        s[1],
                        Pos2::new(s[1].x, plot.bottom()),
                        Pos2::new(s[0].x, plot.bottom()),
                    ],
                    fill,
                    Stroke::NONE,
                ));
            }
            p.add(Shape::line(pts, Stroke::new(1.6, line)));
        };
        area(&rin, theme::INCOMING.gamma_multiply(0.30), theme::INCOMING);
        area(&rout, theme::OUTGOING.gamma_multiply(0.30), theme::OUTGOING);

        // panel label and legend: FIG.01 TRAFFIC, then IN/OUT readouts with the current
        // (last bucket) rate; "—" while there is no live service.
        let last_in = rin.last().copied().unwrap_or(0.0);
        let last_out = rout.last().copied().unwrap_or(0.0);
        let mut x = rect.left() + 12.0;
        let ty = rect.top() + 18.0;
        for (t, c) in [("FIG.01", theme::ACCENT), ("TRAFFIC", theme::TEXT_DIM)] {
            let g = p.layout_no_wrap(t.to_string(), theme::mono(11.0), c);
            let w = g.size().x;
            p.galley(Pos2::new(x, ty - g.size().y / 2.0), g, c);
            x += w + 10.0;
        }
        x += 8.0;
        for (arrow, label, v, c) in [
            ("\u{2193}", "IN", last_in, theme::INCOMING),
            ("\u{2191}", "OUT", last_out, theme::OUTGOING),
        ] {
            p.rect_filled(
                Rect::from_center_size(Pos2::new(x + 4.0, ty), Vec2::new(8.0, 8.0)),
                0,
                c,
            );
            let value = if live {
                theme::rate(v, bits)
            } else {
                "\u{2014}".to_string()
            };
            let g = p.layout_no_wrap(format!("{arrow} {label} {value}"), theme::mono(12.5), c);
            let wdt = g.size().x;
            p.galley(Pos2::new(x + 14.0, ty - g.size().y / 2.0), g, c);
            x += wdt + 30.0;
        }
        let filter_text = match (&w.filter.app, &w.filter.host, w.filter.traffic_type) {
            (Some(a), _, _) => Some(theme::app_name(a)),
            (_, Some(h), _) => Some(
                be.model()
                    .side_for(UsageGroup::Host)
                    .and_then(|u| u.entries.iter().find(|e| &e.key == h))
                    .and_then(|e| e.label.clone())
                    .unwrap_or_else(|| h.clone()),
            ),
            (_, _, Some(t)) => Some(t.name().to_string()),
            _ => match w.filter.net {
                NetFilter::Wan => Some("Internet".to_string()),
                NetFilter::Lan => Some("Local network".to_string()),
                NetFilter::Both => None,
            },
        };
        let mut right = format!(
            "{} \u{2013} {}",
            theme::date_time(points[0].ts),
            if w.paused_at.is_some() {
                theme::date_time(end)
            } else {
                "now".to_string()
            }
        );
        if let Some(f) = filter_text {
            right = format!("{f} \u{00b7} {right}");
        }
        if w.paused_at.is_some() {
            right = format!("PAUSED \u{00b7} {right}");
        }
        p.text(
            Pos2::new(rect.right() - 14.0, ty),
            Align2::RIGHT_CENTER,
            right,
            theme::mono(11.0),
            if w.paused_at.is_some() {
                theme::WARN
            } else {
                theme::TEXT_DIM
            },
        );

        // nothing recorded in the whole range: say so, and offer a longer range
        if peak <= 0.0 && live {
            let msg = Rect::from_center_size(plot.center(), Vec2::new(360.0, 96.0));
            let mut child = ui.new_child(
                egui::UiBuilder::new()
                    .max_rect(msg)
                    .layout(Layout::top_down(Align::Center)),
            );
            child.label(theme::label("STATE / EMPTY").color(theme::ACCENT));
            child.label(
                RichText::new("No traffic recorded in this range").font(theme::semibold(15.0)),
            );
            if !matches!(
                w.scale,
                GraphScale::Hours24 | GraphScale::Week | GraphScale::Month
            ) && child
                .add(crate::views::primary_button("Show 24 hours"))
                .clicked()
            {
                be.set_wants(|w| {
                    w.scale = GraphScale::Hours24;
                    w.paused_at = None;
                });
            }
            return;
        }

        // hover bubble
        if let Some(pos) = resp.hover_pos() {
            if plot.expand2(Vec2::new(0.0, 20.0)).contains(pos) {
                let f = ((pos.x - plot.left()) / plot.width()).clamp(0.0, 1.0);
                let i = ((f * (n - 1) as f32).round() as usize).min(n - 1);
                let x = x_of(i);
                p.line_segment(
                    [Pos2::new(x, plot.top()), Pos2::new(x, plot.bottom())],
                    Stroke::new(1.0, theme::TEXT_DIM),
                );
                p.circle_filled(Pos2::new(x, y_of(rin[i])), 3.5, theme::INCOMING);
                p.circle_filled(Pos2::new(x, y_of(rout[i])), 3.5, theme::OUTGOING);
                let pt = &points[i];
                let when = match w.scale {
                    GraphScale::Min5 => theme::hms(pt.ts),
                    GraphScale::Hours3 | GraphScale::Hours24 => {
                        format!(
                            "{} \u{2013} {}",
                            theme::hm(pt.ts),
                            theme::hm(pt.ts + spec.bucket)
                        )
                    }
                    _ => format!(
                        "{} {} \u{2013} {}",
                        theme::date(pt.ts),
                        theme::hm(pt.ts),
                        theme::hm(pt.ts + spec.bucket)
                    ),
                };
                let mut lines: Vec<(String, egui::Color32)> = vec![
                    (when, theme::TEXT),
                    (
                        format!("\u{2193} {}", theme::rate(rin[i], bits)),
                        theme::INCOMING,
                    ),
                    (
                        format!("\u{2191} {}", theme::rate(rout[i], bits)),
                        theme::OUTGOING,
                    ),
                ];
                for (app, bi, bo) in &pt.top_apps {
                    lines.push((
                        format!("{}   {}", theme::app_name(app), theme::bytes(bi + bo)),
                        theme::app_color(&theme::app_name(app)),
                    ));
                }
                if pt.more_apps > 0 {
                    lines.push((format!(" +{} more", pt.more_apps), theme::TEXT_DIM));
                }
                let galleys: Vec<_> = lines
                    .into_iter()
                    .map(|(t, c)| p.layout_no_wrap(t, theme::mono(12.0), c))
                    .collect();
                let bw = galleys.iter().map(|g| g.size().x).fold(0.0, f32::max) + 20.0;
                let bh = galleys.iter().map(|g| g.size().y + 2.0).sum::<f32>() + 14.0;
                let bx = if x + bw + 12.0 > rect.right() {
                    x - bw - 12.0
                } else {
                    x + 12.0
                };
                let by = (pos.y - bh / 2.0).clamp(rect.top() + 4.0, rect.bottom() - bh - 4.0);
                let b = Rect::from_min_size(Pos2::new(bx, by), Vec2::new(bw, bh));
                p.rect(
                    b,
                    0,
                    theme::TOPBAR,
                    Stroke::new(1.0, theme::LINE_2),
                    egui::StrokeKind::Inside,
                );
                let mut y = by + 7.0;
                for g in galleys {
                    let h = g.size().y;
                    p.galley(Pos2::new(bx + 10.0, y), g, theme::TEXT);
                    y += h + 2.0;
                }
            }
        }
    }

    /// FIG.02 (1.4.0): every app with its traffic over the graph's span, largest first, with
    /// download, upload, total and share. Click filters the graph to the app; double-click or
    /// the right-click menu opens it in the Inspector.
    fn app_table(&mut self, ui: &mut egui::Ui, be: &Backend, w: &crate::backend::Wants, h: f32) {
        if w.side == UsageGroup::Host {
            if let Some(host) = &w.filter.host {
                return self.host_table(ui, be, w, host, h);
            }
        }
        let entries = be
            .model()
            .side_for(UsageGroup::App)
            .map(|u| u.entries.clone())
            .unwrap_or_default();
        let total: u64 = entries.iter().map(|e| e.bytes_in + e.bytes_out).sum();
        let span = SCALES
            .iter()
            .find(|(s, _)| *s == w.scale)
            .map(|(_, l)| l.to_lowercase())
            .unwrap_or_default();
        egui::Frame::new()
            .fill(theme::PANEL)
            .stroke(Stroke::new(1.0, theme::LINE))
            .inner_margin(10.0)
            .show(ui, |ui| {
                ui.set_min_size(Vec2::new(ui.available_width(), h - 20.0));
                ui.set_max_height(h - 20.0);
                crate::views::panel_label(
                    ui,
                    "FIG.02",
                    &format!("APPS \u{00b7} LAST {}", span.to_uppercase()),
                    Some(&format!("N={:02}", entries.len())),
                );
                if entries.is_empty() {
                    ui.label(RichText::new("No traffic in this span").color(theme::TEXT_SOFT));
                    return;
                }
                let cols = [110.0, 110.0, 110.0, 150.0];
                let header = |ui: &mut egui::Ui| {
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new("APP")
                                .font(theme::mono(10.5))
                                .color(theme::TEXT_DIM),
                        );
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            for (t, wd) in ["SHARE", "TOTAL", "UPLOADED", "DOWNLOADED"]
                                .iter()
                                .zip(cols.iter().rev())
                            {
                                crate::views::cell(ui, *wd, Align::Max, |ui| {
                                    ui.label(
                                        RichText::new(*t)
                                            .font(theme::mono(10.5))
                                            .color(theme::TEXT_DIM),
                                    );
                                });
                            }
                        });
                    });
                };
                header(ui);
                egui::ScrollArea::vertical()
                    .id_salt("graph-apps")
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        for e in &entries {
                            let on = w.filter.app.as_deref() == Some(e.key.as_str());
                            let id = ui.scope_id().with(("fig02", &e.key));
                            let t = e.bytes_in + e.bytes_out;
                            let resp = crate::views::list_row(ui, id, on, |ui| {
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    crate::views::cell(ui, cols[3], Align::Max, |ui| {
                                        let pct = if total > 0 {
                                            t as f64 * 100.0 / total as f64
                                        } else {
                                            0.0
                                        };
                                        ui.label(
                                            RichText::new(format!("{pct:.1} %"))
                                                .font(theme::mono(12.0))
                                                .color(theme::TEXT_DIM),
                                        );
                                        let (r, _) = ui.allocate_exact_size(
                                            Vec2::new(70.0, 6.0),
                                            egui::Sense::hover(),
                                        );
                                        ui.painter().rect_filled(r, 0, theme::LINE);
                                        let mut f = r;
                                        f.set_width(r.width() * (pct as f32 / 100.0));
                                        ui.painter().rect_filled(f, 0, theme::ACCENT);
                                    });
                                    for (v, c, wd) in [
                                        (t, theme::TEXT, cols[2]),
                                        (e.bytes_out, theme::OUTGOING, cols[1]),
                                        (e.bytes_in, theme::INCOMING, cols[0]),
                                    ] {
                                        crate::views::cell(ui, wd, Align::Max, |ui| {
                                            ui.label(
                                                RichText::new(theme::bytes(v))
                                                    .font(theme::mono(12.0))
                                                    .color(c),
                                            );
                                        });
                                    }
                                    ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                                        ui.add_space(4.0);
                                        theme::app_chip(ui, &e.key, 18.0);
                                        ui.add_space(6.0);
                                        ui.add(
                                            egui::Label::new(theme::app_name(&e.key)).truncate(),
                                        );
                                    });
                                });
                            });
                            let resp = resp.on_hover_text(&e.key);
                            if resp.double_clicked() {
                                be.inspect(&e.key);
                            } else if resp.clicked() {
                                let key = e.key.clone();
                                be.set_wants(|w| {
                                    w.side = UsageGroup::App;
                                    w.filter = GraphFilter::default();
                                    if !on {
                                        w.filter.app = Some(key);
                                    }
                                });
                            }
                            resp.context_menu(|ui| {
                                if ui.button("Inspect connections").clicked() {
                                    be.inspect(&e.key);
                                    ui.close();
                                }
                            });
                        }
                    });
            });
    }

    /// FIG.02 on Graph → Hosts with a host selected (1.4.2): which apps talked to the host over
    /// the graph's span, per app, protocol and remote port, with first and last seen, time with
    /// traffic, live connections (hover for local/remote end, state, PID, who opened it) and
    /// bytes. Click an app to filter the graph to it; double-click or the right-click menu
    /// opens it in the Inspector.
    fn host_table(
        &mut self,
        ui: &mut egui::Ui,
        be: &Backend,
        w: &crate::backend::Wants,
        host: &str,
        h: f32,
    ) {
        let (apps, conns, ready, hostname) = {
            let m = be.model();
            let ready = m
                .host_for
                .as_ref()
                .is_some_and(|(hh, s, p)| hh == host && *s == w.scale && *p == w.paused_at);
            let hostname = m
                .side_for(UsageGroup::Host)
                .and_then(|u| u.entries.iter().find(|e| e.key == host))
                .and_then(|e| e.label.clone());
            (m.host_apps.clone(), m.host_conns.clone(), ready, hostname)
        };
        let (span_s, span) = SCALES
            .iter()
            .find(|(s, _)| *s == w.scale)
            .map(|(s, l)| (s.spec().span, l.to_uppercase()))
            .unwrap_or_default();
        let when = |ts: i64| {
            if span_s <= 86_400 {
                theme::hms(ts)
            } else {
                theme::date_time(ts)
            }
        };
        let napps = {
            let mut k: Vec<&str> = apps.iter().map(|a| a.app.as_str()).collect();
            k.sort_unstable();
            k.dedup();
            k.len()
        };
        egui::Frame::new()
            .fill(theme::PANEL)
            .stroke(Stroke::new(1.0, theme::LINE))
            .inner_margin(10.0)
            .show(ui, |ui| {
                ui.set_min_size(Vec2::new(ui.available_width(), h - 20.0));
                ui.set_max_height(h - 20.0);
                crate::views::panel_label(
                    ui,
                    "FIG.02",
                    &format!("APPS \u{2192} HOST \u{00b7} LAST {span}"),
                    Some(&format!("N={napps:02}")),
                );
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(host)
                            .font(theme::mono(12.0))
                            .color(theme::ACCENT),
                    );
                    if let Some(n) = &hostname {
                        ui.label(RichText::new(n).color(theme::TEXT_SOFT));
                    }
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let live = conns.len();
                        ui.label(
                            RichText::new(format!(
                                "{live} LIVE CONNECTION{}",
                                if live == 1 { "" } else { "S" }
                            ))
                            .font(theme::mono(10.5))
                            .color(if live > 0 {
                                theme::ACCENT
                            } else {
                                theme::TEXT_DIM
                            }),
                        );
                    });
                });
                ui.add_space(4.0);
                if apps.is_empty() && conns.is_empty() {
                    let msg = if ready {
                        "No app traffic to this host in this span"
                    } else {
                        "Loading\u{2026}"
                    };
                    ui.label(RichText::new(msg).color(theme::TEXT_SOFT));
                    return;
                }
                // Live connections without stored traffic yet (opened in the last minute) get
                // a row of their own so a new connection shows at once.
                let mut rows = apps.clone();
                for c in &conns {
                    let rport = c.remote.rsplit(':').next().and_then(|p| p.parse().ok());
                    let Some(rport) = rport else { continue };
                    if !rows
                        .iter()
                        .any(|a| a.app == c.app && a.proto == c.proto && a.rport == rport)
                    {
                        rows.push(kraxwire_core::aggregate::HostApp {
                            app: c.app.clone(),
                            label: None,
                            proto: c.proto,
                            rport,
                            first: 0,
                            last: 0,
                            active_s: 0,
                            bytes_in: 0,
                            bytes_out: 0,
                        });
                    }
                }
                egui::ScrollArea::both()
                    .id_salt("graph-host-apps")
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        egui::Grid::new("graph-host-apps-grid")
                            .striped(true)
                            .spacing(Vec2::new(18.0, 4.0))
                            .show(ui, |ui| {
                                for t in [
                                    "APP",
                                    "PORT",
                                    "TYPE",
                                    "FIRST SEEN",
                                    "LAST SEEN",
                                    "ACTIVE",
                                    "LIVE",
                                    "DOWNLOADED",
                                    "UPLOADED",
                                    "TOTAL",
                                ] {
                                    ui.label(
                                        RichText::new(t)
                                            .font(theme::mono(10.5))
                                            .color(theme::TEXT_DIM),
                                    );
                                }
                                ui.end_row();
                                for a in &rows {
                                    self.host_row(ui, be, a, &conns, &when);
                                    ui.end_row();
                                }
                            });
                        ui.add_space(10.0);
                    });
            });
    }

    fn host_row(
        &self,
        ui: &mut egui::Ui,
        be: &Backend,
        a: &kraxwire_core::aggregate::HostApp,
        conns: &[kraxwire_core::ipc::Connection],
        when: &dyn Fn(i64) -> String,
    ) {
        use crate::views::inspector::{duration, proto};
        let mono = |t: String| RichText::new(t).font(theme::mono(12.0));
        let dash = || "\u{2013}".to_string();
        let resp = ui
            .horizontal(|ui| {
                theme::app_chip(ui, &a.app, 18.0);
                ui.add_space(4.0);
                let name = a.label.clone().unwrap_or_else(|| theme::app_name(&a.app));
                ui.add(egui::Label::new(name).sense(Sense::click()))
            })
            .inner
            .on_hover_cursor(egui::CursorIcon::PointingHand)
            .on_hover_text(format!(
                "{}\nClick: show this app on the graph \u{00b7} double-click: Inspect",
                a.app
            ));
        if resp.double_clicked() {
            be.inspect(&a.app);
        } else if resp.clicked() {
            let key = a.app.clone();
            be.set_wants(|w| {
                w.side = UsageGroup::App;
                w.filter = GraphFilter::default();
                w.filter.app = Some(key);
            });
        }
        resp.context_menu(|ui| {
            if ui.button("Inspect connections").clicked() {
                be.inspect(&a.app);
                ui.close();
            }
            if ui.button("Copy app path").clicked() {
                ui.ctx().copy_text(a.app.clone());
                ui.close();
            }
        });
        ui.label(mono(format!("{} {}", proto(a.proto), a.rport)));
        ui.label(
            mono(
                kraxwire_core::traffic_type::classify(a.proto, a.rport)
                    .name()
                    .to_string(),
            )
            .color(theme::TEXT_DIM),
        );
        let stored = a.last > 0;
        for ts in [a.first, a.last] {
            ui.label(mono(if stored { when(ts) } else { dash() }).color(theme::TEXT_DIM));
        }
        ui.label(mono(if stored { duration(a.active_s) } else { dash() }));
        let live: Vec<&kraxwire_core::ipc::Connection> = conns
            .iter()
            .filter(|c| {
                c.app == a.app
                    && c.proto == a.proto
                    && c.remote.rsplit(':').next() == Some(a.rport.to_string().as_str())
            })
            .collect();
        if live.is_empty() {
            ui.label(mono(dash()).color(theme::TEXT_DIM));
        } else {
            let tip = live
                .iter()
                .map(|c| {
                    let dir = match c.direction {
                        Some(kraxwire_core::model::Direction::Out) => "opened by this app",
                        Some(kraxwire_core::model::Direction::In) => "opened by the host",
                        _ => "opener unknown",
                    };
                    format!(
                        "{} \u{2192} {}  {}  PID {}  ({dir})",
                        c.local,
                        c.remote,
                        if c.state.is_empty() { "-" } else { &c.state },
                        c.pid
                    )
                })
                .collect::<Vec<_>>()
                .join("\n");
            use kraxwire_core::model::Direction;
            let dir = if live.iter().all(|c| c.direction == Some(Direction::Out)) {
                " OUT"
            } else if live.iter().all(|c| c.direction == Some(Direction::In)) {
                " IN"
            } else {
                ""
            };
            ui.label(mono(format!("\u{25cf} {}{dir}", live.len())).color(theme::ACCENT))
                .on_hover_text(tip);
        }
        ui.label(mono(theme::bytes(a.bytes_in)).color(theme::INCOMING));
        ui.label(mono(theme::bytes(a.bytes_out)).color(theme::OUTGOING));
        ui.label(mono(theme::bytes(a.bytes_in + a.bytes_out)));
    }
}

#[cfg(test)]
mod tests {
    use super::nice_max;

    #[test]
    fn axis_maximum_is_a_round_number_above_the_peak() {
        const K: f64 = 1024.0;
        assert_eq!(nice_max(0.0), K);
        assert_eq!(nice_max(3.0), 5.0);
        assert_eq!(nice_max(900.0), 1000.0);
        assert_eq!(nice_max(1500.0), 2.0 * K);
        assert_eq!(nice_max(2.4 * K), 2.5 * K);
        // 13.3 MB/s → 20 MB/s, grid at 5 / 10 / 15 / 20 MB/s
        assert_eq!(nice_max(14_000_000.0), 20.0 * K * K);
    }
}
