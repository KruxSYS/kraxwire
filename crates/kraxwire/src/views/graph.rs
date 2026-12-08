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
    /// FIG.02 on Graph → Hosts: sort order and the sorted rows of the last fetch (1.4.3).
    host_sort: (HostCol, bool),
    host_cache: Option<HostCache>,
    /// The host FIG.02 is waiting for and since when (keeps the old rows briefly).
    host_wait: Option<(GraphFilter, std::time::Instant)>,
}

impl Default for GraphView {
    fn default() -> Self {
        GraphView {
            auto_scale: true,
            manual_max: 1024.0 * 1024.0,
            host_sort: (HostCol::Total, true),
            host_cache: None,
            host_wait: None,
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
                {
                    {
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
                        // 1.4.4: the "All" (and Internet / Local) rows stay pinned; only the
                        // visible entries are laid out (thousands of hosts stay smooth).
                        egui::ScrollArea::vertical()
                            .id_salt("graph-filter")
                            .auto_shrink([false, false])
                            .show_rows(ui, theme::ROW_H, entries.len(), |ui, range| {
                                for e in &entries[range] {
                                    let label = match w.side {
                                        UsageGroup::App => theme::app_name(&e.key),
                                        _ => e.label.clone().unwrap_or_else(|| e.key.clone()),
                                    };
                                    let on = selected_key.as_deref() == Some(e.key.as_str());
                                    let chip =
                                        (w.side == UsageGroup::App).then_some(e.key.as_str());
                                    let resp = self.filter_row(
                                        ui,
                                        chip,
                                        &label,
                                        e.bytes_in + e.bytes_out,
                                        on,
                                    );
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
                                                        w.filter.traffic_type =
                                                            TrafficType::from_name(&key)
                                                    }
                                                }
                                            }
                                        });
                                    }
                                }
                            });
                    }
                }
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
        // 1.4.7: any selection (app, traffic type, internet / local, host) shows the
        // connections behind it.
        if w.filter != GraphFilter::default() {
            return self.host_table(ui, be, w, h);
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
                    .show_rows(ui, theme::ROW_H, entries.len(), |ui, range| {
                        for e in &entries[range] {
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
    /// bytes. 1.4.3: painter-drawn and virtualised (only the visible rows are laid out), rows
    /// sorted once per fetch, sortable by any column header. Click an app to filter the graph to
    /// it; double-click or the right-click menu opens it in the Inspector.
    fn host_table(&mut self, ui: &mut egui::Ui, be: &Backend, w: &crate::backend::Wants, h: f32) {
        let f = &w.filter;
        let (ready, hostname, gen) = {
            let m = be.model();
            let ready = m
                .host_for
                .as_ref()
                .is_some_and(|(ff, s, p)| ff == f && *s == w.scale && *p == w.paused_at);
            let hostname = f.host.as_ref().and_then(|host| {
                m.side_for(UsageGroup::Host)
                    .and_then(|u| u.entries.iter().find(|e| &e.key == host))
                    .and_then(|e| e.label.clone())
            });
            (ready, hostname, m.host_gen)
        };
        // Columns: the one fixed by the selection is left out; the first of APP / HOST takes
        // the free width.
        let cols: Vec<(HostCol, &str)> = HOST_COLS
            .iter()
            .copied()
            .filter(|(c, _)| match c {
                HostCol::App => f.app.is_none(),
                HostCol::Host => f.host.is_none(),
                HostCol::Type => f.traffic_type.is_none(),
                _ => true,
            })
            .collect();
        let flex = if f.app.is_none() {
            HostCol::App
        } else {
            HostCol::Host
        };
        if ready
            && self
                .host_cache
                .as_ref()
                .is_none_or(|c| c.gen != gen || c.sort != self.host_sort)
        {
            let m = be.model();
            self.host_cache = Some(HostCache::build(
                gen,
                self.host_sort,
                &m.host_apps,
                &m.host_conns,
            ));
        }
        let (span_s, span) = SCALES
            .iter()
            .find(|(s, _)| *s == w.scale)
            .map(|(s, l)| (s.spec().span, l.to_uppercase()))
            .unwrap_or_default();
        let short_time = span_s <= 86_400;
        // While another host loads (a few ms), keep the previous rows for up to half a second
        // instead of flashing "Loading…" (1.4.6).
        if ready {
            self.host_wait = None;
        } else if self.host_wait.as_ref().is_none_or(|(ff, _)| ff != f) {
            self.host_wait = Some((f.clone(), std::time::Instant::now()));
        }
        let grace = self
            .host_wait
            .as_ref()
            .is_some_and(|(_, t)| t.elapsed() < std::time::Duration::from_millis(500));
        if grace {
            ui.ctx()
                .request_repaint_after(std::time::Duration::from_millis(100));
        }
        let empty = HostCache::default();
        let cache = if ready || grace {
            self.host_cache.as_ref().unwrap_or(&empty)
        } else {
            &empty
        };
        let mut new_sort = None;
        egui::Frame::new()
            .fill(theme::PANEL)
            .stroke(Stroke::new(1.0, theme::LINE))
            .inner_margin(10.0)
            .show(ui, |ui| {
                ui.set_min_size(Vec2::new(ui.available_width(), h - 20.0));
                ui.set_max_height(h - 20.0);
                let title = if f.app.is_none() && f.host.is_some() {
                    "APPS \u{2192} HOST"
                } else {
                    "CONNECTIONS"
                };
                crate::views::panel_label(
                    ui,
                    "FIG.02",
                    &format!("{title} \u{00b7} LAST {span}"),
                    Some(&format!("N={:02}", cache.rows.len())),
                );
                // What is selected: app, traffic type / internet / local, host.
                ui.horizontal(|ui| {
                    if let Some(app) = &f.app {
                        theme::app_chip(ui, app, 16.0);
                        ui.label(RichText::new(theme::app_name(app)).color(theme::ACCENT))
                            .on_hover_text(app);
                    }
                    if let Some(t) = f.traffic_type {
                        ui.label(
                            RichText::new(t.name())
                                .font(theme::mono(12.0))
                                .color(theme::ACCENT),
                        );
                    }
                    match f.net {
                        NetFilter::Wan => {
                            ui.label(RichText::new("Internet").color(theme::ACCENT));
                        }
                        NetFilter::Lan => {
                            ui.label(RichText::new("Local network").color(theme::ACCENT));
                        }
                        NetFilter::Both => {}
                    }
                    if let Some(host) = &f.host {
                        ui.label(
                            RichText::new(host)
                                .font(theme::mono(12.0))
                                .color(theme::ACCENT),
                        );
                        if let Some(n) = &hostname {
                            ui.label(RichText::new(n).color(theme::TEXT_SOFT));
                        }
                    }
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let live = cache.conns.len();
                        ui.label(
                            RichText::new(format!(
                                "{} ROWS \u{00b7} {live} LIVE CONNECTION{}",
                                cache.rows.len(),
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
                if cache.rows.is_empty() {
                    let msg = if ready {
                        "No traffic for this selection in this span"
                    } else {
                        "Loading\u{2026}"
                    };
                    ui.label(RichText::new(msg).color(theme::TEXT_SOFT));
                    return;
                }
                let time_w = if short_time { 76.0 } else { 140.0 };
                let width = |c: HostCol| match c {
                    _ if c == flex => 0.0,
                    HostCol::First | HostCol::Last => time_w,
                    _ => c.width(),
                };
                let fixed: f32 = cols.iter().map(|(c, _)| width(*c) + HOST_GAP).sum::<f32>() + 20.0;
                let app_w = (ui.available_width() - fixed - 16.0).max(200.0);
                let total_w = app_w + fixed;
                let colw = |c: HostCol| if c == flex { app_w } else { width(c) };
                egui::ScrollArea::horizontal()
                    .id_salt("graph-host-h")
                    .max_width(ui.available_width())
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        ui.set_min_width(total_w);
                        ui.vertical(|ui| {
                            // ---- header: click to sort, again to reverse
                            let (hr, _) =
                                ui.allocate_exact_size(Vec2::new(total_w, 22.0), Sense::hover());
                            let mut x = hr.left() + 10.0;
                            for &(c, name) in &cols {
                                let cw = colw(c);
                                let r = Rect::from_min_size(
                                    Pos2::new(x, hr.top()),
                                    Vec2::new(cw, hr.height()),
                                );
                                x += cw + HOST_GAP;
                                let on = self.host_sort.0 == c;
                                let resp = ui
                                    .interact(
                                        r,
                                        ui.scope_id().with(("host-col", name)),
                                        Sense::click(),
                                    )
                                    .on_hover_cursor(egui::CursorIcon::PointingHand)
                                    .on_hover_text("Sort by this column (click again to reverse)");
                                if resp.clicked() {
                                    new_sort = Some(if on {
                                        (c, !self.host_sort.1)
                                    } else {
                                        (c, c.desc_first())
                                    });
                                }
                                let text = if on {
                                    let arrow = if self.host_sort.1 {
                                        "\u{25be}"
                                    } else {
                                        "\u{25b4}"
                                    };
                                    format!("{name} {arrow}")
                                } else {
                                    name.to_string()
                                };
                                let color = if on {
                                    theme::ACCENT
                                } else if resp.hovered() {
                                    theme::TEXT
                                } else {
                                    theme::TEXT_DIM
                                };
                                let (pos, align) = c.anchor(r);
                                ui.painter().with_clip_rect(r).text(
                                    pos,
                                    align,
                                    text,
                                    theme::mono(10.5),
                                    color,
                                );
                            }
                            ui.painter().line_segment(
                                [
                                    Pos2::new(hr.left(), hr.bottom() - 0.5),
                                    Pos2::new(hr.right(), hr.bottom() - 0.5),
                                ],
                                Stroke::new(1.0, theme::LINE_2),
                            );
                            // ---- rows: only the visible ones are laid out
                            egui::ScrollArea::vertical()
                                .id_salt("graph-host-v")
                                .auto_shrink([false, false])
                                .show_rows(ui, HOST_ROW_H, cache.rows.len(), |ui, range| {
                                    for i in range {
                                        host_row(
                                            ui,
                                            be,
                                            &cache.rows[i],
                                            &cache.conns,
                                            i,
                                            total_w,
                                            &colw,
                                            &cols,
                                            short_time,
                                        );
                                    }
                                });
                        });
                    });
            });
        if let Some(s) = new_sort {
            self.host_sort = s;
        }
    }
}

/// FIG.02 host table: row height and the gap between columns.
const HOST_ROW_H: f32 = 28.0;
const HOST_GAP: f32 = 14.0;

/// FIG.02 host table columns (sortable, 1.4.3).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum HostCol {
    App,
    Host,
    Port,
    Type,
    First,
    Last,
    Active,
    Live,
    Down,
    Up,
    Total,
}

const HOST_COLS: [(HostCol, &str); 11] = [
    (HostCol::App, "APP"),
    (HostCol::Host, "REMOTE HOST"),
    (HostCol::Port, "PORT"),
    (HostCol::Type, "TYPE"),
    (HostCol::First, "FIRST SEEN"),
    (HostCol::Last, "LAST SEEN"),
    (HostCol::Active, "ACTIVE"),
    (HostCol::Live, "LIVE"),
    (HostCol::Down, "DOWNLOADED"),
    (HostCol::Up, "UPLOADED"),
    (HostCol::Total, "TOTAL"),
];

impl HostCol {
    /// Fixed width (App takes the rest; the time columns depend on the span).
    fn width(self) -> f32 {
        match self {
            HostCol::App | HostCol::First | HostCol::Last => 0.0,
            HostCol::Host => 210.0,
            HostCol::Port => 72.0,
            HostCol::Type => 84.0,
            HostCol::Active => 70.0,
            HostCol::Live => 64.0,
            HostCol::Down | HostCol::Up => 92.0,
            HostCol::Total => 84.0,
        }
    }

    /// Byte columns are right-aligned, the rest left-aligned.
    fn anchor(self, r: Rect) -> (Pos2, Align2) {
        if matches!(self, HostCol::Down | HostCol::Up | HostCol::Total) {
            (r.right_center(), Align2::RIGHT_CENTER)
        } else {
            (r.left_center(), Align2::LEFT_CENTER)
        }
    }

    /// Text columns start A→Z, numbers and times largest/newest first.
    fn desc_first(self) -> bool {
        !matches!(
            self,
            HostCol::App | HostCol::Host | HostCol::Port | HostCol::Type
        )
    }
}

/// One FIG.02 host row with everything precomputed except the per-frame text.
struct HostRow {
    a: kraxwire_core::aggregate::HostApp,
    name: String,
    name_lc: String,
    /// "hostname · ip" (or the ip) and its lower-case sort key.
    host: String,
    host_lc: String,
    kind: &'static str,
    /// Indices into [`HostCache::conns`] of this row's live connections.
    live: Vec<usize>,
    /// "OUT" / "IN" when every live connection was opened the same way.
    dir: &'static str,
}

/// The sorted FIG.02 host rows for one fetch (`gen`) and sort order.
struct HostCache {
    gen: u64,
    sort: (HostCol, bool),
    rows: Vec<HostRow>,
    conns: Vec<kraxwire_core::ipc::Connection>,
}

impl Default for HostCache {
    fn default() -> Self {
        HostCache {
            gen: 0,
            sort: (HostCol::Total, true),
            rows: Vec::new(),
            conns: Vec::new(),
        }
    }
}

/// The remote port of `ip:port` / `[v6]:port`.
fn remote_port(remote: &str) -> Option<u16> {
    remote.rsplit_once(':').and_then(|(_, p)| p.parse().ok())
}

impl HostCache {
    fn build(
        gen: u64,
        sort: (HostCol, bool),
        apps: &[kraxwire_core::aggregate::HostApp],
        conns: &[kraxwire_core::ipc::Connection],
    ) -> HostCache {
        use kraxwire_core::aggregate::HostApp;
        use kraxwire_core::model::{Direction, Proto};
        use std::collections::HashMap;
        let mut by_key: HashMap<(&str, &str, Proto, u16), Vec<usize>> = HashMap::new();
        for (i, c) in conns.iter().enumerate() {
            if let Some(p) = remote_port(&c.remote) {
                by_key
                    .entry((
                        c.app.as_str(),
                        crate::views::remote_host(&c.remote),
                        c.proto,
                        p,
                    ))
                    .or_default()
                    .push(i);
            }
        }
        let mut all: Vec<HostApp> = apps.to_vec();
        // Live connections without stored traffic yet (opened in the last minute) get a row
        // of their own so a new connection shows at once.
        // Rows from the 1.4.2 host request carry no host: match those on app and port only.
        let key = |a: &HostApp| (a.app.clone(), a.host.clone(), a.proto, a.rport);
        let stored: std::collections::HashSet<(String, String, Proto, u16)> =
            apps.iter().map(key).collect();
        let mut extra: Vec<(&str, &str, Proto, u16)> = by_key
            .keys()
            .filter(|k| !stored.contains(&(k.0.to_string(), k.1.to_string(), k.2, k.3)))
            .copied()
            .collect();
        extra.sort_unstable();
        for (app, host, proto, rport) in extra {
            all.push(HostApp {
                app: app.to_string(),
                label: None,
                host: host.to_string(),
                host_label: None,
                proto,
                rport,
                first: 0,
                last: 0,
                active_s: 0,
                bytes_in: 0,
                bytes_out: 0,
            });
        }
        let mut rows: Vec<HostRow> = all
            .into_iter()
            .map(|a| {
                let live = by_key
                    .get(&(a.app.as_str(), a.host.as_str(), a.proto, a.rport))
                    .cloned()
                    .unwrap_or_default();
                let all_dir =
                    |d| !live.is_empty() && live.iter().all(|&i| conns[i].direction == Some(d));
                let dir = if all_dir(Direction::Out) {
                    "OUT"
                } else if all_dir(Direction::In) {
                    "IN"
                } else {
                    ""
                };
                let name = a.label.clone().unwrap_or_else(|| theme::app_name(&a.app));
                let host = match &a.host_label {
                    Some(l) => format!("{l} \u{00b7} {}", a.host),
                    None => a.host.clone(),
                };
                HostRow {
                    name_lc: name.to_lowercase(),
                    name,
                    host_lc: host.to_lowercase(),
                    host,
                    kind: kraxwire_core::traffic_type::classify(a.proto, a.rport).name(),
                    live,
                    dir,
                    a,
                }
            })
            .collect();
        sort_host_rows(&mut rows, sort);
        HostCache {
            gen,
            sort,
            rows,
            conns: conns.to_vec(),
        }
    }
}

fn sort_host_rows(rows: &mut [HostRow], (col, desc): (HostCol, bool)) {
    let total = |r: &HostRow| r.a.bytes_in + r.a.bytes_out;
    rows.sort_by(|x, y| {
        let o = match col {
            HostCol::App => x.name_lc.cmp(&y.name_lc),
            HostCol::Host => x.host_lc.cmp(&y.host_lc),
            HostCol::Port => (x.a.rport, x.a.proto as u8).cmp(&(y.a.rport, y.a.proto as u8)),
            HostCol::Type => x.kind.cmp(y.kind),
            HostCol::First => x.a.first.cmp(&y.a.first),
            HostCol::Last => x.a.last.cmp(&y.a.last),
            HostCol::Active => x.a.active_s.cmp(&y.a.active_s),
            HostCol::Live => x.live.len().cmp(&y.live.len()),
            HostCol::Down => x.a.bytes_in.cmp(&y.a.bytes_in),
            HostCol::Up => x.a.bytes_out.cmp(&y.a.bytes_out),
            HostCol::Total => total(x).cmp(&total(y)),
        };
        let o = if desc { o.reverse() } else { o };
        o.then_with(|| total(y).cmp(&total(x)))
            .then_with(|| x.a.app.cmp(&y.a.app))
            .then_with(|| x.a.host.cmp(&y.a.host))
            .then_with(|| x.a.rport.cmp(&y.a.rport))
    });
}

/// One painter-drawn FIG.02 host row (no per-cell layout, so thousands of rows stay smooth).
#[allow(clippy::too_many_arguments)]
fn host_row(
    ui: &mut egui::Ui,
    be: &Backend,
    r: &HostRow,
    conns: &[kraxwire_core::ipc::Connection],
    idx: usize,
    total_w: f32,
    colw: &dyn Fn(HostCol) -> f32,
    cols: &[(HostCol, &str)],
    short_time: bool,
) {
    use crate::views::inspector::{duration, proto};
    let (rect, _) = ui.allocate_exact_size(Vec2::new(total_w, HOST_ROW_H), Sense::hover());
    let id = ui
        .scope_id()
        .with(("host-row", &r.a.app, &r.a.host, r.a.proto as u8, r.a.rport));
    let resp = ui.interact(rect, id, Sense::click());
    let p = ui.painter();
    if resp.hovered() {
        p.rect_filled(rect, 0, theme::CONTROL);
    } else if idx % 2 == 1 {
        p.rect_filled(rect, 0, theme::LINE.gamma_multiply(0.35));
    }
    let a = &r.a;
    let stored = a.last > 0;
    let dash = "\u{2013}".to_string();
    let when = |ts: i64| {
        if !stored {
            dash.clone()
        } else if short_time {
            theme::hms(ts)
        } else {
            theme::date_time(ts)
        }
    };
    let mut live_rect = None;
    let mut x = rect.left() + 10.0;
    for &(c, _) in cols {
        let cw = colw(c);
        let cr = Rect::from_min_size(Pos2::new(x, rect.top()), Vec2::new(cw, rect.height()));
        x += cw + HOST_GAP;
        let (text, color) = match c {
            HostCol::App => {
                let chip = Rect::from_center_size(
                    Pos2::new(cr.left() + 9.0, cr.center().y),
                    Vec2::splat(18.0),
                );
                theme::app_chip_at(ui, chip, &a.app);
                let tr = Rect::from_min_max(Pos2::new(chip.right() + 8.0, cr.top()), cr.max);
                p.with_clip_rect(tr.intersect(ui.clip_rect())).text(
                    tr.left_center(),
                    Align2::LEFT_CENTER,
                    &r.name,
                    egui::FontId::proportional(13.5),
                    theme::TEXT,
                );
                continue;
            }
            HostCol::Host => (r.host.clone(), theme::TEXT),
            HostCol::Port => (format!("{} {}", proto(a.proto), a.rport), theme::TEXT),
            HostCol::Type => (r.kind.to_string(), theme::TEXT_DIM),
            HostCol::First => (when(a.first), theme::TEXT_DIM),
            HostCol::Last => (when(a.last), theme::TEXT_DIM),
            HostCol::Active => (
                if stored {
                    duration(a.active_s)
                } else {
                    dash.clone()
                },
                theme::TEXT,
            ),
            HostCol::Live => {
                if r.live.is_empty() {
                    (dash.clone(), theme::TEXT_DIM)
                } else {
                    live_rect = Some(cr);
                    let d = if r.dir.is_empty() {
                        String::new()
                    } else {
                        format!(" {}", r.dir)
                    };
                    (format!("\u{25cf} {}{d}", r.live.len()), theme::ACCENT)
                }
            }
            HostCol::Down => (theme::bytes(a.bytes_in), theme::INCOMING),
            HostCol::Up => (theme::bytes(a.bytes_out), theme::OUTGOING),
            HostCol::Total => (theme::bytes(a.bytes_in + a.bytes_out), theme::TEXT),
        };
        let (pos, align) = c.anchor(cr);
        p.with_clip_rect(cr.intersect(ui.clip_rect())).text(
            pos,
            align,
            text,
            theme::mono(12.0),
            color,
        );
    }
    p.line_segment(
        [
            Pos2::new(rect.left(), rect.bottom() - 0.5),
            Pos2::new(rect.right(), rect.bottom() - 0.5),
        ],
        Stroke::new(1.0, theme::LINE),
    );
    // Hover text is built only for the hovered row.
    let over_live = live_rect.is_some_and(|lr| resp.hover_pos().is_some_and(|hp| lr.contains(hp)));
    let resp = resp.on_hover_ui(|ui| {
        if over_live {
            for &i in &r.live {
                let c = &conns[i];
                let dir = match c.direction {
                    Some(kraxwire_core::model::Direction::Out) => "opened by this app",
                    Some(kraxwire_core::model::Direction::In) => "opened by the host",
                    None => "opener unknown",
                };
                ui.label(
                    RichText::new(format!(
                        "{} \u{2192} {}  {}  PID {}  ({dir})",
                        c.local,
                        c.remote,
                        if c.state.is_empty() { "-" } else { &c.state },
                        c.pid
                    ))
                    .font(theme::mono(11.5)),
                );
            }
        } else {
            ui.label(&a.app);
            if !a.host.is_empty() {
                ui.label(RichText::new(format!("\u{2192} {}", r.host)).font(theme::mono(11.5)));
            }
            ui.label(
                RichText::new("Click: show this app on the graph \u{00b7} double-click: Inspect")
                    .color(theme::TEXT_SOFT),
            );
        }
    });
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
}

#[cfg(test)]
mod tests {
    use super::{nice_max, HostCache, HostCol};
    use kraxwire_core::aggregate::HostApp;
    use kraxwire_core::ipc::Connection;
    use kraxwire_core::model::{Direction, Proto};

    #[test]
    fn host_rows_sort_and_match_live_connections() {
        let app = |k: &str, port, bytes| HostApp {
            app: k.into(),
            label: None,
            host: "1.1.1.1".into(),
            host_label: None,
            proto: Proto::Tcp,
            rport: port,
            first: 60,
            last: 120,
            active_s: 60,
            bytes_in: bytes,
            bytes_out: 0,
        };
        let conn = |k: &str, remote: &str| Connection {
            app: k.into(),
            pid: 1,
            proto: Proto::Tcp,
            local: "10.0.0.2:5000".into(),
            remote: remote.into(),
            state: "Established".into(),
            direction: Some(Direction::Out),
        };
        let apps = [app(r"c:\b.exe", 443, 5), app(r"c:\a.exe", 80, 50)];
        let conns = [
            conn(r"c:\b.exe", "1.1.1.1:443"),
            conn(r"c:\z.exe", "1.1.1.1:53"),
        ];
        let c = HostCache::build(1, (HostCol::Total, true), &apps, &conns);
        let order: Vec<(&str, u16)> = c
            .rows
            .iter()
            .map(|r| (r.a.app.as_str(), r.a.rport))
            .collect();
        // largest first; the live-only z.exe row (no stored bytes) last
        assert_eq!(
            order,
            [(r"c:\a.exe", 80), (r"c:\b.exe", 443), (r"c:\z.exe", 53)]
        );
        assert_eq!((c.rows[1].live.len(), c.rows[1].dir), (1, "OUT"));
        assert!(c.rows[0].live.is_empty());
        assert_eq!(c.rows.len(), 3);
        let c = HostCache::build(1, (HostCol::App, false), &apps, &conns);
        assert_eq!(c.rows[0].a.app, r"c:\a.exe");
        let c = HostCache::build(1, (HostCol::Port, true), &apps, &conns);
        assert_eq!(c.rows[0].a.rport, 443);
    }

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
