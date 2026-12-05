//! Kraxwire GUI: Graph, Usage, Firewall and Alerts over the Kraxwire service, or over the
//! in-process demo backend.
//!
//! `kraxwire.exe [--demo] [--renderer glow|wgpu] [--tab graph|usage|firewall|alerts]
//! [--size WxH]` (renderer default glow; env KRAXWIRE_RENDERER)

#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

mod backend;
mod demo;
mod theme;
mod views;

use backend::{Backend, Conn, Tab};
use eframe::egui::{self, Align, Color32, Layout, Pos2, RichText, Sense, Shape, Stroke, Vec2};
use kraxwire_core::ipc::FirewallMode;

struct KraxApp {
    backend: Backend,
    tab: Tab,
    renderer: String,
    notice: Option<String>,
    graph: views::graph::GraphView,
    usage: views::usage::UsageView,
    firewall: views::firewall::FirewallView,
    alerts: views::alerts::AlertsView,
}

impl KraxApp {
    fn new(cc: &eframe::CreationContext<'_>, demo: bool, renderer: &str, tab: Tab) -> Self {
        theme::apply(&cc.egui_ctx);
        let ctx = cc.egui_ctx.clone();
        let backend = Backend::start(demo, move || ctx.request_repaint());
        backend.set_wants(|w| w.tab = tab);
        let renderer = match cc.wgpu_render_state.as_ref() {
            Some(rs) => {
                let info = rs.adapter.get_info();
                format!("wgpu {:?} \u{2013} {}", info.backend, info.name)
            }
            None if cc.gl.is_some() => "glow (OpenGL)".to_string(),
            None => renderer.to_string(),
        };
        KraxApp {
            backend,
            tab,
            renderer,
            notice: None,
            graph: Default::default(),
            usage: Default::default(),
            firewall: views::firewall::FirewallView::new(),
            alerts: Default::default(),
        }
    }

    fn tab_icon(ui: &egui::Ui, tab: Tab, r: egui::Rect, c: Color32) {
        let p = ui.painter();
        let s = Stroke::new(1.8, c);
        let x = |f: f32| r.left() + r.width() * f;
        let y = |f: f32| r.top() + r.height() * f;
        match tab {
            Tab::Graph => {
                p.add(Shape::line(
                    vec![
                        Pos2::new(x(0.0), y(0.8)),
                        Pos2::new(x(0.3), y(0.45)),
                        Pos2::new(x(0.5), y(0.65)),
                        Pos2::new(x(0.75), y(0.2)),
                        Pos2::new(x(1.0), y(0.4)),
                    ],
                    s,
                ));
            }
            Tab::Usage => {
                for (i, h) in [0.45f32, 0.8, 0.6].iter().enumerate() {
                    let bx = x(0.08 + i as f32 * 0.32);
                    p.rect_filled(
                        egui::Rect::from_min_max(
                            Pos2::new(bx, y(1.0 - h)),
                            Pos2::new(bx + r.width() * 0.22, y(1.0)),
                        ),
                        1,
                        c,
                    );
                }
            }
            Tab::Firewall => {
                for row in 0..3 {
                    let yy = y(0.15 + row as f32 * 0.3);
                    p.line_segment([Pos2::new(x(0.0), yy), Pos2::new(x(1.0), yy)], s);
                    let off = if row % 2 == 0 { 0.33 } else { 0.66 };
                    p.line_segment(
                        [
                            Pos2::new(x(off), yy),
                            Pos2::new(x(off), yy + r.height() * 0.3),
                        ],
                        s,
                    );
                }
                p.line_segment([Pos2::new(x(0.0), y(0.95)), Pos2::new(x(1.0), y(0.95))], s);
            }
            Tab::Alerts => {
                let c0 = Pos2::new(x(0.5), y(0.45));
                p.circle_stroke(c0, r.width() * 0.32, s);
                p.line_segment([Pos2::new(x(0.1), y(0.8)), Pos2::new(x(0.9), y(0.8))], s);
                p.circle_filled(Pos2::new(x(0.5), y(0.95)), 1.8, c);
            }
        }
    }

    fn top_bar(&mut self, ui: &mut egui::Ui) {
        let (unread, status, conn) = {
            let m = self.backend.model();
            (m.unread, m.status.clone(), m.conn.clone())
        };
        ui.horizontal(|ui| {
            ui.set_min_height(48.0);
            ui.add_space(12.0);
            ui.label(
                RichText::new("KRAXWIRE")
                    .font(theme::heading(22.0))
                    .color(theme::ACCENT),
            );
            ui.add_space(28.0);
            for (tab, label) in [
                (Tab::Graph, "GRAPH"),
                (Tab::Usage, "USAGE"),
                (Tab::Firewall, "FIREWALL"),
                (Tab::Alerts, "ALERTS"),
            ] {
                let selected = self.tab == tab;
                let (rect, resp) = ui.allocate_exact_size(Vec2::new(112.0, 48.0), Sense::click());
                let c = if selected {
                    theme::TEXT
                } else if resp.hovered() {
                    theme::TEXT.gamma_multiply(0.85)
                } else {
                    theme::TEXT_DIM
                };
                if selected {
                    ui.painter().rect_filled(rect, 0, theme::BG);
                    ui.painter().line_segment(
                        [rect.left_bottom(), rect.right_bottom()],
                        Stroke::new(3.0, theme::ACCENT),
                    );
                }
                let icon = egui::Rect::from_center_size(
                    Pos2::new(rect.left() + 24.0, rect.center().y),
                    Vec2::splat(16.0),
                );
                Self::tab_icon(ui, tab, icon, if selected { theme::ACCENT } else { c });
                ui.painter().text(
                    Pos2::new(rect.left() + 40.0, rect.center().y),
                    egui::Align2::LEFT_CENTER,
                    label,
                    theme::condensed(14.0),
                    c,
                );
                if tab == Tab::Alerts && unread > 0 {
                    let b = Pos2::new(icon.right() + 1.0, icon.top() + 1.0);
                    let txt = if unread > 99 {
                        "99+".to_string()
                    } else {
                        unread.to_string()
                    };
                    let w = 8.0 + 6.0 * txt.len() as f32;
                    ui.painter().rect_filled(
                        egui::Rect::from_center_size(b, Vec2::new(w, 15.0)),
                        7,
                        theme::DANGER,
                    );
                    ui.painter().text(
                        b,
                        egui::Align2::CENTER_CENTER,
                        txt,
                        theme::condensed(10.5),
                        Color32::WHITE,
                    );
                }
                if resp.clicked() {
                    self.tab = tab;
                    self.backend.set_wants(|w| w.tab = tab);
                }
            }
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.add_space(12.0);
                let (txt, col) = match (&conn, &status) {
                    (Some(Conn::Connected) | Some(Conn::Demo), Some(s)) => {
                        let mode = match s.mode {
                            FirewallMode::ClickToBlock => "Click to Block",
                            FirewallMode::AskToConnect => "Ask to Connect",
                            FirewallMode::BlockAll => "Block All",
                        };
                        if s.firewall_enabled {
                            (
                                format!("\u{25cf} Firewall: {mode}"),
                                if s.mode == FirewallMode::BlockAll {
                                    theme::DANGER
                                } else {
                                    theme::ACCENT
                                },
                            )
                        } else {
                            ("\u{25cb} Firewall off".to_string(), theme::TEXT_DIM)
                        }
                    }
                    (Some(Conn::ServiceNotRunning), _) => {
                        ("\u{25cf} Service offline".to_string(), theme::DANGER)
                    }
                    _ => ("\u{25cb} Connecting\u{2026}".to_string(), theme::TEXT_DIM),
                };
                let r = ui.add(
                    egui::Label::new(RichText::new(txt).font(theme::medium(13.5)).color(col))
                        .sense(Sense::click()),
                );
                if r.on_hover_text("Open the firewall page").clicked() {
                    self.tab = Tab::Firewall;
                    self.backend.set_wants(|w| w.tab = Tab::Firewall);
                }
                if let Some(snooze) = self
                    .backend
                    .model()
                    .settings
                    .as_ref()
                    .and_then(|s| s.snooze_until)
                    .filter(|u| *u > backend::now_s())
                {
                    ui.add_space(12.0);
                    ui.label(
                        RichText::new(format!("Snoozed until {}", theme::hm(snooze)))
                            .color(theme::WARN),
                    );
                }
            });
        });
    }

    /// Read-only banner with the "Restart as administrator" action (never fail silently).
    fn banners(&mut self, ui: &mut egui::Ui) {
        let (can_change, forbidden, error, conn) = {
            let m = self.backend.model();
            (m.can_change, m.forbidden, m.error.clone(), m.conn.clone())
        };
        let connected = matches!(conn, Some(Conn::Connected));
        if connected && (!can_change || forbidden) {
            egui::Frame::new().fill(theme::WARN_BG).inner_margin(6.0).show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.label(RichText::new("\u{26a0} Read-only: changing firewall rules or answering connection prompts needs administrator rights.").color(theme::TEXT));
                    if ui.button("Restart as administrator").clicked() {
                        match backend::relaunch_elevated() {
                            Ok(()) => ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close),
                            Err(e) => self.notice = Some(format!("Could not restart elevated: {e}")),
                        }
                    }
                });
            });
        }
        if matches!(conn, Some(Conn::ServiceNotRunning)) {
            egui::Frame::new()
                .fill(theme::WARN_BG)
                .inner_margin(6.0)
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new("\u{26a0} The Kraxwire service is not running.")
                                .color(theme::TEXT),
                        );
                        if ui.button("Start service").clicked() {
                            if let Err(e) = backend::start_service_elevated() {
                                self.notice = Some(format!("Could not start the service: {e}"));
                            }
                        }
                    });
                });
        }
        let msg = self.notice.clone().or(error.filter(|_| !forbidden));
        if let Some(n) = msg {
            egui::Frame::new().inner_margin(6.0).show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(n).color(theme::DANGER));
                    if ui.small_button("\u{2715}").clicked() {
                        self.notice = None;
                        self.backend.model().error = None;
                    }
                });
            });
        }
    }

    fn status_bar(&mut self, ui: &mut egui::Ui) {
        let (status, conn, can_change) = {
            let m = self.backend.model();
            (m.status.clone(), m.conn.clone(), m.can_change)
        };
        ui.horizontal(|ui| {
            match (&conn, &status) {
                (Some(Conn::Connected) | Some(Conn::Demo), Some(s)) => {
                    let demo = matches!(conn, Some(Conn::Demo));
                    ui.label(RichText::new("\u{25cf}").color(if demo {
                        theme::OUTGOING
                    } else {
                        theme::ACCENT
                    }));
                    ui.label(
                        RichText::new(format!(
                            "{}Service {} \u{00b7} up {} \u{00b7} capture: {} \u{00b7} firewall: {}",
                            if demo { "Demo backend \u{00b7} " } else { "" },
                            s.service_version,
                            fmt_uptime(s.uptime_s),
                            s.capture,
                            s.firewall
                        ))
                        .small()
                        .color(theme::TEXT_DIM),
                    );
                }
                (Some(Conn::Error(e)), _) => {
                    ui.label(RichText::new("\u{25cf}").color(theme::DANGER));
                    ui.label(RichText::new(format!("Service error: {e}")).small());
                }
                (Some(Conn::ServiceNotRunning), _) => {
                    ui.label(RichText::new("\u{25cf}").color(theme::DANGER));
                    ui.label(RichText::new("Kraxwire service is not running.").small());
                }
                _ => {
                    ui.label(RichText::new("Connecting to the Kraxwire service\u{2026}").small());
                }
            }
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.label(
                    RichText::new(format!(
                        "{} \u{00b7} {}",
                        self.renderer,
                        if can_change {
                            "changes allowed"
                        } else {
                            "read-only"
                        }
                    ))
                    .small()
                    .color(theme::TEXT_DIM),
                );
            });
        });
    }
}

fn fmt_uptime(s: u64) -> String {
    if s >= 86_400 {
        format!("{}d {}h", s / 86_400, s % 86_400 / 3600)
    } else if s >= 3600 {
        format!("{}h {}m", s / 3600, s % 3600 / 60)
    } else if s >= 60 {
        format!("{}m {}s", s / 60, s % 60)
    } else {
        format!("{s}s")
    }
}

impl eframe::App for KraxApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        // The live graph scrolls every second; repaint at least that often.
        ui.ctx()
            .request_repaint_after(std::time::Duration::from_millis(500));
        egui::Frame::new().fill(theme::TOPBAR).show(ui, |ui| {
            ui.set_width(ui.available_width());
            self.top_bar(ui);
        });
        self.banners(ui);
        let status_h = 32.0;
        let body_h = (ui.available_height() - status_h).max(0.0);
        ui.allocate_ui(Vec2::new(ui.available_width(), body_h), |ui| {
            egui::Frame::new().inner_margin(12.0).show(ui, |ui| {
                ui.set_min_size(Vec2::new(ui.available_width(), body_h - 24.0));
                ui.set_max_height(body_h - 24.0);
                let be = self.backend.clone();
                match self.tab {
                    Tab::Graph => self.graph.ui(ui, &be),
                    Tab::Usage => self.usage.ui(ui, &be),
                    Tab::Firewall => self.firewall.ui(ui, &be),
                    Tab::Alerts => self.alerts.ui(ui, &be),
                }
            });
        });
        egui::Frame::new()
            .fill(theme::TOPBAR)
            .inner_margin(egui::Margin::symmetric(8, 3))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                self.status_bar(ui);
            });
    }
}

fn run(demo: bool, renderer: eframe::Renderer, tab: Tab, size: [f32; 2]) -> eframe::Result {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title(if demo { "Kraxwire (demo)" } else { "Kraxwire" })
            .with_inner_size(size)
            .with_min_inner_size([900.0, 560.0]),
        renderer,
        ..Default::default()
    };
    let name = format!("{renderer:?}").to_lowercase();
    eframe::run_native(
        "Kraxwire",
        options,
        Box::new(move |cc| Ok(Box::new(KraxApp::new(cc, demo, &name, tab)))),
    )
}

fn arg_value(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1).cloned())
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let demo = args.iter().any(|a| a == "--demo") || cfg!(not(windows));
    let tab = match arg_value(&args, "--tab").as_deref() {
        Some("usage") => Tab::Usage,
        Some("firewall") => Tab::Firewall,
        Some("alerts") => Tab::Alerts,
        _ => Tab::Graph,
    };
    let size = arg_value(&args, "--size")
        .and_then(|s| {
            let (w, h) = s.split_once('x')?;
            Some([w.parse().ok()?, h.parse().ok()?])
        })
        .unwrap_or([1280.0, 800.0]);
    // Default renderer: glow (OpenGL), the safer choice on VMs without a proper GPU.
    // `--renderer wgpu` or KRAXWIRE_RENDERER=wgpu selects wgpu. Either falls back to the other.
    let pick = arg_value(&args, "--renderer").or_else(|| std::env::var("KRAXWIRE_RENDERER").ok());
    let first = match pick.as_deref() {
        Some("wgpu") => eframe::Renderer::Wgpu,
        _ => eframe::Renderer::Glow,
    };
    if let Err(e) = run(demo, first, tab, size) {
        // Fall back to the other renderer when the graphics context cannot be created.
        let second = if first == eframe::Renderer::Wgpu {
            eframe::Renderer::Glow
        } else {
            eframe::Renderer::Wgpu
        };
        eprintln!("renderer {first:?} failed ({e}); retrying with {second:?}");
        if let Err(e) = run(demo, second, tab, size) {
            eprintln!("could not start the GUI: {e}");
            std::process::exit(1);
        }
    }
}
