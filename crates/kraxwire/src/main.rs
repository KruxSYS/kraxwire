//! Kraxwire GUI (M4 stub: theme, top bar, service status, elevation handling).
//!
//! `kraxwire.exe [--demo] [--renderer glow|wgpu]` (default glow; env KRAXWIRE_RENDERER)

#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

mod backend;
mod theme;

use backend::{Backend, Conn};
use eframe::egui::{self, Align, Layout, RichText, Sense, Stroke, Vec2};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Tab {
    Graph,
    Usage,
    Firewall,
    Alerts,
}

struct KraxApp {
    backend: Backend,
    tab: Tab,
    renderer: String,
    notice: Option<String>,
}

impl KraxApp {
    fn new(cc: &eframe::CreationContext<'_>, demo: bool, renderer: &str) -> Self {
        theme::apply(&cc.egui_ctx);
        let ctx = cc.egui_ctx.clone();
        let backend = Backend::start(demo, move || ctx.request_repaint());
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
            tab: Tab::Graph,
            renderer,
            notice: None,
        }
    }

    fn top_bar(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.add_space(8.0);
            ui.label(
                RichText::new("KRAXWIRE")
                    .size(20.0)
                    .strong()
                    .color(theme::ACCENT),
            );
            ui.add_space(24.0);
            for (tab, label) in [
                (Tab::Graph, "Graph"),
                (Tab::Usage, "Usage"),
                (Tab::Firewall, "Firewall"),
                (Tab::Alerts, "Alerts"),
            ] {
                let selected = self.tab == tab;
                let text = RichText::new(label).size(15.0).color(if selected {
                    theme::TEXT
                } else {
                    theme::TEXT_DIM
                });
                let resp = ui.add(
                    egui::Button::new(text)
                        .frame(false)
                        .min_size(Vec2::new(88.0, 40.0)),
                );
                if selected {
                    let r = resp.rect;
                    ui.painter().line_segment(
                        [r.left_bottom(), r.right_bottom()],
                        Stroke::new(3.0, theme::ACCENT),
                    );
                }
                if resp.clicked() {
                    self.tab = tab;
                }
            }
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.add_space(8.0);
                let (txt, col) = match self.backend.conn() {
                    Conn::Connected(s) => (
                        format!(
                            "Firewall {} \u{00b7} {:?}",
                            if s.firewall_enabled { "on" } else { "off" },
                            s.mode
                        ),
                        if s.firewall_enabled {
                            theme::ACCENT
                        } else {
                            theme::TEXT_DIM
                        },
                    ),
                    Conn::Demo => ("Demo mode".to_string(), theme::OUTGOING),
                    _ => ("Service offline".to_string(), theme::DANGER),
                };
                ui.label(RichText::new(txt).color(col));
            });
        });
    }

    /// Read-only banner with the "Restart as administrator" action (never fail silently).
    fn elevation_banner(&mut self, ui: &mut egui::Ui) {
        if self.backend.elevated || self.backend.demo {
            return;
        }
        egui::Frame::new().fill(theme::WARN_BG).inner_margin(6.0).show(ui, |ui| {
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

    fn status_bar(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            match self.backend.conn() {
                Conn::Connected(s) => {
                    ui.label(RichText::new("\u{25cf}").color(theme::ACCENT));
                    ui.label(format!(
                        "Service {} \u{00b7} protocol {} \u{00b7} up {} s \u{00b7} capture: {}",
                        s.service_version, s.proto, s.uptime_s, s.capture
                    ));
                }
                Conn::ServiceNotRunning => {
                    ui.label(RichText::new("\u{25cf}").color(theme::DANGER));
                    ui.label("Kraxwire service is not running.");
                    if ui.button("Start service").clicked() {
                        if let Err(e) = backend::start_service_elevated() {
                            self.notice = Some(format!("Could not start the service: {e}"));
                        }
                    }
                }
                Conn::Connecting => {
                    ui.label("Connecting to the Kraxwire service\u{2026}");
                }
                Conn::Error(e) => {
                    ui.label(RichText::new("\u{25cf}").color(theme::DANGER));
                    ui.label(format!("Service error: {e}"));
                }
                Conn::Demo => {
                    ui.label(RichText::new("\u{25cf}").color(theme::OUTGOING));
                    ui.label("Demo backend (no service)");
                }
            }
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.label(
                    RichText::new(format!(
                        "{} \u{00b7} {}",
                        self.renderer,
                        if self.backend.elevated {
                            "administrator"
                        } else {
                            "standard user"
                        }
                    ))
                    .color(theme::TEXT_DIM),
                );
            });
        });
    }

    fn placeholder_graph(&self, ui: &mut egui::Ui) {
        let (rect, _) =
            ui.allocate_exact_size(Vec2::new(ui.available_width(), 260.0), Sense::hover());
        let p = ui.painter_at(rect);
        p.rect_filled(rect, 3.0, theme::PANEL);
        for i in 1..4 {
            let y = rect.top() + rect.height() * i as f32 / 4.0;
            p.line_segment(
                [egui::pos2(rect.left(), y), egui::pos2(rect.right(), y)],
                Stroke::new(1.0, theme::LINE),
            );
        }
        // Static demo shape so the theme colours can be judged; real data arrives in M9.
        let n = 120;
        let pts = |amp: f32, ph: f32| -> Vec<egui::Pos2> {
            (0..=n)
                .map(|i| {
                    let x = rect.left() + rect.width() * i as f32 / n as f32;
                    let t = i as f32 / 9.0 + ph;
                    let v = (t.sin() * 0.5 + 0.5) * (0.6 + 0.4 * (t * 0.37).cos().abs()) * amp;
                    egui::pos2(x, rect.bottom() - v * rect.height())
                })
                .collect()
        };
        let incoming = pts(0.8, 0.0);
        for w in incoming.windows(2) {
            let quad = vec![
                w[0],
                w[1],
                egui::pos2(w[1].x, rect.bottom()),
                egui::pos2(w[0].x, rect.bottom()),
            ];
            p.add(egui::Shape::convex_polygon(
                quad,
                theme::INCOMING.gamma_multiply(0.35),
                Stroke::NONE,
            ));
        }
        p.add(egui::Shape::line(
            incoming,
            Stroke::new(1.5, theme::INCOMING),
        ));
        p.add(egui::Shape::line(
            pts(0.35, 1.7),
            Stroke::new(1.5, theme::OUTGOING),
        ));
        p.text(
            rect.left_top() + Vec2::new(8.0, 6.0),
            egui::Align2::LEFT_TOP,
            "\u{2193} Incoming",
            egui::FontId::proportional(13.0),
            theme::INCOMING,
        );
        p.text(
            rect.left_top() + Vec2::new(100.0, 6.0),
            egui::Align2::LEFT_TOP,
            "\u{2191} Outgoing",
            egui::FontId::proportional(13.0),
            theme::OUTGOING,
        );
    }
}

impl eframe::App for KraxApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        egui::Frame::new().fill(theme::TOPBAR).show(ui, |ui| {
            ui.set_width(ui.available_width());
            self.top_bar(ui);
        });
        self.elevation_banner(ui);
        if let Some(n) = self.notice.clone() {
            ui.horizontal(|ui| {
                ui.label(RichText::new(n).color(theme::DANGER));
                if ui.small_button("\u{2715}").clicked() {
                    self.notice = None;
                }
            });
        }
        let status_h = 26.0;
        let body_h = (ui.available_height() - status_h).max(0.0);
        ui.allocate_ui(Vec2::new(ui.available_width(), body_h), |ui| {
            egui::Frame::new().inner_margin(12.0).show(ui, |ui| {
                ui.set_min_height(body_h - 24.0);
                match self.tab {
                    Tab::Graph => {
                        ui.heading("Graph");
                        ui.label(
                            RichText::new("5 min \u{00b7} 3 h \u{00b7} 24 h \u{00b7} Week")
                                .color(theme::TEXT_DIM),
                        );
                        ui.add_space(8.0);
                        self.placeholder_graph(ui);
                    }
                    Tab::Usage => {
                        ui.heading("Usage");
                        ui.label(
                            RichText::new("Usage history arrives in M9.").color(theme::TEXT_DIM),
                        );
                    }
                    Tab::Firewall => {
                        ui.heading("Firewall");
                        ui.label(
                            RichText::new("Firewall modes and per-app rules arrive in M7/M9.")
                                .color(theme::TEXT_DIM),
                        );
                    }
                    Tab::Alerts => {
                        ui.heading("Alerts");
                        ui.label(RichText::new("Alerts arrive in M8/M9.").color(theme::TEXT_DIM));
                    }
                }
            });
        });
        egui::Frame::new()
            .fill(theme::TOPBAR)
            .inner_margin(egui::Margin::symmetric(8, 4))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                self.status_bar(ui);
            });
    }
}

fn run(demo: bool, renderer: eframe::Renderer) -> eframe::Result {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("Kraxwire")
            .with_inner_size([1100.0, 700.0])
            .with_min_inner_size([800.0, 500.0]),
        renderer,
        ..Default::default()
    };
    let name = format!("{renderer:?}").to_lowercase();
    eframe::run_native(
        "Kraxwire",
        options,
        Box::new(move |cc| Ok(Box::new(KraxApp::new(cc, demo, &name)))),
    )
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let demo = args.iter().any(|a| a == "--demo") || cfg!(not(windows));
    // Default renderer: glow (OpenGL), the safer choice on VMs without a proper GPU.
    // `--renderer wgpu` or KRAXWIRE_RENDERER=wgpu selects wgpu. Either falls back to the other.
    let pick = args
        .iter()
        .position(|a| a == "--renderer")
        .and_then(|i| args.get(i + 1).cloned())
        .or_else(|| std::env::var("KRAXWIRE_RENDERER").ok());
    let first = match pick.as_deref() {
        Some("wgpu") => eframe::Renderer::Wgpu,
        _ => eframe::Renderer::Glow,
    };
    if let Err(e) = run(demo, first) {
        // Fall back to the other renderer when the graphics context cannot be created.
        let second = if first == eframe::Renderer::Wgpu {
            eframe::Renderer::Glow
        } else {
            eframe::Renderer::Wgpu
        };
        eprintln!("renderer {first:?} failed ({e}); retrying with {second:?}");
        if let Err(e) = run(demo, second) {
            eprintln!("could not start the GUI: {e}");
            std::process::exit(1);
        }
    }
}
