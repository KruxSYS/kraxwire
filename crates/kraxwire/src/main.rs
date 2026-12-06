//! Kraxwire GUI: Graph, Usage, Firewall and Alerts over the Kraxwire service, or over the
//! in-process demo backend.
//!
//! `kraxwire.exe [--demo] [--minimized] [--renderer glow|wgpu]
//! [--tab graph|usage|firewall|alerts|settings] [--size WxH]`
//! (renderer default wgpu on Windows, glow elsewhere; env KRAXWIRE_RENDERER). On Windows the window closes to the tray.
//! Demo-only options: `--read-only` (behave like a non-elevated View connection) and
//! `--snoozed` (start with alerts snoozed). `KRAXWIRE_DEBUG_TRAY=1` logs tray events to
//! `%TEMP%\kraxwire-tray.log`.

#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

mod autostart;
mod backend;
mod demo;
mod icons;
mod notify;
mod popups;
mod theme;
mod tray;
mod views;

use backend::{Backend, Conn, Tab};
use eframe::egui::{
    self, Align, Color32, Layout, Pos2, RichText, Sense, Shape, Stroke, Vec2, ViewportCommand,
};
use kraxwire_core::ipc::{FirewallMode, Request};
use popups::{PopupAction, Popups};
use tray::{Tray, TrayAction, TrayView};

struct KraxApp {
    backend: Backend,
    tab: Tab,
    renderer: String,
    notice: Option<String>,
    graph: views::graph::GraphView,
    usage: views::usage::UsageView,
    firewall: views::firewall::FirewallView,
    alerts: views::alerts::AlertsView,
    settings: views::settings::SettingsView,
    tray: Option<Tray>,
    popups: Popups,
    /// The main window is hidden in the tray.
    hidden: bool,
    /// Hide on the first frame (`--minimized`).
    start_hidden: bool,
    /// Exit was chosen: let the close through.
    quitting: bool,
    /// Started by "Restart as administrator" (see [`backend::RELAUNCHED_ELEVATED`]).
    relaunched_elevated: bool,
    /// Graph scale/auto-scale defaults from the settings were applied.
    graph_defaults_applied: bool,
}

impl KraxApp {
    fn new(
        cc: &eframe::CreationContext<'_>,
        demo: bool,
        renderer: &str,
        tab: Tab,
        start_hidden: bool,
    ) -> Self {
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
            settings: Default::default(),
            tray: Tray::new(&cc.egui_ctx),
            popups: Popups::default(),
            hidden: false,
            start_hidden,
            quitting: false,
            graph_defaults_applied: false,
            relaunched_elevated: std::env::args().any(|a| a == backend::RELAUNCHED_ELEVATED),
        }
    }

    fn go(&mut self, tab: Tab) {
        self.tab = tab;
        self.backend.set_wants(|w| w.tab = tab);
    }

    fn show_window(&mut self, ctx: &egui::Context) {
        self.hidden = false;
        ctx.send_viewport_cmd(ViewportCommand::Visible(true));
        ctx.send_viewport_cmd(ViewportCommand::Minimized(false));
        ctx.send_viewport_cmd(ViewportCommand::Focus);
    }

    fn hide_window(&mut self, ctx: &egui::Context) {
        self.hidden = true;
        ctx.send_viewport_cmd(ViewportCommand::Visible(false));
    }

    fn tray_view(&self) -> TrayView {
        let m = self.backend.model();
        let (enabled, mode) = m
            .status
            .as_ref()
            .map(|s| (s.firewall_enabled, s.mode))
            .unwrap_or((true, FirewallMode::ClickToBlock));
        let snoozed = m
            .settings
            .as_ref()
            .and_then(|s| s.snooze_until)
            .is_some_and(|u| u > backend::now_s());
        let paused = m.settings.as_ref().is_some_and(|s| s.incognito);
        let mode_name = match mode {
            FirewallMode::ClickToBlock => "Click to Block",
            FirewallMode::AskToConnect => "Ask to Connect",
            FirewallMode::BlockAll => "Block All",
        };
        let mut tooltip = format!(
            "Kraxwire \u{2013} firewall {}",
            if enabled { mode_name } else { "off" }
        );
        if m.unread > 0 {
            tooltip.push_str(&format!(" \u{2013} {} unread alerts", m.unread));
        }
        if snoozed {
            tooltip.push_str(" \u{2013} snoozed");
        }
        if paused {
            tooltip.push_str(" \u{2013} recording paused");
        }
        TrayView {
            state: tray::tray_state(enabled, mode, m.unread, paused),
            enabled,
            mode,
            paused,
            snoozed,
            can_change: m.can_change,
            tooltip,
        }
    }

    fn tray_action(&mut self, ctx: &egui::Context, a: TrayAction) {
        match a {
            TrayAction::ToggleWindow => {
                if self.hidden {
                    self.show_window(ctx)
                } else {
                    self.hide_window(ctx)
                }
            }
            TrayAction::ShowWindow => self.show_window(ctx),
            TrayAction::Firewall(on) => self.backend.send(Request::SetFirewallEnabled { on }),
            TrayAction::Mode(mode) => {
                // Same as the firewall page's "Use current firewall rules".
                self.backend.send(Request::SetMode {
                    mode,
                    keep_rules: true,
                })
            }
            TrayAction::Snooze(secs) => self.backend.send(Request::SetSnooze {
                until: secs.map(|s| backend::now_s() + s),
            }),
            TrayAction::PauseRecording(on) => self.backend.send(Request::SetIncognito { on }),
            TrayAction::Settings => {
                self.go(Tab::Settings);
                self.show_window(ctx);
            }
            TrayAction::Exit => {
                self.quitting = true;
                ctx.send_viewport_cmd(ViewportCommand::Close);
            }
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
            Tab::Settings => {
                let c0 = Pos2::new(x(0.5), y(0.5));
                for i in 0..8 {
                    let a = i as f32 * std::f32::consts::TAU / 8.0;
                    let (dx, dy) = (a.cos(), a.sin());
                    p.line_segment(
                        [
                            Pos2::new(c0.x + dx * r.width() * 0.30, c0.y + dy * r.height() * 0.30),
                            Pos2::new(c0.x + dx * r.width() * 0.48, c0.y + dy * r.height() * 0.48),
                        ],
                        Stroke::new(2.2, c),
                    );
                }
                p.circle_stroke(c0, r.width() * 0.30, s);
                p.circle_filled(c0, r.width() * 0.11, c);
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
                        theme::ON_DANGER,
                    );
                }
                if resp.clicked() {
                    self.tab = tab;
                    self.backend.set_wants(|w| w.tab = tab);
                }
            }
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.add_space(8.0);
                // settings gear
                let (rect, resp) = ui.allocate_exact_size(Vec2::new(40.0, 48.0), Sense::click());
                let on = self.tab == Tab::Settings;
                if on {
                    ui.painter().rect_filled(rect, 0, theme::BG);
                    ui.painter().line_segment(
                        [rect.left_bottom(), rect.right_bottom()],
                        Stroke::new(3.0, theme::ACCENT),
                    );
                }
                let c = if on {
                    theme::ACCENT
                } else if resp.hovered() {
                    theme::TEXT
                } else {
                    theme::TEXT_DIM
                };
                Self::tab_icon(
                    ui,
                    Tab::Settings,
                    egui::Rect::from_center_size(rect.center(), Vec2::splat(18.0)),
                    c,
                );
                if resp.on_hover_text("Settings").clicked() {
                    self.go(Tab::Settings);
                }
                ui.add_space(8.0);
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
                // "Pause recording" silently drops history, so it must be visible.
                let incognito = self
                    .backend
                    .model()
                    .settings
                    .as_ref()
                    .is_some_and(|s| s.incognito);
                if incognito {
                    ui.add_space(12.0);
                    ui.label(RichText::new("Recording paused").color(theme::WARN))
                        .on_hover_text(
                            "The graph stays live, but no traffic is stored. \
                             Untick Pause recording in the tray menu to resume.",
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
        let connected = matches!(conn, Some(Conn::Connected) | Some(Conn::Demo));
        if connected && (!can_change || forbidden) {
            egui::Frame::new().fill(theme::WARN_BG).inner_margin(6.0).show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    if self.relaunched_elevated && !can_change {
                        // Restarting did not help: Windows handed out the same rights again.
                        ui.label(RichText::new("\u{26a0} Read-only: Windows started Kraxwire without administrator rights. User Account Control may be turned off for this account; start Kraxwire from an elevated prompt or sign in as an administrator.").color(theme::TEXT));
                    } else {
                    ui.label(RichText::new("\u{26a0} Read-only: changing firewall rules or answering connection prompts needs administrator rights.").color(theme::TEXT));
                    }
                    if !self.relaunched_elevated && ui.button("Restart as administrator").clicked() {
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
        // Right-hand part first, so it always fits; the left part is ellipsized into the rest.
        let right = format!(
            "{} \u{00b7} {}",
            self.renderer,
            if can_change {
                "changes allowed"
            } else {
                "read-only"
            }
        );
        let (dot, left) = match (&conn, &status) {
            (Some(Conn::Connected) | Some(Conn::Demo), Some(s)) => {
                let demo = matches!(conn, Some(Conn::Demo));
                (
                    if demo { theme::OUTGOING } else { theme::ACCENT },
                    format!(
                        "{}Service {} \u{00b7} up {} \u{00b7} capture: {} \u{00b7} firewall: {}",
                        if demo { "Demo backend \u{00b7} " } else { "" },
                        s.service_version,
                        fmt_uptime(s.uptime_s),
                        s.capture,
                        s.firewall
                    ),
                )
            }
            (Some(Conn::Error(e)), _) => (theme::DANGER, format!("Service error: {e}")),
            (Some(Conn::ServiceNotRunning), _) => (
                theme::DANGER,
                "Kraxwire service is not running.".to_string(),
            ),
            _ => (
                theme::TEXT_DIM,
                "Connecting to the Kraxwire service\u{2026}".to_string(),
            ),
        };
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            ui.add(
                egui::Label::new(RichText::new(&right).small().color(theme::TEXT_DIM))
                    .wrap_mode(egui::TextWrapMode::Extend),
            );
            ui.add_space(12.0);
            ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                ui.label(RichText::new("\u{25cf}").color(dot));
                ui.add(
                    egui::Label::new(RichText::new(&left).small().color(theme::TEXT_DIM))
                        .truncate(),
                )
                .on_hover_text(&left);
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
    /// Runs every frame, and alone while the window is hidden: tray and close-to-tray.
    fn logic(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        let actions = self.tray.as_mut().map(|t| t.poll()).unwrap_or_default();
        for a in actions {
            self.tray_action(ctx, a);
        }
        let view = self.tray_view();
        if let Some(t) = self.tray.as_mut() {
            t.update(&view);
        }
        if ctx.input(|i| i.viewport().close_requested())
            && !self.quitting
            && !backend::quit_requested()
            && self.tray.is_some()
        {
            ctx.send_viewport_cmd(ViewportCommand::CancelClose);
            self.hide_window(ctx);
        }
        // Keep ticking while hidden (new events → popups).
        ctx.request_repaint_after(std::time::Duration::from_millis(500));
    }

    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        if self.start_hidden {
            self.start_hidden = false;
            if self.tray.is_some() {
                self.hide_window(&ctx);
            }
        }
        if !self.graph_defaults_applied {
            let defaults = self
                .backend
                .model()
                .settings
                .as_ref()
                .map(|s| (s.graph_scale, s.graph_auto_scale));
            if let Some((scale, auto)) = defaults {
                self.graph_defaults_applied = true;
                self.graph.auto_scale = auto;
                self.backend.set_wants(|w| w.scale = scale);
            }
        }
        // Popups (alert toasts, Ask prompt) work with the main window hidden too.
        for a in self.popups.show(&ctx, &self.backend) {
            match a {
                PopupAction::OpenAlert(id) => {
                    self.alerts.select(id);
                    self.go(Tab::Alerts);
                    self.show_window(&ctx);
                }
                PopupAction::Elevate => {
                    if backend::relaunch_elevated().is_ok() {
                        self.quitting = true;
                        ctx.send_viewport_cmd(ViewportCommand::Close);
                    }
                }
            }
        }
        if self.hidden {
            if !self.popups.any_visible(&self.backend) {
                popups::keepalive(&ctx);
            }
            return;
        }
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
                    Tab::Settings => self.settings.ui(ui, &be),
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

#[derive(Clone, Copy)]
struct Placement {
    size: [f32; 2],
    pos: Option<[f32; 2]>,
}

fn run(
    demo: bool,
    renderer: eframe::Renderer,
    tab: Tab,
    place: Placement,
    start_hidden: bool,
) -> eframe::Result {
    let mut viewport = egui::ViewportBuilder::default()
        .with_title(if demo { "Kraxwire (demo)" } else { "Kraxwire" })
        .with_icon(icons::window_icon())
        .with_inner_size(place.size)
        .with_min_inner_size(MIN_SIZE);
    if let Some(p) = place.pos {
        viewport = viewport.with_position(p);
    }
    let options = eframe::NativeOptions {
        viewport,
        renderer,
        centered: place.pos.is_none(),
        ..Default::default()
    };
    let name = format!("{renderer:?}").to_lowercase();
    eframe::run_native(
        "Kraxwire",
        options,
        Box::new(move |cc| Ok(Box::new(KraxApp::new(cc, demo, &name, tab, start_hidden)))),
    )
}

const DEFAULT_SIZE: [f32; 2] = [1280.0, 800.0];
const MIN_SIZE: [f32; 2] = [900.0, 560.0];
/// Title bar and borders around the inner size (Windows 11 at 100 %), in points.
const FRAME: [f32; 2] = [16.0, 40.0];

/// The first window placement: the default inner size, shrunk so the whole window (frame
/// included) fits the work area `[left, top, width, height]` but never below the minimum,
/// and the outer position that centres it there. Without a work area: the default size and
/// no position (eframe centres it on the monitor).
fn fit_window(
    default: [f32; 2],
    min: [f32; 2],
    work: Option<[f32; 4]>,
) -> ([f32; 2], Option<[f32; 2]>) {
    let Some([left, top, w, h]) = work else {
        return (default, None);
    };
    let size = [
        default[0].min(w - FRAME[0]).max(min[0]),
        default[1].min(h - FRAME[1]).max(min[1]),
    ];
    let pos = [
        (left + (w - size[0] - FRAME[0]) / 2.0).max(left),
        (top + (h - size[1] - FRAME[1]) / 2.0).max(top),
    ];
    (size, Some(pos))
}

#[cfg(windows)]
fn work_area() -> Option<[f32; 4]> {
    kraxwire_win::display::work_area()
}

#[cfg(not(windows))]
fn work_area() -> Option<[f32; 4]> {
    None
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
        Some("settings") => Tab::Settings,
        _ => Tab::Graph,
    };
    let start_hidden = args.iter().any(|a| a == "--minimized");
    let (size, pos) = match arg_value(&args, "--size").and_then(|s| {
        let (w, h) = s.split_once('x')?;
        Some([w.parse().ok()?, h.parse().ok()?])
    }) {
        Some(size) => (size, None),
        None => fit_window(DEFAULT_SIZE, MIN_SIZE, work_area()),
    };
    let place = Placement { size, pos };
    // Default renderer: wgpu on Windows (Direct3D 12, with the WARP software rasteriser where
    // there is no GPU driver; on the Windows 11 test VM glow found only GDI's OpenGL 1.1 and
    // failed), glow elsewhere. `--renderer glow|wgpu` or KRAXWIRE_RENDERER picks one; either
    // falls back to the other.
    let pick = arg_value(&args, "--renderer").or_else(|| std::env::var("KRAXWIRE_RENDERER").ok());
    let first = match pick.as_deref() {
        Some("wgpu") => eframe::Renderer::Wgpu,
        Some("glow") => eframe::Renderer::Glow,
        _ if cfg!(windows) => eframe::Renderer::Wgpu,
        _ => eframe::Renderer::Glow,
    };
    if let Err(e) = run(demo, first, tab, place, start_hidden) {
        // Fall back to the other renderer when the graphics context cannot be created.
        let second = if first == eframe::Renderer::Wgpu {
            eframe::Renderer::Glow
        } else {
            eframe::Renderer::Wgpu
        };
        eprintln!("renderer {first:?} failed ({e}); retrying with {second:?}");
        if let Err(e) = run(demo, second, tab, place, start_hidden) {
            eprintln!("could not start the GUI: {e}");
            std::process::exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn first_window_fits_the_work_area() {
        // 1280×800 screen with a 48 px taskbar at the bottom: the default would hang off it
        let (size, pos) = fit_window(DEFAULT_SIZE, MIN_SIZE, Some([0.0, 0.0, 1280.0, 752.0]));
        assert_eq!(size, [1264.0, 712.0]);
        assert_eq!(pos, Some([0.0, 0.0]));
        // large screen: the default size, centred in the work area (taskbar at the top here)
        let (size, pos) = fit_window(DEFAULT_SIZE, MIN_SIZE, Some([0.0, 48.0, 2560.0, 1392.0]));
        assert_eq!(size, DEFAULT_SIZE);
        assert_eq!(
            pos,
            Some([(2560.0 - 1296.0) / 2.0, 48.0 + (1392.0 - 840.0) / 2.0])
        );
        // tiny screen: never below the minimum, pinned to the work area's corner
        let (size, pos) = fit_window(DEFAULT_SIZE, MIN_SIZE, Some([0.0, 0.0, 800.0, 552.0]));
        assert_eq!(size, MIN_SIZE);
        assert_eq!(pos, Some([0.0, 0.0]));
        assert_eq!(
            fit_window(DEFAULT_SIZE, MIN_SIZE, None),
            (DEFAULT_SIZE, None)
        );
    }
}
