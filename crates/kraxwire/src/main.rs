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
mod secret;
mod theme;
mod tray;
mod update;
mod views;
mod vt;
mod web;

use backend::{Backend, Conn, Tab};
use eframe::egui::{
    self, Align, Color32, Layout, Pos2, RichText, Sense, Shape, Stroke, Vec2, ViewportCommand,
};
use kraxwire_core::ipc::{FirewallMode, Request};
use popups::{PopupAction, Popups};
use tray::{Tray, TrayAction, TrayView};
use views::firewall::FwAction;
use views::Tone;

struct KraxApp {
    backend: Backend,
    tab: Tab,
    renderer: String,
    notice: Option<String>,
    graph: views::graph::GraphView,
    usage: views::usage::UsageView,
    firewall: views::firewall::FirewallView,
    alerts: views::alerts::AlertsView,
    inspector: views::inspector::InspectorView,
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
    /// Tab to return to when Settings is closed with Esc.
    prev_tab: Tab,
    /// Some widget had keyboard focus last frame (Esc then only leaves that widget).
    had_focus: bool,
    /// Width the top bar's right-hand controls (firewall badge, mode, gear, window buttons)
    /// took last frame: the tabs pick a style that leaves them room (1.4.4).
    controls_w: f32,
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
        let mut settings = views::settings::SettingsView::default();
        settings.renderer = renderer.clone();
        KraxApp {
            backend,
            tab,
            renderer,
            notice: None,
            graph: Default::default(),
            usage: Default::default(),
            firewall: views::firewall::FirewallView::new(),
            alerts: Default::default(),
            inspector: Default::default(),
            settings,
            tray: Tray::new(&cc.egui_ctx),
            popups: Popups::default(),
            hidden: false,
            start_hidden,
            quitting: false,
            graph_defaults_applied: false,
            prev_tab: Tab::Graph,
            had_focus: false,
            controls_w: 360.0,
            relaunched_elevated: std::env::args().any(|a| a == backend::RELAUNCHED_ELEVATED),
        }
    }

    fn go(&mut self, tab: Tab) {
        if tab == Tab::Settings && self.tab != Tab::Settings {
            self.prev_tab = self.tab;
        }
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
            TrayAction::Firewall(on) => {
                let (enabled, mode) = self.fw_state();
                if views::firewall::blocks_all_traffic(enabled, mode, FwAction::Enable(on)) {
                    // Confirm in the main window, brought to the front with the dialog open.
                    let be = self.backend.clone();
                    self.firewall
                        .request(FwAction::Enable(on), enabled, mode, &be);
                    self.show_window(ctx);
                } else {
                    self.backend.send(Request::SetFirewallEnabled { on })
                }
            }
            TrayAction::Mode(m) => {
                let (enabled, mode) = self.fw_state();
                if views::firewall::blocks_all_traffic(enabled, mode, FwAction::Mode(m)) {
                    let be = self.backend.clone();
                    self.firewall.request(FwAction::Mode(m), enabled, mode, &be);
                    self.show_window(ctx);
                } else {
                    // Same as the firewall page's "Use current firewall rules".
                    self.backend.send(Request::SetMode {
                        mode: m,
                        keep_rules: true,
                    })
                }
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
            Tab::Inspector => {
                // magnifier
                let c0 = Pos2::new(x(0.42), y(0.42));
                p.circle_stroke(c0, r.width() * 0.30, s);
                p.line_segment(
                    [Pos2::new(x(0.64), y(0.64)), Pos2::new(x(0.95), y(0.95))],
                    Stroke::new(2.2, c),
                );
            }
            Tab::Alerts => {
                let c0 = Pos2::new(x(0.5), y(0.45));
                p.circle_stroke(c0, r.width() * 0.32, s);
                p.line_segment([Pos2::new(x(0.1), y(0.8)), Pos2::new(x(0.9), y(0.8))], s);
                p.circle_filled(Pos2::new(x(0.5), y(0.95)), 1.8, c);
            }
        }
    }

    /// Firewall (enabled, mode) as last reported; (true, Click to Block) before the first status.
    fn fw_state(&self) -> (bool, FirewallMode) {
        self.backend
            .model()
            .status
            .as_ref()
            .map(|s| (s.firewall_enabled, s.mode))
            .unwrap_or((true, FirewallMode::ClickToBlock))
    }

    /// One top-bar tab: mono index, icon and label. Active: selected fill, cyan index/icon and a
    /// 2 px cyan underline. Hover: line-2 box. Focus: cyan ring. Tooltip names the shortcut.
    fn tab_button(
        ui: &mut egui::Ui,
        tab: Tab,
        idx: usize,
        label: &str,
        selected: bool,
        style: TabStyle,
        unread: u64,
    ) -> egui::Response {
        let w = Self::tab_width(ui, label, style, unread);
        let label_g =
            ui.painter()
                .layout_no_wrap(label.to_string(), theme::mono_strong(12.5), theme::TEXT);
        let idx_txt = format!("{idx:02}");
        let badge_txt = (unread > 0).then(|| {
            if unread > 99 {
                "99+".to_string()
            } else {
                unread.to_string()
            }
        });
        let (rect, resp) = ui.allocate_exact_size(Vec2::new(w, TOPBAR_H), Sense::click());
        let hovered = resp.hovered();
        top_button_bg(ui, rect, &resp, selected);
        let p = ui.painter();
        let fg = if selected || hovered {
            theme::TEXT
        } else {
            theme::TEXT_DIM
        };
        let mut x = rect.left() + TAB_PAD;
        let cy = rect.center().y;
        if style == TabStyle::Full {
            p.text(
                Pos2::new(x, cy),
                egui::Align2::LEFT_CENTER,
                &idx_txt,
                theme::mono(11.0),
                if selected {
                    theme::ACCENT
                } else {
                    theme::TEXT_DIM
                },
            );
            x += TAB_IDX_W;
        }
        let icon = egui::Rect::from_min_size(Pos2::new(x, cy - 8.0), Vec2::splat(16.0));
        Self::tab_icon(ui, tab, icon, if selected { theme::ACCENT } else { fg });
        x += 16.0;
        if style != TabStyle::Icons {
            x += 9.0;
            ui.painter().galley_with_override_text_color(
                Pos2::new(x, cy - label_g.size().y / 2.0),
                label_g.clone(),
                fg,
            );
            x += label_g.size().x + 7.0;
        }
        if let Some(t) = badge_txt {
            let g = ui
                .painter()
                .layout_no_wrap(t, theme::mono_strong(10.5), theme::ON_DANGER);
            let bw = g.size().x + 8.0;
            // Icon-only tabs carry the count as a corner badge over the icon.
            let r = if style == TabStyle::Icons {
                egui::Rect::from_min_size(
                    Pos2::new(icon.right() - 5.0, cy - 15.0),
                    Vec2::new(bw, 15.0),
                )
            } else {
                egui::Rect::from_min_size(Pos2::new(x, cy - 8.5), Vec2::new(bw, 17.0))
            };
            ui.painter().rect_filled(r, 0, theme::DANGER);
            ui.painter()
                .galley(r.center() - g.size() / 2.0, g, theme::ON_DANGER);
        }
        theme::focus_ring(ui, &resp);
        let tip = match tab {
            Tab::Alerts if unread > 0 => format!("{label} \u{2013} {unread} unread (Ctrl+{idx})"),
            _ => format!("{} (Ctrl+{idx})", title_case(label)),
        };
        resp.on_hover_text(tip)
    }

    /// Width of a top-bar tab in `style` (label, number and badge measured with the fonts).
    fn tab_width(ui: &egui::Ui, label: &str, style: TabStyle, unread: u64) -> f32 {
        let text_w = |t: &str, f: egui::FontId| {
            ui.fonts_mut(|fo| fo.layout_no_wrap(t.to_string(), f, theme::TEXT).size().x)
        };
        let badge = if unread == 0 {
            0.0
        } else {
            let t = if unread > 99 {
                "99+".to_string()
            } else {
                unread.to_string()
            };
            text_w(&t, theme::mono_strong(10.5)) + 8.0
        };
        match style {
            TabStyle::Icons => TAB_PAD * 2.0 + 16.0,
            _ => {
                let idx = if style == TabStyle::Full {
                    TAB_IDX_W
                } else {
                    0.0
                };
                TAB_PAD
                    + idx
                    + 16.0
                    + 9.0
                    + text_w(label, theme::mono_strong(12.5))
                    + if badge > 0.0 { 7.0 + badge } else { 0.0 }
                    + TAB_PAD
            }
        }
    }

    fn top_bar(&mut self, ui: &mut egui::Ui) {
        let (unread, status, conn, can_change, snooze, incognito) = {
            let m = self.backend.model();
            (
                m.unread,
                m.status.clone(),
                m.conn.clone(),
                m.can_change,
                m.settings
                    .as_ref()
                    .and_then(|s| s.snooze_until)
                    .filter(|u| *u > backend::now_s()),
                m.settings.as_ref().is_some_and(|s| s.incognito),
            )
        };
        let width = ui.available_width();
        let compact = width < COMPACT_W;
        let tiny = width < TINY_W;
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 0.0;
            ui.set_min_height(TOPBAR_H);
            let brand_left = ui.cursor().left();
            ui.add_space(14.0);
            theme::logo(ui, 26.0).on_hover_text(format!(
                "Kraxwire {} by KruxSYS",
                theme::VERSION
            ));
            if !tiny {
                ui.add_space(10.0);
                ui.label(
                    RichText::new("KRAXWIRE")
                        .font(theme::semibold(16.0))
                        .extra_letter_spacing(1.5)
                        .color(theme::TEXT),
                );
            }
            ui.add_space(if compact { 12.0 } else { 24.0 });
            // No title bar (1.2.0): the brand area moves the window, a double click maximises
            // or restores it.
            let brand = egui::Rect::from_min_max(
                Pos2::new(brand_left, ui.max_rect().top()),
                Pos2::new(ui.cursor().left(), ui.max_rect().top() + TOPBAR_H),
            );
            let drag = ui.interact(
                brand,
                egui::Id::unique("kraxwire-window-drag"),
                Sense::click_and_drag(),
            );
            window_drag(ui.ctx(), &drag);
            // 1.4.4: the tabs never run under the firewall badge / mode menu: the widest style
            // that leaves room for last frame's right-hand controls (full → no numbers → icons).
            let room = ui.available_width() - self.controls_w - 16.0;
            let need = |st: TabStyle| -> f32 {
                TABS.iter()
                    .map(|(t, l)| {
                        Self::tab_width(ui, l, st, if *t == Tab::Alerts { unread } else { 0 })
                    })
                    .sum()
            };
            let style = [TabStyle::Full, TabStyle::Compact]
                .into_iter()
                .find(|st| (*st != TabStyle::Full || !compact) && need(*st) <= room)
                .unwrap_or(TabStyle::Icons);
            for (i, (tab, label)) in TABS.iter().enumerate() {
                let r = Self::tab_button(
                    ui,
                    *tab,
                    i + 1,
                    label,
                    self.tab == *tab,
                    style,
                    if *tab == Tab::Alerts { unread } else { 0 },
                );
                if r.clicked() {
                    self.go(*tab);
                }
            }
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.spacing_mut().item_spacing.x = 6.0;
                window_buttons(ui);
                ui.add_space(8.0);
                // settings gear
                let (rect, resp) = ui.allocate_exact_size(Vec2::new(44.0, TOPBAR_H), Sense::click());
                let on = self.tab == Tab::Settings;
                top_button_bg(ui, rect, &resp, on);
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
                theme::focus_ring(ui, &resp);
                if resp.on_hover_text("Settings (Ctrl+,)").clicked() {
                    self.go(Tab::Settings);
                }
                ui.add_space(6.0);
                self.firewall_control(ui, &conn, &status, can_change, compact);
                let used = ui.min_rect().width();
                if (used - self.controls_w).abs() > 1.0 {
                    self.controls_w = used;
                    ui.ctx().request_repaint();
                }
                // Warning badges get only the room the tabs leave (they never overlap a tab):
                // full text, else short words, else one combined badge.
                let paused_tip = "The graph stays live, but no traffic is stored. \
                                  Untick Pause recording in the tray menu to resume.";
                let snooze_tip = snooze.map(|u| {
                    format!(
                        "Alert popups are snoozed until {}. Change it in Settings or the tray menu.",
                        theme::date_time(u)
                    )
                });
                let long: Vec<(String, String)> = [
                    incognito.then(|| ("Recording paused".to_string(), paused_tip.to_string())),
                    snooze.zip(snooze_tip.clone()).map(|(u, t)| {
                        (format!("Snoozed until {}", theme::hm(u)), t)
                    }),
                ]
                .into_iter()
                .flatten()
                .collect();
                let short: Vec<(String, String)> = [
                    incognito.then(|| ("Paused".to_string(), paused_tip.to_string())),
                    snooze_tip.clone().map(|t| ("Snoozed".to_string(), t)),
                ]
                .into_iter()
                .flatten()
                .collect();
                let need = |v: &[(String, String)]| -> f32 {
                    v.iter()
                        .map(|(t, _)| crate::views::badge_width(ui, t) + 6.0)
                        .sum()
                };
                let room = ui.available_width() - 8.0;
                let pick = if need(&long) <= room {
                    long
                } else if need(&short) <= room {
                    short
                } else if !short.is_empty() && crate::views::badge_width(ui, "!") + 6.0 <= room {
                    let tip = short
                        .iter()
                        .map(|(_, t)| t.as_str())
                        .collect::<Vec<_>>()
                        .join("\n");
                    vec![("!".to_string(), tip)]
                } else {
                    Vec::new()
                };
                for (text, tip) in pick {
                    ui.add_space(6.0);
                    crate::views::badge(ui, &text, Tone::Warn).on_hover_text(&tip);
                }
                // 1.3.1: the empty bar between the tabs and the controls moves the window
                // too (same as the brand area).
                let rest = ui.available_rect_before_wrap();
                if rest.width() > 1.0 {
                    let r = ui.interact(
                        rest,
                        egui::Id::unique("kraxwire-window-drag-bar"),
                        Sense::click_and_drag(),
                    );
                    window_drag(ui.ctx(), &r);
                }
            });
        });
    }

    /// The firewall state badge (opens the Firewall page) and, separately, the mode menu
    /// (`restyle-plan.md` S6). Changes go through the firewall page's confirmations.
    fn firewall_control(
        &mut self,
        ui: &mut egui::Ui,
        conn: &Option<Conn>,
        status: &Option<kraxwire_core::ipc::Status>,
        can_change: bool,
        compact: bool,
    ) {
        let connected = matches!(conn, Some(Conn::Connected) | Some(Conn::Demo));
        let Some(s) = status.as_ref().filter(|_| connected) else {
            let (t, tone) = match conn {
                Some(Conn::ServiceNotRunning) => ("Service offline", Tone::Danger),
                Some(Conn::Error(_)) => ("Service error", Tone::Danger),
                _ => ("Connecting", Tone::Muted),
            };
            crate::views::badge(ui, t, tone);
            return;
        };
        let (enabled, mode) = (s.firewall_enabled, s.mode);
        // 1.4.4: the badge and the mode menu are one height and read as a pair.
        ui.spacing_mut().interact_size.y = 28.0;
        ui.spacing_mut().button_padding = Vec2::new(10.0, 4.0);
        ui.spacing_mut().item_spacing.x = 4.0;
        // right-to-left: the mode menu first, then the state badge to its left
        let mode_name = views::firewall::mode_name(mode);
        let btn_text = if compact {
            RichText::new("Mode \u{25be}").font(theme::mono(12.0))
        } else {
            RichText::new(format!("Mode: {mode_name} \u{25be}")).font(theme::mono(12.0))
        };
        let be = self.backend.clone();
        let mut action: Option<FwAction> = None;
        let mut open_page = false;
        let mut elevate = false;
        let menu = egui::containers::menu::MenuButton::new(btn_text)
            .config(
                egui::containers::menu::MenuConfig::new()
                    .close_behavior(egui::PopupCloseBehavior::CloseOnClickOutside),
            )
            .ui(ui, |ui| {
                ui.set_min_width(300.0);
                ui.label(theme::label("Firewall mode"));
                for m in FirewallMode::ORDER {
                    let (title, desc) = views::firewall::mode_text(m);
                    let r = ui
                        .add_enabled(
                            can_change && enabled,
                            egui::RadioButton::new(
                                m == mode,
                                if m == FirewallMode::BlockAll {
                                    format!("{title}\u{2026}")
                                } else {
                                    title.to_string()
                                },
                            ),
                        )
                        .on_hover_text(desc)
                        .on_disabled_hover_text(if can_change {
                            "Turn the firewall on to change the mode"
                        } else {
                            "Needs administrator rights"
                        });
                    if r.clicked() {
                        action = Some(FwAction::Mode(m));
                        ui.close();
                    }
                }
                ui.separator();
                let txt = if enabled {
                    "Turn firewall off"
                } else if mode == FirewallMode::BlockAll {
                    "Turn firewall on (Block All)\u{2026}"
                } else {
                    "Turn firewall on"
                };
                if ui
                    .add_enabled(can_change, egui::Button::new(txt).frame(false))
                    .on_disabled_hover_text("Needs administrator rights")
                    .clicked()
                {
                    action = Some(FwAction::Enable(!enabled));
                    ui.close();
                }
                if !can_change {
                    ui.separator();
                    ui.label(
                        RichText::new("\u{26a0} Changing the firewall needs administrator rights.")
                            .color(theme::WARN),
                    );
                    if ui.button("Restart as administrator").clicked() {
                        elevate = true;
                        ui.close();
                    }
                }
                ui.separator();
                if ui
                    .add(egui::Button::new("Open firewall page").frame(false))
                    .clicked()
                {
                    open_page = true;
                    ui.close();
                }
            });
        menu.0
            .on_hover_text(format!("Firewall mode: {mode_name}. Click to change it."));
        let (t, tone) = views::firewall::status_badge(enabled, mode);
        if crate::views::badge_button(ui, t, tone)
            .on_hover_text("Open the firewall page")
            .clicked()
        {
            open_page = true;
        }
        if let Some(a) = action {
            self.firewall.request(a, enabled, mode, &be);
        }
        if open_page {
            self.go(Tab::Firewall);
        }
        if elevate {
            self.elevate(ui.ctx());
        }
    }

    fn elevate(&mut self, ctx: &egui::Context) {
        match backend::relaunch_elevated() {
            Ok(()) => {
                self.quitting = true;
                ctx.send_viewport_cmd(ViewportCommand::Close)
            }
            Err(e) => self.notice = Some(format!("Could not restart elevated: {e}")),
        }
    }

    /// A banner strip: tone bar on the left, ⚠ and one sentence, then the direct action.
    fn banner(ui: &mut egui::Ui, tone: Tone, add: impl FnOnce(&mut egui::Ui)) {
        let r = egui::Frame::new()
            .fill(if tone == Tone::Warn {
                theme::WARN_BG
            } else {
                theme::PANEL
            })
            .inner_margin(egui::Margin {
                left: 14,
                right: 10,
                top: 6,
                bottom: 6,
            })
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(add);
            });
        let rect = r.response.rect;
        ui.painter().rect_filled(
            egui::Rect::from_min_size(rect.min, Vec2::new(3.0, rect.height())),
            0,
            tone.color(),
        );
    }

    /// Read-only banner with "Restart as administrator", and error notices (never fail
    /// silently). The service-offline state is shown in the body instead (see `ui`).
    fn banners(&mut self, ui: &mut egui::Ui) {
        let (can_change, forbidden, error, conn) = {
            let m = self.backend.model();
            (m.can_change, m.forbidden, m.error.clone(), m.conn.clone())
        };
        let connected = matches!(conn, Some(Conn::Connected) | Some(Conn::Demo));
        if connected && (!can_change || forbidden) {
            let mut elevate = false;
            Self::banner(ui, Tone::Warn, |ui| {
                ui.label(RichText::new("\u{26a0}").color(theme::WARN));
                let text = if self.relaunched_elevated && !can_change {
                    // Restarting did not help: Windows handed out the same rights again.
                    "Read-only: Windows started Kraxwire without administrator rights. User Account Control may be turned off for this account; start Kraxwire from an elevated prompt or sign in as an administrator."
                } else {
                    "Read-only: changing firewall rules or answering connection prompts needs administrator rights."
                };
                let room =
                    ui.available_width() - if self.relaunched_elevated { 0.0 } else { 190.0 };
                ui.allocate_ui(Vec2::new(room.max(100.0), 20.0), |ui| {
                    ui.add(
                        egui::Label::new(RichText::new(text).color(theme::TEXT))
                            .truncate()
                            .show_tooltip_when_elided(false),
                    )
                    .on_hover_text(text);
                });
                if !self.relaunched_elevated {
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui
                            .add(crate::views::tone_button(
                                "Restart as administrator",
                                Tone::Warn,
                            ))
                            .clicked()
                        {
                            elevate = true;
                        }
                    });
                }
            });
            if elevate {
                self.elevate(&ui.ctx().clone());
            }
        }
        let msg = self.notice.clone().or(error.filter(|_| !forbidden));
        if let Some(n) = msg {
            let mut dismiss = false;
            Self::banner(ui, Tone::Danger, |ui| {
                ui.label(RichText::new("\u{2715}").color(theme::DANGER));
                let room = ui.available_width() - 40.0;
                ui.allocate_ui(Vec2::new(room.max(100.0), 20.0), |ui| {
                    ui.add(
                        egui::Label::new(RichText::new(&n).color(theme::TEXT))
                            .truncate()
                            .show_tooltip_when_elided(false),
                    )
                    .on_hover_text(&n);
                });
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui
                        .add(egui::Button::new("\u{2715}").frame(false))
                        .on_hover_text("Dismiss")
                        .clicked()
                    {
                        dismiss = true;
                    }
                });
            });
            if dismiss {
                self.notice = None;
                self.backend.model().error = None;
            }
        }
    }

    /// Body while there is no service to show (offline, error, connecting). Returns true if it
    /// was drawn instead of the tab.
    fn service_state(&mut self, ui: &mut egui::Ui) -> bool {
        let conn = self.backend.model().conn.clone();
        match conn {
            Some(Conn::ServiceNotRunning) => {
                if crate::views::empty_state(
                    ui,
                    "STATE / OFFLINE",
                    "The Kraxwire service is not running",
                    "Kraxwire needs its background service to record traffic and enforce firewall \
                     rules. Starting it asks for administrator rights.",
                    &["Start service"],
                ) == Some(0)
                {
                    if let Err(e) = backend::start_service_elevated() {
                        self.notice = Some(format!("Could not start the service: {e}"));
                    }
                }
                true
            }
            None => {
                crate::views::empty_state(
                    ui,
                    "STATE / CONNECTING",
                    "Connecting to the Kraxwire service\u{2026}",
                    "",
                    &[],
                );
                true
            }
            _ => false,
        }
    }

    fn status_bar(&mut self, ui: &mut egui::Ui) {
        let (status, conn, can_change, rates, bits) = {
            let m = self.backend.model();
            (
                m.status.clone(),
                m.conn.clone(),
                m.can_change,
                m.live.back().map(|s| (s.total_in, s.total_out)),
                m.settings
                    .as_ref()
                    .is_some_and(|s| s.speed_units == kraxwire_core::settings::SpeedUnits::Bits),
            )
        };
        // 1.4.4: two lines. Line 1: service state and the current rates; line 2: firewall,
        // rights and renderer, and the version stamp.
        let (dot, left, left2) = match (&conn, &status) {
            (Some(Conn::Connected) | Some(Conn::Demo), Some(s)) => {
                let demo = matches!(conn, Some(Conn::Demo));
                (
                    if demo { theme::ACCENT } else { theme::OK },
                    format!(
                        "{}SERVICE {} \u{00b7} UP {} \u{00b7} CAPTURE {}",
                        if demo { "DEMO BACKEND \u{00b7} " } else { "" },
                        s.service_version,
                        fmt_uptime(s.uptime_s),
                        s.capture,
                    ),
                    format!("FIREWALL {}", s.firewall),
                )
            }
            (Some(Conn::Error(e)), _) => {
                (theme::DANGER, format!("SERVICE ERROR: {e}"), String::new())
            }
            (Some(Conn::ServiceNotRunning), _) => (
                theme::DANGER,
                "SERVICE NOT RUNNING".to_string(),
                String::new(),
            ),
            _ => (
                theme::TEXT_DIM,
                "CONNECTING TO THE SERVICE\u{2026}".to_string(),
                String::new(),
            ),
        };
        let left2 = format!(
            "{}{} \u{00b7} RENDERER {}",
            if left2.is_empty() {
                String::new()
            } else {
                format!("{left2} \u{00b7} ")
            },
            if can_change { "ADMIN" } else { "READ-ONLY" },
            self.renderer.to_uppercase()
        );
        let tip = format!(
            "Kraxwire {} by KruxSYS\nBuild {} \u{00b7} rev {}\nRenderer: {}\n{}",
            theme::VERSION,
            theme::BUILD_DATE,
            theme::GIT_REV,
            self.renderer,
            if can_change {
                "Changes allowed (administrator)"
            } else {
                "Read-only (no administrator rights)"
            }
        );
        let f = theme::mono(11.0);
        let fmt = |c: Color32| egui::TextFormat {
            font_id: f.clone(),
            color: c,
            extra_letter_spacing: 0.6,
            ..Default::default()
        };
        // One footer line: the right-hand part first, so it always fits; the left part is
        // ellipsized into the rest.
        let line = |ui: &mut egui::Ui,
                    right: egui::text::LayoutJob,
                    right_tip: &str,
                    led: Option<Color32>,
                    left: &str| {
            ui.allocate_ui_with_layout(
                Vec2::new(ui.available_width(), STATUS_LINE_H),
                Layout::right_to_left(Align::Center),
                |ui| {
                    ui.spacing_mut().item_spacing.x = 0.0;
                    if !right.is_empty() {
                        ui.add(egui::Label::new(right).wrap_mode(egui::TextWrapMode::Extend))
                            .on_hover_text(right_tip);
                    }
                    ui.add_space(16.0);
                    ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                        ui.spacing_mut().item_spacing.x = 6.0;
                        match led {
                            Some(c) => crate::views::led(ui, c),
                            None => ui.add_space(8.0),
                        }
                        ui.add(
                            egui::Label::new(
                                RichText::new(left)
                                    .font(f.clone())
                                    .extra_letter_spacing(0.6)
                                    .color(theme::TEXT_DIM),
                            )
                            .truncate()
                            .show_tooltip_when_elided(false),
                        )
                        .on_hover_text(left);
                    });
                },
            );
        };
        let mut rates_job = egui::text::LayoutJob::default();
        // 1.4.0: current total download / upload rate (last complete second).
        if let Some((bi, bo)) = rates {
            rates_job.append(
                &format!("\u{2193} {}", theme::rate(bi as f64, bits)),
                0.0,
                fmt(theme::INCOMING),
            );
            rates_job.append(
                &format!("  \u{2191} {}", theme::rate(bo as f64, bits)),
                0.0,
                fmt(theme::OUTGOING),
            );
        }
        let mut ver = egui::text::LayoutJob::default();
        ver.append(
            &format!(
                "KRAXWIRE {} \u{00b7} BUILD {} \u{00b7} REV {} \u{00b7} by Krux",
                theme::VERSION,
                theme::BUILD_DATE,
                theme::GIT_REV
            ),
            0.0,
            fmt(theme::TEXT_DIM),
        );
        ver.append("SYS", 0.0, fmt(theme::ACCENT));
        ui.vertical(|ui| {
            ui.spacing_mut().item_spacing.y = 0.0;
            line(
                ui,
                rates_job,
                "Current total download and upload rate",
                Some(dot),
                &left,
            );
            line(ui, ver, &tip, None, &left2);
        });
    }

    /// Keyboard navigation (restyle-plan.md S10): Ctrl+1..4 tabs, Ctrl+, Settings, and Esc to
    /// leave the topmost thing. Dialogs (modals) and open menus handle Esc themselves.
    fn shortcuts(&mut self, ctx: &egui::Context) {
        for key in SHORTCUT_KEYS {
            if ctx.input_mut(|i| {
                i.consume_shortcut(&egui::KeyboardShortcut::new(egui::Modifiers::COMMAND, key))
            }) {
                if let Some(tab) = shortcut_tab(key) {
                    self.go(tab);
                }
            }
        }
        let dialog =
            self.firewall.dialog_open() || self.alerts.dialog_open() || self.settings.dialog_open();
        let esc = ctx.input(|i| i.key_pressed(egui::Key::Escape) && i.modifiers.is_none());
        if esc && !dialog && !self.had_focus && !egui::Popup::is_any_open(ctx) {
            let selection = match self.tab {
                Tab::Alerts => self.alerts.has_selection(),
                Tab::Firewall => self.firewall.has_selection(),
                _ => false,
            };
            match esc_action(self.tab, selection) {
                EscAction::ClearSelection => match self.tab {
                    Tab::Alerts => self.alerts.clear_selection(),
                    _ => {
                        self.firewall.clear_selection();
                    }
                },
                EscAction::LeaveSettings => {
                    let t = self.prev_tab;
                    self.go(t);
                }
                EscAction::Nothing => {}
            }
        }
    }
}

const TOPBAR_H: f32 = 52.0;
/// Top-bar tab padding and the width of the "01" number column.
const TAB_PAD: f32 = 14.0;
const TAB_IDX_W: f32 = 24.0;

/// How the top-bar tabs are drawn: number + icon + label, icon + label, or icon only.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum TabStyle {
    Full,
    Compact,
    Icons,
}

/// Background of a top-bar button (tabs, gear): selected = fill + cyan underline; hover = a
/// lighter fill + grey underline; pressed = the selected fill (1.4.4).
fn top_button_bg(ui: &egui::Ui, rect: egui::Rect, resp: &egui::Response, selected: bool) {
    let p = ui.painter();
    let under = |c: Color32, h: f32| {
        p.rect_filled(
            egui::Rect::from_min_max(
                Pos2::new(rect.left(), rect.bottom() - h),
                rect.right_bottom(),
            ),
            0,
            c,
        );
    };
    if selected || resp.is_pointer_button_down_on() {
        p.rect_filled(rect, 0, theme::SELECTED);
        under(
            if selected {
                theme::ACCENT
            } else {
                theme::LINE_2
            },
            2.0,
        );
    } else if resp.hovered() {
        p.rect_filled(rect, 0, theme::CONTROL);
        under(theme::LINE_2, 2.0);
    }
}
/// Status bar height and the body's margin.
const STATUS_H: f32 = 44.0;
/// One line of the two-line status bar (1.4.4) and the padding above and below them.
const STATUS_LINE_H: f32 = 18.0;
const STATUS_PAD: f32 = 4.0;
const BODY_MARGIN: f32 = 12.0;
/// Below this window width the top bar drops the tab indices and the mode text.
const COMPACT_W: f32 = 1360.0;
/// Below this width the wordmark is left out (the mark stays).
const TINY_W: f32 = 960.0;

const TABS: [(Tab, &str); 5] = [
    (Tab::Graph, "GRAPH"),
    (Tab::Usage, "USAGE"),
    (Tab::Firewall, "FIREWALL"),
    (Tab::Alerts, "ALERTS"),
    (Tab::Inspector, "INSPECTOR"),
];

const SHORTCUT_KEYS: [egui::Key; 6] = [
    egui::Key::Num1,
    egui::Key::Num2,
    egui::Key::Num3,
    egui::Key::Num4,
    egui::Key::Num5,
    egui::Key::Comma,
];

/// Ctrl+1..4 → the four tabs in top-bar order, Ctrl+, → Settings.
fn shortcut_tab(key: egui::Key) -> Option<Tab> {
    Some(match key {
        egui::Key::Num1 => Tab::Graph,
        egui::Key::Num2 => Tab::Usage,
        egui::Key::Num3 => Tab::Firewall,
        egui::Key::Num4 => Tab::Alerts,
        egui::Key::Num5 => Tab::Inspector,
        egui::Key::Comma => Tab::Settings,
        _ => return None,
    })
}

#[derive(Debug, PartialEq, Eq)]
enum EscAction {
    Nothing,
    /// Close the detail pane (Alerts, Firewall).
    ClearSelection,
    /// Back to the tab Settings was opened from.
    LeaveSettings,
}

/// What Esc does once no dialog, menu or focused field takes it.
fn esc_action(tab: Tab, has_selection: bool) -> EscAction {
    match tab {
        Tab::Settings => EscAction::LeaveSettings,
        Tab::Alerts | Tab::Firewall if has_selection => EscAction::ClearSelection,
        _ => EscAction::Nothing,
    }
}

/// "FIREWALL" → "Firewall".
fn title_case(s: &str) -> String {
    let lower = s.to_lowercase();
    let mut c = lower.chars();
    c.next()
        .map(|f| f.to_uppercase().collect::<String>() + c.as_str())
        .unwrap_or_default()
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
    /// StartDrag / BeginResize (and a click that opened the window from the tray) hand the
    /// mouse to the OS, which swallows the button release: egui then thinks the button is
    /// still held and treats the next press as part of the old gesture, so the first drag of
    /// the top bar did nothing (1.4.5). A press while egui thinks the button is down gets the
    /// missing release first.
    fn raw_input_hook(&mut self, ctx: &egui::Context, raw: &mut egui::RawInput) {
        let down = ctx.input(|i| i.pointer.primary_down());
        raw.events = fix_lost_release(down, std::mem::take(&mut raw.events));
    }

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
        // The live graph scrolls every second; repaint at least that often there. Elsewhere the
        // worker repaints on new data, so only a slow fallback tick is needed (1.4.4).
        ui.ctx()
            .request_repaint_after(std::time::Duration::from_millis(
                if self.tab == Tab::Graph { 500 } else { 2000 },
            ));
        self.shortcuts(&ctx);
        let top = egui::Frame::new().fill(theme::TOPBAR).show(ui, |ui| {
            ui.set_width(ui.available_width());
            self.top_bar(ui);
        });
        let r = top.response.rect;
        ui.painter().line_segment(
            [r.left_bottom(), r.right_bottom()],
            Stroke::new(1.0, theme::LINE),
        );
        self.banners(ui);
        // Fixed rectangles: the status bar is always at the bottom and the body can never push
        // it out of the window, whatever a view lays out (checked at the 900×560 minimum).
        let full = ui.max_rect();
        let body_top = ui.cursor().top();
        let status_rect =
            egui::Rect::from_min_max(Pos2::new(full.left(), full.bottom() - STATUS_H), full.max);
        let body_rect = egui::Rect::from_min_max(
            Pos2::new(full.left(), body_top),
            Pos2::new(full.right(), status_rect.top().max(body_top)),
        );
        ui.scope_builder(
            egui::UiBuilder::new()
                .max_rect(body_rect.shrink(BODY_MARGIN))
                .layout(Layout::top_down(Align::Min)),
            |ui| {
                ui.set_clip_rect(body_rect.intersect(ui.clip_rect()));
                let inner = body_rect.shrink(BODY_MARGIN);
                ui.set_min_size(inner.size());
                ui.set_max_size(inner.size());
                let be = self.backend.clone();
                if self.service_state(ui) {
                    return;
                }
                match self.tab {
                    Tab::Graph => self.graph.ui(ui, &be),
                    Tab::Usage => self.usage.ui(ui, &be),
                    Tab::Firewall => self.firewall.ui(ui, &be),
                    Tab::Alerts => self.alerts.ui(ui, &be),
                    Tab::Inspector => self.inspector.ui(ui, &be),
                    Tab::Settings => self.settings.ui(ui, &be),
                }
            },
        );
        ui.painter().rect_filled(status_rect, 0, theme::TOPBAR);
        ui.painter().line_segment(
            [status_rect.left_top(), status_rect.right_top()],
            Stroke::new(1.0, theme::LINE),
        );
        ui.scope_builder(
            egui::UiBuilder::new()
                // Even padding above and below the two lines (1.4.5).
                .max_rect(status_rect.shrink2(Vec2::new(10.0, STATUS_PAD)))
                .layout(Layout::top_down(Align::Min)),
            |ui| {
                ui.set_clip_rect(status_rect.intersect(ui.clip_rect()));
                self.status_bar(ui);
            },
        );
        // Confirmations work from every tab (top bar, tray) and sit above everything.
        let be = self.backend.clone();
        self.firewall.dialogs(&ctx, &be);
        vt_window(&ctx, &be);
        // "Analyse on VirusTotal" without a key sends the user to Settings with a hint.
        if self.tab != Tab::Settings && be.model().settings_hint.is_some() {
            self.go(Tab::Settings);
        }
        let nav = be.model().nav.take();
        if let Some(tab) = nav {
            self.go(tab);
        }
        self.had_focus = ctx.memory(|m| m.focused().is_some());
        window_edges(&ctx);
    }
}

// ------------------------------------------------------------------ VirusTotal (1.2.0)

/// The result window of "Analyse on VirusTotal" for the app in `Model::vt_focus`.
fn vt_window(ctx: &egui::Context, be: &backend::Backend) {
    use vt::VtState;
    let Some(app) = be.model().vt_focus.clone() else {
        return;
    };
    let state = be.vt.get(&app);
    let mut open = true;
    egui::Window::new(RichText::new("VirusTotal").font(theme::semibold(15.0)))
        .id(egui::Id::unique("kraxwire-vt-window"))
        .open(&mut open)
        .collapsible(false)
        .resizable(false)
        .default_width(420.0)
        .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
        .show(ctx, |ui| {
            ui.horizontal(|ui| {
                theme::app_chip(ui, &app, 28.0);
                ui.vertical(|ui| {
                    ui.label(RichText::new(theme::app_name(&app)).font(theme::semibold(15.0)));
                    ui.label(
                        RichText::new(&app)
                            .font(theme::mono(11.0))
                            .color(theme::TEXT_DIM),
                    );
                });
            });
            ui.add_space(6.0);
            match state {
                None | Some(VtState::Working(_)) => {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label(match &state {
                            Some(VtState::Working(w)) => *w,
                            _ => "Starting\u{2026}",
                        });
                    });
                }
                Some(VtState::Report(r)) => {
                    let tone = if r.malicious > 0 {
                        theme::DANGER
                    } else if r.suspicious > 0 {
                        theme::WARN
                    } else {
                        theme::OK
                    };
                    ui.label(
                        RichText::new(if r.malicious + r.suspicious == 0 {
                            "No security vendor flagged this file".to_string()
                        } else {
                            format!(
                                "{} security vendor(s) flagged this file",
                                r.malicious + r.suspicious
                            )
                        })
                        .font(theme::semibold(14.0))
                        .color(tone),
                    );
                    egui::Grid::new("vt-stats").num_columns(2).show(ui, |ui| {
                        for (l, v, c) in [
                            ("Malicious", r.malicious, theme::DANGER),
                            ("Suspicious", r.suspicious, theme::WARN),
                            ("Harmless", r.harmless, theme::OK),
                            ("Undetected", r.undetected, theme::TEXT_SOFT),
                        ] {
                            ui.label(theme::label(l));
                            ui.label(
                                RichText::new(v.to_string())
                                    .font(theme::mono(13.0))
                                    .color(c),
                            );
                            ui.end_row();
                        }
                        ui.label(theme::label("Last analysis"));
                        ui.label(
                            r.last_analysis
                                .map(theme::date_time)
                                .unwrap_or_else(|| "unknown".into()),
                        );
                        ui.end_row();
                    });
                    ui.hyperlink_to("Open the report on virustotal.com", vt::gui_link(&r.sha256));
                }
                Some(VtState::NotFound { sha256 }) => {
                    ui.label("VirusTotal has never seen this file.");
                    ui.label(
                        RichText::new(
                            "Uploading sends a copy of the program to VirusTotal, where it is \
                             shared with security vendors.",
                        )
                        .small()
                        .color(theme::TEXT_DIM),
                    );
                    if ui
                        .add(crate::views::primary_button("Upload for analysis"))
                        .clicked()
                    {
                        be.vt_upload(&app, sha256);
                    }
                }
                Some(VtState::Queued { sha256 }) => {
                    ui.label("Uploaded. VirusTotal queued the analysis; it takes a few minutes.");
                    ui.hyperlink_to("Follow it on virustotal.com", vt::gui_link(&sha256));
                }
                Some(VtState::Error(e)) => {
                    ui.label(RichText::new(e).color(theme::DANGER));
                    if ui.button("Try again").clicked() {
                        be.vt_analyse(&app);
                    }
                }
            }
        });
    if !open {
        be.model().vt_focus = None;
    }
}

// ------------------------------------------------------------------ window chrome (1.2.0)

/// Width of the zone along the window edges that resizes the undecorated window.
const RESIZE_EDGE: f32 = 5.0;

fn maximized(ctx: &egui::Context) -> bool {
    ctx.input(|i| i.viewport().maximized.unwrap_or(false))
}

/// Insert a primary-button release before a primary press that arrives while the button is
/// believed down (`down`: egui's state from the last pass). See `raw_input_hook`.
fn fix_lost_release(mut down: bool, events: Vec<egui::Event>) -> Vec<egui::Event> {
    let mut out = Vec::with_capacity(events.len() + 1);
    for e in events {
        if let egui::Event::PointerButton {
            pos,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers,
        } = e
        {
            if pressed && down {
                out.push(egui::Event::PointerButton {
                    pos,
                    button: egui::PointerButton::Primary,
                    pressed: false,
                    modifiers,
                });
            }
            down = pressed;
        }
        out.push(e);
    }
    out
}

/// Dragging the brand area moves the window; a double click toggles maximised.
fn window_drag(ctx: &egui::Context, r: &egui::Response) {
    if r.double_clicked() {
        ctx.send_viewport_cmd(ViewportCommand::Maximized(!maximized(ctx)));
    } else if r.drag_started_by(egui::PointerButton::Primary) {
        ctx.send_viewport_cmd(ViewportCommand::StartDrag);
    }
}

/// Minimise, maximise/restore and close at the top right (drawn right to left).
fn window_buttons(ui: &mut egui::Ui) {
    let ctx = ui.ctx().clone();
    let max = maximized(&ctx);
    let button = |ui: &mut egui::Ui, tip: &str, danger: bool| {
        let (rect, r) = ui.allocate_exact_size(Vec2::new(44.0, TOPBAR_H), Sense::click());
        let r = r.on_hover_text(tip);
        if r.hovered() {
            ui.painter().rect_filled(
                rect,
                0,
                if danger {
                    theme::DANGER
                } else {
                    theme::SELECTED
                },
            );
        }
        let c = if r.hovered() {
            theme::TEXT
        } else {
            theme::TEXT_DIM
        };
        (rect.center(), r, Stroke::new(1.2, c))
    };
    // close
    let (c, r, st) = button(ui, "Close (Kraxwire keeps running in the tray)", true);
    let d = 5.0;
    ui.painter()
        .line_segment([c + Vec2::new(-d, -d), c + Vec2::new(d, d)], st);
    ui.painter()
        .line_segment([c + Vec2::new(-d, d), c + Vec2::new(d, -d)], st);
    if r.clicked() {
        // The usual close request: hides to the tray when there is one.
        ctx.send_viewport_cmd(ViewportCommand::Close);
    }
    // maximise / restore
    let (c, r, st) = button(ui, if max { "Restore" } else { "Maximise" }, false);
    if max {
        let back = egui::Rect::from_center_size(c + Vec2::new(2.0, -2.0), Vec2::splat(8.0));
        ui.painter()
            .line_segment([back.left_top(), back.right_top()], st);
        ui.painter()
            .line_segment([back.right_top(), back.right_bottom()], st);
        let front = egui::Rect::from_center_size(c + Vec2::new(-1.0, 1.0), Vec2::splat(8.0));
        ui.painter()
            .rect_stroke(front, 0, st, egui::StrokeKind::Middle);
    } else {
        let sq = egui::Rect::from_center_size(c, Vec2::splat(10.0));
        ui.painter()
            .rect_stroke(sq, 0, st, egui::StrokeKind::Middle);
    }
    if r.clicked() {
        ctx.send_viewport_cmd(ViewportCommand::Maximized(!max));
    }
    // minimise
    let (c, r, st) = button(ui, "Minimise", false);
    ui.painter()
        .line_segment([c + Vec2::new(-5.0, 0.0), c + Vec2::new(5.0, 0.0)], st);
    if r.clicked() {
        ctx.send_viewport_cmd(ViewportCommand::Minimized(true));
    }
}

/// Which edge or corner of `win` the pointer at `p` is on (within `m` points), if any.
fn resize_dir(win: egui::Rect, p: Pos2, m: f32) -> Option<egui::ResizeDirection> {
    use egui::ResizeDirection as D;
    if !win.expand(0.5).contains(p) {
        return None;
    }
    let (l, r) = (p.x - win.left() < m, win.right() - p.x < m);
    let (t, b) = (p.y - win.top() < m, win.bottom() - p.y < m);
    Some(match (l, r, t, b) {
        (true, _, true, _) => D::NorthWest,
        (_, true, true, _) => D::NorthEast,
        (true, _, _, true) => D::SouthWest,
        (_, true, _, true) => D::SouthEast,
        (true, ..) => D::West,
        (_, true, ..) => D::East,
        (_, _, true, _) => D::North,
        (.., true) => D::South,
        _ => return None,
    })
}

/// A thin border around the undecorated window, and resizing from its edges.
fn window_edges(ctx: &egui::Context) {
    let win = ctx.content_rect();
    if maximized(ctx) {
        return;
    }
    ctx.layer_painter(egui::LayerId::new(
        egui::Order::Foreground,
        egui::Id::unique("kraxwire-window-border"),
    ))
    .rect_stroke(
        win,
        0,
        Stroke::new(1.0, theme::LINE_2),
        egui::StrokeKind::Inside,
    );
    let Some(p) = ctx.input(|i| i.pointer.hover_pos()) else {
        return;
    };
    let Some(dir) = resize_dir(win, p, RESIZE_EDGE) else {
        return;
    };
    use egui::ResizeDirection as D;
    ctx.set_cursor_icon(match dir {
        D::North | D::South => egui::CursorIcon::ResizeVertical,
        D::East | D::West => egui::CursorIcon::ResizeHorizontal,
        D::NorthWest | D::SouthEast => egui::CursorIcon::ResizeNwSe,
        D::NorthEast | D::SouthWest => egui::CursorIcon::ResizeNeSw,
    });
    if ctx.input(|i| i.pointer.primary_pressed()) {
        ctx.send_viewport_cmd(ViewportCommand::BeginResize(dir));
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
        .with_min_inner_size(MIN_SIZE)
        // Kraxwire draws its own title area, window buttons and resize edges (1.2.0).
        .with_decorations(false)
        .with_resizable(true);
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
        Some("inspector") => Tab::Inspector,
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
    fn a_press_while_the_button_seems_down_gets_the_lost_release_first() {
        use egui::{Event, Modifiers, PointerButton};
        let press = |pressed| Event::PointerButton {
            pos: Pos2::new(5.0, 5.0),
            button: PointerButton::Primary,
            pressed,
            modifiers: Modifiers::default(),
        };
        let is_press = |e: &Event| matches!(e, Event::PointerButton { pressed: true, .. });
        let out = super::fix_lost_release(true, vec![press(true)]);
        assert_eq!(out.len(), 2);
        assert!(!is_press(&out[0]) && is_press(&out[1]));
        // Normal press / release pairs pass through unchanged.
        assert_eq!(
            super::fix_lost_release(false, vec![press(true), press(false)]).len(),
            2
        );
    }

    #[test]
    fn window_edges_resize_from_the_right_side_and_corner() {
        use egui::ResizeDirection as D;
        let win = egui::Rect::from_min_size(Pos2::ZERO, Vec2::new(1000.0, 600.0));
        let at = |x, y| resize_dir(win, Pos2::new(x, y), RESIZE_EDGE);
        assert_eq!(at(500.0, 300.0), None, "middle");
        assert_eq!(at(1.0, 300.0), Some(D::West));
        assert_eq!(at(998.0, 300.0), Some(D::East));
        assert_eq!(at(500.0, 2.0), Some(D::North));
        assert_eq!(at(500.0, 597.0), Some(D::South));
        assert_eq!(at(2.0, 2.0), Some(D::NorthWest));
        assert_eq!(at(999.0, 1.0), Some(D::NorthEast));
        assert_eq!(at(1.0, 599.0), Some(D::SouthWest));
        assert_eq!(at(999.0, 599.0), Some(D::SouthEast));
        assert_eq!(at(1200.0, 300.0), None, "outside");
    }

    #[test]
    fn shortcuts_map_to_tabs_in_top_bar_order() {
        use egui::Key;
        assert_eq!(shortcut_tab(Key::Num1), Some(Tab::Graph));
        assert_eq!(shortcut_tab(Key::Num2), Some(Tab::Usage));
        assert_eq!(shortcut_tab(Key::Num3), Some(Tab::Firewall));
        assert_eq!(shortcut_tab(Key::Num4), Some(Tab::Alerts));
        assert_eq!(shortcut_tab(Key::Comma), Some(Tab::Settings));
        assert_eq!(shortcut_tab(Key::Num5), Some(Tab::Inspector));
        assert_eq!(shortcut_tab(Key::Num6), None);
        // every key the window listens for has a tab, in TABS order
        for (i, (tab, _)) in TABS.iter().enumerate() {
            assert_eq!(shortcut_tab(SHORTCUT_KEYS[i]), Some(*tab));
        }
    }

    #[test]
    fn esc_closes_the_detail_pane_then_leaves_settings() {
        assert_eq!(esc_action(Tab::Alerts, true), EscAction::ClearSelection);
        assert_eq!(esc_action(Tab::Firewall, true), EscAction::ClearSelection);
        assert_eq!(esc_action(Tab::Alerts, false), EscAction::Nothing);
        assert_eq!(esc_action(Tab::Graph, true), EscAction::Nothing);
        assert_eq!(esc_action(Tab::Settings, false), EscAction::LeaveSettings);
    }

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
