//! Popup windows: alert toasts and the Ask-to-connect prompt.
//!
//! Each popup is its own borderless, always-on-top viewport in the bottom-right corner
//! (GlassWire's tray popups). They also appear while the main window is hidden to the tray:
//! a 1×1 invisible "keepalive" viewport stays visible then, because eframe only runs the UI
//! (where viewports are created) while some window of the app is visible.

use std::time::Instant;

use eframe::egui::{
    self, Align, Color32, Layout, Pos2, RichText, Stroke, Vec2, ViewportBuilder, ViewportClass,
    ViewportCommand, ViewportId,
};
use kraxwire_core::alerts::AlertSel;
use kraxwire_core::ipc::{AskDecision, Request};
use kraxwire_core::model::Direction;

use crate::backend::Backend;
use crate::notify::{AskStack, ToastQueue};
use crate::theme;
use crate::views::alerts::kind_style;

const TOAST: Vec2 = Vec2::new(360.0, 92.0);
const ASK: Vec2 = Vec2::new(430.0, 232.0);
/// Distance from the screen edges (the taskbar is usually at the bottom).
const MARGIN_RIGHT: f32 = 16.0;
const MARGIN_BOTTOM: f32 = 56.0;
const GAP: f32 = 8.0;

/// What the user did in a popup that the main window must handle.
#[derive(Debug, Clone, PartialEq)]
pub enum PopupAction {
    /// Open the main window on the Alerts tab with this alert selected.
    OpenAlert(i64),
    /// Restart the GUI elevated (read-only Ask popup).
    Elevate,
}

pub struct Popups {
    toasts: ToastQueue,
    ask: AskStack,
    remember: bool,
    /// The Ask popup was closed without an answer; it returns when a new request arrives.
    ask_hidden_for: Option<Vec<u64>>,
    start: Instant,
}

impl Default for Popups {
    fn default() -> Self {
        Popups {
            toasts: ToastQueue::default(),
            ask: AskStack::default(),
            remember: true,
            ask_hidden_for: None,
            start: Instant::now(),
        }
    }
}

fn frame(ui: &mut egui::Ui, accent: Color32, add: impl FnOnce(&mut egui::Ui)) {
    let rect = ui.max_rect();
    ui.painter().rect(
        rect,
        6,
        theme::TOPBAR,
        Stroke::new(1.0, theme::LINE),
        egui::StrokeKind::Inside,
    );
    ui.painter().rect_filled(
        egui::Rect::from_min_size(rect.min, Vec2::new(4.0, rect.height())),
        egui::CornerRadius {
            nw: 6,
            sw: 6,
            ne: 0,
            se: 0,
        },
        accent,
    );
    let inner = rect.shrink2(Vec2::new(14.0, 10.0));
    let mut child = ui.new_child(
        egui::UiBuilder::new()
            .max_rect(inner)
            .layout(Layout::top_down(Align::Min)),
    );
    add(&mut child);
}

impl Popups {
    /// Number of popups on screen (the caller keeps the keepalive viewport when 0 and hidden).
    pub fn any_visible(&self, be: &Backend) -> bool {
        self.toasts.visible().next().is_some() || self.ask_visible(be)
    }

    fn ask_visible(&self, be: &Backend) -> bool {
        let m = be.model();
        if m.ask.is_empty() {
            return false;
        }
        let ids: Vec<u64> = m.ask.iter().map(|r| r.id).collect();
        self.ask_hidden_for.as_ref() != Some(&ids)
    }

    /// Draw the popups (call every frame from the root UI).
    pub fn show(&mut self, ctx: &egui::Context, be: &Backend) -> Vec<PopupAction> {
        let mut actions = Vec::new();
        let (new, lifetime, can_change) = {
            let mut m = be.model();
            let new = std::mem::take(&mut m.new_toasts);
            let secs = m.settings.as_ref().map(|s| s.popup_seconds).unwrap_or(8);
            (new, secs as f64, m.can_change)
        };
        for a in new {
            // The Ask popup itself is the notification for Ask-to-connect alerts.
            if a.kind != kraxwire_core::alerts::AlertKind::AskToConnect {
                self.toasts.push(a);
            }
        }
        let now = self.start.elapsed().as_secs_f64();
        self.toasts.tick(now, lifetime);

        let screen = ctx
            .input(|i| i.viewport().monitor_size)
            .filter(|s| s.x > 200.0 && s.y > 200.0)
            .unwrap_or(Vec2::new(1920.0, 1080.0));
        let right = screen.x - MARGIN_RIGHT;
        let mut bottom = screen.y - MARGIN_BOTTOM;

        // ---- the Ask prompt's state first: it is anchored in the corner, so it never moves
        // under the pointer when toasts come and go (they stack above it).
        let (pending, meta) = {
            let m = be.model();
            (m.ask.clone(), m.ask_meta.clone())
        };
        let ids: Vec<u64> = pending.iter().map(|r| r.id).collect();
        if self.ask_hidden_for.as_ref().is_some_and(|h| *h != ids) {
            // A new request (or one answered elsewhere): show again.
            if ids
                .iter()
                .any(|i| !self.ask_hidden_for.as_ref().unwrap().contains(i))
            {
                self.ask_hidden_for = None;
            }
        }
        let ask_idx = self.ask.sync(&pending);
        if ask_idx.is_none() {
            self.ask_hidden_for = None;
        }
        let ask_idx = ask_idx.filter(|_| self.ask_hidden_for.is_none());
        let ask_pos = Pos2::new(right - ASK.x, bottom - ASK.y);
        if ask_idx.is_some() {
            bottom -= ASK.y + GAP;
        }

        // ---- toasts above it, newest at the bottom
        let visible: Vec<_> = self.toasts.visible().cloned().collect();
        for t in visible.iter().rev() {
            let pos = Pos2::new(right - TOAST.x, bottom - TOAST.y);
            bottom -= TOAST.y + GAP;
            let id = t.alert.id;
            let vp = ViewportId::from_hash_of(("toast", id));
            let builder = ViewportBuilder::default()
                .with_title("Kraxwire alert")
                .with_decorations(false)
                .with_always_on_top()
                .with_taskbar(false)
                .with_resizable(false)
                .with_active(false)
                .with_inner_size(TOAST)
                .with_position(pos);
            let alert = t.alert.clone();
            let mut dismiss = false;
            let mut open = false;
            let mut hovered = false;
            ctx.show_viewport_immediate(vp, builder, |ui, class| {
                let (accent, glyph) = kind_style(alert.kind);
                let mut body = |ui: &mut egui::Ui| {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(glyph).size(18.0).color(accent));
                        ui.label(
                            RichText::new(&alert.title)
                                .font(theme::medium(14.0))
                                .color(theme::TEXT),
                        );
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if ui
                                .add(egui::Button::new("\u{2715}").frame(false))
                                .on_hover_text("Dismiss")
                                .clicked()
                            {
                                dismiss = true;
                            }
                            ui.label(
                                RichText::new(theme::hm(alert.ts))
                                    .small()
                                    .color(theme::TEXT_DIM),
                            );
                        });
                    });
                    ui.add(
                        egui::Label::new(RichText::new(&alert.body).color(theme::TEXT).size(13.0))
                            .wrap(),
                    );
                    if let Some(app) = &alert.app {
                        ui.label(
                            RichText::new(theme::app_name(app))
                                .small()
                                .color(theme::TEXT_DIM),
                        );
                    }
                };
                if class == ViewportClass::EmbeddedWindow {
                    body(ui);
                } else {
                    frame(ui, accent, body);
                    let r = ui.interact(
                        ui.max_rect(),
                        ui.scope_id().with(("toast-click", id)),
                        egui::Sense::click(),
                    );
                    hovered = r.hovered() || ui.ctx().input(|i| i.pointer.has_pointer());
                    if r.clicked() {
                        open = true;
                    }
                    if ui.ctx().input(|i| i.viewport().close_requested()) {
                        dismiss = true;
                    }
                }
            });
            self.toasts.set_hovered(id, hovered);
            if open {
                be.send(Request::MarkAlerts {
                    sel: AlertSel::Ids(vec![id]),
                    read: true,
                });
                actions.push(PopupAction::OpenAlert(id));
                dismiss = true;
            }
            if dismiss {
                self.toasts.dismiss(id);
            }
        }

        // ---- Ask-to-connect prompt in the corner
        let Some(idx) = ask_idx else {
            return actions;
        };
        let r = pending[idx].clone();
        let info = meta.get(&r.app).cloned().unwrap_or_default();
        let pos = ask_pos;
        let builder = ViewportBuilder::default()
            .with_title("Kraxwire \u{2013} connection request")
            .with_decorations(false)
            .with_always_on_top()
            .with_taskbar(false)
            .with_resizable(false)
            .with_active(false)
            .with_inner_size(ASK)
            .with_position(pos);
        let mut decision: Option<AskDecision> = None;
        let mut nav: i32 = 0;
        let mut close = false;
        let mut elevate = false;
        let remember = &mut self.remember;
        let n = pending.len();
        ctx.show_viewport_immediate(ViewportId::from_hash_of("ask-popup"), builder, |ui, class| {
            let mut body = |ui: &mut egui::Ui| {
                // header: direction + "1 of N" + close
                ui.horizontal(|ui| {
                    let (arrow, title, c) = match r.direction {
                        Direction::Out => ("\u{2191}", "Outgoing Connection", theme::OUTGOING),
                        Direction::In => ("\u{2193}", "Incoming Connection", theme::INCOMING),
                    };
                    ui.label(RichText::new(arrow).size(16.0).color(c));
                    ui.label(RichText::new(title).font(theme::heading(16.0)).color(theme::TEXT));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui
                            .add(egui::Button::new("\u{2715}").frame(false))
                            .on_hover_text("Hide until the next request (the app stays blocked)")
                            .clicked()
                        {
                            close = true;
                        }
                        if n > 1 {
                            if ui.small_button("\u{203a}").clicked() {
                                nav = 1;
                            }
                            ui.label(
                                RichText::new(format!("{} of {n}", idx + 1))
                                    .small()
                                    .color(theme::TEXT_DIM),
                            );
                            if ui.small_button("\u{2039}").clicked() {
                                nav = -1;
                            }
                        }
                    });
                });
                ui.add_space(4.0);
                // app: icon, name, publisher / Unsigned, path
                ui.horizontal(|ui| {
                    theme::app_chip(ui, &r.app, 40.0);
                    ui.vertical(|ui| {
                        ui.label(
                            RichText::new(theme::app_name(&r.app))
                                .font(theme::medium(16.0))
                                .color(theme::TEXT),
                        );
                        ui.horizontal(|ui| {
                            match &info.publisher {
                                Some(p) => {
                                    ui.label(RichText::new(p).small().color(theme::TEXT_DIM));
                                }
                                None => {
                                    ui.label(
                                        RichText::new("Unsigned")
                                            .small()
                                            .strong()
                                            .color(theme::DANGER),
                                    );
                                }
                            }
                            if let Some(v) = &info.version {
                                ui.label(
                                    RichText::new(format!("v{v}")).small().color(theme::TEXT_DIM),
                                );
                            }
                        });
                    });
                });
                ui.add(
                    egui::Label::new(RichText::new(&r.app).small().color(theme::TEXT_DIM))
                        .truncate().show_tooltip_when_elided(false),
                )
                .on_hover_text(&r.app);
                ui.add_space(2.0);
                // remote
                let host = r.host.clone().unwrap_or_else(|| r.remote.clone());
                let more = if r.more_remotes.is_empty() {
                    String::new()
                } else {
                    format!("  +{} more", r.more_remotes.len())
                };
                ui.label(
                    RichText::new(format!(
                        "{} {host}",
                        if r.direction == Direction::Out { "To" } else { "From" }
                    ))
                    .color(theme::TEXT),
                );
                ui.label(
                    RichText::new(format!(
                        "{}{more} \u{00b7} {} attempt{}",
                        r.remote,
                        r.attempts,
                        if r.attempts == 1 { "" } else { "s" }
                    ))
                    .small()
                    .color(theme::TEXT_DIM),
                )
                .on_hover_text(r.more_remotes.join("\n"));
                ui.add_space(6.0);
                if can_change {
                    ui.horizontal(|ui| {
                        if ui
                            .add(
                                egui::Button::new(RichText::new("Allow").color(theme::BG))
                                    .fill(theme::ACCENT)
                                    .min_size(Vec2::new(86.0, 28.0)),
                            )
                            .clicked()
                        {
                            decision = Some(AskDecision::Allow);
                        }
                        if ui
                            .add(
                                egui::Button::new(RichText::new("Block").color(theme::TEXT))
                                    .fill(theme::DANGER.gamma_multiply(0.7))
                                    .min_size(Vec2::new(86.0, 28.0)),
                            )
                            .clicked()
                        {
                            decision = Some(AskDecision::Block);
                        }
                        if ui
                            .add(egui::Button::new("Ask later").min_size(Vec2::new(86.0, 28.0)))
                            .on_hover_text("Keep it blocked and ask again in 10 minutes")
                            .clicked()
                        {
                            decision = Some(AskDecision::AskLater);
                        }
                    });
                    ui.checkbox(remember, "Remember my choice");
                } else {
                    ui.label(
                        RichText::new(
                            "The app stays blocked until you decide. Answering needs administrator rights.",
                        )
                        .small()
                        .color(theme::WARN),
                    );
                    if ui.button("Restart as administrator").clicked() {
                        elevate = true;
                    }
                }
            };
            if class == ViewportClass::EmbeddedWindow {
                body(ui);
            } else {
                frame(ui, theme::ACCENT, body);
                if ui.ctx().input(|i| i.viewport().close_requested()) {
                    close = true;
                    ui.ctx().send_viewport_cmd(ViewportCommand::CancelClose);
                }
            }
        });
        if let Some(d) = decision {
            be.send(Request::AnswerAsk {
                ask_id: r.id,
                decision: d,
                remember: self.remember && d != AskDecision::AskLater,
            });
            // Optimistic: drop it locally so the next one shows at once.
            be.model().ask.retain(|x| x.id != r.id);
        }
        match nav {
            1 => self.ask.next(&pending),
            -1 => self.ask.prev(&pending),
            _ => {}
        }
        if close {
            self.ask_hidden_for = Some(ids);
        }
        if elevate {
            actions.push(PopupAction::Elevate);
        }
        actions
    }
}

/// 1×1 transparent window off-screen that keeps the app's UI running while the main window
/// is hidden in the tray (so new popups can be opened).
pub fn keepalive(ctx: &egui::Context) {
    let builder = ViewportBuilder::default()
        .with_title("Kraxwire")
        .with_decorations(false)
        .with_taskbar(false)
        .with_transparent(true)
        .with_mouse_passthrough(true)
        .with_active(false)
        .with_resizable(false)
        .with_inner_size([1.0, 1.0])
        .with_position([-4000.0, -4000.0]);
    ctx.show_viewport_immediate(ViewportId::from_hash_of("keepalive"), builder, |_ui, _| {});
}
