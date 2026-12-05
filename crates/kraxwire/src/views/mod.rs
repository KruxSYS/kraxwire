//! The four main views and the widgets they share.

pub mod alerts;
pub mod firewall;
pub mod graph;
pub mod settings;
pub mod usage;

use eframe::egui::{self, Color32, CornerRadius, RichText, Sense, Stroke, Vec2};

use crate::theme;

/// GlassWire-style segmented selector: upper-case labels, the active one highlighted.
/// Returns the index clicked this frame.
pub fn segmented(ui: &mut egui::Ui, labels: &[&str], active: usize) -> Option<usize> {
    let mut clicked = None;
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 2.0;
        for (i, l) in labels.iter().enumerate() {
            let on = i == active;
            let text = RichText::new(l.to_uppercase())
                .font(theme::condensed(12.5))
                .color(if on { theme::BG } else { theme::TEXT_DIM });
            let b = egui::Button::new(text)
                .fill(if on { theme::ACCENT } else { theme::PANEL_HI })
                .stroke(Stroke::NONE)
                .corner_radius(CornerRadius::same(2))
                .min_size(Vec2::new(0.0, 24.0));
            if ui.add(b).clicked() {
                clicked = Some(i);
            }
        }
    });
    clicked
}

/// Tab-like text selector with an underline (filter groups, list tabs).
pub fn tabs(ui: &mut egui::Ui, labels: &[&str], active: usize) -> Option<usize> {
    let mut clicked = None;
    ui.horizontal(|ui| {
        for (i, l) in labels.iter().enumerate() {
            let on = i == active;
            let r = ui.add(
                egui::Label::new(
                    RichText::new(l.to_uppercase())
                        .font(theme::condensed(13.0))
                        .color(if on { theme::TEXT } else { theme::TEXT_DIM }),
                )
                .sense(Sense::click()),
            );
            if on {
                let y = r.rect.bottom() + 2.0;
                ui.painter().line_segment(
                    [egui::pos2(r.rect.left(), y), egui::pos2(r.rect.right(), y)],
                    Stroke::new(2.0, theme::ACCENT),
                );
            }
            if r.clicked() {
                clicked = Some(i);
            }
            ui.add_space(8.0);
        }
    });
    clicked
}

/// A dark panel with padding.
pub fn card<R>(ui: &mut egui::Ui, add: impl FnOnce(&mut egui::Ui) -> R) -> R {
    egui::Frame::new()
        .fill(theme::PANEL)
        .corner_radius(CornerRadius::same(4))
        .inner_margin(10.0)
        .show(ui, add)
        .inner
}

/// Centered hint for empty lists.
pub fn empty(ui: &mut egui::Ui, text: &str) {
    ui.add_space(24.0);
    ui.vertical_centered(|ui| {
        ui.label(RichText::new(text).color(theme::TEXT_DIM));
    });
}

/// "↓ 1.2 MB  ↑ 56 KB" in the traffic colours.
pub fn in_out(ui: &mut egui::Ui, bin: &str, bout: &str) {
    ui.label(
        RichText::new(format!("\u{2193} {bin}"))
            .font(theme::condensed(13.0))
            .color(theme::INCOMING),
    );
    ui.label(
        RichText::new(format!("\u{2191} {bout}"))
            .font(theme::condensed(13.0))
            .color(theme::OUTGOING),
    );
}

/// Proportional in/out bar (usage lists).
pub fn in_out_bar(ui: &mut egui::Ui, width: f32, bin: u64, bout: u64, max: u64) {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(width, 8.0), Sense::hover());
    let p = ui.painter();
    p.rect_filled(rect, CornerRadius::same(2), theme::PANEL_HI);
    if max == 0 {
        return;
    }
    let wi = rect.width() * bin as f32 / max as f32;
    let wo = rect.width() * bout as f32 / max as f32;
    let a = egui::Rect::from_min_size(rect.min, Vec2::new(wi, rect.height()));
    p.rect_filled(a, CornerRadius::same(2), theme::INCOMING);
    let b = egui::Rect::from_min_size(
        egui::pos2(rect.min.x + wi, rect.min.y),
        Vec2::new(wo, rect.height()),
    );
    p.rect_filled(b, CornerRadius::same(2), theme::OUTGOING);
}

/// Small coloured dot.
pub fn dot(ui: &mut egui::Ui, c: Color32) {
    let (r, _) = ui.allocate_exact_size(Vec2::splat(10.0), Sense::hover());
    ui.painter().circle_filled(r.center(), 4.0, c);
}
