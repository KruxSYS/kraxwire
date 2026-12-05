//! Kraxwire dark theme (stub). Structure follows GlassWire's flat panels and top tab bar;
//! exact colours are tuned against reference screenshots in M9.

use eframe::egui::{self, Color32, CornerRadius, Stroke, Visuals};

pub const BG: Color32 = Color32::from_rgb(0x16, 0x19, 0x20);
pub const PANEL: Color32 = Color32::from_rgb(0x1e, 0x22, 0x2b);
pub const TOPBAR: Color32 = Color32::from_rgb(0x10, 0x13, 0x19);
pub const LINE: Color32 = Color32::from_rgb(0x2c, 0x32, 0x3d);
pub const TEXT: Color32 = Color32::from_rgb(0xd5, 0xd9, 0xe0);
pub const TEXT_DIM: Color32 = Color32::from_rgb(0x84, 0x8c, 0x99);
/// Incoming traffic (warm amber, GlassWire's incoming colour family).
pub const INCOMING: Color32 = Color32::from_rgb(0xf2, 0xb5, 0x3a);
/// Outgoing traffic (teal).
pub const OUTGOING: Color32 = Color32::from_rgb(0x3c, 0xc8, 0xd6);
/// "On"/allowed accent (GlassWire `menu_on_fill` #6AD68C).
pub const ACCENT: Color32 = Color32::from_rgb(0x6a, 0xd6, 0x8c);
pub const DANGER: Color32 = Color32::from_rgb(0xf0, 0x5a, 0x5a);
pub const WARN_BG: Color32 = Color32::from_rgb(0x4a, 0x3a, 0x16);

pub fn apply(ctx: &egui::Context) {
    let mut v = Visuals::dark();
    v.panel_fill = BG;
    v.window_fill = PANEL;
    v.extreme_bg_color = Color32::from_rgb(0x12, 0x15, 0x1b);
    v.faint_bg_color = PANEL;
    v.override_text_color = Some(TEXT);
    v.selection.bg_fill = Color32::from_rgb(0x2a, 0x4d, 0x3a);
    v.selection.stroke = Stroke::new(1.0, ACCENT);
    v.hyperlink_color = OUTGOING;
    v.window_stroke = Stroke::new(1.0, LINE);
    let r = CornerRadius::same(3);
    for w in [
        &mut v.widgets.noninteractive,
        &mut v.widgets.inactive,
        &mut v.widgets.hovered,
        &mut v.widgets.active,
    ] {
        w.corner_radius = r;
    }
    v.widgets.noninteractive.bg_stroke = Stroke::new(1.0, LINE);
    v.widgets.inactive.weak_bg_fill = Color32::from_rgb(0x26, 0x2b, 0x35);
    v.widgets.hovered.weak_bg_fill = Color32::from_rgb(0x30, 0x36, 0x42);
    v.widgets.active.weak_bg_fill = Color32::from_rgb(0x38, 0x3f, 0x4d);
    ctx.set_visuals(v);
}
