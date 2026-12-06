//! Kraxwire dark theme, fonts and small formatting helpers.
//!
//! Structure follows GlassWire's flat panels, top icon tabs and area graph; colours follow its
//! semantics (incoming warm amber, outgoing teal, "on" green `#6AD68C`, blocked red). Exact
//! values get tuned against reference screenshots once the GlassWire live run is possible.

use std::sync::Arc;

use eframe::egui::{
    self, Color32, CornerRadius, FontData, FontDefinitions, FontFamily, FontId, Stroke, TextStyle,
    Visuals,
};

pub const BG: Color32 = Color32::from_rgb(0x16, 0x19, 0x20);
pub const PANEL: Color32 = Color32::from_rgb(0x1e, 0x22, 0x2b);
pub const PANEL_HI: Color32 = Color32::from_rgb(0x25, 0x2a, 0x35);
pub const TOPBAR: Color32 = Color32::from_rgb(0x10, 0x13, 0x19);
pub const LINE: Color32 = Color32::from_rgb(0x2c, 0x32, 0x3d);
pub const GRID: Color32 = Color32::from_rgb(0x24, 0x29, 0x33);
pub const TEXT: Color32 = Color32::from_rgb(0xd5, 0xd9, 0xe0);
pub const TEXT_DIM: Color32 = Color32::from_rgb(0x84, 0x8c, 0x99);
/// Incoming traffic (warm amber, GlassWire's incoming colour family).
pub const INCOMING: Color32 = Color32::from_rgb(0xf2, 0xb5, 0x3a);
/// Outgoing traffic (teal).
pub const OUTGOING: Color32 = Color32::from_rgb(0x3c, 0xc8, 0xd6);
/// "On"/allowed accent (GlassWire `menu_on_fill` #6AD68C).
pub const ACCENT: Color32 = Color32::from_rgb(0x6a, 0xd6, 0x8c);
pub const DANGER: Color32 = Color32::from_rgb(0xf0, 0x5a, 0x5a);
pub const WARN: Color32 = Color32::from_rgb(0xf0, 0xa0, 0x3c);
pub const WARN_BG: Color32 = Color32::from_rgb(0x4a, 0x3a, 0x16);

/// Per-app series colours for app chips/icons (GlassWire has 12 numbered series colours).
pub const SERIES: [Color32; 12] = [
    Color32::from_rgb(0xf2, 0xb5, 0x3a),
    Color32::from_rgb(0x3c, 0xc8, 0xd6),
    Color32::from_rgb(0xa3, 0x7c, 0xf0),
    Color32::from_rgb(0x6a, 0xd6, 0x8c),
    Color32::from_rgb(0xf0, 0x6e, 0x9a),
    Color32::from_rgb(0x5b, 0x9b, 0xf0),
    Color32::from_rgb(0xe8, 0xe0, 0x5a),
    Color32::from_rgb(0xf0, 0x8a, 0x4b),
    Color32::from_rgb(0x4b, 0xd6, 0xc0),
    Color32::from_rgb(0xc0, 0x84, 0xd8),
    Color32::from_rgb(0x9a, 0xc8, 0x4b),
    Color32::from_rgb(0xd0, 0x9a, 0x6a),
];

/// Font family for headers and the logo (Oswald).
pub fn heading_family() -> FontFamily {
    FontFamily::Name("heading".into())
}
/// Condensed bold (numbers in lists and the graph axis).
pub fn condensed_family() -> FontFamily {
    FontFamily::Name("condensed".into())
}
/// Medium weight body text (selected tabs, emphasised labels).
pub fn medium_family() -> FontFamily {
    FontFamily::Name("medium".into())
}

pub fn heading(size: f32) -> FontId {
    FontId::new(size, heading_family())
}
pub fn condensed(size: f32) -> FontId {
    FontId::new(size, condensed_family())
}
pub fn medium(size: f32) -> FontId {
    FontId::new(size, medium_family())
}

fn font(name: &str, bytes: &'static [u8]) -> (String, Arc<FontData>) {
    (name.to_string(), Arc::new(FontData::from_static(bytes)))
}

/// Bundled fonts: Roboto (body), Roboto Medium, Roboto Condensed Bold, Oswald (headings) and a
/// DejaVu Sans symbols subset as fallback for ↑ ↓ ● ⚠ ✕ ☰ (Roboto has none of them).
pub fn install_fonts(ctx: &egui::Context) {
    let mut f = FontDefinitions::default();
    for (n, d) in [
        font(
            "roboto",
            include_bytes!("../assets/fonts/Roboto-Regular.ttf"),
        ),
        font(
            "roboto-medium",
            include_bytes!("../assets/fonts/Roboto-Medium.ttf"),
        ),
        font(
            "roboto-condensed",
            include_bytes!("../assets/fonts/RobotoCondensed-Bold.ttf"),
        ),
        font(
            "oswald",
            include_bytes!("../assets/fonts/Oswald-Variable.ttf"),
        ),
        font(
            "symbols",
            include_bytes!("../assets/fonts/DejaVuSans-Symbols.ttf"),
        ),
    ] {
        f.font_data.insert(n, d);
    }
    let with_fallback = |first: &str| -> Vec<String> {
        vec![
            first.to_string(),
            "symbols".to_string(),
            "egui-icons".to_string(),
        ]
    };
    let mut prop = with_fallback("roboto");
    // keep egui's defaults as last resort
    prop.extend(
        f.families
            .get(&FontFamily::Proportional)
            .cloned()
            .unwrap_or_default(),
    );
    f.families.insert(FontFamily::Proportional, prop);
    f.families.insert(heading_family(), with_fallback("oswald"));
    f.families
        .insert(condensed_family(), with_fallback("roboto-condensed"));
    f.families
        .insert(medium_family(), with_fallback("roboto-medium"));
    let mono = f.families.entry(FontFamily::Monospace).or_default();
    mono.push("symbols".into());
    ctx.set_fonts(f);
}

pub fn apply(ctx: &egui::Context) {
    install_fonts(ctx);
    ctx.set_theme(egui::Theme::Dark);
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
    ctx.all_styles_mut(|s| {
        s.text_styles
            .insert(TextStyle::Body, FontId::proportional(14.0));
        s.text_styles
            .insert(TextStyle::Button, FontId::proportional(14.0));
        s.text_styles
            .insert(TextStyle::Small, FontId::proportional(11.5));
        s.text_styles.insert(TextStyle::Heading, heading(22.0));
        s.spacing.item_spacing = egui::vec2(8.0, 6.0);
        s.spacing.button_padding = egui::vec2(10.0, 4.0);
        // Rows (filters, alerts) are clickable as a whole; selectable label text would
        // swallow the click.
        s.interaction.selectable_labels = false;
    });
}

/// Colour for an app name (stable per name).
pub fn app_color(name: &str) -> Color32 {
    let h = name
        .bytes()
        .fold(0u32, |a, b| a.wrapping_mul(31).wrapping_add(b as u32));
    SERIES[(h as usize) % SERIES.len()]
}

/// 1536 → "1.5 KB".
pub fn bytes(b: u64) -> String {
    kraxwire_core::alerts::human_bytes(b)
}

/// Rate in bytes or bits per second (Settings → Bandwidth Speed Units).
pub fn rate(bytes_per_s: f64, bits: bool) -> String {
    if bits {
        let v = bytes_per_s * 8.0;
        let (n, u) = if v >= 1e9 {
            (v / 1e9, "Gb/s")
        } else if v >= 1e6 {
            (v / 1e6, "Mb/s")
        } else if v >= 1e3 {
            (v / 1e3, "kb/s")
        } else {
            (v, "b/s")
        };
        if n >= 100.0 || u == "b/s" {
            format!("{n:.0} {u}")
        } else {
            format!("{n:.1} {u}")
        }
    } else {
        format!("{}/s", bytes(bytes_per_s.round() as u64))
    }
}

/// Display name of an app key (`c:\x\chrome.exe` → `chrome.exe`, `system` → `System`).
pub fn app_name(key: &str) -> String {
    match key {
        "system" => "System".into(),
        "unknown" => "Unknown".into(),
        k => kraxwire_core::model::app_file_name(k).to_string(),
    }
}

/// Local wall-clock formatting.
pub fn local(ts: i64) -> chrono::DateTime<chrono::Local> {
    use chrono::TimeZone;
    chrono::Local
        .timestamp_opt(ts, 0)
        .single()
        .unwrap_or_else(chrono::Local::now)
}

pub fn hm(ts: i64) -> String {
    local(ts).format("%H:%M").to_string()
}

pub fn hms(ts: i64) -> String {
    local(ts).format("%H:%M:%S").to_string()
}

pub fn date(ts: i64) -> String {
    local(ts).format("%a %d %b").to_string()
}

pub fn date_time(ts: i64) -> String {
    local(ts).format("%d %b %Y, %H:%M").to_string()
}

/// A round "chip" with the app's initial, the stand-in for app icons.
pub fn app_chip(ui: &mut egui::Ui, key: &str, size: f32) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(size, size), egui::Sense::hover());
    if let Some(tex) = crate::icons::texture(ui.ctx(), key) {
        ui.painter().image(
            tex.id(),
            rect,
            egui::Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1.0, 1.0)),
            Color32::WHITE,
        );
        return;
    }
    let name = app_name(key);
    let c = app_color(&name);
    ui.painter().rect_filled(
        rect,
        CornerRadius::same((size / 4.0) as u8),
        c.gamma_multiply(0.85),
    );
    let initial = name
        .chars()
        .next()
        .map(|c| c.to_ascii_uppercase())
        .unwrap_or('?');
    ui.painter().text(
        rect.center(),
        egui::Align2::CENTER_CENTER,
        initial,
        condensed(size * 0.6),
        BG,
    );
}

/// A label/value row for detail panes (Firewall, Alerts): a fixed label column and a value that
/// never grows past the pane. Long values are ellipsized with the full text on hover; with
/// `copy`, a Copy button sits at the right (paths, hashes).
pub fn kv_row(ui: &mut egui::Ui, k: &str, v: &str, copy: bool) {
    use egui::{Align, Layout, RichText};
    ui.horizontal(|ui| {
        ui.add_sized(
            [86.0, 16.0],
            egui::Label::new(RichText::new(k).small().color(TEXT_DIM)),
        );
        if copy {
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if ui
                    .small_button("Copy")
                    .on_hover_text(format!("Copy {}", k.to_lowercase()))
                    .clicked()
                {
                    ui.ctx().copy_text(v.to_string());
                }
                ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                    ui.add(egui::Label::new(RichText::new(v).small()).truncate())
                        .on_hover_text(v);
                });
            });
        } else {
            ui.add(egui::Label::new(RichText::new(v).small()).truncate())
                .on_hover_text(v);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rates_in_bytes_and_bits() {
        assert_eq!(rate(1536.0, false), "1.5 KB/s");
        assert_eq!(rate(125_000.0, true), "1.0 Mb/s");
        assert_eq!(rate(10.0, true), "80 b/s");
        assert_eq!(app_name(r"c:\x\chrome.exe"), "chrome.exe");
        assert_eq!(app_name("system"), "System");
    }
}
