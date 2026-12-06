//! Kraxwire's KruxSYS theme: colour tokens, fonts, the egui style, small paint helpers
//! (corner brackets, focus ring, mono labels) and formatting helpers.
//!
//! Every colour the GUI paints comes from the tokens below (a unit test checks that views,
//! popups and the window shell use no literal colours). Sources: kruxsys.com's stylesheet
//! (`.pipeline/analysis.md` §12) and the design spec `.pipeline/restyle-plan.md` §1, which also
//! lists the WCAG contrast ratios (`scripts/brand/contrast.py`).

use std::sync::Arc;

use eframe::egui::{
    self, Color32, CornerRadius, FontData, FontDefinitions, FontFamily, FontId, Pos2, Rect,
    RichText, Shadow, Stroke, TextStyle, Visuals,
};

// ---- Surfaces ----
/// Darkest surface: top bar, status bar, popups, input fields (site `--bg`).
pub const TOPBAR: Color32 = Color32::from_rgb(0x07, 0x09, 0x0c);
/// Window body background (site `--panel`, the logo tile).
pub const BG: Color32 = Color32::from_rgb(0x0c, 0x10, 0x16);
/// Cards and panes, always with a [`LINE`] border (site `--panel-2`).
pub const PANEL: Color32 = Color32::from_rgb(0x11, 0x16, 0x20);
/// Resting fill of controls; hovered list rows (site `--line`).
pub const CONTROL: Color32 = Color32::from_rgb(0x1a, 0x21, 0x2c);
/// Old name of [`CONTROL`].
pub const PANEL_HI: Color32 = CONTROL;
/// Selected rows and the active tab: cyan at 10 % over [`BG`]. Always with a cyan bar.
pub const SELECTED: Color32 = Color32::from_rgb(0x0e, 0x24, 0x2c);

// ---- Lines ----
/// Card and pane borders, row separators (site `--line`).
pub const LINE: Color32 = Color32::from_rgb(0x1a, 0x21, 0x2c);
/// Control borders, section rules; fill of hovered controls (site `--line-2`).
/// Only [`TEXT`] on it, never [`TEXT_DIM`].
pub const LINE_2: Color32 = Color32::from_rgb(0x2a, 0x34, 0x42);
/// Graph grid lines.
pub const GRID: Color32 = Color32::from_rgb(0x16, 0x1c, 0x26);

// ---- Text ----
pub const TEXT: Color32 = Color32::from_rgb(0xe8, 0xec, 0xf2);
/// Long secondary text: descriptions, alert bodies (site `.prose p`).
pub const TEXT_SOFT: Color32 = Color32::from_rgb(0xc9, 0xd1, 0xdd);
/// Labels, secondary text, idle icons (site `--muted`).
pub const TEXT_DIM: Color32 = Color32::from_rgb(0x8e, 0x9b, 0xb0);

// ---- Brand accent ----
/// The KruxSYS signal cyan: active marker, focus ring, brackets, primary buttons.
/// Never a traffic or status colour.
pub const ACCENT: Color32 = Color32::from_rgb(0x22, 0xd3, 0xee);
pub const ACCENT_HOVER: Color32 = Color32::from_rgb(0x67, 0xe8, 0xf9);
/// Faint cyan fill (site `--signal-dim` over [`BG`]); carries [`TEXT`] or [`ACCENT`].
pub const ACCENT_DIM: Color32 = Color32::from_rgb(0x0f, 0x2b, 0x34);
/// Text and glyphs on cyan fills.
pub const ON_ACCENT: Color32 = Color32::from_rgb(0x03, 0x10, 0x14);

// ---- Traffic ----
/// Incoming traffic (site `--amber`). Means incoming traffic and nothing else.
pub const INCOMING: Color32 = Color32::from_rgb(0xff, 0xb5, 0x47);
/// Outgoing traffic (violet: apart from the cyan accent and from amber).
pub const OUTGOING: Color32 = Color32::from_rgb(0xa7, 0x8b, 0xfa);

// ---- Status (always with a word or glyph, never colour alone) ----
/// Allowed / on / running.
pub const OK: Color32 = Color32::from_rgb(0x6f, 0xdc, 0x95);
/// Blocked, errors, Block All, unsigned.
pub const DANGER: Color32 = Color32::from_rgb(0xff, 0x8a, 0x80);
/// Text on a [`DANGER`] fill.
pub const ON_DANGER: Color32 = Color32::from_rgb(0x2a, 0x07, 0x16);
/// Warnings: read-only, snoozed, recording paused, data plan nearing its limit.
pub const WARN: Color32 = Color32::from_rgb(0xff, 0x9a, 0x52);
/// Warning banner strip.
pub const WARN_BG: Color32 = Color32::from_rgb(0x2b, 0x1d, 0x10);
/// Badge fills: the tone at 14 % over [`BG`] (site `--signal-dim` / `--amber-dim` idea).
pub const OK_DIM: Color32 = Color32::from_rgb(0x1a, 0x2d, 0x28);
pub const DANGER_DIM: Color32 = Color32::from_rgb(0x2e, 0x21, 0x25);
pub const WARN_DIM: Color32 = Color32::from_rgb(0x2e, 0x23, 0x1e);
/// Tile of the Block All tray icon and danger-tinted surfaces.
pub const DANGER_TILE: Color32 = Color32::from_rgb(0x2a, 0x0f, 0x12);
/// Fully transparent (for invisible hit areas).
pub const NONE: Color32 = Color32::TRANSPARENT;

/// Per-app colours for letter chips (apps without an icon). None of them is the accent.
pub const SERIES: [Color32; 12] = [
    Color32::from_rgb(0xff, 0xb5, 0x47),
    Color32::from_rgb(0xa7, 0x8b, 0xfa),
    Color32::from_rgb(0x6f, 0xdc, 0x95),
    Color32::from_rgb(0xf4, 0x72, 0xb6),
    Color32::from_rgb(0x60, 0xa5, 0xfa),
    Color32::from_rgb(0xfa, 0xcc, 0x15),
    Color32::from_rgb(0xfb, 0x92, 0x3c),
    Color32::from_rgb(0x2d, 0xd4, 0xbf),
    Color32::from_rgb(0xc0, 0x84, 0xfc),
    Color32::from_rgb(0xa3, 0xe6, 0x35),
    Color32::from_rgb(0xf8, 0x71, 0x71),
    Color32::from_rgb(0x94, 0xa3, 0xb8),
];

// ---- Shape ----
/// Corner radius of controls (buttons, inputs, switches). Panels, cards, rows and badges are
/// square (0), as on kruxsys.com.
pub const RADIUS: u8 = 2;
/// Height of every list row (graph filters, usage, firewall, alerts).
pub const ROW_H: f32 = 40.0;
/// Length of the cyan corner brackets on featured panels.
pub const BRACKET: f32 = 10.0;

// ---- Type ----
/// Inter SemiBold: headings, the wordmark, app names, emphasised labels.
pub fn semibold_family() -> FontFamily {
    FontFamily::Name("semibold".into())
}
/// Cascadia Mono SemiBold: badges, tab indices, emphasised numbers.
pub fn mono_strong_family() -> FontFamily {
    FontFamily::Name("mono-strong".into())
}

/// Inter SemiBold.
pub fn semibold(size: f32) -> FontId {
    FontId::new(size, semibold_family())
}
/// Cascadia Mono (numbers, axes, labels, status lines).
pub fn mono(size: f32) -> FontId {
    FontId::new(size, FontFamily::Monospace)
}
/// Cascadia Mono SemiBold.
pub fn mono_strong(size: f32) -> FontId {
    FontId::new(size, mono_strong_family())
}
/// Headings (Inter SemiBold).
pub fn heading(size: f32) -> FontId {
    semibold(size)
}
/// Numbers in lists and the tab labels (Cascadia Mono SemiBold).
pub fn condensed(size: f32) -> FontId {
    mono_strong(size)
}
/// Emphasised body text (Inter SemiBold).
pub fn medium(size: f32) -> FontId {
    semibold(size)
}

/// A technical label in the site's style: mono, upper case, tracked, muted.
pub fn label(text: impl Into<String>) -> RichText {
    RichText::new(text.into().to_uppercase())
        .font(mono(11.0))
        .extra_letter_spacing(1.2)
        .color(TEXT_DIM)
}

/// A bundled font with hinting off. With hinting on, egui 0.38 (skrifa) failed to draw some
/// Inter/Cascadia glyphs at some sizes and sub-pixel offsets, and caches the failure: letters
/// went missing for the rest of the session (seen in the restyle on both renderers, e.g.
/// "Bloc  all t affic"). The unhinted outlines are drawn reliably and look the same at these
/// sizes.
fn font(name: &str, bytes: &'static [u8]) -> (String, Arc<FontData>) {
    let tweak = egui::FontTweak {
        hinting: Some(false),
        ..Default::default()
    };
    (
        name.to_string(),
        Arc::new(FontData::from_static(bytes).tweak(tweak)),
    )
}

/// Bundled fonts (assets/fonts/README.md): Inter for text, Cascadia Mono for numbers and
/// labels, and a DejaVu Sans symbols subset as fallback for ↑ ↓ ● ⚠ ✕ ▾.
pub fn install_fonts(ctx: &egui::Context) {
    let mut f = FontDefinitions::default();
    for (n, d) in [
        font("inter", include_bytes!("../assets/fonts/Inter-Regular.ttf")),
        font(
            "inter-semibold",
            include_bytes!("../assets/fonts/Inter-SemiBold.ttf"),
        ),
        font(
            "cascadia",
            include_bytes!("../assets/fonts/CascadiaMono-Regular.ttf"),
        ),
        font(
            "cascadia-semibold",
            include_bytes!("../assets/fonts/CascadiaMono-SemiBold.ttf"),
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
    let mut prop = with_fallback("inter");
    // keep egui's defaults as last resort
    prop.extend(
        f.families
            .get(&FontFamily::Proportional)
            .cloned()
            .unwrap_or_default(),
    );
    f.families.insert(FontFamily::Proportional, prop);
    let mut mono = with_fallback("cascadia");
    mono.extend(
        f.families
            .get(&FontFamily::Monospace)
            .cloned()
            .unwrap_or_default(),
    );
    f.families.insert(FontFamily::Monospace, mono);
    f.families
        .insert(semibold_family(), with_fallback("inter-semibold"));
    f.families
        .insert(mono_strong_family(), with_fallback("cascadia-semibold"));
    ctx.set_fonts(f);
}

pub fn apply(ctx: &egui::Context) {
    install_fonts(ctx);
    ctx.set_theme(egui::Theme::Dark);
    let mut v = Visuals::dark();
    v.panel_fill = BG;
    v.window_fill = PANEL;
    v.window_stroke = Stroke::new(1.0, LINE_2);
    v.window_corner_radius = CornerRadius::ZERO;
    v.menu_corner_radius = CornerRadius::ZERO;
    v.window_shadow = Shadow::NONE;
    v.popup_shadow = Shadow::NONE;
    v.extreme_bg_color = TOPBAR;
    v.faint_bg_color = PANEL;
    v.code.bg_color = PANEL;
    v.override_text_color = Some(TEXT);
    v.weak_text_color = Some(TEXT_DIM);
    v.hyperlink_color = ACCENT;
    v.warn_fg_color = WARN;
    v.error_fg_color = DANGER;
    v.selection.bg_fill = SELECTED;
    v.selection.stroke = Stroke::new(1.0, ACCENT);
    v.text_cursor.stroke = Stroke::new(2.0, ACCENT);
    v.grid.stripe_fill = Some(PANEL);
    let w = &mut v.widgets;
    w.noninteractive.bg_fill = BG;
    w.noninteractive.weak_bg_fill = BG;
    w.noninteractive.bg_stroke = Stroke::new(1.0, LINE);
    w.noninteractive.fg_stroke = Stroke::new(1.0, TEXT_DIM);
    w.inactive.bg_fill = CONTROL;
    w.inactive.weak_bg_fill = CONTROL;
    w.inactive.bg_stroke = Stroke::new(1.0, LINE_2);
    w.inactive.fg_stroke = Stroke::new(1.0, TEXT);
    w.hovered.bg_fill = LINE_2;
    w.hovered.weak_bg_fill = LINE_2;
    w.hovered.bg_stroke = Stroke::new(1.0, ACCENT);
    w.hovered.fg_stroke = Stroke::new(1.5, TEXT);
    // egui draws keyboard-focused widgets with the `active` visuals: the 2 px cyan stroke is
    // the focus ring (site `:focus-visible`).
    w.active.bg_fill = LINE_2;
    w.active.weak_bg_fill = LINE_2;
    w.active.bg_stroke = Stroke::new(2.0, ACCENT);
    w.active.fg_stroke = Stroke::new(1.5, TEXT);
    w.open.bg_fill = LINE_2;
    w.open.weak_bg_fill = LINE_2;
    w.open.bg_stroke = Stroke::new(1.0, LINE_2);
    w.open.fg_stroke = Stroke::new(1.0, TEXT);
    for wv in [
        &mut w.noninteractive,
        &mut w.inactive,
        &mut w.hovered,
        &mut w.active,
        &mut w.open,
    ] {
        wv.corner_radius = CornerRadius::same(RADIUS);
        wv.expansion = 0.0;
    }
    ctx.set_visuals(v);
    ctx.all_styles_mut(|s| {
        s.text_styles
            .insert(TextStyle::Body, FontId::proportional(14.0));
        s.text_styles
            .insert(TextStyle::Button, FontId::proportional(14.0));
        s.text_styles
            .insert(TextStyle::Small, FontId::proportional(11.5));
        s.text_styles.insert(TextStyle::Heading, semibold(20.0));
        s.text_styles.insert(TextStyle::Monospace, mono(13.0));
        s.spacing.item_spacing = egui::vec2(8.0, 6.0);
        s.spacing.button_padding = egui::vec2(10.0, 5.0);
        s.spacing.scroll.bar_width = 8.0;
        // Rows (filters, alerts) are clickable as a whole; selectable label text would
        // swallow the click.
        s.interaction.selectable_labels = false;
    });
}

/// Cyan corner brackets on the top-left and bottom-right of `rect` (the KruxSYS panel motif).
pub fn brackets(p: &egui::Painter, rect: Rect, c: Color32) {
    let s = Stroke::new(1.0, c);
    let (l, t, r, b) = (
        rect.left() + 0.5,
        rect.top() + 0.5,
        rect.right() - 0.5,
        rect.bottom() - 0.5,
    );
    p.line_segment([Pos2::new(l, t + BRACKET), Pos2::new(l, t)], s);
    p.line_segment([Pos2::new(l, t), Pos2::new(l + BRACKET, t)], s);
    p.line_segment([Pos2::new(r, b - BRACKET), Pos2::new(r, b)], s);
    p.line_segment([Pos2::new(r, b), Pos2::new(r - BRACKET, b)], s);
}

/// The 2 px cyan keyboard-focus ring of custom-painted controls (site `:focus-visible`).
pub fn focus_ring(ui: &egui::Ui, resp: &egui::Response) {
    if resp.has_focus() {
        ui.painter().rect_stroke(
            resp.rect.expand(2.0),
            0,
            Stroke::new(2.0, ACCENT),
            egui::StrokeKind::Outside,
        );
    }
}

/// Kraxwire version and build line (`build.rs`), shown in the status bar and About.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const BUILD_DATE: &str = env!("KRAX_BUILD_DATE");
pub const GIT_REV: &str = env!("KRAX_GIT_REV");

/// The Kraxwire mark drawn with shapes (same geometry as `assets/brand/kraxwire.svg`, a 64-unit
/// square), so it stays sharp at any size and DPI: the KruxSYS family tile with corner
/// brackets, a light K stem and the cyan trace with its two square pins.
pub fn logo_mark(p: &egui::Painter, rect: Rect) {
    let k = rect.width().min(rect.height()) / 64.0;
    let o = rect.center() - egui::vec2(32.0 * k, 32.0 * k);
    let pt = |x: f32, y: f32| Pos2::new(o.x + x * k, o.y + y * k);
    let r =
        |x: f32, y: f32, w: f32, h: f32| Rect::from_min_size(pt(x, y), egui::vec2(w * k, h * k));
    p.rect(
        r(3.0, 3.0, 58.0, 58.0),
        0,
        BG,
        Stroke::new(2.0 * k, LINE_2),
        egui::StrokeKind::Middle,
    );
    let br = Stroke::new(3.0 * k, ACCENT);
    p.line(vec![pt(3.0, 19.0), pt(3.0, 3.0), pt(19.0, 3.0)], br);
    p.line(vec![pt(45.0, 61.0), pt(61.0, 61.0), pt(61.0, 45.0)], br);
    p.rect_filled(r(15.5, 14.0, 7.0, 36.0), 0, TEXT);
    let tr = Stroke::new(4.0 * k, ACCENT);
    p.line(
        vec![
            pt(22.5, 34.0),
            pt(28.0, 34.0),
            pt(41.0, 21.0),
            pt(41.0, 18.0),
        ],
        tr,
    );
    p.line(vec![pt(33.0, 29.0), pt(45.0, 41.0), pt(45.0, 45.0)], tr);
    p.rect_filled(r(37.0, 12.0, 8.0, 8.0), 0, ACCENT);
    p.rect_filled(r(41.0, 44.0, 8.0, 8.0), 0, ACCENT);
}

/// The mark as a widget of `size` points.
pub fn logo(ui: &mut egui::Ui, size: f32) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(size, size), egui::Sense::hover());
    logo_mark(ui.painter(), rect);
    resp
}

/// Tint for app icon textures (white = the image's own colours).
pub const IMAGE_TINT: Color32 = Color32::WHITE;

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

/// A square chip with the app's initial, the stand-in for app icons.
pub fn app_chip(ui: &mut egui::Ui, key: &str, size: f32) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(size, size), egui::Sense::hover());
    if let Some(tex) = crate::icons::texture(ui.ctx(), key) {
        ui.painter().image(
            tex.id(),
            rect,
            egui::Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1.0, 1.0)),
            IMAGE_TINT,
        );
        return;
    }
    let name = app_name(key);
    let c = app_color(&name);
    ui.painter()
        .rect_filled(rect, CornerRadius::same(RADIUS), c);
    let initial = name
        .chars()
        .next()
        .map(|c| c.to_ascii_uppercase())
        .unwrap_or('?');
    ui.painter().text(
        rect.center(),
        egui::Align2::CENTER_CENTER,
        initial,
        mono_strong(size * 0.55),
        TOPBAR,
    );
}

/// A label/value row for detail panes (Firewall, Alerts): a fixed label column and a value that
/// never grows past the pane. Long values are ellipsized with the full text on hover; with
/// `copy`, a Copy button sits at the right (paths, hashes).
pub fn kv_row(ui: &mut egui::Ui, k: &str, v: &str, copy: bool) {
    use egui::{Align, Layout};
    ui.horizontal(|ui| {
        ui.add_sized([86.0, 16.0], egui::Label::new(label(k).size(10.5)));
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
                    ui.add(
                        egui::Label::new(RichText::new(v).small())
                            .truncate()
                            .show_tooltip_when_elided(false),
                    )
                    .on_hover_text(v);
                });
            });
        } else {
            ui.add(
                egui::Label::new(RichText::new(v).small())
                    .truncate()
                    .show_tooltip_when_elided(false),
            )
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
