//! The main views and the widgets they share, in the KruxSYS style (`restyle-plan.md` §1, §3):
//! square panels with thin borders, mono labels, badges, one toggle style and one list row.

pub mod alerts;
pub mod firewall;
pub mod graph;
pub mod inspector;
pub mod settings;
pub mod usage;

use eframe::egui::{
    self, Align, Color32, CornerRadius, Layout, Pos2, Rect, RichText, Sense, Stroke, UiBuilder,
    Vec2,
};

use crate::theme;

/// The IP of a connection's remote end: strips the port from `ip:port` / `[v6]:port`.
pub fn remote_host(remote: &str) -> &str {
    if let Some(rest) = remote.strip_prefix('[') {
        return rest.split(']').next().unwrap_or(remote);
    }
    remote.rsplit_once(':').map(|(ip, _)| ip).unwrap_or(remote)
}

/// Square segmented selector: mono upper-case labels, the active one cyan.
/// Returns the index clicked this frame.
pub fn segmented(ui: &mut egui::Ui, labels: &[&str], active: usize) -> Option<usize> {
    let mut clicked = None;
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 1.0;
        for (i, l) in labels.iter().enumerate() {
            let on = i == active;
            let text = RichText::new(l.to_uppercase())
                .font(theme::mono_strong(11.5))
                .extra_letter_spacing(0.8)
                .color(if on {
                    theme::ON_ACCENT
                } else {
                    theme::TEXT_DIM
                });
            let b = egui::Button::new(text)
                .fill(if on { theme::ACCENT } else { theme::CONTROL })
                .stroke(Stroke::NONE)
                .corner_radius(CornerRadius::ZERO)
                .min_size(Vec2::new(0.0, 26.0));
            let r = ui.add(b);
            if r.clicked() && !on {
                clicked = Some(i);
            }
        }
    });
    clicked
}

/// Text tabs with a 2 px cyan underline on the active one (filter groups, list tabs).
pub fn tabs(ui: &mut egui::Ui, labels: &[&str], active: usize) -> Option<usize> {
    let mut clicked = None;
    ui.horizontal(|ui| {
        for (i, l) in labels.iter().enumerate() {
            let on = i == active;
            let galley = ui.painter().layout_no_wrap(
                l.to_uppercase(),
                theme::mono_strong(11.5),
                theme::TEXT,
            );
            let size = galley.size() + Vec2::new(4.0, 8.0);
            let (rect, r) = ui.allocate_exact_size(size, Sense::click());
            let c = if on || r.hovered() {
                theme::TEXT
            } else {
                theme::TEXT_DIM
            };
            ui.painter().galley_with_override_text_color(
                rect.left_top() + Vec2::new(2.0, 2.0),
                galley,
                c,
            );
            if on {
                ui.painter().line_segment(
                    [
                        Pos2::new(rect.left(), rect.bottom() - 1.0),
                        Pos2::new(rect.right(), rect.bottom() - 1.0),
                    ],
                    Stroke::new(2.0, theme::ACCENT),
                );
            }
            theme::focus_ring(ui, &r);
            if r.clicked() {
                clicked = Some(i);
            }
            ui.add_space(10.0);
        }
    });
    clicked
}

/// A square panel: [`theme::PANEL`] with a [`theme::LINE`] border.
pub fn card<R>(ui: &mut egui::Ui, add: impl FnOnce(&mut egui::Ui) -> R) -> R {
    egui::Frame::new()
        .fill(theme::PANEL)
        .stroke(Stroke::new(1.0, theme::LINE))
        .inner_margin(12.0)
        .show(ui, add)
        .inner
}

/// A [`card`] with the cyan corner brackets (featured panels only: graph, empty states, About).
pub fn card_featured<R>(ui: &mut egui::Ui, add: impl FnOnce(&mut egui::Ui) -> R) -> R {
    let out = egui::Frame::new()
        .fill(theme::PANEL)
        .stroke(Stroke::new(1.0, theme::LINE))
        .inner_margin(12.0)
        .show(ui, add);
    theme::brackets(ui.painter(), out.response.rect, theme::ACCENT);
    out.inner
}

/// A panel label in the site's `FIG.01  SYSTEM MAP  N=05` style: the index in cyan, the title
/// muted, an optional meta on the right.
pub fn panel_label(ui: &mut egui::Ui, idx: &str, title: &str, meta: Option<&str>) {
    ui.horizontal(|ui| {
        ui.label(theme::label(idx).color(theme::ACCENT));
        ui.add(egui::Label::new(theme::label(title)).truncate());
        if let Some(m) = meta {
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.add(egui::Label::new(theme::label(m)).truncate());
            });
        }
    });
}

/// A numbered section title (`01  General  - - - -`): cyan mono index, SemiBold title and a
/// dashed rule to the right edge (site `.rule`).
pub fn section_title(ui: &mut egui::Ui, idx: &str, title: &str) {
    ui.horizontal(|ui| {
        ui.label(
            RichText::new(idx)
                .font(theme::mono(12.0))
                .extra_letter_spacing(1.0)
                .color(theme::ACCENT),
        );
        ui.label(RichText::new(title).font(theme::semibold(15.0)));
        let (rect, _) =
            ui.allocate_exact_size(Vec2::new(ui.available_width(), 10.0), Sense::hover());
        let y = rect.center().y + 2.0;
        let p = ui.painter();
        let s = Stroke::new(1.0, theme::LINE_2);
        p.line_segment([Pos2::new(rect.left(), y), Pos2::new(rect.right(), y)], s);
        let mut x = rect.left();
        while x < rect.right() {
            p.line_segment([Pos2::new(x, y - 3.0), Pos2::new(x, y)], s);
            x += 16.0;
        }
    });
}

/// Status tones. Traffic colours are deliberately not tones: amber means incoming traffic only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tone {
    Ok,
    Warn,
    Danger,
    Muted,
}

impl Tone {
    pub fn color(self) -> Color32 {
        match self {
            Tone::Ok => theme::OK,
            Tone::Warn => theme::WARN,
            Tone::Danger => theme::DANGER,
            Tone::Muted => theme::TEXT_DIM,
        }
    }
    pub fn dim(self) -> Color32 {
        match self {
            Tone::Ok => theme::OK_DIM,
            Tone::Warn => theme::WARN_DIM,
            Tone::Danger => theme::DANGER_DIM,
            Tone::Muted => theme::CONTROL,
        }
    }
}

/// Measure a badge without drawing it.
fn badge_galley(ui: &egui::Ui, text: &str, tone: Tone) -> std::sync::Arc<egui::Galley> {
    let mut job = egui::text::LayoutJob::default();
    job.append(
        &text.to_uppercase(),
        0.0,
        egui::TextFormat {
            font_id: theme::mono_strong(10.5),
            extra_letter_spacing: 1.0,
            color: tone.color(),
            ..Default::default()
        },
    );
    ui.fonts_mut(|f| f.layout_job(job))
}

/// A status badge in the site's style: square, mono upper case, tinted fill, 1 px border and a
/// round dot (the only round shape besides LEDs).
pub fn badge(ui: &mut egui::Ui, text: &str, tone: Tone) -> egui::Response {
    let galley = badge_galley(ui, text, tone);
    let size = Vec2::new(galley.size().x + 22.0, 20.0);
    let (rect, resp) = ui.allocate_exact_size(size, Sense::hover());
    paint_badge(ui, rect, galley, tone);
    resp
}

/// Width a badge with this text needs.
pub fn badge_width(ui: &egui::Ui, text: &str) -> f32 {
    badge_galley(ui, text, Tone::Muted).size().x + 22.0
}

fn paint_badge(ui: &egui::Ui, rect: Rect, galley: std::sync::Arc<egui::Galley>, tone: Tone) {
    let p = ui.painter();
    p.rect(
        rect,
        0,
        tone.dim(),
        Stroke::new(1.0, tone.color().gamma_multiply(0.45)),
        egui::StrokeKind::Inside,
    );
    p.circle_filled(
        Pos2::new(rect.left() + 9.0, rect.center().y),
        3.0,
        tone.color(),
    );
    p.galley(
        Pos2::new(rect.left() + 16.0, rect.center().y - galley.size().y / 2.0),
        galley,
        tone.color(),
    );
}

/// A clickable badge (the top bar's firewall state), with hover and focus states.
pub fn badge_button(ui: &mut egui::Ui, text: &str, tone: Tone) -> egui::Response {
    let galley = badge_galley(ui, text, tone);
    let size = Vec2::new(galley.size().x + 22.0, 24.0);
    let (rect, resp) = ui.allocate_exact_size(size, Sense::click());
    paint_badge(ui, rect, galley, tone);
    if resp.hovered() {
        ui.painter().rect_stroke(
            rect,
            0,
            Stroke::new(1.0, tone.color()),
            egui::StrokeKind::Inside,
        );
    }
    theme::focus_ring(ui, &resp);
    resp
}

/// A status LED (8 px, the site's `.led`).
pub fn led(ui: &mut egui::Ui, c: Color32) {
    let (r, _) = ui.allocate_exact_size(Vec2::splat(10.0), Sense::hover());
    ui.painter().circle_filled(r.center(), 4.0, c);
}

/// The one on/off control: a square switch with an optional label to its right. The whole
/// widget is the hit target; it changes `on` when clicked.
pub fn toggle(ui: &mut egui::Ui, on: &mut bool, text: &str) -> egui::Response {
    let galley = (!text.is_empty()).then(|| {
        ui.painter().layout_no_wrap(
            text.to_string(),
            egui::FontId::proportional(14.0),
            theme::TEXT,
        )
    });
    let sw = Vec2::new(32.0, 18.0);
    let w = sw.x + galley.as_ref().map(|g| g.size().x + 8.0).unwrap_or(0.0);
    let (rect, mut resp) = ui.allocate_exact_size(Vec2::new(w, 22.0), Sense::click());
    if resp.clicked() {
        *on = !*on;
        resp.mark_changed();
    }
    let enabled = ui.is_enabled();
    let track = Rect::from_min_size(Pos2::new(rect.left(), rect.center().y - sw.y / 2.0), sw);
    let hovered = resp.hovered() && enabled;
    let (fill, stroke) = if *on {
        (
            if hovered {
                theme::ACCENT_HOVER
            } else {
                theme::ACCENT
            },
            theme::ACCENT,
        )
    } else {
        (
            theme::CONTROL,
            if hovered {
                theme::ACCENT
            } else {
                theme::LINE_2
            },
        )
    };
    let p = ui.painter();
    p.rect(
        track,
        CornerRadius::same(theme::RADIUS),
        fill,
        Stroke::new(1.0, stroke),
        egui::StrokeKind::Inside,
    );
    let knob = 12.0;
    let x = if *on {
        track.right() - 3.0 - knob
    } else {
        track.left() + 3.0
    };
    p.rect_filled(
        Rect::from_min_size(
            Pos2::new(x, track.center().y - knob / 2.0),
            Vec2::splat(knob),
        ),
        CornerRadius::same(1),
        if *on {
            theme::ON_ACCENT
        } else {
            theme::TEXT_DIM
        },
    );
    if let Some(g) = galley {
        p.galley_with_override_text_color(
            Pos2::new(track.right() + 8.0, rect.center().y - g.size().y / 2.0),
            g,
            theme::TEXT,
        );
    }
    theme::focus_ring(ui, &resp);
    resp.widget_info(|| egui::WidgetInfo::selected(egui::Role::CheckBox, enabled, *on, text));
    resp
}

/// The primary action: cyan fill, dark label (one per screen at most).
pub fn primary_button(text: &str) -> egui::Button<'static> {
    egui::Button::new(
        RichText::new(text.to_string())
            .font(theme::semibold(14.0))
            .color(theme::ON_ACCENT),
    )
    .fill(theme::ACCENT)
    .stroke(Stroke::NONE)
    .min_size(Vec2::new(80.0, 28.0))
}

/// An outlined button in a status tone (Allow = Ok, Block/Delete/Reset = Danger): resting
/// control fill, 1 px tone border, tone label. Two of them side by side carry equal weight.
pub fn tone_button(text: &str, tone: Tone) -> egui::Button<'static> {
    egui::Button::new(
        RichText::new(text.to_string())
            .font(theme::semibold(14.0))
            .color(tone.color()),
    )
    .fill(theme::CONTROL)
    .stroke(Stroke::new(1.0, tone.color().gamma_multiply(0.7)))
    .min_size(Vec2::new(80.0, 28.0))
}

/// One row of a list, [`theme::ROW_H`] high and the full available width: hover fill, the
/// selected fill with a 2 px cyan bar, a separator line and the focus ring. `add` lays out the
/// row's content left to right, vertically centred. Widgets inside the row (switches, buttons)
/// get their own clicks; the returned response is the click on the rest of the row.
pub fn list_row(
    ui: &mut egui::Ui,
    id: egui::Id,
    selected: bool,
    add: impl FnOnce(&mut egui::Ui),
) -> egui::Response {
    let w = ui.available_width();
    let (rect, _) = ui.allocate_exact_size(Vec2::new(w, theme::ROW_H), Sense::hover());
    let resp = ui.interact(rect, id, Sense::click());
    let p = ui.painter().clone();
    if selected {
        p.rect_filled(rect, 0, theme::SELECTED);
        p.rect_filled(
            Rect::from_min_size(rect.min, Vec2::new(2.0, rect.height())),
            0,
            theme::ACCENT,
        );
    } else if resp.hovered() {
        p.rect_filled(rect, 0, theme::CONTROL);
    }
    p.line_segment(
        [
            Pos2::new(rect.left(), rect.bottom() - 0.5),
            Pos2::new(rect.right(), rect.bottom() - 0.5),
        ],
        Stroke::new(1.0, theme::LINE),
    );
    let mut child = ui.new_child(
        UiBuilder::new()
            .max_rect(rect.shrink2(Vec2::new(10.0, 0.0)))
            .layout(Layout::left_to_right(Align::Center)),
    );
    child.set_clip_rect(rect.intersect(ui.clip_rect()));
    add(&mut child);
    if resp.has_focus() {
        p.rect_stroke(
            rect.shrink(1.0),
            0,
            Stroke::new(2.0, theme::ACCENT),
            egui::StrokeKind::Inside,
        );
    }
    resp
}

/// Fixed-width cell inside a row (columns that line up across rows).
pub fn cell<R>(
    ui: &mut egui::Ui,
    width: f32,
    align: Align,
    add: impl FnOnce(&mut egui::Ui) -> R,
) -> R {
    let h = ui.available_height().max(20.0);
    ui.allocate_ui_with_layout(
        Vec2::new(width, h),
        Layout::left_to_right(Align::Center).with_main_align(align),
        |ui| {
            ui.set_min_width(width);
            ui.set_max_width(width);
            add(ui)
        },
    )
    .inner
}

/// An empty, loading or error state: a bracketed panel with a mono code (`STATE/EMPTY`), a
/// title, an explanation and up to a few action buttons (the first is the primary action).
/// Returns the index of the action clicked.
pub fn empty_state(
    ui: &mut egui::Ui,
    code: &str,
    title: &str,
    body: &str,
    actions: &[&str],
) -> Option<usize> {
    let mut clicked = None;
    ui.add_space(16.0);
    ui.vertical_centered(|ui| {
        let w = ui.available_width().min(440.0);
        ui.allocate_ui_with_layout(Vec2::new(w, 0.0), Layout::top_down(Align::Min), |ui| {
            card_featured(ui, |ui| {
                ui.set_width(w - 24.0);
                ui.label(theme::label(code).color(theme::ACCENT));
                ui.add_space(4.0);
                ui.label(RichText::new(title).font(theme::semibold(16.0)));
                if !body.is_empty() {
                    ui.add(egui::Label::new(RichText::new(body).color(theme::TEXT_SOFT)).wrap());
                }
                if !actions.is_empty() {
                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        for (i, a) in actions.iter().enumerate() {
                            let b = if i == 0 {
                                primary_button(a)
                            } else {
                                egui::Button::new(*a).min_size(Vec2::new(0.0, 28.0))
                            };
                            if ui.add(b).clicked() {
                                clicked = Some(i);
                            }
                        }
                    });
                }
            });
        });
    });
    clicked
}

/// How a dialog button looks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// Cyan fill: the expected next step.
    Primary,
    /// Outlined in the danger tone: blocks traffic or deletes something.
    Danger,
    /// Plain control.
    Secondary,
}

/// What happened in a [`confirm`] dialog this frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Choice {
    Button(usize),
    /// Cancel, Esc or a click outside the dialog.
    Cancel,
}

/// A modal confirmation: dimmed backdrop, a square bracketed panel with a mono code, title,
/// body, an optional warning line, the given buttons and Cancel. Esc and a click on the backdrop
/// cancel (the topmost modal consumes Esc, so the window's own Esc handling does not see it).
pub fn confirm(
    ctx: &egui::Context,
    id: &str,
    code: &str,
    title: &str,
    body: &str,
    warning: Option<&str>,
    buttons: &[(&str, &str, Kind)],
) -> Option<Choice> {
    let mut choice = None;
    let frame = egui::Frame::new()
        .fill(theme::PANEL)
        .stroke(Stroke::new(1.0, theme::LINE_2))
        .inner_margin(18.0);
    let resp = egui::Modal::new(egui::Id::NULL.with(("confirm", id)))
        .frame(frame)
        .backdrop_color(theme::TOPBAR.gamma_multiply(0.72))
        .show(ctx, |ui| {
            ui.set_width(440.0_f32.min(ctx.content_rect().width() - 60.0));
            ui.label(theme::label(code).color(if warning.is_some() {
                theme::DANGER
            } else {
                theme::ACCENT
            }));
            ui.add_space(2.0);
            ui.label(RichText::new(title).font(theme::semibold(17.0)));
            ui.add_space(4.0);
            ui.add(egui::Label::new(RichText::new(body).color(theme::TEXT_SOFT)).wrap());
            if let Some(w) = warning {
                ui.add_space(6.0);
                egui::Frame::new()
                    .fill(theme::DANGER_DIM)
                    .stroke(Stroke::new(1.0, theme::DANGER.gamma_multiply(0.45)))
                    .inner_margin(8.0)
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.add(
                            egui::Label::new(
                                RichText::new(format!("\u{26a0} {w}")).color(theme::DANGER),
                            )
                            .wrap(),
                        );
                    });
            }
            ui.add_space(12.0);
            ui.horizontal_wrapped(|ui| {
                for (i, (label, hover, kind)) in buttons.iter().enumerate() {
                    let b = match kind {
                        Kind::Primary => primary_button(label),
                        Kind::Danger => tone_button(label, Tone::Danger),
                        Kind::Secondary => {
                            egui::Button::new(*label).min_size(Vec2::new(80.0, 28.0))
                        }
                    };
                    let r = ui.add(b);
                    let r = if hover.is_empty() {
                        r
                    } else {
                        r.on_hover_text(*hover)
                    };
                    if r.clicked() {
                        choice = Some(Choice::Button(i));
                    }
                }
                if ui
                    .add(egui::Button::new("Cancel").min_size(Vec2::new(80.0, 28.0)))
                    .on_hover_text("Esc")
                    .clicked()
                {
                    choice = Some(Choice::Cancel);
                }
            });
        });
    // On the modal's own layer, so the brackets sit on top of its frame.
    let p = egui::Painter::new(
        ctx.clone(),
        resp.response.layer_id,
        resp.response.rect.expand(1.0),
    );
    theme::brackets(&p, resp.response.rect, theme::ACCENT);
    if choice.is_none() && resp.should_close() {
        choice = Some(Choice::Cancel);
    }
    choice
}

/// Old one-line empty hint, now the shared empty state without actions.
pub fn empty(ui: &mut egui::Ui, text: &str) {
    empty_state(ui, "STATE/EMPTY", text, "", &[]);
}

/// "↓ 1.2 MB  ↑ 56 KB" in the traffic colours, mono.
pub fn in_out(ui: &mut egui::Ui, bin: &str, bout: &str) {
    ui.label(
        RichText::new(format!("\u{2193} {bin}"))
            .font(theme::mono(12.5))
            .color(theme::INCOMING),
    );
    ui.label(
        RichText::new(format!("\u{2191} {bout}"))
            .font(theme::mono(12.5))
            .color(theme::OUTGOING),
    );
}

/// Proportional in/out bar (usage lists), square.
pub fn in_out_bar(ui: &mut egui::Ui, width: f32, bin: u64, bout: u64, max: u64) {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(width, 6.0), Sense::hover());
    let p = ui.painter();
    p.rect_filled(rect, 0, theme::CONTROL);
    if max == 0 {
        return;
    }
    let wi = rect.width() * bin as f32 / max as f32;
    let wo = rect.width() * bout as f32 / max as f32;
    let a = Rect::from_min_size(rect.min, Vec2::new(wi, rect.height()));
    p.rect_filled(a, 0, theme::INCOMING);
    let b = Rect::from_min_size(
        Pos2::new(rect.min.x + wi, rect.min.y),
        Vec2::new(wo, rect.height()),
    );
    p.rect_filled(b, 0, theme::OUTGOING);
}

/// A column of [`vtable`]: header text, width (`0.0` = takes the remaining width, at least
/// `min`), right-aligned (numbers) or left-aligned.
pub struct VCol {
    pub name: &'static str,
    pub width: f32,
    pub right: bool,
}

pub const VROW_H: f32 = 26.0;
const VGAP: f32 = 14.0;

/// A painter-drawn, virtualised table (1.4.4): a header (clickable for sorting when `sort` is
/// `Some((column, descending))`) and only the visible rows laid out, so thousands of rows stay
/// smooth. `cell(row, col)` returns the text and colour of a cell; it is only called for the
/// visible rows, so formatting there is fine. `on_row(row, response)` gets each visible row's click response. Returns the header
/// column clicked. Scrolls sideways when the columns do not fit.
#[allow(clippy::too_many_arguments)]
pub fn vtable<'a>(
    ui: &mut egui::Ui,
    id_salt: &str,
    cols: &[VCol],
    flex_min: f32,
    sort: Option<(usize, bool)>,
    rows: usize,
    cell: impl Fn(usize, usize) -> (std::borrow::Cow<'a, str>, Color32),
    mut on_row: impl FnMut(usize, egui::Response),
) -> Option<usize> {
    let fixed: f32 = cols.iter().map(|c| c.width + VGAP).sum::<f32>() + 20.0;
    let flex = (ui.available_width() - fixed - 16.0).max(flex_min);
    let total_w = fixed + flex;
    let colw = |c: &VCol| if c.width == 0.0 { flex } else { c.width };
    let font = theme::mono(12.0);
    let mut clicked = None;
    egui::ScrollArea::horizontal()
        .id_salt((id_salt, "h"))
        .max_width(ui.available_width())
        .auto_shrink([false, false])
        .show(ui, |ui| {
            ui.set_min_width(total_w);
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 0.0;
                let (hr, _) = ui.allocate_exact_size(Vec2::new(total_w, 22.0), Sense::hover());
                let mut x = hr.left() + 10.0;
                for (i, c) in cols.iter().enumerate() {
                    let cw = colw(c);
                    let r = Rect::from_min_size(Pos2::new(x, hr.top()), Vec2::new(cw, hr.height()));
                    x += cw + VGAP;
                    let on = sort.is_some_and(|(s, _)| s == i);
                    let mut color = if on { theme::ACCENT } else { theme::TEXT_DIM };
                    let text = match sort {
                        Some((s, desc)) if s == i => {
                            format!("{} {}", c.name, if desc { "\u{25be}" } else { "\u{25b4}" })
                        }
                        _ => c.name.to_string(),
                    };
                    if sort.is_some() {
                        let resp = ui
                            .interact(r, ui.scope_id().with((id_salt, i)), Sense::click())
                            .on_hover_cursor(egui::CursorIcon::PointingHand)
                            .on_hover_text("Sort by this column (click again to reverse)");
                        if resp.hovered() && !on {
                            color = theme::TEXT;
                        }
                        if resp.clicked() {
                            clicked = Some(i);
                        }
                    }
                    let (pos, align) = if c.right {
                        (r.right_center(), egui::Align2::RIGHT_CENTER)
                    } else {
                        (r.left_center(), egui::Align2::LEFT_CENTER)
                    };
                    ui.painter()
                        .with_clip_rect(r)
                        .text(pos, align, text, theme::mono(10.5), color);
                }
                ui.painter().line_segment(
                    [
                        Pos2::new(hr.left(), hr.bottom() - 0.5),
                        Pos2::new(hr.right(), hr.bottom() - 0.5),
                    ],
                    Stroke::new(1.0, theme::LINE_2),
                );
                egui::ScrollArea::vertical()
                    .id_salt((id_salt, "v"))
                    .auto_shrink([false, false])
                    .show_rows(ui, VROW_H, rows, |ui, range| {
                        for row in range {
                            let (rect, _) =
                                ui.allocate_exact_size(Vec2::new(total_w, VROW_H), Sense::hover());
                            let resp = ui.interact(
                                rect,
                                ui.scope_id().with((id_salt, "row", row)),
                                Sense::click(),
                            );
                            let p = ui.painter();
                            if resp.hovered() {
                                p.rect_filled(rect, 0, theme::CONTROL);
                            } else if row % 2 == 1 {
                                p.rect_filled(rect, 0, theme::LINE.gamma_multiply(0.35));
                            }
                            let mut x = rect.left() + 10.0;
                            for (i, c) in cols.iter().enumerate() {
                                let cw = colw(c);
                                let r = Rect::from_min_size(
                                    Pos2::new(x, rect.top()),
                                    Vec2::new(cw, rect.height()),
                                );
                                x += cw + VGAP;
                                let (t, col) = cell(row, i);
                                let (pos, align) = if c.right {
                                    (r.right_center(), egui::Align2::RIGHT_CENTER)
                                } else {
                                    (r.left_center(), egui::Align2::LEFT_CENTER)
                                };
                                p.with_clip_rect(r.intersect(ui.clip_rect())).text(
                                    pos,
                                    align,
                                    t,
                                    font.clone(),
                                    col,
                                );
                            }
                            on_row(row, resp);
                        }
                    });
            });
        });
    clicked
}

#[cfg(test)]
mod tests {
    /// The theme lives in one place: views, popups and the window shell use the named tokens
    /// in theme.rs, never literal colours (brief requirement; restyle-plan.md §1).
    #[test]
    fn views_and_popups_use_theme_tokens_only() {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/src");
        let mut files: Vec<std::path::PathBuf> = std::fs::read_dir(format!("{dir}/views"))
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        for f in ["main.rs", "popups.rs", "notify.rs", "tray.rs", "icons.rs"] {
            files.push(format!("{dir}/{f}").into());
        }
        let banned = [
            "Color32::from_rgb",
            "Color32::from_rgba",
            "Color32::from_gray",
            "Color32::from_black_alpha",
            "Color32::from_white_alpha",
            "Color32::WHITE",
            "Color32::BLACK",
            "Color32::RED",
            "Color32::GREEN",
            "Color32::YELLOW",
            "Color32::GRAY",
        ];
        let mut bad = Vec::new();
        for f in &files {
            let src = std::fs::read_to_string(f).unwrap();
            // the test itself names the patterns
            let src = src
                .split("fn views_and_popups_use_theme_tokens_only")
                .next()
                .unwrap();
            for (n, line) in src.lines().enumerate() {
                if banned.iter().any(|b| line.contains(b)) {
                    bad.push(format!("{}:{}: {}", f.display(), n + 1, line.trim()));
                }
            }
        }
        assert!(
            bad.is_empty(),
            "literal colours outside theme.rs:\n{}",
            bad.join("\n")
        );
    }
}
