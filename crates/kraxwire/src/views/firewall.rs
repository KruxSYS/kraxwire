//! Firewall page (features.md F1–F9, M1–M11): mode switcher with the "keep current rules /
//! restore defaults" question, Firewall On/Off, per-app table with separate incoming and
//! outgoing block toggles, Active / Inactive lists, Reset, and pending Ask-to-connect prompts.

use std::collections::{BTreeMap, HashSet};

use eframe::egui::{self, Align, Layout, RichText, Sense, Stroke, Vec2};
use kraxwire_core::ipc::{AskDecision, FirewallMode, Request, Rule, RuleAction};
use kraxwire_core::model::app_file_name;

use crate::backend::Backend;
use crate::theme;
use crate::views::{card, empty, segmented, tabs, Tone};

#[derive(Default)]
pub struct FirewallView {
    /// 0 active, 1 inactive, 2 all
    list: usize,
    search: String,
    /// Confirmation waiting for an answer (mode change, Block All, Reset).
    pending: Option<Pending>,
    /// Esc cleared the selection: keep the pane empty until a row is clicked.
    selection_cleared: bool,
    remember: bool,
    /// The pending Ask list is expanded (short windows collapse it).
    show_pending: bool,
    /// App shown in the detail pane.
    selected: Option<String>,
    /// Row order shown last frame and where the table was: while the pointer is over the
    /// table the order is frozen (see [`stable_order`]).
    shown_order: Vec<String>,
    last_table_rect: Option<egui::Rect>,
    /// App waiting for the "Delete from firewall" confirmation (1.2.0).
    delete: Option<String>,
}

/// Row order for the app table. Normally `fresh` (busiest first, current list filter). While
/// `frozen` (pointer over the table) rows keep last frame's order, apps that just left the
/// list (went idle) stay in place as long as `exists` says the app is still known, and new
/// apps are appended at the end, so a click never lands on a row that moved under the pointer.
/// Found on the Windows VM: the list re-sorted between aiming and clicking and an OUT click
/// hit another app's row.
pub fn stable_order(
    prev: &[String],
    fresh: Vec<String>,
    exists: impl Fn(&str) -> bool,
    frozen: bool,
) -> Vec<String> {
    if !frozen || prev.is_empty() {
        return fresh;
    }
    let mut out: Vec<String> = prev.iter().filter(|k| exists(k)).cloned().collect();
    for k in fresh {
        if !out.contains(&k) {
            out.push(k);
        }
    }
    out
}

/// Why an app cannot be blocked (mirrors the service's check; the service has the final say).
/// Id of the app search field (fixed, see its use).
pub fn search_id() -> egui::Id {
    egui::Id::unique("kraxwire-fw-search")
}

pub fn unblockable(app: &str) -> Option<&'static str> {
    match app_file_name(app) {
        "system" => Some("System can't be blocked."),
        "msmpeng.exe" => Some("Antimalware Service Executable can't be blocked."),
        "kraxwire.exe" | "kraxwire-service.exe" | "kraxctl.exe" | "kraxwire-update.exe" => {
            Some("Kraxwire can't be blocked.")
        }
        _ => None,
    }
}

pub fn mode_text(m: FirewallMode) -> (&'static str, &'static str) {
    match m {
        FirewallMode::ClickToBlock => (
            "Click to Block",
            "All apps may connect. Click an app's IN or OUT switch to block it.",
        ),
        FirewallMode::AskToConnect => (
            "Ask to Connect",
            "Apps that never used the network before are blocked until you allow them.",
        ),
        FirewallMode::BlockAll => (
            "Block All",
            "All network access is blocked, except loopback and the essential system services. \
             This mode will block remote monitoring and disconnect you.",
        ),
    }
}

impl FirewallView {
    pub fn new() -> Self {
        FirewallView {
            remember: true,
            ..Default::default()
        }
    }

    pub fn ui(&mut self, ui: &mut egui::Ui, be: &Backend) {
        let (state, rules, apps, conns, traffic, ask, rates, can_change) = {
            let m = be.model();
            let mut recent: HashSet<String> = HashSet::new();
            for s in m.live.iter().rev().take(60) {
                for (a, _, _) in &s.per_app {
                    recent.insert(a.clone());
                }
            }
            (
                m.fw_state.clone(),
                m.rules.clone(),
                m.apps.clone(),
                m.connections.clone(),
                m.app_traffic.clone(),
                m.ask.clone(),
                recent,
                m.can_change,
            )
        };
        let Some(state) = state else {
            empty(ui, "Loading firewall state\u{2026}");
            return;
        };

        // ---- header: label, status, On/Off, mode selector, Reset; the mode's description
        crate::views::card(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                ui.label(theme::label("MOD/FW").color(theme::ACCENT));
                let on = state.enabled;
                let (txt, tone) = status_badge(on, state.mode);
                crate::views::badge(ui, txt, tone);
                ui.add_space(4.0);
                let mut v = on;
                let r = ui
                    .add_enabled_ui(can_change, |ui| {
                        crate::views::toggle(ui, &mut v, "Firewall on")
                    })
                    .inner
                    .on_hover_text(if on {
                        "Turn the firewall off: rules are kept but not enforced"
                    } else {
                        "Turn the firewall on"
                    })
                    .on_disabled_hover_text(NEEDS_ADMIN);
                if r.changed() {
                    self.request(FwAction::Enable(v), state.enabled, state.mode, be);
                }
                ui.add_space(8.0);
                let modes = FirewallMode::ORDER;
                let active = modes.iter().position(|m| *m == state.mode).unwrap_or(0);
                ui.add_enabled_ui(can_change && on, |ui| {
                    if let Some(i) = segmented(ui, &modes.map(mode_name), active) {
                        self.request(FwAction::Mode(modes[i]), state.enabled, state.mode, be);
                    }
                })
                .response
                .on_disabled_hover_text(if can_change {
                    "Turn the firewall on to change the mode"
                } else {
                    NEEDS_ADMIN
                });
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui
                        .add_enabled(can_change, crate::views::tone_button("Reset", Tone::Danger))
                        .on_hover_text(
                            "Restore defaults. All currently blocked apps will be unblocked.",
                        )
                        .on_disabled_hover_text(NEEDS_ADMIN)
                        .clicked()
                    {
                        self.pending = Some(Pending::Reset);
                    }
                });
            });
            let (title, desc) = mode_text(state.mode);
            let text = if state.enabled {
                format!("{title}: {desc}")
            } else {
                "The firewall is off: no app is blocked. Your rules are kept.".to_string()
            };
            let block_all = state.enabled && state.mode == FirewallMode::BlockAll;
            let text = if block_all {
                format!("\u{26a0} {text}")
            } else {
                text
            };
            ui.add(
                egui::Label::new(RichText::new(&text).color(if block_all {
                    theme::DANGER
                } else {
                    theme::TEXT_SOFT
                }))
                .truncate()
                .show_tooltip_when_elided(false),
            )
            .on_hover_text(&text);
        });

        // ---- pending Ask-to-connect requests (the popup is the main place to answer them)
        if !ask.is_empty() {
            ui.add_space(8.0);
            let short = ui.available_height() < 420.0;
            ui.horizontal(|ui| {
                ui.label(theme::label("ASK / PENDING").color(theme::WARN));
                ui.label(theme::label(format!("N={:02}", ask.len())));
                if short {
                    let txt = if self.show_pending { "Hide" } else { "Review" };
                    if ui.small_button(txt).clicked() {
                        self.show_pending = !self.show_pending;
                    }
                }
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.add_enabled_ui(can_change, |ui| {
                        crate::views::toggle(ui, &mut self.remember, "Remember my choice")
                            .on_hover_text(
                            "Keep the answer as a rule (otherwise it lasts until the app exits)",
                        )
                    });
                });
            });
            if !short || self.show_pending {
                let max = if short { 2 } else { 3 };
                for r in ask.iter().take(max) {
                    self.pending_row(ui, be, r, can_change);
                }
                if ask.len() > max {
                    ui.label(
                        RichText::new(format!(
                            "+{} more \u{2013} answer them in the connection popup",
                            ask.len() - max
                        ))
                        .small()
                        .color(theme::TEXT_DIM),
                    );
                }
            }
        }
        ui.add_space(8.0);

        // ---- list selector + search
        let rule_of: BTreeMap<&str, &Rule> = rules.iter().map(|r| (r.app.as_str(), r)).collect();
        let mut keys: Vec<String> = apps.iter().map(|a| a.path.clone()).collect();
        for r in &rules {
            if !keys.contains(&r.app) {
                keys.push(r.app.clone());
            }
        }
        let mut conn_count: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        for c in &conns {
            if !c.remote.is_empty() {
                conn_count
                    .entry(c.app.as_str())
                    .or_default()
                    .push(c.remote.as_str());
            }
        }
        let is_active = |k: &str| rates.contains(k) || conn_count.contains_key(k);
        let n_active = keys.iter().filter(|k| is_active(k)).count();
        ui.horizontal(|ui| {
            let labels = [
                format!("Active ({n_active})"),
                format!("Inactive ({})", keys.len() - n_active),
                format!("All apps ({})", keys.len()),
            ];
            let l: Vec<&str> = labels.iter().map(String::as_str).collect();
            if let Some(i) = tabs(ui, &l, self.list) {
                self.list = i;
            }
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if !self.search.is_empty()
                    && ui
                        .add(egui::Button::new("\u{2715}").frame(false))
                        .on_hover_text("Clear search")
                        .clicked()
                {
                    self.search.clear();
                }
                // A fixed id: the "✕" above only exists while there is a search, and with an
                // automatic id its appearance on the first keystroke gave the field a new id,
                // which dropped the keyboard focus (1.2.0 fix).
                ui.add(
                    egui::TextEdit::singleline(&mut self.search)
                        .id(search_id())
                        .hint_text("Search apps")
                        .desired_width(180.0),
                );
            });
        });
        ui.add_space(4.0);
        let needle = self.search.to_lowercase();
        let all_keys = keys.clone();
        keys.retain(|k| {
            (match self.list {
                0 => is_active(k),
                1 => !is_active(k),
                _ => true,
            }) && (needle.is_empty() || k.contains(&needle))
        });
        // busiest first, except while the pointer is over the table
        keys.sort_by_key(|k| {
            let (i, o) = traffic.get(k).copied().unwrap_or((0, 0));
            std::cmp::Reverse(i + o)
        });
        let frozen = self
            .last_table_rect
            .zip(ui.ctx().pointer_hover_pos())
            .is_some_and(|(r, p)| r.contains(p));
        let keys = stable_order(
            &self.shown_order,
            keys,
            |k| all_keys.iter().any(|a| a == k) && (needle.is_empty() || k.contains(&needle)),
            frozen,
        );
        self.shown_order = keys.clone();
        let info_of = |k: &str| apps.iter().find(|a| a.path == k);
        if self.selected.as_ref().is_none_or(|s| !keys.contains(s)) && !self.selection_cleared {
            self.selected = keys.first().cloned();
        }
        // Fixed rectangles: the table never pushes the detail pane (or the window) wider.
        let full = ui.available_rect_before_wrap();
        let pane_w = (full.width() * 0.36).clamp(260.0, 480.0);
        let table_rect = egui::Rect::from_min_max(
            full.min,
            egui::pos2(full.right() - pane_w - 10.0, full.bottom()),
        );
        let pane_rect =
            egui::Rect::from_min_max(egui::pos2(full.right() - pane_w, full.top()), full.max);
        self.last_table_rect = Some(table_rect);
        ui.allocate_rect(full, egui::Sense::hover());
        let cols = Columns::fit(table_rect.width() - 20.0);
        let mut select: Option<String> = None;
        let mut clear_search = false;
        ui.scope_builder(
            egui::UiBuilder::new()
                .max_rect(table_rect)
                .layout(Layout::top_down(Align::Min)),
            |ui| {
                ui.set_clip_rect(table_rect.intersect(ui.clip_rect()));
                // column header
                ui.horizontal(|ui| {
                    ui.set_height(18.0);
                    ui.add_space(10.0);
                    let h = |ui: &mut egui::Ui, w: f32, t: &str| {
                        crate::views::cell(ui, w, Align::Min, |ui| {
                            ui.label(theme::label(t).size(10.5));
                        });
                    };
                    h(ui, CHIP_W, "");
                    h(ui, cols.app, "App");
                    if cols.traffic > 0.0 {
                        h(ui, cols.traffic, "Traffic 24 h");
                    }
                    if cols.conns > 0.0 {
                        h(ui, cols.conns, "Conn.");
                    }
                    h(ui, STATUS_W, "Status");
                    h(ui, BLOCK_W, "Block");
                });
                ui.painter().line_segment(
                    [
                        egui::pos2(table_rect.left(), ui.cursor().top()),
                        egui::pos2(table_rect.right(), ui.cursor().top()),
                    ],
                    Stroke::new(1.0, theme::LINE_2),
                );
                if keys.is_empty() {
                    let (title, body) = match (self.search.is_empty(), self.list) {
                        (false, _) => (
                            format!("No apps match \u{201c}{}\u{201d}", self.search),
                            "Search looks at the app's path.",
                        ),
                        (true, 0) => (
                            "No active apps".to_string(),
                            "Apps appear here while they send or receive data or hold a connection.",
                        ),
                        (true, 1) => (
                            "No inactive apps".to_string(),
                            "Apps that used the network before but are quiet now appear here.",
                        ),
                        _ => (
                            "No apps yet".to_string(),
                            "Kraxwire lists every app as soon as it uses the network.",
                        ),
                    };
                    let actions: &[&str] = if self.search.is_empty() {
                        &[]
                    } else {
                        &["Clear search"]
                    };
                    if crate::views::empty_state(ui, "STATE/EMPTY", &title, body, actions)
                        == Some(0)
                    {
                        clear_search = true;
                    }
                    return;
                }
                egui::ScrollArea::vertical()
                    .id_salt("fw-list")
                    .auto_shrink([false, false])
                    .show_rows(ui, theme::ROW_H, keys.len(), |ui, range| {
                        for k in &keys[range] {
                            let info = info_of(k);
                            let rule = rule_of.get(k.as_str()).copied();
                            let sel = self.selected.as_deref() == Some(k.as_str());
                            let essential = k == "system"
                                || state.essentials.iter().any(|e| e == k)
                                || unblockable(k).is_some();
                            let remotes =
                                conn_count.get(k.as_str()).cloned().unwrap_or_default();
                            let (bi, bo) = traffic.get(k).copied().unwrap_or((0, 0));
                            let mut action: Option<(RuleAction, RuleAction)> = None;
                            let resp = crate::views::list_row(
                                ui,
                                ui.scope_id().with(("fw-row", k)),
                                sel,
                                |ui| {
                                    crate::views::cell(ui, CHIP_W, Align::Min, |ui| {
                                        theme::app_chip(ui, k, 26.0);
                                    });
                                    crate::views::cell(ui, cols.app, Align::Min, |ui| {
                                        ui.vertical(|ui| {
                                            ui.spacing_mut().item_spacing.y = 0.0;
                                            ui.add(
                                                egui::Label::new(
                                                    RichText::new(theme::app_name(k))
                                                        .font(theme::semibold(14.0)),
                                                )
                                                .truncate().show_tooltip_when_elided(false),
                                            )
                                            .on_hover_text(k.as_str());
                                            let (p, c) = match info.and_then(|i| i.publisher.clone()) {
                                                Some(p) => (p, theme::TEXT_DIM),
                                                None if k != "system" => {
                                                    ("Unsigned".to_string(), theme::DANGER)
                                                }
                                                None => (String::new(), theme::TEXT_DIM),
                                            };
                                            ui.add(
                                                egui::Label::new(RichText::new(&p).small().color(c))
                                                    .truncate().show_tooltip_when_elided(false),
                                            )
                                            .on_hover_text(&p);
                                        });
                                    });
                                    if cols.traffic > 0.0 {
                                        crate::views::cell(ui, cols.traffic, Align::Min, |ui| {
                                            crate::views::in_out(
                                                ui,
                                                &theme::bytes(bi),
                                                &theme::bytes(bo),
                                            );
                                        });
                                    }
                                    if cols.conns > 0.0 {
                                        crate::views::cell(ui, cols.conns, Align::Min, |ui| {
                                            let r = ui.label(
                                                RichText::new(format!("{}", remotes.len()))
                                                    .font(theme::mono(12.5)),
                                            );
                                            if !remotes.is_empty() {
                                                r.on_hover_text(remotes.join("\n"));
                                            }
                                        });
                                    }
                                    // Fixed width, so the IN/OUT switches stay where they are
                                    // when a status gets longer ("Allowed" → "Outgoing
                                    // blocked"); found on the VM, where the switch column
                                    // jumped right after a click.
                                    crate::views::cell(ui, STATUS_W, Align::Min, |ui| {
                                        let (word, tone, full) =
                                            status_text(rule, state.enabled, state.mode, essential);
                                        crate::views::badge(ui, word, tone).on_hover_text(full);
                                    });
                                    crate::views::cell(ui, BLOCK_W, Align::Min, |ui| {
                                        let why = unblockable(k);
                                        for (label, inbound) in [("IN", true), ("OUT", false)] {
                                            let blocked = rule.is_some_and(|r| {
                                                (if inbound { r.inbound } else { r.outbound })
                                                    == RuleAction::Block
                                            });
                                            let dir = if inbound { "incoming" } else { "outgoing" };
                                            let resp = block_switch(
                                                ui,
                                                label,
                                                blocked,
                                                can_change && why.is_none(),
                                            );
                                            let resp = match why {
                                                Some(w) => resp.on_hover_text(w),
                                                None if !can_change => resp.on_hover_text(NEEDS_ADMIN),
                                                None => resp.on_hover_text(if blocked {
                                                    format!("Unblock {dir} connections")
                                                } else {
                                                    format!("Block {dir} connections")
                                                }),
                                            };
                                            if resp.clicked() {
                                                let cur_in = rule
                                                    .map(|r| r.inbound)
                                                    .unwrap_or(RuleAction::Default);
                                                let cur_out = rule
                                                    .map(|r| r.outbound)
                                                    .unwrap_or(RuleAction::Default);
                                                let flip = |a: RuleAction| {
                                                    if a == RuleAction::Block {
                                                        RuleAction::Default
                                                    } else {
                                                        RuleAction::Block
                                                    }
                                                };
                                                action = Some(if inbound {
                                                    (flip(cur_in), cur_out)
                                                } else {
                                                    (cur_in, flip(cur_out))
                                                });
                                            }
                                        }
                                    });
                                },
                            );
                            if resp.double_clicked() {
                                be.inspect(k);
                            } else if resp.clicked() {
                                select = Some(k.clone());
                            }
                            let file = kraxwire_core::rules::is_file_key(k);
                            resp.context_menu(|ui| {
                                if ui.button("Inspect connections").clicked() {
                                    be.inspect(k);
                                    ui.close();
                                }
                                if ui
                                    .add_enabled(file, egui::Button::new("Analyse on VirusTotal"))
                                    .clicked()
                                {
                                    be.vt_analyse(k);
                                    ui.close();
                                }
                                if ui
                                    .add_enabled(
                                        can_change && file && !essential,
                                        egui::Button::new("Delete from firewall\u{2026}"),
                                    )
                                    .on_disabled_hover_text(delete_blocker(can_change, essential))
                                    .clicked()
                                {
                                    self.delete = Some(k.clone());
                                    ui.close();
                                }
                            });
                            if let Some((ni, no)) = action {
                                if ni == RuleAction::Default
                                    && no == RuleAction::Default
                                    && rule.is_some()
                                {
                                    be.send(Request::RemoveRule { app: k.clone() });
                                } else {
                                    be.send(Request::SetRule {
                                        app: k.clone(),
                                        inbound: ni,
                                        outbound: no,
                                    });
                                }
                            }
                        }
                    });
            },
        );
        ui.scope_builder(
            egui::UiBuilder::new()
                .max_rect(pane_rect)
                .layout(Layout::top_down(Align::Min)),
            |ui| {
                ui.set_clip_rect(pane_rect.intersect(ui.clip_rect()));
                if let Some(k) = self.selected.clone() {
                    let my_conns: Vec<_> = conns.iter().filter(|c| c.app == k).cloned().collect();
                    let essential =
                        k == "system" || state.essentials.contains(&k) || unblockable(&k).is_some();
                    let act = detail_pane(
                        ui,
                        &k,
                        info_of(&k),
                        rule_of.get(k.as_str()).copied(),
                        traffic.get(&k).copied().unwrap_or((0, 0)),
                        &my_conns,
                        can_change && !essential,
                        delete_blocker(can_change, essential),
                    );
                    match act {
                        Some(DetailAction::VirusTotal) => be.vt_analyse(&k),
                        Some(DetailAction::Inspect) => be.inspect(&k),
                        Some(DetailAction::Delete) => self.delete = Some(k.clone()),
                        None => {}
                    }
                } else {
                    crate::views::empty_state(
                        ui,
                        "APP / NONE",
                        "No app selected",
                        "Select an app in the list to see its details and connections.",
                        &[],
                    );
                }
            },
        );
        if let Some(k) = select {
            self.selected = Some(k);
            self.selection_cleared = false;
        }
        if clear_search {
            self.search.clear();
        }
    }

    /// One pending Ask request: app, destination and the answers. Allow and Block carry equal
    /// weight (both outlined, neither filled); "Ask later" is secondary.
    fn pending_row(
        &mut self,
        ui: &mut egui::Ui,
        be: &Backend,
        r: &kraxwire_core::ask::AskRequest,
        can_change: bool,
    ) {
        let dir = match r.direction {
            kraxwire_core::model::Direction::Out => "wants to connect to",
            kraxwire_core::model::Direction::In => "accepts a connection from",
        };
        let more = if r.more_remotes.is_empty() {
            String::new()
        } else {
            format!(" +{} more", r.more_remotes.len())
        };
        let detail = format!(
            "{} \u{00b7} {}{more} \u{00b7} {} attempt(s), blocked until you decide",
            r.app, r.remote, r.attempts
        );
        let mut decision = None;
        crate::views::list_row(ui, ui.scope_id().with(("ask-row", r.id)), false, |ui| {
            theme::app_chip(ui, &r.app, 26.0);
            let room = (ui.available_width() - 260.0).max(120.0);
            crate::views::cell(ui, room, Align::Min, |ui| {
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 0.0;
                    let head = format!(
                        "{} {dir} {}",
                        theme::app_name(&r.app),
                        r.host.clone().unwrap_or_else(|| r.remote.clone())
                    );
                    ui.add(
                        egui::Label::new(RichText::new(&head).font(theme::semibold(14.0)))
                            .truncate()
                            .show_tooltip_when_elided(false),
                    )
                    .on_hover_text(&head);
                    ui.add(
                        egui::Label::new(RichText::new(&detail).small().color(theme::TEXT_DIM))
                            .truncate()
                            .show_tooltip_when_elided(false),
                    )
                    .on_hover_text(&detail);
                });
            });
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.add_enabled_ui(can_change, |ui| {
                    if ui
                        .add(egui::Button::new("Ask later").frame(false))
                        .on_hover_text("Keep it blocked and ask again in 10 minutes")
                        .clicked()
                    {
                        decision = Some(AskDecision::AskLater);
                    }
                    let sz = Vec2::new(70.0, 26.0);
                    if ui
                        .add(crate::views::tone_button("Block", Tone::Danger).min_size(sz))
                        .clicked()
                    {
                        decision = Some(AskDecision::Block);
                    }
                    if ui
                        .add(crate::views::tone_button("Allow", Tone::Ok).min_size(sz))
                        .clicked()
                    {
                        decision = Some(AskDecision::Allow);
                    }
                })
                .response
                .on_disabled_hover_text(NEEDS_ADMIN);
            });
        });
        if let Some(d) = decision {
            be.send(Request::AnswerAsk {
                ask_id: r.id,
                decision: d,
                remember: self.remember && d != AskDecision::AskLater,
            });
        }
    }

    /// Ask for a firewall change: mode changes always get the "keep current rules?" question,
    /// and anything that would block all traffic gets the Block All confirmation
    /// ([`blocks_all_traffic`]). Other changes are sent at once.
    pub fn request(&mut self, a: FwAction, enabled: bool, mode: FirewallMode, be: &Backend) {
        match a {
            FwAction::Mode(m) if m != mode => self.pending = Some(Pending::Mode(m)),
            FwAction::Mode(_) => {}
            FwAction::Enable(_) if blocks_all_traffic(enabled, mode, a) => {
                self.pending = Some(Pending::Enable)
            }
            FwAction::Enable(on) if on != enabled => be.send(Request::SetFirewallEnabled { on }),
            FwAction::Enable(_) => {}
        }
    }

    /// An app is selected (its detail pane is open).
    pub fn has_selection(&self) -> bool {
        self.selected.is_some()
    }

    /// A confirmation dialog is open.
    pub fn dialog_open(&self) -> bool {
        self.pending.is_some() || self.delete.is_some()
    }

    /// Clear the selected app (Esc); false if nothing was selected.
    pub fn clear_selection(&mut self) -> bool {
        self.selection_cleared = true;
        self.selected.take().is_some()
    }

    /// The firewall confirmations. Drawn every frame by the window whatever the tab, so the top
    /// bar and the tray can ask too.
    pub fn dialogs(&mut self, ctx: &egui::Context, be: &Backend) {
        use crate::views::{confirm, Choice, Kind};
        if let Some(app) = self.delete.clone() {
            let name = theme::app_name(&app);
            if let Some(c) = confirm(
                ctx,
                "fw-delete",
                "CONFIRM / DELETE APP",
                &format!("Delete {name} from the firewall?"),
                &format!(
                    "Its firewall rules and filters are removed and it leaves the app list. \
                     Its usage history stays. If {name} connects again it comes back as a new \
                     app, and Ask to connect asks about it again."
                ),
                None,
                &[("Delete", "", Kind::Danger)],
            ) {
                if c == Choice::Button(0) {
                    be.send(Request::DeleteApp { app: app.clone() });
                    if self.selected.as_deref() == Some(app.as_str()) {
                        self.selected = None;
                    }
                }
                self.delete = None;
            }
            return;
        }
        let Some(p) = self.pending else {
            return;
        };
        let choice = match p {
            Pending::Mode(mode) => {
                let (title, desc) = mode_text(mode);
                if mode == FirewallMode::BlockAll {
                    confirm(
                        ctx,
                        "fw-mode",
                        "CONFIRM / BLOCK ALL",
                        "Block all network traffic?",
                        desc,
                        Some(BLOCK_ALL_WARNING),
                        &[
                            (
                                "Block all traffic",
                                "Keep the current rules: blocked apps stay blocked after you leave Block All.",
                                Kind::Danger,
                            ),
                            (
                                "Block all, restore defaults",
                                "All currently blocked apps will be unblocked when you leave Block All.",
                                Kind::Secondary,
                            ),
                        ],
                    )
                } else {
                    confirm(
                        ctx,
                        "fw-mode",
                        "CONFIRM / MODE",
                        &format!("Switch to {title}?"),
                        desc,
                        None,
                        &[
                            (
                                "Use current firewall rules",
                                "All currently blocked apps will stay blocked.",
                                Kind::Primary,
                            ),
                            (
                                "Restore defaults",
                                "All currently blocked apps will be unblocked.",
                                Kind::Secondary,
                            ),
                        ],
                    )
                }
                .inspect(|c| {
                    if let Choice::Button(i) = c {
                        be.send(Request::SetMode {
                            mode,
                            keep_rules: *i == 0,
                        });
                    }
                })
            }
            Pending::Enable => confirm(
                ctx,
                "fw-enable",
                "CONFIRM / BLOCK ALL",
                "Turn the firewall on in Block All mode?",
                "Block All is the current firewall mode.",
                Some(BLOCK_ALL_WARNING),
                &[("Block all traffic", "", Kind::Danger)],
            )
            .inspect(|c| {
                if let Choice::Button(_) = c {
                    be.send(Request::SetFirewallEnabled { on: true });
                }
            }),
            Pending::Reset => confirm(
                ctx,
                "fw-reset",
                "CONFIRM / RESET",
                "Reset firewall rules?",
                "Restore defaults. All currently blocked apps will be unblocked.",
                None,
                &[("Reset", "", Kind::Danger)],
            )
            .inspect(|c| {
                if let Choice::Button(_) = c {
                    be.send(Request::ResetFirewall);
                }
            }),
        };
        if choice.is_some() {
            self.pending = None;
        }
    }
}

const NEEDS_ADMIN: &str = "Needs administrator rights";

const BLOCK_ALL_WARNING: &str = "Every app loses network access, including remote sessions \
     (RDP, remote monitoring). Only loopback and the essential system services keep working.";

/// A change asked for by a firewall control (top bar, Firewall page, tray).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FwAction {
    Mode(FirewallMode),
    Enable(bool),
}

/// A confirmation waiting for an answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Pending {
    Mode(FirewallMode),
    /// Turn the firewall on while the mode is Block All.
    Enable,
    Reset,
}

/// Would `a` block all traffic, starting from the firewall state (`enabled`, `mode`)? Those
/// actions are confirmed first (brief: "Ask for confirmation before any action that blocks all
/// traffic"): switching to Block All, and turning the firewall on while the mode is Block All.
pub fn blocks_all_traffic(enabled: bool, mode: FirewallMode, a: FwAction) -> bool {
    match a {
        FwAction::Mode(m) => m == FirewallMode::BlockAll && mode != FirewallMode::BlockAll,
        FwAction::Enable(on) => on && !enabled && mode == FirewallMode::BlockAll,
    }
}

/// The firewall state as a badge: word and tone.
pub fn status_badge(enabled: bool, mode: FirewallMode) -> (&'static str, Tone) {
    match (enabled, mode) {
        (false, _) => ("Firewall off", Tone::Muted),
        (true, FirewallMode::BlockAll) => ("Block all", Tone::Danger),
        (true, _) => ("Firewall on", Tone::Ok),
    }
}

/// Display name of a mode.
pub fn mode_name(m: FirewallMode) -> &'static str {
    mode_text(m).0
}

/// Selected app: identity, rule, traffic and its current connections.
/// Why "Delete from firewall" is unavailable (tooltip).
fn delete_blocker(can_change: bool, essential: bool) -> &'static str {
    if !can_change {
        NEEDS_ADMIN
    } else if essential {
        "System, essentials and Kraxwire itself can't be deleted."
    } else {
        "Only programs (.exe files) can be deleted."
    }
}

/// A button in the detail pane.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DetailAction {
    Inspect,
    VirusTotal,
    Delete,
}

#[allow(clippy::too_many_arguments)]
fn detail_pane(
    ui: &mut egui::Ui,
    key: &str,
    info: Option<&kraxwire_core::ipc::AppInfo>,
    rule: Option<&Rule>,
    traffic: (u64, u64),
    conns: &[kraxwire_core::ipc::Connection],
    can_delete: bool,
    delete_why_not: &str,
) -> Option<DetailAction> {
    let mut action = None;
    card(ui, |ui| {
        ui.set_min_size(Vec2::new(
            ui.available_width(),
            ui.available_height() - 24.0,
        ));
        crate::views::panel_label(ui, "APP /", "Details", None);
        ui.add_space(2.0);
        ui.horizontal(|ui| {
            theme::app_chip(ui, key, 40.0);
            ui.vertical(|ui| {
                ui.add(
                    egui::Label::new(
                        RichText::new(theme::app_name(key)).font(theme::semibold(18.0)),
                    )
                    .truncate(),
                );
                match info.and_then(|i| i.publisher.clone()) {
                    Some(p) => {
                        ui.label(RichText::new(p).small().color(theme::TEXT_DIM));
                    }
                    None if key != "system" => {
                        ui.label(RichText::new("Unsigned").small().color(theme::DANGER));
                    }
                    None => {}
                }
            });
        });
        ui.add_space(6.0);
        let row = theme::kv_row;
        row(ui, "Path", key, kraxwire_core::rules::is_file_key(key));
        if let Some(i) = info {
            if let Some(v) = &i.version {
                row(ui, "Version", v, false);
            }
            if let Some(h) = &i.sha256 {
                row(ui, "SHA-256", h, true);
            }
            if i.first_seen > 0 {
                row(ui, "First seen", &theme::date_time(i.first_seen), false);
            }
        }
        row(
            ui,
            "Traffic (24 h)",
            &format!(
                "\u{2193} {}   \u{2191} {}",
                theme::bytes(traffic.0),
                theme::bytes(traffic.1)
            ),
            false,
        );
        let rule_text = match rule {
            None => "none (mode default)".to_string(),
            Some(r) => format!(
                "in {:?}, out {:?} \u{00b7} {}{}",
                r.inbound,
                r.outbound,
                match r.origin {
                    kraxwire_core::rules::Origin::User => "set by you",
                    kraxwire_core::rules::Origin::Ask => "Ask to connect answer",
                    kraxwire_core::rules::Origin::AutoKnown => "known before Ask mode",
                },
                if r.temporary {
                    " \u{00b7} until the app exits"
                } else {
                    ""
                }
            ),
        };
        row(ui, "Rule", &rule_text, false);
        ui.add_space(4.0);
        if ui
            .button("Inspect connections")
            .on_hover_text("Open ports, live connections and history (Inspector tab)")
            .clicked()
        {
            action = Some(DetailAction::Inspect);
        }
        if kraxwire_core::rules::is_file_key(key) {
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                if ui
                    .button("Analyse on VirusTotal")
                    .on_hover_text("Look the program up by its SHA-256 on virustotal.com")
                    .clicked()
                {
                    action = Some(DetailAction::VirusTotal);
                }
                if ui
                    .add_enabled(
                        can_delete,
                        crate::views::tone_button(
                            "Delete from firewall\u{2026}",
                            crate::views::Tone::Danger,
                        ),
                    )
                    .on_disabled_hover_text(delete_why_not)
                    .on_hover_text(
                        "Remove its rules and filters. It comes back as a new app when it \
                         connects again.",
                    )
                    .clicked()
                {
                    action = Some(DetailAction::Delete);
                }
            });
        }
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            ui.label(theme::label("Connections"));
            ui.label(theme::label(format!("N={:02}", conns.len())).color(theme::ACCENT));
        });
        if conns.is_empty() {
            ui.label(
                RichText::new("No open connections.")
                    .small()
                    .color(theme::TEXT_DIM),
            );
        }
        egui::ScrollArea::vertical()
            .id_salt("fw-conns")
            .auto_shrink([false, true])
            .show(ui, |ui| {
                egui::Grid::new("fw-conn-grid")
                    .num_columns(3)
                    .striped(true)
                    .spacing(Vec2::new(10.0, 3.0))
                    .show(ui, |ui| {
                        for c in conns {
                            ui.label(
                                RichText::new(format!("{:?}", c.proto).to_uppercase())
                                    .font(theme::mono(11.5)),
                            );
                            ui.label(
                                RichText::new(if c.remote.is_empty() {
                                    format!("listening {}", c.local)
                                } else {
                                    c.remote.clone()
                                })
                                .font(theme::mono(11.5)),
                            );
                            ui.label(RichText::new(&c.state).small().color(theme::TEXT_DIM));
                            ui.end_row();
                        }
                    });
            });
    });
    action
}

/// Width of the Status column: fits the longest badge ("BLOCKED OUT"); the full status
/// ("Outgoing blocked (until it exits)") is the badge's tooltip.
const STATUS_W: f32 = 140.0;
/// The IN/OUT switches.
const BLOCK_W: f32 = 104.0;
const CHIP_W: f32 = 30.0;

/// Widths of the optional table columns for the space available: App gets at least
/// `APP_MIN`; Traffic and then Connections are dropped when there is no room (both are in the
/// detail pane too), so nothing is clipped at the minimum window size.
#[derive(Debug, PartialEq)]
struct Columns {
    app: f32,
    traffic: f32,
    conns: f32,
}

const APP_MIN: f32 = 150.0;
const TRAFFIC_W: f32 = 170.0;
const CONNS_W: f32 = 52.0;

impl Columns {
    fn fit(width: f32) -> Columns {
        // cells are separated by the row's item spacing (8)
        let fixed = CHIP_W + STATUS_W + BLOCK_W + 4.0 * 8.0;
        let mut rest = (width - fixed).max(APP_MIN);
        let mut traffic = 0.0;
        let mut conns = 0.0;
        if rest - TRAFFIC_W - 8.0 >= APP_MIN {
            traffic = TRAFFIC_W;
            rest -= TRAFFIC_W + 8.0;
            if rest - CONNS_W - 8.0 >= APP_MIN {
                conns = CONNS_W;
                rest -= CONNS_W + 8.0;
            }
        }
        Columns {
            app: rest.min(320.0),
            traffic,
            conns,
        }
    }
}

/// Status badge for an app row: short word, tone, and the full text for the tooltip (same
/// wording as before the restyle).
fn status_text(
    rule: Option<&Rule>,
    enabled: bool,
    mode: FirewallMode,
    essential: bool,
) -> (&'static str, Tone, String) {
    let (inb, outb) = rule
        .map(|r| (r.inbound, r.outbound))
        .unwrap_or((RuleAction::Default, RuleAction::Default));
    let (word, tone, full) = if !enabled {
        ("Off", Tone::Muted, "Allowed (firewall off)")
    } else if essential {
        ("Essential", Tone::Ok, "Allowed (essential)")
    } else if mode == FirewallMode::BlockAll {
        ("Blocked", Tone::Danger, "Blocked (Block All)")
    } else if inb == RuleAction::Block && outb == RuleAction::Block {
        ("Blocked", Tone::Danger, "Blocked")
    } else if outb == RuleAction::Block {
        ("Blocked out", Tone::Danger, "Outgoing blocked")
    } else if inb == RuleAction::Block {
        ("Blocked in", Tone::Danger, "Incoming blocked")
    } else if mode == FirewallMode::AskToConnect && rule.is_none() {
        ("Ask", Tone::Warn, "Ask")
    } else {
        ("Allowed", Tone::Ok, "Allowed")
    };
    let mut s = full.to_string();
    if rule.is_some_and(|r| r.temporary) {
        s.push_str(" (until it exits)");
    }
    (word, tone, s)
}

/// Square IN/OUT switch: danger fill when blocked, outlined when allowed; hover and focus.
fn block_switch(ui: &mut egui::Ui, label: &str, blocked: bool, enabled: bool) -> egui::Response {
    let size = Vec2::new(46.0, 24.0);
    let sense = if enabled {
        Sense::click()
    } else {
        Sense::hover()
    };
    let (rect, resp) = ui.allocate_exact_size(size, sense);
    let resp = if enabled {
        resp
    } else {
        resp.on_hover_cursor(egui::CursorIcon::NotAllowed)
    };
    let hovered = resp.hovered() && enabled;
    let (fill, stroke, text) = if blocked {
        (theme::DANGER, theme::DANGER, theme::ON_DANGER)
    } else {
        (
            theme::CONTROL,
            if hovered {
                theme::ACCENT
            } else {
                theme::LINE_2
            },
            if hovered {
                theme::TEXT
            } else {
                theme::TEXT_DIM
            },
        )
    };
    let p = ui.painter();
    p.rect(
        rect,
        egui::CornerRadius::same(theme::RADIUS),
        if enabled {
            fill
        } else {
            fill.gamma_multiply(0.5)
        },
        Stroke::new(1.0, if enabled { stroke } else { theme::LINE }),
        egui::StrokeKind::Inside,
    );
    p.text(
        rect.center(),
        egui::Align2::CENTER_CENTER,
        label,
        theme::mono_strong(11.5),
        if enabled {
            text
        } else {
            theme::TEXT_DIM.gamma_multiply(0.6)
        },
    );
    theme::focus_ring(ui, &resp);
    // With Sense::hover a disabled switch never reports a click.
    resp
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_actions_that_block_all_traffic_need_the_block_all_confirmation() {
        use FirewallMode::*;
        let b = blocks_all_traffic;
        // switching to Block All, from any mode, on or off
        assert!(b(true, ClickToBlock, FwAction::Mode(BlockAll)));
        assert!(b(true, AskToConnect, FwAction::Mode(BlockAll)));
        assert!(b(false, ClickToBlock, FwAction::Mode(BlockAll)));
        // turning the firewall on while the mode is Block All
        assert!(b(false, BlockAll, FwAction::Enable(true)));
        // nothing else blocks all traffic
        assert!(!b(true, BlockAll, FwAction::Mode(BlockAll)));
        assert!(!b(true, BlockAll, FwAction::Mode(ClickToBlock)));
        assert!(!b(true, ClickToBlock, FwAction::Mode(AskToConnect)));
        assert!(!b(true, BlockAll, FwAction::Enable(false)));
        assert!(!b(false, ClickToBlock, FwAction::Enable(true)));
        assert!(!b(true, BlockAll, FwAction::Enable(true)));
    }

    #[test]
    fn status_badge_names_the_state_not_the_action() {
        use FirewallMode::*;
        assert_eq!(status_badge(true, ClickToBlock), ("Firewall on", Tone::Ok));
        assert_eq!(status_badge(true, AskToConnect), ("Firewall on", Tone::Ok));
        assert_eq!(status_badge(true, BlockAll), ("Block all", Tone::Danger));
        assert_eq!(status_badge(false, BlockAll), ("Firewall off", Tone::Muted));
    }

    #[test]
    fn columns_fit_without_clipping_and_drop_optional_ones_first() {
        // 900×560 window: the table gets about 540 px
        let c = Columns::fit(530.0);
        assert_eq!((c.traffic, c.conns), (0.0, 0.0), "{c:?}");
        assert!(c.app >= APP_MIN);
        // 1280×800: all columns
        let c = Columns::fit(780.0);
        assert!(c.traffic > 0.0 && c.conns > 0.0, "{c:?}");
        // in between: traffic first
        let c = Columns::fit(660.0);
        assert!(c.traffic > 0.0 && c.conns == 0.0, "{c:?}");
        // the row never needs more than the width it was given (once App has its minimum)
        for w in [520.0f32, 600.0, 700.0, 900.0, 1400.0] {
            let c = Columns::fit(w);
            let used = CHIP_W
                + c.app
                + c.traffic
                + c.conns
                + STATUS_W
                + BLOCK_W
                + 8.0 * (4.0 + (c.traffic > 0.0) as u8 as f32 + (c.conns > 0.0) as u8 as f32);
            assert!(
                used <= w.max(APP_MIN + CHIP_W + STATUS_W + BLOCK_W + 32.0) + 0.5,
                "{w}: {c:?}"
            );
        }
    }

    #[test]
    fn status_badges_keep_the_old_wording_as_tooltip() {
        use FirewallMode::*;
        assert_eq!(status_text(None, true, ClickToBlock, false).0, "Allowed");
        assert_eq!(
            status_text(None, false, ClickToBlock, false).2,
            "Allowed (firewall off)"
        );
        assert_eq!(status_text(None, true, AskToConnect, false).1, Tone::Warn);
        assert_eq!(
            status_text(None, true, BlockAll, false).2,
            "Blocked (Block All)"
        );
        assert_eq!(status_text(None, true, BlockAll, true).0, "Essential");
    }

    /// Req 3 (1.2.0): typing into the app search keeps the keyboard focus, also on the first
    /// keystroke that makes the clear button appear.
    #[test]
    fn the_search_field_keeps_focus_while_typing() {
        let be = crate::backend::Backend::start(true, || {});
        be.set_wants(|w| w.tab = crate::backend::Tab::Firewall);
        let t0 = std::time::Instant::now();
        while be.model().fw_state.is_none() || be.model().apps.is_empty() {
            assert!(t0.elapsed().as_secs() < 10, "demo data never arrived");
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        let ctx = egui::Context::default();
        let mut view = FirewallView::new();
        let frame = |events: Vec<egui::Event>, view: &mut FirewallView| {
            let input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(1280.0, 800.0),
                )),
                events,
                ..Default::default()
            };
            ctx.run_ui(input, |ui| view.ui(ui, &be))
                .drop_without_applying_deltas();
        };
        frame(vec![], &mut view);
        ctx.memory_mut(|m| m.request_focus(search_id()));
        frame(vec![], &mut view);
        for ch in ["c", "u", "r", "l"] {
            frame(vec![egui::Event::Text(ch.into())], &mut view);
            assert!(
                ctx.memory(|m| m.has_focus(search_id())),
                "focus kept after typing {ch:?} (search {:?})",
                view.search
            );
        }
        assert_eq!(view.search, "curl");
    }

    #[test]
    fn rows_do_not_move_while_the_pointer_is_over_the_table() {
        let v = |xs: &[&str]| xs.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        let prev = v(&["curl", "svchost", "lsass", "bgdl"]);
        // traffic changed the ranking, lsass went idle, firefox appeared
        let fresh = v(&["curl", "bgdl", "svchost", "firefox"]);
        let known = |k: &str| k != "gone";
        assert_eq!(
            stable_order(&prev, fresh.clone(), known, true),
            v(&["curl", "svchost", "lsass", "bgdl", "firefox"]),
            "frozen: same rows in the same places, new ones at the end"
        );
        assert_eq!(
            stable_order(&prev, fresh.clone(), known, false),
            fresh,
            "not hovered: fresh order"
        );
        assert_eq!(
            stable_order(&v(&["gone", "curl"]), v(&["curl"]), known, true),
            v(&["curl"]),
            "apps that no longer exist are dropped even while frozen"
        );
        assert_eq!(stable_order(&[], v(&["a"]), known, true), v(&["a"]));
    }
}
