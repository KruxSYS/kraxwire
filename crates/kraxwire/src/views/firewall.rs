//! Firewall page (features.md F1–F9, M1–M11): mode switcher with the "keep current rules /
//! restore defaults" question, Firewall On/Off, per-app table with separate incoming and
//! outgoing block toggles, Active / Inactive lists, Reset, and pending Ask-to-connect prompts.

use std::collections::{BTreeMap, HashSet};

use eframe::egui::{self, Align, Color32, Layout, RichText, Sense, Stroke, Vec2};
use kraxwire_core::ipc::{AskDecision, FirewallMode, Request, Rule, RuleAction};
use kraxwire_core::model::app_file_name;

use crate::backend::Backend;
use crate::theme;
use crate::views::{card, empty, segmented, tabs};

#[derive(Default)]
pub struct FirewallView {
    /// 0 active, 1 inactive, 2 all
    list: usize,
    search: String,
    /// Mode change waiting for the "keep rules?" answer.
    confirm_mode: Option<FirewallMode>,
    confirm_reset: bool,
    remember: bool,
    /// App shown in the detail pane.
    selected: Option<String>,
    /// Row order shown last frame and where the table was: while the pointer is over the
    /// table the order is frozen (see [`stable_order`]).
    shown_order: Vec<String>,
    last_table_rect: Option<egui::Rect>,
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
pub fn unblockable(app: &str) -> Option<&'static str> {
    match app_file_name(app) {
        "system" => Some("System can't be blocked."),
        "msmpeng.exe" => Some("Antimalware Service Executable can't be blocked."),
        "kraxwire.exe" | "kraxwire-service.exe" | "kraxctl.exe" => {
            Some("Kraxwire can't be blocked.")
        }
        _ => None,
    }
}

fn mode_text(m: FirewallMode) -> (&'static str, &'static str) {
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

        // ---- header: On/Off + mode selector
        card(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("Firewall Mode").font(theme::heading(18.0)));
                ui.add_space(16.0);
                let on = state.enabled;
                let (txt, fill) = if on {
                    ("FIREWALL ON", theme::ACCENT)
                } else {
                    ("FIREWALL OFF", theme::PANEL_HI)
                };
                if ui
                    .add_enabled(
                        can_change,
                        egui::Button::new(
                            RichText::new(txt)
                                .font(theme::condensed(13.0))
                                .color(if on { theme::BG } else { theme::TEXT }),
                        )
                        .fill(fill)
                        .min_size(Vec2::new(120.0, 26.0)),
                    )
                    .on_hover_text(if on {
                        "Turn the firewall off: rules are kept but not enforced"
                    } else {
                        "Turn the firewall on"
                    })
                    .clicked()
                {
                    be.send(Request::SetFirewallEnabled { on: !on });
                }
                ui.add_space(16.0);
                let modes = [
                    FirewallMode::ClickToBlock,
                    FirewallMode::AskToConnect,
                    FirewallMode::BlockAll,
                ];
                let active = modes.iter().position(|m| *m == state.mode).unwrap_or(0);
                ui.add_enabled_ui(can_change && on, |ui| {
                    if let Some(i) = segmented(
                        ui,
                        &["Click to Block", "Ask to Connect", "Block All"],
                        active,
                    ) {
                        if modes[i] != state.mode {
                            self.confirm_mode = Some(modes[i]);
                        }
                    }
                });
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui
                        .add_enabled(can_change, egui::Button::new("Reset"))
                        .on_hover_text(
                            "Restore defaults. All currently blocked apps will be unblocked.",
                        )
                        .clicked()
                    {
                        self.confirm_reset = true;
                    }
                });
            });
            let (title, desc) = mode_text(state.mode);
            ui.label(
                RichText::new(if state.enabled {
                    format!("{title}: {desc}")
                } else {
                    "The firewall is off: no app is blocked. Your rules are kept.".to_string()
                })
                .color(if state.enabled && state.mode == FirewallMode::BlockAll {
                    theme::WARN
                } else {
                    theme::TEXT_DIM
                }),
            );
        });

        // ---- pending Ask-to-connect prompts (the popup comes in M10)
        if !ask.is_empty() {
            ui.add_space(6.0);
            for r in &ask {
                card(ui, |ui| {
                    ui.horizontal(|ui| {
                        theme::app_chip(ui, &r.app, 26.0);
                        ui.vertical(|ui| {
                            // Leave room for the buttons; long text is ellipsized.
                            ui.set_max_width((ui.available_width() - 430.0).max(120.0));
                            let dir = match r.direction {
                                kraxwire_core::model::Direction::Out => "wants to connect to",
                                kraxwire_core::model::Direction::In => "accepts a connection from",
                            };
                            ui.add(
                                egui::Label::new(
                                    RichText::new(format!(
                                        "{} {dir} {}",
                                        theme::app_name(&r.app),
                                        r.host.clone().unwrap_or_else(|| r.remote.clone())
                                    ))
                                    .font(theme::medium(14.0)),
                                )
                                .truncate(),
                            );
                            let more = if r.more_remotes.is_empty() {
                                String::new()
                            } else {
                                format!(" +{} more", r.more_remotes.len())
                            };
                            let detail = format!(
                                "{} \u{00b7} {}{more} \u{00b7} {} attempt(s), blocked until you decide",
                                r.app, r.remote, r.attempts
                            );
                            ui.add(
                                egui::Label::new(
                                    RichText::new(&detail).small().color(theme::TEXT_DIM),
                                )
                                .truncate(),
                            )
                            .on_hover_text(&detail);
                        });
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            ui.add_enabled_ui(can_change, |ui| {
                                if ui.button("Ask later").clicked() {
                                    be.send(Request::AnswerAsk {
                                        ask_id: r.id,
                                        decision: AskDecision::AskLater,
                                        remember: false,
                                    });
                                }
                                if ui
                                    .add(egui::Button::new(
                                        RichText::new("Block").color(theme::TEXT),
                                    ).fill(theme::DANGER.gamma_multiply(0.6)))
                                    .clicked()
                                {
                                    be.send(Request::AnswerAsk {
                                        ask_id: r.id,
                                        decision: AskDecision::Block,
                                        remember: self.remember,
                                    });
                                }
                                if ui
                                    .add(egui::Button::new(
                                        RichText::new("Allow").color(theme::BG),
                                    ).fill(theme::ACCENT))
                                    .clicked()
                                {
                                    be.send(Request::AnswerAsk {
                                        ask_id: r.id,
                                        decision: AskDecision::Allow,
                                        remember: self.remember,
                                    });
                                }
                                ui.checkbox(&mut self.remember, "Remember my choice");
                            });
                        });
                    });
                });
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
                format!("Active apps ({n_active})"),
                format!("Inactive apps ({})", keys.len() - n_active),
                format!("All apps ({})", keys.len()),
            ];
            let l: Vec<&str> = labels.iter().map(String::as_str).collect();
            if let Some(i) = tabs(ui, &l, self.list) {
                self.list = i;
            }
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut self.search)
                        .hint_text("Search apps")
                        .desired_width(200.0),
                );
            });
        });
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
        if keys.is_empty() {
            empty(ui, "No apps in this list.");
        }
        let info_of = |k: &str| apps.iter().find(|a| a.path == k);
        if self.selected.as_ref().is_none_or(|s| !keys.contains(s)) {
            self.selected = keys.first().cloned();
        }
        // Fixed rectangles: the table never pushes the detail pane (or the window) wider;
        // a table wider than its share scrolls horizontally instead.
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
        let mut select: Option<String> = None;
        {
            ui.scope_builder(
                egui::UiBuilder::new()
                    .max_rect(table_rect)
                    .layout(Layout::top_down(Align::Min)),
                |ui| {
                    ui.set_clip_rect(table_rect.intersect(ui.clip_rect()));
                    egui::ScrollArea::both()
                        .id_salt("fw-list")
                        .auto_shrink([false, false])
                        .show(ui, |ui| {
                            egui::Grid::new("fw-grid")
                                .num_columns(6)
                                .striped(true)
                                .min_row_height(40.0)
                                .spacing(Vec2::new(10.0, 6.0))
                                .show(ui, |ui| {
                                    for h in [
                                        "",
                                        "App",
                                        "Traffic (24 h)",
                                        "Connections",
                                        "Status",
                                        "Block",
                                    ] {
                                        ui.label(RichText::new(h).small().color(theme::TEXT_DIM));
                                    }
                                    ui.end_row();
                                    for k in &keys {
                                        let info = info_of(k);
                                        let rule = rule_of.get(k.as_str()).copied();
                                        theme::app_chip(ui, k, 26.0);
                                        ui.vertical(|ui| {
                                            ui.set_min_width(160.0);
                                            let sel = self.selected.as_deref() == Some(k.as_str());
                                            if ui
                                                .selectable_label(
                                                    sel,
                                                    RichText::new(theme::app_name(k))
                                                        .font(theme::medium(14.0)),
                                                )
                                                .on_hover_text(k)
                                                .clicked()
                                            {
                                                select = Some(k.clone());
                                            }
                                            match info.and_then(|i| i.publisher.clone()) {
                                                Some(p) => {
                                                    ui.label(
                                                        RichText::new(p)
                                                            .small()
                                                            .color(theme::TEXT_DIM),
                                                    );
                                                }
                                                None if k != "system" => {
                                                    ui.label(
                                                        RichText::new("Unsigned")
                                                            .small()
                                                            .color(theme::DANGER),
                                                    );
                                                }
                                                None => {}
                                            }
                                        });
                                        let (bi, bo) = traffic.get(k).copied().unwrap_or((0, 0));
                                        ui.horizontal(|ui| {
                                            crate::views::in_out(
                                                ui,
                                                &theme::bytes(bi),
                                                &theme::bytes(bo),
                                            );
                                        });
                                        let remotes =
                                            conn_count.get(k.as_str()).cloned().unwrap_or_default();
                                        let r = ui.label(format!("{}", remotes.len()));
                                        if !remotes.is_empty() {
                                            r.on_hover_text(remotes.join("\n"));
                                        }
                                        let essential = k == "system"
                                            || state.essentials.iter().any(|e| e == k)
                                            || unblockable(k).is_some();
                                        // Fixed width, so the IN/OUT switches stay where they
                                        // are when a status gets longer ("Allowed" →
                                        // "Outgoing blocked"); found on the VM, where the switch
                                        // column jumped right after a click.
                                        let status =
                                            status_text(rule, state.enabled, state.mode, essential);
                                        ui.allocate_ui_with_layout(
                                            Vec2::new(STATUS_W, 20.0),
                                            Layout::left_to_right(Align::Center),
                                            |ui| {
                                                ui.set_min_width(STATUS_W);
                                                ui.add(egui::Label::new(status).truncate());
                                            },
                                        );
                                        ui.horizontal(|ui| {
                                            let why = unblockable(k);
                                            for (label, inbound) in [("IN", true), ("OUT", false)] {
                                                let blocked = rule.is_some_and(|r| {
                                                    (if inbound { r.inbound } else { r.outbound })
                                                        == RuleAction::Block
                                                });
                                                let resp = block_switch(
                                                    ui,
                                                    label,
                                                    blocked,
                                                    can_change && why.is_none(),
                                                );
                                                let resp = match why {
                                                    Some(w) => resp.on_hover_text(w),
                                                    None => resp.on_hover_text(if blocked {
                                                        format!(
                                                            "Unblock {} connections",
                                                            if inbound {
                                                                "incoming"
                                                            } else {
                                                                "outgoing"
                                                            }
                                                        )
                                                    } else {
                                                        format!(
                                                            "Block {} connections",
                                                            if inbound {
                                                                "incoming"
                                                            } else {
                                                                "outgoing"
                                                            }
                                                        )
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
                                                    let (ni, no) = if inbound {
                                                        (flip(cur_in), cur_out)
                                                    } else {
                                                        (cur_in, flip(cur_out))
                                                    };
                                                    if ni == RuleAction::Default
                                                        && no == RuleAction::Default
                                                        && rule.is_some()
                                                    {
                                                        be.send(Request::RemoveRule {
                                                            app: k.clone(),
                                                        });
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
                                        ui.end_row();
                                    }
                                });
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
                        let my_conns: Vec<_> =
                            conns.iter().filter(|c| c.app == k).cloned().collect();
                        detail_pane(
                            ui,
                            &k,
                            info_of(&k),
                            rule_of.get(k.as_str()).copied(),
                            traffic.get(&k).copied().unwrap_or((0, 0)),
                            &my_conns,
                        );
                    }
                },
            );
        }
        if let Some(k) = select {
            self.selected = Some(k);
        }

        self.dialogs(ui, be);
    }

    fn dialogs(&mut self, ui: &mut egui::Ui, be: &Backend) {
        if let Some(mode) = self.confirm_mode {
            let (title, desc) = mode_text(mode);
            let mut close = false;
            egui::Window::new(format!("Switch to {title}?"))
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
                .show(ui.ctx(), |ui| {
                    ui.set_max_width(420.0);
                    ui.label(desc);
                    ui.add_space(8.0);
                    if ui
                        .button("Use current firewall rules")
                        .on_hover_text("All currently blocked apps will stay blocked.")
                        .clicked()
                    {
                        be.send(Request::SetMode {
                            mode,
                            keep_rules: true,
                        });
                        close = true;
                    }
                    if ui
                        .button("Restore defaults")
                        .on_hover_text("All currently blocked apps will be unblocked.")
                        .clicked()
                    {
                        be.send(Request::SetMode {
                            mode,
                            keep_rules: false,
                        });
                        close = true;
                    }
                    if ui.button("Cancel").clicked() {
                        close = true;
                    }
                });
            if close {
                self.confirm_mode = None;
            }
        }
        if self.confirm_reset {
            let mut close = false;
            egui::Window::new("Reset firewall rules?")
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
                .show(ui.ctx(), |ui| {
                    ui.label("Restore defaults. All currently blocked apps will be unblocked.");
                    ui.horizontal(|ui| {
                        if ui
                            .add(
                                egui::Button::new(RichText::new("Reset").color(theme::TEXT))
                                    .fill(theme::DANGER.gamma_multiply(0.6)),
                            )
                            .clicked()
                        {
                            be.send(Request::ResetFirewall);
                            close = true;
                        }
                        if ui.button("Cancel").clicked() {
                            close = true;
                        }
                    });
                });
            if close {
                self.confirm_reset = false;
            }
        }
    }
}

/// Selected app: identity, rule, traffic and its current connections.
fn detail_pane(
    ui: &mut egui::Ui,
    key: &str,
    info: Option<&kraxwire_core::ipc::AppInfo>,
    rule: Option<&Rule>,
    traffic: (u64, u64),
    conns: &[kraxwire_core::ipc::Connection],
) {
    card(ui, |ui| {
        ui.set_min_size(Vec2::new(
            ui.available_width(),
            ui.available_height() - 20.0,
        ));
        ui.horizontal(|ui| {
            theme::app_chip(ui, key, 40.0);
            ui.vertical(|ui| {
                ui.label(RichText::new(theme::app_name(key)).font(theme::heading(18.0)));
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
        ui.add_space(8.0);
        ui.label(
            RichText::new(format!("CONNECTIONS ({})", conns.len()))
                .font(theme::condensed(12.5))
                .color(theme::TEXT_DIM),
        );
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
                                RichText::new(format!("{:?}", c.proto).to_uppercase()).small(),
                            );
                            ui.label(
                                RichText::new(if c.remote.is_empty() {
                                    format!("listening {}", c.local)
                                } else {
                                    c.remote.clone()
                                })
                                .small(),
                            );
                            ui.label(RichText::new(&c.state).small().color(theme::TEXT_DIM));
                            ui.end_row();
                        }
                    });
            });
    });
}

/// Width of the Status column (fits "Allowed (firewall off)"; longer texts are ellipsized
/// with the full text on hover).
const STATUS_W: f32 = 150.0;

fn status_text(
    rule: Option<&Rule>,
    enabled: bool,
    mode: FirewallMode,
    essential: bool,
) -> RichText {
    let (inb, outb) = rule
        .map(|r| (r.inbound, r.outbound))
        .unwrap_or((RuleAction::Default, RuleAction::Default));
    let (t, c): (String, Color32) = if !enabled {
        ("Allowed (firewall off)".into(), theme::TEXT_DIM)
    } else if essential {
        ("Allowed (essential)".into(), theme::ACCENT)
    } else if mode == FirewallMode::BlockAll {
        ("Blocked (Block All)".into(), theme::DANGER)
    } else if inb == RuleAction::Block && outb == RuleAction::Block {
        ("Blocked".into(), theme::DANGER)
    } else if outb == RuleAction::Block {
        ("Outgoing blocked".into(), theme::DANGER)
    } else if inb == RuleAction::Block {
        ("Incoming blocked".into(), theme::DANGER)
    } else if mode == FirewallMode::AskToConnect && rule.is_none() {
        ("Ask".into(), theme::WARN)
    } else {
        ("Allowed".into(), theme::ACCENT)
    };
    let mut s = t;
    if let Some(r) = rule {
        if r.temporary {
            s.push_str(" (until it exits)");
        }
    }
    RichText::new(s).color(c)
}

/// Pill switch: red when blocked.
fn block_switch(ui: &mut egui::Ui, label: &str, blocked: bool, enabled: bool) -> egui::Response {
    let size = Vec2::new(46.0, 22.0);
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
    let fill = if blocked {
        theme::DANGER
    } else if resp.hovered() && enabled {
        theme::PANEL_HI.gamma_multiply(1.4)
    } else {
        theme::PANEL_HI
    };
    let p = ui.painter();
    p.rect(
        rect,
        11,
        fill,
        Stroke::new(1.0, if blocked { theme::DANGER } else { theme::LINE }),
        egui::StrokeKind::Inside,
    );
    p.text(
        rect.center(),
        egui::Align2::CENTER_CENTER,
        label,
        theme::condensed(12.0),
        if !enabled {
            theme::TEXT_DIM.gamma_multiply(0.6)
        } else if blocked {
            theme::TEXT
        } else {
            theme::TEXT_DIM
        },
    );
    // With Sense::hover a disabled switch never reports a click.
    resp
}

#[cfg(test)]
mod tests {
    use super::*;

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
