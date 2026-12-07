//! Inspector (1.4.0): everything about one app's network use, for tracing connections. It
//! shows the app's open (listening) ports, its live connections, and its connection history
//! over a span: every remote host and port with first and last seen, time with traffic and
//! bytes. Opened by double-clicking an app (Graph, Usage, Firewall) or from its right-click menu
//! ("Inspect connections").

use eframe::egui::{self, Align, Layout, RichText, Stroke, Vec2};
use kraxwire_core::aggregate::AppPeer;
use kraxwire_core::ipc::Connection;
use kraxwire_core::model::Proto;
use kraxwire_core::traffic_type::classify;

use crate::backend::Backend;
use crate::theme;
use crate::views::{panel_label, segmented};

const SPANS: [(i64, &str); 5] = [
    (3600, "1 HOUR"),
    (86_400, "24 HOURS"),
    (7 * 86_400, "7 DAYS"),
    (30 * 86_400, "30 DAYS"),
    (0, "ALL"),
];

#[derive(Default)]
pub struct InspectorView;

/// "2h 05m", "3m 00s", "45s".
pub fn duration(s: i64) -> String {
    let s = s.max(0);
    if s >= 86_400 {
        format!("{}d {:02}h", s / 86_400, s % 86_400 / 3600)
    } else if s >= 3600 {
        format!("{}h {:02}m", s / 3600, s % 3600 / 60)
    } else if s >= 60 {
        format!("{}m {:02}s", s / 60, s % 60)
    } else {
        format!("{s}s")
    }
}

fn proto(p: Proto) -> &'static str {
    match p {
        Proto::Tcp => "TCP",
        Proto::Udp => "UDP",
        _ => "IP",
    }
}

/// A listening TCP socket or a bound UDP endpoint (no remote end).
fn is_open_port(c: &Connection) -> bool {
    c.state == "Listen" || (c.proto == Proto::Udp && c.remote.is_empty())
}

fn mono(text: impl Into<String>) -> RichText {
    RichText::new(text.into()).font(theme::mono(12.0))
}

fn panel(ui: &mut egui::Ui, add: impl FnOnce(&mut egui::Ui)) {
    egui::Frame::new()
        .fill(theme::PANEL)
        .stroke(Stroke::new(1.0, theme::LINE))
        .inner_margin(10.0)
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            add(ui)
        });
}

impl InspectorView {
    pub fn ui(&mut self, ui: &mut egui::Ui, be: &Backend) {
        let w = be.wants();
        let (apps, peers, conns, loaded) = {
            let m = be.model();
            let mut apps: Vec<(String, String)> = m
                .apps
                .iter()
                .map(|a| (a.path.clone(), a.name.clone()))
                .collect();
            apps.sort_by_key(|(_, n)| n.to_lowercase());
            let loaded = w.inspect.as_ref().is_some_and(|a| {
                m.inspect_for.as_ref() == Some(&(a.clone(), w.inspect_span))
            });
            (apps, m.inspect_peers.clone(), m.inspect_conns.clone(), loaded)
        };

        // ---- toolbar: app picker (left), history span (right)
        ui.horizontal(|ui| {
            ui.label(RichText::new("Inspector").font(theme::semibold(20.0)));
            ui.add_space(12.0);
            let current = w
                .inspect
                .as_ref()
                .map(|a| theme::app_name(a))
                .unwrap_or_else(|| "Pick an app\u{2026}".into());
            egui::ComboBox::from_id_salt("inspect-app")
                .selected_text(current)
                .width(280.0)
                .height(420.0)
                .show_ui(ui, |ui| {
                    for (path, name) in &apps {
                        let on = w.inspect.as_deref() == Some(path.as_str());
                        if ui.selectable_label(on, name).on_hover_text(path).clicked() {
                            be.inspect(path);
                        }
                    }
                });
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let active = SPANS
                    .iter()
                    .position(|(s, _)| *s == w.inspect_span)
                    .unwrap_or(1);
                let labels: Vec<&str> = SPANS.iter().map(|(_, l)| *l).collect();
                ui.allocate_ui_with_layout(
                    Vec2::new(420.0, 26.0),
                    Layout::left_to_right(Align::Center),
                    |ui| {
                        if let Some(i) = segmented(ui, &labels, active) {
                            be.set_wants(|w| w.inspect_span = SPANS[i].0);
                        }
                    },
                );
                ui.label(RichText::new("History").color(theme::TEXT_DIM));
            });
        });
        ui.add_space(8.0);

        let Some(app) = w.inspect.clone() else {
            crate::views::empty_state(
                ui,
                "INSPECT",
                "Pick an app to trace",
                "Double-click an app on the Graph, Usage or Firewall tab (or right-click it and \
                 choose Inspect connections), or pick one above. The Inspector lists its open \
                 ports, live connections and every remote host it talked to.",
                &[],
            );
            return;
        };

        let open: Vec<&Connection> = conns.iter().filter(|c| is_open_port(c)).collect();
        let live: Vec<&Connection> = conns.iter().filter(|c| !is_open_port(c)).collect();
        let (tin, tout) = peers
            .iter()
            .fold((0, 0), |(i, o), p| (i + p.bytes_in, o + p.bytes_out));
        let first = peers.iter().map(|p| p.first).min();
        let last = peers.iter().map(|p| p.last).max();
        let active: i64 = peers.iter().map(|p| p.active_s).max().unwrap_or(0);

        // ---- summary
        panel(ui, |ui| {
            ui.horizontal(|ui| {
                theme::app_chip(ui, &app, 28.0);
                ui.vertical(|ui| {
                    ui.label(RichText::new(theme::app_name(&app)).font(theme::semibold(16.0)));
                    ui.label(mono(app.clone()).color(theme::TEXT_DIM));
                });
            });
            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = 22.0;
                let stat = |ui: &mut egui::Ui, k: &str, v: String| {
                    ui.vertical(|ui| {
                        ui.label(RichText::new(k).font(theme::mono(10.5)).color(theme::TEXT_DIM));
                        ui.label(mono(v).color(theme::TEXT));
                    });
                };
                stat(ui, "DOWNLOADED", format!("\u{2193} {}", theme::bytes(tin)));
                stat(ui, "UPLOADED", format!("\u{2191} {}", theme::bytes(tout)));
                stat(ui, "REMOTE ENDS", peers.len().to_string());
                stat(
                    ui,
                    "HOSTS",
                    peers
                        .iter()
                        .map(|p| p.host.as_str())
                        .collect::<std::collections::BTreeSet<_>>()
                        .len()
                        .to_string(),
                );
                stat(ui, "LONGEST ACTIVE", duration(active));
                stat(ui, "FIRST SEEN", first.map(theme::date_time).unwrap_or("\u{2013}".into()));
                stat(ui, "LAST SEEN", last.map(theme::date_time).unwrap_or("\u{2013}".into()));
                stat(ui, "LIVE CONNECTIONS", live.len().to_string());
                stat(ui, "OPEN PORTS", open.len().to_string());
            });
        });
        ui.add_space(8.0);

        egui::ScrollArea::vertical()
            .id_salt("inspector")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                let half = (ui.available_width() - 8.0) / 2.0;
                ui.horizontal_top(|ui| {
                    ui.allocate_ui_with_layout(
                        Vec2::new(half, 0.0),
                        Layout::top_down(Align::Min),
                        |ui| {
                            panel(ui, |ui| {
                                panel_label(
                                    ui,
                                    "FIG.01",
                                    "OPEN PORTS",
                                    Some(&format!("N={:02}", open.len())),
                                );
                                if open.is_empty() {
                                    ui.label(RichText::new("No listening ports").color(theme::TEXT_SOFT));
                                }
                                egui::Grid::new("insp-open").striped(true).show(ui, |ui| {
                                    for c in &open {
                                        ui.label(mono(proto(c.proto)));
                                        ui.label(mono(c.local.clone()));
                                        ui.label(
                                            mono(if c.state.is_empty() { "bound" } else { "listening" })
                                                .color(theme::TEXT_DIM),
                                        );
                                        ui.label(mono(format!("PID {}", c.pid)).color(theme::TEXT_DIM));
                                        ui.end_row();
                                    }
                                });
                            });
                        },
                    );
                    ui.add_space(8.0);
                    ui.allocate_ui_with_layout(
                        Vec2::new(half, 0.0),
                        Layout::top_down(Align::Min),
                        |ui| {
                            panel(ui, |ui| {
                                panel_label(
                                    ui,
                                    "FIG.02",
                                    "LIVE CONNECTIONS",
                                    Some(&format!("N={:02}", live.len())),
                                );
                                if live.is_empty() {
                                    ui.label(RichText::new("No open connections right now").color(theme::TEXT_SOFT));
                                }
                                egui::Grid::new("insp-live").striped(true).show(ui, |ui| {
                                    for c in &live {
                                        ui.label(mono(proto(c.proto)));
                                        ui.label(mono(c.local.clone()).color(theme::TEXT_DIM));
                                        ui.label(mono("\u{2192}").color(theme::TEXT_DIM));
                                        ui.label(mono(c.remote.clone()));
                                        ui.label(mono(c.state.clone()).color(theme::TEXT_DIM));
                                        ui.end_row();
                                    }
                                });
                            });
                        },
                    );
                });
                ui.add_space(8.0);
                panel(ui, |ui| {
                    panel_label(
                        ui,
                        "FIG.03",
                        "CONNECTION HISTORY",
                        Some(&format!("N={:02}", peers.len())),
                    );
                    if peers.is_empty() {
                        ui.label(
                            RichText::new(if loaded {
                                "No stored traffic in this span"
                            } else {
                                "Loading\u{2026}"
                            })
                            .color(theme::TEXT_SOFT),
                        );
                        return;
                    }
                    history_grid(ui, &peers);
                });
            });
    }
}

fn history_grid(ui: &mut egui::Ui, peers: &[AppPeer]) {
    egui::Grid::new("insp-history")
        .striped(true)
        .spacing(Vec2::new(18.0, 4.0))
        .show(ui, |ui| {
            for h in [
                "REMOTE HOST",
                "ADDRESS",
                "PORT",
                "TYPE",
                "FIRST SEEN",
                "LAST SEEN",
                "ACTIVE",
                "DOWNLOADED",
                "UPLOADED",
            ] {
                ui.label(RichText::new(h).font(theme::mono(10.5)).color(theme::TEXT_DIM));
            }
            ui.end_row();
            for p in peers {
                ui.label(p.label.clone().unwrap_or_else(|| "\u{2013}".into()));
                ui.label(mono(p.host.clone()));
                ui.label(mono(format!("{} {}", proto(p.proto), p.rport)));
                ui.label(RichText::new(classify(p.proto, p.rport).name()).color(theme::TEXT_DIM));
                ui.label(mono(theme::date_time(p.first)).color(theme::TEXT_DIM));
                ui.label(mono(theme::date_time(p.last)).color(theme::TEXT_DIM));
                ui.label(mono(duration(p.active_s)));
                ui.label(mono(theme::bytes(p.bytes_in)).color(theme::INCOMING));
                ui.label(mono(theme::bytes(p.bytes_out)).color(theme::OUTGOING));
                ui.end_row();
            }
        });
}

#[cfg(test)]
mod tests {
    use super::duration;

    #[test]
    fn durations() {
        assert_eq!(duration(45), "45s");
        assert_eq!(duration(180), "3m 00s");
        assert_eq!(duration(7500), "2h 05m");
        assert_eq!(duration(90_000), "1d 01h");
    }
}
