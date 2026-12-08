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
use crate::views::{panel_label, segmented, vtable, VCol};

const SPANS: [(i64, &str); 5] = [
    (3600, "1 HOUR"),
    (86_400, "24 HOURS"),
    (7 * 86_400, "7 DAYS"),
    (30 * 86_400, "30 DAYS"),
    (0, "ALL"),
];

/// History table columns (sortable by clicking the header, 1.4.1).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Col {
    Host,
    Address,
    Port,
    Type,
    First,
    Last,
    Active,
    Down,
    Up,
    Total,
}

const COLS: [(Col, &str); 10] = [
    (Col::Host, "REMOTE HOST"),
    (Col::Address, "ADDRESS"),
    (Col::Port, "PORT"),
    (Col::Type, "TYPE"),
    (Col::First, "FIRST SEEN"),
    (Col::Last, "LAST SEEN"),
    (Col::Active, "ACTIVE"),
    (Col::Down, "DOWNLOADED"),
    (Col::Up, "UPLOADED"),
    (Col::Total, "TOTAL"),
];

pub struct InspectorView {
    /// History sort column and direction (descending first for numbers and times).
    sort: (Col, bool),
    /// The sorted app picker list for `apps_gen`, and the precomputed tables.
    apps: (u64, Vec<(String, String)>),
    cache: InspCache,
}

impl Default for InspectorView {
    fn default() -> Self {
        InspectorView {
            sort: (Col::Total, true),
            apps: (0, Vec::new()),
            cache: InspCache::default(),
        }
    }
}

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

pub fn proto(p: Proto) -> &'static str {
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
            // Frame stroke included, so the panel never pokes past its column.
            let w = (ui.available_width() - 2.0).max(0.0);
            ui.set_width(w);
            ui.set_max_width(w);
            add(ui)
        });
}

/// Everything the Inspector draws for one fetch (`gen`) and sort order, precomputed so a frame
/// only paints the visible rows (1.4.4).
#[derive(Default)]
struct InspCache {
    gen: u64,
    sort: Option<(Col, bool)>,
    /// The history, sorted; cells are formatted only for the visible rows.
    hist: Vec<AppPeer>,
    open: Vec<[String; 4]>,
    live: Vec<[String; 4]>,
    tin: u64,
    tout: u64,
    hosts: usize,
    first: Option<i64>,
    last: Option<i64>,
    active: i64,
}

impl InspCache {
    fn build(gen: u64, sort: (Col, bool), peers: &[AppPeer], conns: &[Connection]) -> InspCache {
        let mut idx: Vec<usize> = (0..peers.len()).collect();
        // Sort keys computed once per row, not per comparison.
        let labels: Vec<String> = peers
            .iter()
            .map(|p| p.label.as_deref().unwrap_or("").to_lowercase())
            .collect();
        let ips: Vec<Option<std::net::IpAddr>> =
            peers.iter().map(|p| p.host.parse().ok()).collect();
        let (col, desc) = sort;
        idx.sort_by(|&i, &j| {
            let (a, b) = (&peers[i], &peers[j]);
            let o = match col {
                Col::Host => labels[i].cmp(&labels[j]),
                Col::Address => ips[i].cmp(&ips[j]).then_with(|| a.host.cmp(&b.host)),
                Col::Port => a
                    .rport
                    .cmp(&b.rport)
                    .then_with(|| proto(a.proto).cmp(proto(b.proto))),
                Col::Type => classify(a.proto, a.rport)
                    .name()
                    .cmp(classify(b.proto, b.rport).name()),
                Col::First => a.first.cmp(&b.first),
                Col::Last => a.last.cmp(&b.last),
                Col::Active => a.active_s.cmp(&b.active_s),
                Col::Down => a.bytes_in.cmp(&b.bytes_in),
                Col::Up => a.bytes_out.cmp(&b.bytes_out),
                Col::Total => (a.bytes_in + a.bytes_out).cmp(&(b.bytes_in + b.bytes_out)),
            };
            let o = if desc { o.reverse() } else { o };
            // Stable tie-break so equal rows do not jump between refreshes.
            o.then_with(|| a.host.cmp(&b.host))
                .then_with(|| a.rport.cmp(&b.rport))
        });
        let hist: Vec<AppPeer> = idx.iter().map(|&i| peers[i].clone()).collect();
        let open = conns
            .iter()
            .filter(|c| is_open_port(c))
            .map(|c| {
                [
                    proto(c.proto).to_string(),
                    c.local.clone(),
                    if c.state.is_empty() {
                        "bound"
                    } else {
                        "listening"
                    }
                    .to_string(),
                    format!("PID {}", c.pid),
                ]
            })
            .collect();
        let live = conns
            .iter()
            .filter(|c| !is_open_port(c))
            .map(|c| {
                [
                    proto(c.proto).to_string(),
                    c.local.clone(),
                    c.remote.clone(),
                    c.state.clone(),
                ]
            })
            .collect();
        InspCache {
            gen,
            sort: Some(sort),
            hist,
            open,
            live,
            tin: peers.iter().map(|p| p.bytes_in).sum(),
            tout: peers.iter().map(|p| p.bytes_out).sum(),
            hosts: peers
                .iter()
                .map(|p| p.host.as_str())
                .collect::<std::collections::HashSet<_>>()
                .len(),
            first: peers.iter().map(|p| p.first).min(),
            last: peers.iter().map(|p| p.last).max(),
            active: peers.iter().map(|p| p.active_s).max().unwrap_or(0),
        }
    }
}

/// One history cell (column order of [`HIST_COLS`]).
fn hist_cell(p: &AppPeer, col: usize) -> std::borrow::Cow<'_, str> {
    match col {
        0 => p.label.as_deref().unwrap_or("\u{2013}").into(),
        1 => p.host.as_str().into(),
        2 => format!("{} {}", proto(p.proto), p.rport).into(),
        3 => classify(p.proto, p.rport).name().into(),
        4 => theme::date_time(p.first).into(),
        5 => theme::date_time(p.last).into(),
        6 => duration(p.active_s).into(),
        7 => theme::bytes(p.bytes_in).into(),
        8 => theme::bytes(p.bytes_out).into(),
        _ => theme::bytes(p.bytes_in + p.bytes_out).into(),
    }
}

const HIST_COLS: [VCol; 10] = [
    VCol {
        name: "REMOTE HOST",
        width: 0.0,
        right: false,
    },
    VCol {
        name: "ADDRESS",
        width: 150.0,
        right: false,
    },
    VCol {
        name: "PORT",
        width: 74.0,
        right: false,
    },
    VCol {
        name: "TYPE",
        width: 84.0,
        right: false,
    },
    VCol {
        name: "FIRST SEEN",
        width: 136.0,
        right: false,
    },
    VCol {
        name: "LAST SEEN",
        width: 136.0,
        right: false,
    },
    VCol {
        name: "ACTIVE",
        width: 70.0,
        right: false,
    },
    VCol {
        name: "DOWNLOADED",
        width: 92.0,
        right: true,
    },
    VCol {
        name: "UPLOADED",
        width: 84.0,
        right: true,
    },
    VCol {
        name: "TOTAL",
        width: 80.0,
        right: true,
    },
];
const OPEN_COLS: [VCol; 4] = [
    VCol {
        name: "PROTO",
        width: 48.0,
        right: false,
    },
    VCol {
        name: "LOCAL",
        width: 0.0,
        right: false,
    },
    VCol {
        name: "STATE",
        width: 70.0,
        right: false,
    },
    VCol {
        name: "PROCESS",
        width: 76.0,
        right: false,
    },
];
const LIVE_COLS: [VCol; 4] = [
    VCol {
        name: "PROTO",
        width: 48.0,
        right: false,
    },
    VCol {
        name: "LOCAL",
        width: 150.0,
        right: false,
    },
    VCol {
        name: "REMOTE",
        width: 0.0,
        right: false,
    },
    VCol {
        name: "STATE",
        width: 90.0,
        right: false,
    },
];

impl InspectorView {
    pub fn ui(&mut self, ui: &mut egui::Ui, be: &Backend) {
        let w = be.wants();
        let loaded = {
            let m = be.model();
            if self.apps.0 != m.apps_gen || (self.apps.1.is_empty() && !m.apps.is_empty()) {
                let mut apps: Vec<(String, String)> = m
                    .apps
                    .iter()
                    .map(|a| (a.path.clone(), a.name.clone()))
                    .collect();
                apps.sort_by_cached_key(|(_, n)| n.to_lowercase());
                self.apps = (m.apps_gen, apps);
            }
            let loaded = w
                .inspect
                .as_ref()
                .is_some_and(|a| m.inspect_for.as_ref() == Some(&(a.clone(), w.inspect_span)));
            if self.cache.gen != m.inspect_gen || self.cache.sort != Some(self.sort) {
                self.cache =
                    InspCache::build(m.inspect_gen, self.sort, &m.inspect_peers, &m.inspect_conns);
            }
            loaded
        };
        let apps = &self.apps.1;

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
                    for (path, name) in apps {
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
        let c = &self.cache;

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
                        ui.label(
                            RichText::new(k)
                                .font(theme::mono(10.5))
                                .color(theme::TEXT_DIM),
                        );
                        ui.label(mono(v).color(theme::TEXT));
                    });
                };
                stat(
                    ui,
                    "DOWNLOADED",
                    format!("\u{2193} {}", theme::bytes(c.tin)),
                );
                stat(ui, "UPLOADED", format!("\u{2191} {}", theme::bytes(c.tout)));
                stat(ui, "REMOTE ENDS", c.hist.len().to_string());
                stat(ui, "HOSTS", c.hosts.to_string());
                stat(ui, "LONGEST ACTIVE", duration(c.active));
                stat(
                    ui,
                    "FIRST SEEN",
                    c.first.map(theme::date_time).unwrap_or("\u{2013}".into()),
                );
                stat(
                    ui,
                    "LAST SEEN",
                    c.last.map(theme::date_time).unwrap_or("\u{2013}".into()),
                );
                stat(ui, "LIVE CONNECTIONS", c.live.len().to_string());
                stat(ui, "OPEN PORTS", c.open.len().to_string());
            });
        });
        ui.add_space(8.0);

        // ---- open ports and live connections side by side, the history below; each table
        // scrolls inside its panel and draws only its visible rows.
        let avail = ui.available_height();
        let rows_top = c.open.len().max(c.live.len()).max(1) as f32;
        let top_h =
            (rows_top * crate::views::VROW_H + 70.0).clamp(110.0, (avail * 0.38).max(110.0));
        let half = (ui.available_width() - 8.0) / 2.0;
        let dim = theme::TEXT_DIM;
        ui.horizontal_top(|ui| {
            // The 8 px gap is the only space between the two panels.
            ui.spacing_mut().item_spacing.x = 0.0;
            for (k, (fig, title, empty, cols, rows)) in [
                (
                    "FIG.01",
                    "OPEN PORTS",
                    "No listening ports",
                    &OPEN_COLS,
                    &c.open,
                ),
                (
                    "FIG.02",
                    "LIVE CONNECTIONS",
                    "No open connections right now",
                    &LIVE_COLS,
                    &c.live,
                ),
            ]
            .into_iter()
            .enumerate()
            {
                if k == 1 {
                    ui.add_space(8.0);
                }
                ui.allocate_ui_with_layout(
                    Vec2::new(half, top_h),
                    Layout::top_down(Align::Min),
                    |ui| {
                        panel(ui, |ui| {
                            ui.set_min_height(top_h - 22.0);
                            ui.set_max_height(top_h - 22.0);
                            panel_label(ui, fig, title, Some(&format!("N={:02}", rows.len())));
                            if rows.is_empty() {
                                ui.label(RichText::new(empty).color(theme::TEXT_SOFT));
                                return;
                            }
                            vtable(
                                ui,
                                title,
                                cols,
                                140.0,
                                None,
                                rows.len(),
                                |r, i| {
                                    (
                                        rows[r][i].as_str().into(),
                                        if i == 0 || i == 2 && k == 1 {
                                            theme::TEXT
                                        } else {
                                            dim
                                        },
                                    )
                                },
                                |_, _| {},
                            );
                        });
                    },
                );
            }
        });
        ui.add_space(8.0);
        let colors = [
            theme::TEXT,
            theme::TEXT,
            theme::TEXT,
            dim,
            dim,
            dim,
            theme::TEXT,
            theme::INCOMING,
            theme::OUTGOING,
            theme::TEXT,
        ];
        let mut new_sort = None;
        panel(ui, |ui| {
            ui.set_min_height((ui.available_height() - 22.0).max(120.0));
            panel_label(
                ui,
                "FIG.03",
                "CONNECTION HISTORY",
                Some(&format!("N={:02}", c.hist.len())),
            );
            if c.hist.is_empty() {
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
            let sort_i = COLS
                .iter()
                .position(|(k, _)| *k == self.sort.0)
                .unwrap_or(9);
            if let Some(i) = vtable(
                ui,
                "insp-history",
                &HIST_COLS,
                160.0,
                Some((sort_i, self.sort.1)),
                c.hist.len(),
                |r, i| (hist_cell(&c.hist[r], i), colors[i]),
                |r, resp| {
                    let p = &c.hist[r];
                    resp.on_hover_text(format!(
                        "{}  {} {}  {}",
                        p.host,
                        proto(p.proto),
                        p.rport,
                        p.label.as_deref().unwrap_or("")
                    ))
                    .context_menu(|ui| {
                        if ui.button("Copy address").clicked() {
                            ui.ctx().copy_text(p.host.clone());
                            ui.close();
                        }
                    });
                },
            ) {
                let col = COLS[i].0;
                new_sort = Some(if self.sort.0 == col {
                    (col, !self.sort.1)
                } else {
                    // Text columns start A→Z, numbers and times largest/newest first.
                    (
                        col,
                        !matches!(col, Col::Host | Col::Address | Col::Port | Col::Type),
                    )
                });
            }
        });
        if let Some(s) = new_sort {
            self.sort = s;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{duration, hist_cell, Col, InspCache};
    use kraxwire_core::aggregate::AppPeer;
    use kraxwire_core::model::Proto;

    #[test]
    fn history_cache_sorts_once_and_formats_cells() {
        let peer = |host: &str, label: Option<&str>, bytes| AppPeer {
            host: host.into(),
            label: label.map(Into::into),
            proto: Proto::Tcp,
            rport: 443,
            first: 0,
            last: 60,
            active_s: 60,
            bytes_in: bytes,
            bytes_out: 0,
        };
        let peers = (0..5000)
            .map(|i| peer(&format!("10.0.{}.{}", i / 256, i % 256), None, i))
            .chain([peer("9.9.9.9", Some("dns.quad9.net"), 1)])
            .collect::<Vec<_>>();
        let c = InspCache::build(1, (Col::Total, true), &peers, &[]);
        assert_eq!(c.hist.len(), 5001);
        assert_eq!(c.hist[0].bytes_in, 4999);
        assert_eq!((c.hosts, c.tin), (5001, (0..5000u64).sum::<u64>() + 1));
        // Addresses sort numerically, not as text (9.9.9.9 first, 10.0.0.10 after 10.0.0.9).
        let c = InspCache::build(1, (Col::Address, false), &peers, &[]);
        assert_eq!(c.hist[10].host, "10.0.0.9");
        assert_eq!(c.hist[11].host, "10.0.0.10");
        let c = InspCache::build(1, (Col::Host, true), &peers, &[]);
        assert_eq!(hist_cell(&c.hist[0], 0), "dns.quad9.net");
        assert_eq!(hist_cell(&c.hist[0], 2), "TCP 443");
    }

    #[test]
    fn durations() {
        assert_eq!(duration(45), "45s");
        assert_eq!(duration(180), "3m 00s");
        assert_eq!(duration(7500), "2h 05m");
        assert_eq!(duration(90_000), "1d 01h");
    }
}
