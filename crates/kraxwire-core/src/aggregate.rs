//! Traffic aggregation: 1 s live ring, minute accumulation, rollups, graph bucketing and
//! usage summaries. Pure functions over [`Row`]s so they are testable without a DB.

use std::collections::{BTreeMap, HashMap};

use serde::{Deserialize, Serialize};

use crate::clock::{floor_to, DAY, HOUR, MINUTE};
use crate::model::{LiveSample, Proto, Row, RowKey};
use crate::netclass::{classify_str, NetFilter};
use crate::traffic_type::{classify, TrafficType};

/// Storage granularity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Tier {
    /// In-memory 1 s ring (service only).
    Live,
    Minute,
    Hour,
    Day,
}

impl Tier {
    pub fn step(self) -> i64 {
        match self {
            Tier::Live => 1,
            Tier::Minute => MINUTE,
            Tier::Hour => HOUR,
            Tier::Day => DAY,
        }
    }
}

/// Graph time scales. 5 min / 3 h / 24 h / Week are GlassWire's (analysis.md §7);
/// `Month` is a Kraxwire extension.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum GraphScale {
    Min5,
    Hours3,
    Hours24,
    Week,
    Month,
}

/// Span, bucket width and preferred source tier of a scale.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScaleSpec {
    pub span: i64,
    pub bucket: i64,
    pub tier: Tier,
}

impl ScaleSpec {
    pub fn buckets(&self) -> usize {
        (self.span / self.bucket) as usize
    }
}

impl GraphScale {
    pub const ALL: [GraphScale; 5] = [
        GraphScale::Min5,
        GraphScale::Hours3,
        GraphScale::Hours24,
        GraphScale::Week,
        GraphScale::Month,
    ];

    pub fn spec(self) -> ScaleSpec {
        match self {
            GraphScale::Min5 => ScaleSpec {
                span: 5 * MINUTE,
                bucket: 1,
                tier: Tier::Live,
            },
            GraphScale::Hours3 => ScaleSpec {
                span: 3 * HOUR,
                bucket: MINUTE,
                tier: Tier::Minute,
            },
            GraphScale::Hours24 => ScaleSpec {
                span: DAY,
                bucket: 5 * MINUTE,
                tier: Tier::Minute,
            },
            GraphScale::Week => ScaleSpec {
                span: 7 * DAY,
                bucket: HOUR,
                tier: Tier::Hour,
            },
            GraphScale::Month => ScaleSpec {
                span: 30 * DAY,
                bucket: 6 * HOUR,
                tier: Tier::Hour,
            },
        }
    }

    /// True for the scales present in GlassWire's binary.
    pub fn is_glasswire_scale(self) -> bool {
        self != GraphScale::Month
    }
}

/// Graph filter (G3 app, G4 traffic type, G5 host).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphFilter {
    pub app: Option<String>,
    /// Remote IP (text).
    pub host: Option<String>,
    pub traffic_type: Option<TrafficType>,
    /// Internet or local network only (1.3.1, the Traffic list's first two rows).
    #[serde(default)]
    pub net: NetFilter,
}

impl GraphFilter {
    pub fn matches(&self, k: &RowKey) -> bool {
        (self.net == NetFilter::Both || self.net.accepts(classify_str(&k.host)))
            && self.app.as_ref().is_none_or(|a| *a == k.app)
            && self.host.as_ref().is_none_or(|h| *h == k.host)
            && self
                .traffic_type
                .is_none_or(|t| classify(k.proto, k.rport) == t)
    }
}

/// One graph bucket with hover data (G8).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphPoint {
    pub ts: i64,
    pub bytes_in: u64,
    pub bytes_out: u64,
    /// Up to [`TOP_APPS`] apps active in the bucket: (app, in, out), by total descending.
    pub top_apps: Vec<(String, u64, u64)>,
    /// Number of further active apps ("+N more").
    pub more_apps: u32,
}

pub const TOP_APPS: usize = 5;

fn top_apps(map: HashMap<String, (u64, u64)>) -> (Vec<(String, u64, u64)>, u32) {
    let mut v: Vec<_> = map
        .into_iter()
        .filter(|(_, (i, o))| i + o > 0)
        .map(|(a, (i, o))| (a, i, o))
        .collect();
    v.sort_by(|a, b| (b.1 + b.2).cmp(&(a.1 + a.2)).then_with(|| a.0.cmp(&b.0)));
    let more = v.len().saturating_sub(TOP_APPS) as u32;
    v.truncate(TOP_APPS);
    (v, more)
}

/// Bucket `rows` for `scale`, ending at `end` (the bucket containing `end` is the last one).
/// Rows outside the window are ignored; coarser rows fall into the bucket holding their start.
pub fn graph_points(
    rows: &[Row],
    end: i64,
    scale: GraphScale,
    filter: &GraphFilter,
) -> Vec<GraphPoint> {
    let spec = scale.spec();
    let n = spec.buckets();
    let last = floor_to(end, spec.bucket);
    let first = last - (n as i64 - 1) * spec.bucket;
    type Bucket = (u64, u64, HashMap<String, (u64, u64)>);
    let mut acc: Vec<Bucket> = (0..n).map(|_| (0, 0, HashMap::new())).collect();
    for r in rows {
        if r.ts < first || r.ts >= last + spec.bucket || !filter.matches(&r.key) {
            continue;
        }
        let i = ((r.ts - first) / spec.bucket) as usize;
        let b = &mut acc[i];
        b.0 += r.bytes_in;
        b.1 += r.bytes_out;
        let e = b.2.entry(r.key.app.clone()).or_default();
        e.0 += r.bytes_in;
        e.1 += r.bytes_out;
    }
    acc.into_iter()
        .enumerate()
        .map(|(i, (bin, bout, apps))| {
            let (top, more) = top_apps(apps);
            GraphPoint {
                ts: first + i as i64 * spec.bucket,
                bytes_in: bin,
                bytes_out: bout,
                top_apps: top,
                more_apps: more,
            }
        })
        .collect()
}

/// Sum rows into buckets of `step` seconds (minute → hour → day rollup).
pub fn rollup(rows: &[Row], step: i64) -> Vec<Row> {
    let mut m: BTreeMap<(i64, RowKey), (u64, u64)> = BTreeMap::new();
    for r in rows {
        let e = m.entry((floor_to(r.ts, step), r.key.clone())).or_default();
        e.0 += r.bytes_in;
        e.1 += r.bytes_out;
    }
    m.into_iter()
        .map(|((ts, key), (i, o))| Row {
            ts,
            key,
            bytes_in: i,
            bytes_out: o,
        })
        .collect()
}

// ------------------------------------------------------------------------------------------
// Usage (U1–U7)
// ------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum UsageGroup {
    App,
    Host,
    TrafficType,
}

/// Direction filter (GlassWire "Incoming Only / Outgoing Only / Incoming & Outgoing").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
pub enum DirFilter {
    In,
    Out,
    #[default]
    Both,
}

impl DirFilter {
    pub fn pick(self, bin: u64, bout: u64) -> (u64, u64) {
        match self {
            DirFilter::In => (bin, 0),
            DirFilter::Out => (0, bout),
            DirFilter::Both => (bin, bout),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsageQuery {
    pub from: i64,
    pub to: i64,
    pub group: UsageGroup,
    #[serde(default)]
    pub direction: DirFilter,
    #[serde(default)]
    pub net: NetFilter,
    /// Restrict to one app (drill-down).
    #[serde(default)]
    pub app: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsageEntry {
    /// App key, remote IP or traffic type name.
    pub key: String,
    /// Display label (app name, hostname); filled in by the DB layer.
    pub label: Option<String>,
    pub bytes_in: u64,
    pub bytes_out: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct UsageResult {
    pub from: i64,
    pub to: i64,
    pub total_in: u64,
    pub total_out: u64,
    pub entries: Vec<UsageEntry>,
    /// Bytes (in + out, after the direction filter) to internet remotes (1.3.1).
    #[serde(default)]
    pub wan_bytes: u64,
    /// Bytes to local remotes: loopback, LAN, link-local, multicast, broadcast (1.3.1).
    #[serde(default)]
    pub lan_bytes: u64,
}

/// One remote end an app talked to (Inspector, 1.4.0): per host, protocol and remote port.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppPeer {
    pub host: String,
    /// Hostname (DNS / PTR) if known; filled in by the DB layer.
    pub label: Option<String>,
    pub proto: Proto,
    pub rport: u16,
    /// Start of the first and end of the last stored bucket with traffic.
    pub first: i64,
    pub last: i64,
    /// Time with traffic: the summed length of the buckets that had any (1 min in the minute
    /// tier, 1 h / 1 day in older history).
    pub active_s: i64,
    pub bytes_in: u64,
    pub bytes_out: u64,
}

/// One app that talked to a host (Graph → Hosts, FIG.02, 1.4.2): per app, protocol and
/// remote port, with the same timing and byte totals as [`AppPeer`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostApp {
    /// App key (the executable path).
    pub app: String,
    /// App display name if known; filled in by the DB layer.
    pub label: Option<String>,
    /// Remote IP and its hostname (1.4.7, FIG.02 connection rows for any graph filter; empty
    /// in [`host_apps_from_rows`], where the host is the query).
    #[serde(default)]
    pub host: String,
    #[serde(default)]
    pub host_label: Option<String>,
    pub proto: Proto,
    pub rport: u16,
    pub first: i64,
    pub last: i64,
    pub active_s: i64,
    pub bytes_in: u64,
    pub bytes_out: u64,
}

/// Fold rows (each with its bucket length) by `other(row)` (the far side: host for an app,
/// app for a host), protocol and port; rows where `other` is `None` are skipped. Largest
/// total first. The result's `host` field holds the `other` key.
fn fold_peers<'a>(
    rows: impl IntoIterator<Item = (&'a Row, i64)>,
    other: impl Fn(&Row) -> Option<&str>,
) -> Vec<AppPeer> {
    let mut m: HashMap<(String, Proto, u16), AppPeer> = HashMap::new();
    for (r, step) in rows {
        let Some(o) = other(r) else { continue };
        let p = m
            .entry((o.to_string(), r.key.proto, r.key.rport))
            .or_insert_with(|| AppPeer {
                host: o.to_string(),
                label: None,
                proto: r.key.proto,
                rport: r.key.rport,
                first: r.ts,
                last: r.ts + step,
                active_s: 0,
                bytes_in: 0,
                bytes_out: 0,
            });
        p.first = p.first.min(r.ts);
        p.last = p.last.max(r.ts + step);
        p.active_s += step;
        p.bytes_in += r.bytes_in;
        p.bytes_out += r.bytes_out;
    }
    let mut v: Vec<AppPeer> = m.into_values().collect();
    v.sort_by(|a, b| {
        (b.bytes_in + b.bytes_out)
            .cmp(&(a.bytes_in + a.bytes_out))
            .then_with(|| a.host.cmp(&b.host))
            .then_with(|| a.rport.cmp(&b.rport))
    });
    v
}

/// Group one app's rows (each with its bucket length) by remote host, protocol and port;
/// largest total first.
pub fn peers_from_rows<'a>(
    rows: impl IntoIterator<Item = (&'a Row, i64)>,
    app: &str,
) -> Vec<AppPeer> {
    fold_peers(rows, |r| (r.key.app == app).then_some(r.key.host.as_str()))
}

/// Group one remote host's rows by app, protocol and remote port; largest total first.
pub fn host_apps_from_rows<'a>(
    rows: impl IntoIterator<Item = (&'a Row, i64)>,
    host: &str,
) -> Vec<HostApp> {
    fold_peers(rows, |r| (r.key.host == host).then_some(r.key.app.as_str()))
        .into_iter()
        .map(|p| HostApp {
            app: p.host,
            label: None,
            host: String::new(),
            host_label: None,
            proto: p.proto,
            rport: p.rport,
            first: p.first,
            last: p.last,
            active_s: p.active_s,
            bytes_in: p.bytes_in,
            bytes_out: p.bytes_out,
        })
        .collect()
}

/// FIG.02 connection rows (1.4.7): rows matching `filter`, grouped by app, remote host,
/// protocol and port; largest total first.
pub fn conn_rows_from_rows<'a>(
    rows: impl IntoIterator<Item = (&'a Row, i64)>,
    filter: &GraphFilter,
) -> Vec<HostApp> {
    let mut m: HashMap<(&str, &str, Proto, u16), HostApp> = HashMap::new();
    for (r, step) in rows {
        if !filter.matches(&r.key) {
            continue;
        }
        let k = &r.key;
        let e = m
            .entry((k.app.as_str(), k.host.as_str(), k.proto, k.rport))
            .or_insert_with(|| HostApp {
                app: k.app.clone(),
                label: None,
                host: k.host.clone(),
                host_label: None,
                proto: k.proto,
                rport: k.rport,
                first: r.ts,
                last: r.ts + step,
                active_s: 0,
                bytes_in: 0,
                bytes_out: 0,
            });
        e.first = e.first.min(r.ts);
        e.last = e.last.max(r.ts + step);
        e.active_s += step;
        e.bytes_in += r.bytes_in;
        e.bytes_out += r.bytes_out;
    }
    let mut v: Vec<HostApp> = m.into_values().collect();
    v.sort_by(|a, b| {
        (b.bytes_in + b.bytes_out)
            .cmp(&(a.bytes_in + a.bytes_out))
            .then_with(|| (&a.app, &a.host, a.rport).cmp(&(&b.app, &b.host, b.rport)))
    });
    v
}

/// Summarise rows for a usage query (rows outside `[from, to)` are ignored).
pub fn usage_from_rows(rows: &[Row], q: &UsageQuery) -> UsageResult {
    let mut groups: HashMap<String, (u64, u64)> = HashMap::new();
    let mut res = UsageResult {
        from: q.from,
        to: q.to,
        ..Default::default()
    };
    for r in rows {
        if r.ts < q.from || r.ts >= q.to {
            continue;
        }
        if q.app.as_ref().is_some_and(|a| *a != r.key.app)
            || !q.net.accepts(classify_str(&r.key.host))
        {
            continue;
        }
        let (i, o) = q.direction.pick(r.bytes_in, r.bytes_out);
        if i + o == 0 {
            continue;
        }
        res.total_in += i;
        res.total_out += o;
        if classify_str(&r.key.host) == crate::netclass::NetClass::Wan {
            res.wan_bytes += i + o;
        } else {
            res.lan_bytes += i + o;
        }
        let key = match q.group {
            UsageGroup::App => r.key.app.clone(),
            UsageGroup::Host => r.key.host.clone(),
            UsageGroup::TrafficType => classify(r.key.proto, r.key.rport).name().to_string(),
        };
        let e = groups.entry(key).or_default();
        e.0 += i;
        e.1 += o;
    }
    res.entries = groups
        .into_iter()
        .map(|(key, (i, o))| UsageEntry {
            key,
            label: None,
            bytes_in: i,
            bytes_out: o,
        })
        .collect();
    res.entries.sort_by(|a, b| {
        (b.bytes_in + b.bytes_out)
            .cmp(&(a.bytes_in + a.bytes_out))
            .then_with(|| a.key.cmp(&b.key))
    });
    res
}

// ------------------------------------------------------------------------------------------
// Live accumulation
// ------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Default)]
struct Slot {
    ts: i64,
    rows: HashMap<RowKey, (u64, u64)>,
}

/// Ring of the last `cap` seconds, keyed by full [`RowKey`] so the 5-minute graph can be
/// filtered by app, host and type like the stored tiers.
#[derive(Debug, Clone)]
pub struct LiveRing {
    slots: Vec<Option<Slot>>,
    newest: i64,
}

impl LiveRing {
    pub fn new(cap_seconds: usize) -> LiveRing {
        LiveRing {
            slots: vec![None; cap_seconds.max(1)],
            newest: i64::MIN,
        }
    }

    fn cap(&self) -> i64 {
        self.slots.len() as i64
    }

    pub fn add(&mut self, ts: i64, key: &RowKey, bytes_in: u64, bytes_out: u64) {
        if self.newest != i64::MIN && ts <= self.newest - self.cap() {
            return; // older than the ring
        }
        self.newest = self.newest.max(ts);
        let idx = ts.rem_euclid(self.cap()) as usize;
        let slot = self.slots[idx].get_or_insert_with(Slot::default);
        if slot.ts != ts {
            *slot = Slot {
                ts,
                rows: HashMap::new(),
            };
        }
        let e = slot.rows.entry(key.clone()).or_default();
        e.0 += bytes_in;
        e.1 += bytes_out;
    }

    /// Forget everything (after the wall clock went back: the held seconds carry timestamps
    /// from the old clock, and `newest` would make the ring drop every new sample).
    pub fn clear(&mut self) {
        self.slots.iter_mut().for_each(|s| *s = None);
        self.newest = i64::MIN;
    }

    /// Rows with `from <= ts < to` still held by the ring.
    pub fn rows(&self, from: i64, to: i64) -> Vec<Row> {
        let mut out = Vec::new();
        for s in self.slots.iter().flatten() {
            if s.ts >= from && s.ts < to && s.ts > self.newest - self.cap() {
                out.extend(s.rows.iter().map(|(k, (i, o))| Row {
                    ts: s.ts,
                    key: k.clone(),
                    bytes_in: *i,
                    bytes_out: *o,
                }));
            }
        }
        out.sort_by(|a, b| a.ts.cmp(&b.ts).then_with(|| a.key.cmp(&b.key)));
        out
    }

    /// Summary of one second for the live event stream.
    pub fn sample(&self, ts: i64) -> LiveSample {
        let mut apps: HashMap<String, (u64, u64)> = HashMap::new();
        let (mut ti, mut to) = (0, 0);
        for r in self.rows(ts, ts + 1) {
            ti += r.bytes_in;
            to += r.bytes_out;
            let e = apps.entry(r.key.app).or_default();
            e.0 += r.bytes_in;
            e.1 += r.bytes_out;
        }
        let mut per_app: Vec<_> = apps.into_iter().map(|(a, (i, o))| (a, i, o)).collect();
        per_app.sort_by(|a, b| (b.1 + b.2).cmp(&(a.1 + a.2)).then_with(|| a.0.cmp(&b.0)));
        LiveSample {
            ts,
            total_in: ti,
            total_out: to,
            per_app,
        }
    }
}

/// Minute buckets waiting to be flushed to the DB (upsert-add, so partial minutes are fine).
#[derive(Debug, Default)]
pub struct MinuteAccumulator {
    rows: HashMap<(i64, RowKey), (u64, u64)>,
}

impl MinuteAccumulator {
    pub fn add(&mut self, ts: i64, key: &RowKey, bytes_in: u64, bytes_out: u64) {
        let e = self
            .rows
            .entry((floor_to(ts, MINUTE), key.clone()))
            .or_default();
        e.0 += bytes_in;
        e.1 += bytes_out;
    }
    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }
    /// Take everything accumulated so far.
    pub fn drain(&mut self) -> Vec<Row> {
        let mut v: Vec<Row> = self
            .rows
            .drain()
            .map(|((ts, key), (i, o))| Row {
                ts,
                key,
                bytes_in: i,
                bytes_out: o,
            })
            .collect();
        v.sort_by(|a, b| a.ts.cmp(&b.ts).then_with(|| a.key.cmp(&b.key)));
        v
    }
}

/// Live ring + minute accumulator fed by the capture layer.
#[derive(Debug)]
pub struct Aggregator {
    pub ring: LiveRing,
    pub minutes: MinuteAccumulator,
}

impl Aggregator {
    pub fn new(ring_seconds: usize) -> Aggregator {
        Aggregator {
            ring: LiveRing::new(ring_seconds),
            minutes: MinuteAccumulator::default(),
        }
    }
    pub fn add(&mut self, ts: i64, key: &RowKey, bytes_in: u64, bytes_out: u64) {
        if bytes_in == 0 && bytes_out == 0 {
            return;
        }
        self.ring.add(ts, key, bytes_in, bytes_out);
        self.minutes.add(ts, key, bytes_in, bytes_out);
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    #[test]
    fn v140_peers_group_by_host_port() {
        let k = |app: &str, port| RowKey::new(app, "1.1.1.1", Proto::Tcp, port);
        let row = |ts, key, bytes_in| Row {
            ts,
            key,
            bytes_in,
            bytes_out: 0,
        };
        let rows = [
            row(60, k("a", 443), 10),
            row(180, k("a", 443), 5),
            row(3600, k("a", 80), 100),
            row(60, k("b", 443), 999),
        ];
        let steps = [60, 60, 3600, 60];
        let p = peers_from_rows(rows.iter().zip(steps), "a");
        assert_eq!(p.len(), 2);
        assert_eq!((p[0].rport, p[0].active_s, p[0].bytes_in), (80, 3600, 100));
        assert_eq!(
            (
                p[1].rport,
                p[1].first,
                p[1].last,
                p[1].active_s,
                p[1].bytes_in
            ),
            (443, 60, 240, 120, 15)
        );
    }

    #[test]
    fn v142_host_apps_group_by_app_port() {
        let k = |app: &str, host: &str, port| RowKey::new(app, host, Proto::Tcp, port);
        let row = |ts, key, bytes_in| Row {
            ts,
            key,
            bytes_in,
            bytes_out: 1,
        };
        let rows = [
            row(60, k("a", "1.1.1.1", 443), 10),
            row(120, k("a", "1.1.1.1", 443), 5),
            row(60, k("b", "1.1.1.1", 443), 50),
            row(60, k("b", "2.2.2.2", 443), 999),
        ];
        let h = host_apps_from_rows(rows.iter().zip([60; 4]), "1.1.1.1");
        assert_eq!(h.len(), 2);
        assert_eq!((h[0].app.as_str(), h[0].bytes_in), ("b", 50));
        assert_eq!(
            (h[1].app.as_str(), h[1].first, h[1].last, h[1].active_s),
            ("a", 60, 180, 120)
        );
        assert_eq!((h[1].bytes_in, h[1].bytes_out), (15, 2));
    }

    pub(crate) const T0: i64 = 1_796_428_800; // 2026-12-04 00:00:00 UTC

    pub(crate) fn key(app: &str, host: &str, proto: Proto, port: u16) -> RowKey {
        RowKey::new(app, host, proto, port)
    }

    /// Deterministic pseudo-random per-second samples over `secs` seconds from `start`.
    pub(crate) fn samples(start: i64, secs: i64) -> Vec<(i64, RowKey, u64, u64)> {
        let keys = [
            key(r"c:\curl.exe", "93.184.216.34", Proto::Tcp, 443),
            key(r"c:\curl.exe", "8.8.8.8", Proto::Udp, 53),
            key(r"c:\browser.exe", "142.250.1.1", Proto::Udp, 443),
            key(r"c:\browser.exe", "192.168.1.10", Proto::Tcp, 445),
            key("system", "10.0.0.1", Proto::Tcp, 80),
        ];
        let mut x: u64 = 0x2545_F491_4F6C_DD1D;
        let mut out = Vec::new();
        for t in start..start + secs {
            for k in &keys {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                if x.is_multiple_of(3) {
                    out.push((t, k.clone(), x % 5000, (x >> 20) % 700));
                }
            }
        }
        out
    }

    fn sum(rows: &[Row]) -> (u64, u64) {
        rows.iter()
            .fold((0, 0), |a, r| (a.0 + r.bytes_in, a.1 + r.bytes_out))
    }

    #[test]
    fn u8_seconds_roll_up_exactly_into_minute_hour_day() {
        let s = samples(T0 - 3 * HOUR, 2 * DAY / 8 + 7 * HOUR); // crosses a day boundary
        let mut acc = MinuteAccumulator::default();
        let (mut ti, mut to) = (0, 0);
        for (t, k, i, o) in &s {
            acc.add(*t, k, *i, *o);
            ti += i;
            to += o;
        }
        let minutes = acc.drain();
        assert!(acc.is_empty());
        assert!(minutes.iter().all(|r| r.ts % MINUTE == 0));
        let hours = rollup(&minutes, HOUR);
        let days = rollup(&hours, DAY);
        assert!(hours.iter().all(|r| r.ts % HOUR == 0));
        assert!(days.iter().all(|r| r.ts % DAY == 0));
        assert_eq!(sum(&minutes), (ti, to));
        assert_eq!(sum(&hours), (ti, to));
        assert_eq!(sum(&days), (ti, to));
        assert_eq!(
            rollup(&minutes, DAY),
            days,
            "minute→day equals minute→hour→day"
        );
        // every individual hour bucket equals the sum of its seconds
        for h in &hours {
            let (i, o) = s
                .iter()
                .filter(|(t, k, _, _)| floor_to(*t, HOUR) == h.ts && *k == h.key)
                .fold((0, 0), |a, x| (a.0 + x.2, a.1 + x.3));
            assert_eq!((h.bytes_in, h.bytes_out), (i, o));
        }
        assert_eq!(
            days.iter()
                .map(|r| r.ts)
                .collect::<std::collections::BTreeSet<_>>()
                .len(),
            2
        );
    }

    #[test]
    fn g2_scale_specs_match_glasswire() {
        let names: Vec<_> = GraphScale::ALL
            .iter()
            .filter(|s| s.is_glasswire_scale())
            .collect();
        assert_eq!(
            names,
            vec![
                &GraphScale::Min5,
                &GraphScale::Hours3,
                &GraphScale::Hours24,
                &GraphScale::Week
            ]
        );
        for s in GraphScale::ALL {
            let sp = s.spec();
            assert_eq!(sp.span % sp.bucket, 0, "{s:?}");
            assert!(
                sp.buckets() >= 100 && sp.buckets() <= 400,
                "{s:?} has {} points",
                sp.buckets()
            );
            assert!(
                sp.bucket >= sp.tier.step(),
                "{s:?} bucket finer than its tier"
            );
        }
    }

    #[test]
    fn g2_graph_bucketing_for_every_scale() {
        for scale in GraphScale::ALL {
            let sp = scale.spec();
            let end = T0 + 10 * DAY + 123;
            // one row per bucket with value = bucket index, plus one row just outside the window
            let last = floor_to(end, sp.bucket);
            let first = last - (sp.buckets() as i64 - 1) * sp.bucket;
            let mut rows = Vec::new();
            for i in 0..sp.buckets() as i64 {
                rows.push(Row {
                    ts: first + i * sp.bucket,
                    key: key("a", "8.8.8.8", Proto::Tcp, 443),
                    bytes_in: i as u64,
                    bytes_out: 1,
                });
            }
            rows.push(Row {
                ts: first - 1,
                key: key("a", "8.8.8.8", Proto::Tcp, 443),
                bytes_in: 999,
                bytes_out: 999,
            });
            rows.push(Row {
                ts: last + sp.bucket,
                key: key("a", "8.8.8.8", Proto::Tcp, 443),
                bytes_in: 999,
                bytes_out: 999,
            });
            let pts = graph_points(&rows, end, scale, &GraphFilter::default());
            assert_eq!(pts.len(), sp.buckets(), "{scale:?}");
            assert_eq!(pts.first().unwrap().ts, first);
            assert_eq!(pts.last().unwrap().ts, last);
            assert!(pts.last().unwrap().ts <= end && end < pts.last().unwrap().ts + sp.bucket);
            for (i, p) in pts.iter().enumerate() {
                assert_eq!(
                    (p.bytes_in, p.bytes_out),
                    (i as u64, 1),
                    "{scale:?} bucket {i}"
                );
                assert_eq!(p.ts - first, i as i64 * sp.bucket);
            }
        }
    }

    #[test]
    fn g2_coarse_rows_fill_the_bucket_holding_their_start() {
        // 3 h scale (1-minute buckets) fed with second rows: 60 seconds collapse into one point
        let rows: Vec<Row> = (0..120)
            .map(|s| Row {
                ts: T0 + s,
                key: key("a", "1.1.1.1", Proto::Tcp, 443),
                bytes_in: 1,
                bytes_out: 0,
            })
            .collect();
        let pts = graph_points(&rows, T0 + 119, GraphScale::Hours3, &GraphFilter::default());
        let n = pts.len();
        assert_eq!(pts[n - 1].bytes_in, 60);
        assert_eq!(pts[n - 2].bytes_in, 60);
        assert_eq!(pts[n - 3].bytes_in, 0);
    }

    #[test]
    fn g3_g4_g5_graph_filters() {
        let rows = vec![
            Row {
                ts: T0,
                key: key("a", "8.8.8.8", Proto::Udp, 53),
                bytes_in: 10,
                bytes_out: 1,
            },
            Row {
                ts: T0,
                key: key("a", "1.1.1.1", Proto::Tcp, 443),
                bytes_in: 20,
                bytes_out: 2,
            },
            Row {
                ts: T0,
                key: key("b", "1.1.1.1", Proto::Tcp, 443),
                bytes_in: 40,
                bytes_out: 4,
            },
        ];
        let at = |f: GraphFilter| {
            let p = graph_points(&rows, T0, GraphScale::Min5, &f);
            let l = p.last().unwrap();
            (l.bytes_in, l.bytes_out)
        };
        assert_eq!(at(GraphFilter::default()), (70, 7));
        let net = |net| GraphFilter {
            net,
            ..Default::default()
        };
        assert_eq!(at(net(NetFilter::Wan)), (70, 7));
        assert_eq!(at(net(NetFilter::Lan)), (0, 0));
        assert_eq!(
            at(GraphFilter {
                app: Some("a".into()),
                ..Default::default()
            }),
            (30, 3)
        );
        assert_eq!(
            at(GraphFilter {
                host: Some("1.1.1.1".into()),
                ..Default::default()
            }),
            (60, 6)
        );
        assert_eq!(
            at(GraphFilter {
                traffic_type: Some(TrafficType::Dns),
                ..Default::default()
            }),
            (10, 1)
        );
        assert_eq!(
            at(GraphFilter {
                app: Some("b".into()),
                traffic_type: Some(TrafficType::Https),
                host: Some("1.1.1.1".into()),
                net: NetFilter::Wan,
            }),
            (40, 4)
        );
        assert_eq!(
            at(GraphFilter {
                app: Some("zzz".into()),
                ..Default::default()
            }),
            (0, 0)
        );
    }

    #[test]
    fn g8_hover_lists_top_apps_and_more_count() {
        let rows: Vec<Row> = (0..8)
            .map(|i| Row {
                ts: T0,
                key: key(&format!("app{i}"), "8.8.8.8", Proto::Tcp, 443),
                bytes_in: (i + 1) * 100,
                bytes_out: 0,
            })
            .collect();
        let p = graph_points(&rows, T0, GraphScale::Min5, &GraphFilter::default());
        let l = p.last().unwrap();
        assert_eq!(l.top_apps.len(), TOP_APPS);
        assert_eq!(l.top_apps[0], ("app7".to_string(), 800, 0));
        assert_eq!(l.top_apps[4].0, "app3");
        assert_eq!(l.more_apps, 3);
        assert!(p[0].top_apps.is_empty() && p[0].more_apps == 0);
    }

    #[test]
    fn g1_g9_live_ring_samples_and_expiry() {
        let mut ring = LiveRing::new(300);
        let k1 = key("curl", "1.1.1.1", Proto::Tcp, 443);
        let k2 = key("edge", "2.2.2.2", Proto::Tcp, 443);
        ring.add(T0, &k1, 100, 10);
        ring.add(T0, &k1, 50, 5);
        ring.add(T0, &k2, 500, 0);
        let s = ring.sample(T0);
        assert_eq!((s.total_in, s.total_out), (650, 15));
        assert_eq!(
            s.per_app,
            vec![("edge".into(), 500, 0), ("curl".into(), 150, 15)]
        );
        // 300 s later the slot is reused and the old second is gone
        ring.add(T0 + 300, &k1, 1, 1);
        assert_eq!(ring.sample(T0).total_in, 0);
        assert_eq!(ring.sample(T0 + 300).total_in, 1);
        // samples older than the ring are dropped
        ring.add(T0 - 10, &k1, 9, 9);
        assert!(ring.rows(T0 - 20, T0).is_empty());
        assert_eq!(ring.rows(T0, T0 + 301).len(), 1);
    }

    /// The VM's clock ran 8 h fast until NTP corrected it: without clear() the ring keeps
    /// `newest` 8 h ahead and drops every new sample, so the live graph stays empty.
    #[test]
    fn live_ring_accepts_samples_again_after_the_clock_went_back() {
        let mut ring = LiveRing::new(300);
        let k = key("curl", "1.1.1.1", Proto::Tcp, 443);
        ring.add(T0 + 28_800, &k, 5, 5);
        ring.add(T0, &k, 100, 10);
        assert_eq!(
            ring.sample(T0).total_in,
            0,
            "dropped as older than the ring"
        );
        ring.clear();
        ring.add(T0, &k, 100, 10);
        assert_eq!(ring.sample(T0).total_in, 100);
        assert!(
            ring.rows(T0 + 1, i64::MAX).is_empty(),
            "no stale future seconds"
        );
    }

    #[test]
    fn aggregator_feeds_ring_and_minutes() {
        let mut a = Aggregator::new(600);
        let s = samples(T0, 180);
        for (t, k, i, o) in &s {
            a.add(*t, k, *i, *o);
        }
        let live = a.ring.rows(T0, T0 + 180);
        let minutes = a.minutes.drain();
        assert_eq!(sum(&live), sum(&minutes));
        assert_eq!(rollup(&live, MINUTE), minutes);
    }

    #[test]
    fn u4_u5_u6_usage_grouping_and_filters() {
        let rows = vec![
            Row {
                ts: T0,
                key: key("a", "8.8.8.8", Proto::Udp, 53),
                bytes_in: 10,
                bytes_out: 1,
            },
            Row {
                ts: T0 + 1,
                key: key("a", "93.1.1.1", Proto::Tcp, 443),
                bytes_in: 100,
                bytes_out: 20,
            },
            Row {
                ts: T0 + 2,
                key: key("b", "192.168.1.5", Proto::Tcp, 445),
                bytes_in: 1000,
                bytes_out: 300,
            },
            Row {
                ts: T0 + 3600,
                key: key("b", "93.1.1.1", Proto::Tcp, 443),
                bytes_in: 7,
                bytes_out: 7,
            },
        ];
        let q = |group, direction, net| UsageQuery {
            from: T0,
            to: T0 + 3600,
            group,
            direction,
            net,
            app: None,
        };
        let r = usage_from_rows(&rows, &q(UsageGroup::App, DirFilter::Both, NetFilter::Both));
        assert_eq!((r.total_in, r.total_out), (1110, 321));
        assert_eq!(
            r.entries.iter().map(|e| e.key.as_str()).collect::<Vec<_>>(),
            vec!["b", "a"]
        );
        let r = usage_from_rows(&rows, &q(UsageGroup::Host, DirFilter::Both, NetFilter::Wan));
        assert_eq!((r.total_in, r.total_out), (110, 21));
        assert_eq!(r.entries[0].key, "93.1.1.1");
        let r = usage_from_rows(
            &rows,
            &q(UsageGroup::TrafficType, DirFilter::Out, NetFilter::Both),
        );
        assert_eq!((r.total_in, r.total_out), (0, 321));
        let names: Vec<_> = r.entries.iter().map(|e| e.key.as_str()).collect();
        assert_eq!(names, vec!["File sharing (SMB)", "HTTPS", "DNS"]);
        let r = usage_from_rows(&rows, &q(UsageGroup::App, DirFilter::In, NetFilter::Lan));
        assert_eq!((r.total_in, r.total_out), (1000, 0));
        let mut qa = q(UsageGroup::Host, DirFilter::Both, NetFilter::Both);
        qa.app = Some("a".into());
        assert_eq!(usage_from_rows(&rows, &qa).entries.len(), 2);
    }
}
