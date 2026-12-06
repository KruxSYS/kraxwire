//! Capture pipeline: turn per-connection ETW samples into aggregated traffic rows.
//!
//! The platform layer (`kraxwire-win`) produces [`NetEvent`]s and answers [`ProcResolver`]
//! lookups; everything here is pure and unit-tested on Linux.

use std::collections::HashMap;
use std::net::IpAddr;

use crate::aggregate::Aggregator;
use crate::clock::SharedClock;
use crate::model::{Direction, LiveSample, Proto, ResolvedProc, Row, RowKey, SYSTEM_APP};

/// One ETW send/receive sample (Kernel-Network DataSent/DataReceived).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetEvent {
    /// Unix seconds.
    pub ts: i64,
    pub pid: u32,
    pub proto: Proto,
    pub direction: Direction,
    /// Remote endpoint; `None` when the event did not carry one.
    pub remote: Option<IpAddr>,
    pub remote_port: u16,
    pub size: u64,
}

impl NetEvent {
    pub fn row_key(&self, app: String) -> RowKey {
        RowKey {
            app,
            // Canonical form: an IPv4-mapped IPv6 address (dual-stack socket) is keyed as
            // the IPv4 address, the same key the DNS answers use.
            host: self
                .remote
                .map(|ip| ip.to_canonical().to_string())
                .unwrap_or_else(|| "0.0.0.0".into()),
            proto: self.proto,
            rport: self.remote_port,
        }
    }
}

/// Kernel-Network provider event ID → (protocol, direction).
///
/// 10/11 TCP v4 send/receive, 12/13 TCP v6, 14/15 UDP v4, 16/17 UDP v6.
pub fn net_event_kind(id: u16) -> Option<(Proto, Direction)> {
    Some(match id {
        10 | 12 => (Proto::Tcp, Direction::Out),
        11 | 13 => (Proto::Tcp, Direction::In),
        14 | 16 => (Proto::Udp, Direction::Out),
        15 | 17 => (Proto::Udp, Direction::In),
        _ => return None,
    })
}

/// Parse the DNS-Client `QueryResults` string into addresses.
///
/// In the real-time ETW stream Windows writes IPv4 answers as IPv4-mapped IPv6 and includes
/// CNAME entries, e.g. `type: 5 pki-goog.l.google.com;::ffff:142.250.151.94;` (seen on the
/// Windows 11 VM; the event *log* renders the same field as plain `142.250.151.94;`).
/// Addresses are returned canonical (`::ffff:a.b.c.d` → `a.b.c.d`) so they match the IPv4
/// keys of the traffic rows; CNAME entries are skipped.
pub fn parse_dns_results(s: &str) -> Vec<IpAddr> {
    s.split([';', ','])
        .filter_map(|part| {
            let part = part.trim().trim_end_matches('\0');
            // Scoped IPv6 literals ("fe80::1%12") are not routable here; drop the scope.
            let part = part.split('%').next().unwrap_or(part);
            part.parse::<IpAddr>().ok().map(|ip| ip.to_canonical())
        })
        .collect()
}

/// Resolves a PID to an executable. Implemented in `kraxwire-win` with
/// `QueryFullProcessImageNameW`; tests use a fake.
pub trait ProcResolver {
    fn resolve(&mut self, pid: u32) -> Option<ResolvedProc>;
}

/// DNS answer cache fed by the DNS-Client ETW provider (IP → queried name).
#[derive(Debug, Default)]
pub struct DnsCache {
    by_ip: HashMap<IpAddr, String>,
}

impl DnsCache {
    pub fn insert(&mut self, name: &str, ips: impl IntoIterator<Item = IpAddr>) {
        let name = name.trim_end_matches('.').to_ascii_lowercase();
        if name.is_empty() {
            return;
        }
        for ip in ips {
            self.by_ip
                .entry(ip.to_canonical())
                .or_insert_with(|| name.clone());
        }
    }
    pub fn get(&self, ip: IpAddr) -> Option<&str> {
        self.by_ip.get(&ip.to_canonical()).map(String::as_str)
    }
    pub fn len(&self) -> usize {
        self.by_ip.len()
    }
    pub fn is_empty(&self) -> bool {
        self.by_ip.is_empty()
    }
}

/// PID → process cache with start-time invalidation (PIDs are reused).
#[derive(Debug, Default)]
pub struct ProcCache {
    map: HashMap<u32, ResolvedProc>,
    /// PIDs whose process has stopped, with the stop time. Their mapping is kept for
    /// [`STOPPED_GRACE`] because ETW can deliver a process's last network events after its
    /// stop event.
    stopped: HashMap<u32, i64>,
}

/// How long a stopped process's PID keeps its app mapping.
pub const STOPPED_GRACE: i64 = 120;

impl ProcCache {
    /// Look up `pid`, calling the resolver only when the PID is unknown.
    pub fn get(&mut self, pid: u32, resolver: &mut dyn ProcResolver) -> String {
        if let Some(p) = self.map.get(&pid) {
            return p.app.clone();
        }
        match resolver.resolve(pid) {
            Some(p) => {
                let app = p.app.clone();
                self.map.insert(pid, p);
                app
            }
            None => {
                if pid == 4 {
                    SYSTEM_APP.to_string()
                } else {
                    "unknown".to_string()
                }
            }
        }
    }

    /// Drop a cached entry, so the PID is re-resolved on its next use.
    pub fn forget(&mut self, pid: u32) {
        self.map.remove(&pid);
        self.stopped.remove(&pid);
    }

    /// A process started: remember its image right away (a short-lived process may be gone
    /// before its first network event is processed), or forget a reused PID.
    pub fn started(&mut self, pid: u32, image: Option<ResolvedProc>) {
        self.stopped.remove(&pid);
        match image {
            Some(p) => {
                self.map.insert(pid, p);
            }
            None => {
                self.map.remove(&pid);
            }
        }
    }

    /// A process stopped: keep its mapping for late events, drop mappings stopped long ago.
    pub fn stopped(&mut self, pid: u32, now: i64) {
        self.stopped.insert(pid, now);
        if self.stopped.len() > 64 {
            let old: Vec<u32> = self
                .stopped
                .iter()
                .filter(|(_, t)| now - **t > STOPPED_GRACE)
                .map(|(p, _)| *p)
                .collect();
            for p in old {
                self.stopped.remove(&p);
                self.map.remove(&p);
            }
        }
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }
}

/// Aggregates capture events into the live ring and minute buckets.
pub struct Capture {
    clock: SharedClock,
    aggregator: Aggregator,
    procs: ProcCache,
    dns: DnsCache,
    events: u64,
}

impl Capture {
    pub fn new(clock: SharedClock, ring_seconds: usize) -> Capture {
        Capture {
            clock,
            aggregator: Aggregator::new(ring_seconds),
            procs: ProcCache::default(),
            dns: DnsCache::default(),
            events: 0,
        }
    }

    pub fn on_net_event(&mut self, ev: &NetEvent, resolver: &mut dyn ProcResolver) {
        if ev.size == 0 {
            return;
        }
        let app = self.procs.get(ev.pid, resolver);
        let key = ev.row_key(app);
        let (bin, bout) = match ev.direction {
            Direction::In => (ev.size, 0),
            Direction::Out => (0, ev.size),
        };
        self.aggregator.add(ev.ts, &key, bin, bout);
        self.events += 1;
    }

    /// Process start (Kernel-Process): `image` is the resolved executable when the event
    /// carried one.
    pub fn on_process_start(&mut self, pid: u32, image: Option<ResolvedProc>) {
        self.procs.started(pid, image);
    }

    pub fn on_process_stop(&mut self, pid: u32) {
        let now = self.clock.now();
        self.procs.stopped(pid, now);
    }

    pub fn on_dns(&mut self, and: &crate::model::DnsAnswer) {
        self.dns.insert(&and.name, and.ips.iter().copied());
        // Persisting the names is the service's job; expose a snapshot for it.
    }

    pub fn dns(&self) -> &DnsCache {
        &self.dns
    }

    /// Live sample of the last complete second.
    pub fn sample(&self, ts: i64) -> LiveSample {
        self.aggregator.ring.sample(ts)
    }

    pub fn now(&self) -> i64 {
        self.clock.now()
    }

    /// The wall clock went back: restart the live ring (see [`LiveRing::clear`]).
    ///
    /// [`LiveRing::clear`]: crate::aggregate::LiveRing::clear
    pub fn clock_went_back(&mut self) {
        self.aggregator.ring.clear();
    }

    /// Rows still in the live ring for `[from, to)` (5-minute graph).
    pub fn rows(&self, from: i64, to: i64) -> Vec<Row> {
        self.aggregator.ring.rows(from, to)
    }

    /// Minute rows accumulated since the last drain.
    pub fn drain_minutes(&mut self) -> Vec<Row> {
        self.aggregator.minutes.drain()
    }

    pub fn events(&self) -> u64 {
        self.events
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::FakeClock;
    use std::net::{Ipv4Addr, Ipv6Addr};

    struct FakeResolver(HashMap<u32, ResolvedProc>);
    impl ProcResolver for FakeResolver {
        fn resolve(&mut self, pid: u32) -> Option<ResolvedProc> {
            self.0.get(&pid).cloned()
        }
    }

    fn proc_at(path: &str, start: i64) -> ResolvedProc {
        ResolvedProc {
            app: path.to_string(),
            name: path.rsplit('\\').next().unwrap_or(path).to_string(),
            start_time: start,
        }
    }

    fn resolver() -> FakeResolver {
        let mut m = HashMap::new();
        m.insert(100, proc_at(r"c:\tools\curl.exe", 10));
        m.insert(200, proc_at(r"c:\windows\system32\svchost.exe", 20));
        FakeResolver(m)
    }

    fn ev(ts: i64, pid: u32, d: Direction, ip: Ipv4Addr, port: u16, size: u64) -> NetEvent {
        NetEvent {
            ts,
            pid,
            proto: Proto::Tcp,
            direction: d,
            remote: Some(IpAddr::V4(ip)),
            remote_port: port,
            size,
        }
    }

    #[test]
    fn short_lived_process_is_attributed_from_its_start_event() {
        let c = FakeClock::at(1_000);
        let mut cap = Capture::new(c.clone(), 300);
        // The resolver knows nothing: the process has already exited.
        let mut gone = FakeResolver(HashMap::new());
        cap.on_process_start(700, Some(proc_at(r"c:\t\a1test.exe", 1_000)));
        cap.on_net_event(
            &ev(
                1_000,
                700,
                Direction::Out,
                Ipv4Addr::new(1, 1, 1, 1),
                443,
                100,
            ),
            &mut gone,
        );
        // Its stop event arrives before its last receive event.
        cap.on_process_stop(700);
        cap.on_net_event(
            &ev(
                1_000,
                700,
                Direction::In,
                Ipv4Addr::new(1, 1, 1, 1),
                443,
                900,
            ),
            &mut gone,
        );
        c.advance(60);
        let rows = cap.drain_minutes();
        let a: u64 = rows
            .iter()
            .filter(|r| r.key.app == r"c:\t\a1test.exe")
            .map(|r| r.bytes_in + r.bytes_out)
            .sum();
        assert_eq!(a, 1000);
        assert!(rows.iter().all(|r| r.key.app != "unknown"));
        // PID reuse: a new start replaces the mapping.
        cap.on_process_start(700, Some(proc_at(r"c:\t\other.exe", 1_100)));
        cap.on_net_event(
            &ev(
                1_100,
                700,
                Direction::Out,
                Ipv4Addr::new(1, 1, 1, 1),
                443,
                5,
            ),
            &mut gone,
        );
        c.advance(60);
        assert!(cap
            .drain_minutes()
            .iter()
            .any(|r| r.key.app == r"c:\t\other.exe"));
    }

    #[test]
    fn stopped_pids_are_pruned_after_the_grace_period() {
        let mut pc = ProcCache::default();
        let mut gone = FakeResolver(HashMap::new());
        for pid in 0..70u32 {
            pc.started(pid, Some(proc_at(r"c:\t\x.exe", 0)));
            pc.stopped(pid, 0);
        }
        assert_eq!(pc.get(5, &mut gone), r"c:\t\x.exe", "kept within the grace");
        pc.started(500, Some(proc_at(r"c:\t\y.exe", 0)));
        pc.stopped(500, STOPPED_GRACE + 1);
        assert_eq!(pc.get(5, &mut gone), "unknown", "pruned after the grace");
        assert_eq!(pc.get(500, &mut gone), r"c:\t\y.exe");
    }

    #[test]
    fn attributes_bytes_to_the_executable_and_direction() {
        let c = FakeClock::at(1_000);
        let mut cap = Capture::new(c.clone(), 300);
        let mut r = resolver();
        cap.on_net_event(
            &ev(
                1_000,
                100,
                Direction::Out,
                Ipv4Addr::new(1, 1, 1, 1),
                443,
                500,
            ),
            &mut r,
        );
        cap.on_net_event(
            &ev(
                1_000,
                100,
                Direction::In,
                Ipv4Addr::new(1, 1, 1, 1),
                443,
                900,
            ),
            &mut r,
        );
        cap.on_net_event(
            &ev(
                1_001,
                200,
                Direction::In,
                Ipv4Addr::new(10, 0, 0, 5),
                53,
                60,
            ),
            &mut r,
        );
        let s = cap.sample(1_000);
        assert_eq!(s.total_in, 900);
        assert_eq!(s.total_out, 500);
        assert_eq!(s.per_app[0], (r"c:\tools\curl.exe".into(), 900, 500));

        let rows = cap.drain_minutes();
        assert_eq!(rows.len(), 2);
        let curl = rows
            .iter()
            .find(|r| r.key.app.ends_with("curl.exe"))
            .unwrap();
        assert_eq!(curl.ts, 960, "minute bucket");
        assert_eq!((curl.key.host.as_str(), curl.key.rport), ("1.1.1.1", 443));
        assert_eq!((curl.bytes_in, curl.bytes_out), (900, 500));
        assert_eq!(cap.events(), 3);
    }

    #[test]
    fn unknown_pids_are_grouped_and_pid_4_is_system() {
        let c = FakeClock::at(0);
        let mut cap = Capture::new(c, 60);
        let mut r = resolver();
        cap.on_net_event(
            &ev(0, 999, Direction::Out, Ipv4Addr::new(8, 8, 8, 8), 53, 3),
            &mut r,
        );
        cap.on_net_event(
            &ev(0, 4, Direction::In, Ipv4Addr::new(8, 8, 8, 8), 53, 7),
            &mut r,
        );
        let rows = cap.drain_minutes();
        let apps: Vec<_> = rows.iter().map(|r| r.key.app.as_str()).collect();
        assert!(apps.contains(&"unknown"));
        assert!(apps.contains(&SYSTEM_APP));
    }

    #[test]
    fn resolver_is_called_once_per_pid_until_the_pid_is_forgotten() {
        use std::sync::atomic::{AtomicU32, Ordering};
        use std::sync::Arc;
        struct Counting(Arc<AtomicU32>);
        impl ProcResolver for Counting {
            fn resolve(&mut self, _pid: u32) -> Option<ResolvedProc> {
                self.0.fetch_add(1, Ordering::SeqCst);
                Some(proc_at(r"c:\a.exe", 1))
            }
        }
        let n = Arc::new(AtomicU32::new(0));
        let mut cap = Capture::new(FakeClock::at(0), 60);
        let mut r = Counting(n.clone());
        for _ in 0..10 {
            cap.on_net_event(
                &ev(0, 7, Direction::Out, Ipv4Addr::new(1, 1, 1, 1), 80, 1),
                &mut r,
            );
        }
        assert_eq!(n.load(Ordering::SeqCst), 1);
        // A start event without an image forgets the reused PID: resolved again.
        cap.on_process_start(7, None);
        cap.on_net_event(
            &ev(0, 7, Direction::Out, Ipv4Addr::new(1, 1, 1, 1), 80, 1),
            &mut r,
        );
        assert_eq!(n.load(Ordering::SeqCst), 2);
        // A stop keeps the mapping for late events (no new resolve).
        cap.on_process_stop(7);
        cap.on_net_event(
            &ev(0, 7, Direction::Out, Ipv4Addr::new(1, 1, 1, 1), 80, 1),
            &mut r,
        );
        assert_eq!(n.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn ipv6_and_udp_are_keys_distinct_from_tcp() {
        let c = FakeClock::at(0);
        let mut cap = Capture::new(c, 60);
        let mut r = resolver();
        cap.on_net_event(
            &NetEvent {
                ts: 0,
                pid: 100,
                proto: Proto::Udp,
                direction: Direction::Out,
                remote: Some(IpAddr::V6(Ipv6Addr::LOCALHOST)),
                remote_port: 53,
                size: 11,
            },
            &mut r,
        );
        let rows = cap.drain_minutes();
        assert_eq!(rows[0].key.host, "::1");
        assert_eq!(rows[0].key.proto, Proto::Udp);
    }

    #[test]
    fn kernel_network_event_ids_map_to_proto_and_direction() {
        assert_eq!(net_event_kind(10), Some((Proto::Tcp, Direction::Out)));
        assert_eq!(net_event_kind(11), Some((Proto::Tcp, Direction::In)));
        assert_eq!(net_event_kind(12), Some((Proto::Tcp, Direction::Out)));
        assert_eq!(net_event_kind(13), Some((Proto::Tcp, Direction::In)));
        assert_eq!(net_event_kind(14), Some((Proto::Udp, Direction::Out)));
        assert_eq!(net_event_kind(15), Some((Proto::Udp, Direction::In)));
        assert_eq!(net_event_kind(16), Some((Proto::Udp, Direction::Out)));
        assert_eq!(net_event_kind(17), Some((Proto::Udp, Direction::In)));
        assert_eq!(net_event_kind(1), None);
        assert_eq!(net_event_kind(3008), None);
    }

    #[test]
    fn dns_results_parse_v4_v6_and_garbage() {
        let got = parse_dns_results("93.184.216.34;2606:2800:220:1:248:1893:25c8:1946;");
        assert_eq!(got.len(), 2);
        assert!(got.contains(&IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))));
        assert!(got.contains(&"2606:2800:220:1:248:1893:25c8:1946".parse().unwrap()));
        assert_eq!(parse_dns_results(""), Vec::<IpAddr>::new());
        assert_eq!(parse_dns_results("not-an-ip;fe80::1%12").len(), 1);
    }

    /// The real-time ETW format seen on the Windows 11 VM: IPv4 answers as IPv4-mapped IPv6
    /// plus CNAME entries. They must come back as plain IPv4, the traffic rows' key.
    #[test]
    fn dns_results_from_the_etw_stream_are_canonical_ipv4() {
        let got = parse_dns_results(
            "type: 5 e5.i.lencr.org.edgekey.net;type: 5 e192961.dscx.akamaiedge.net;\
             ::ffff:2.22.228.49;::ffff:2.22.228.34;",
        );
        let want: Vec<IpAddr> = vec![
            "2.22.228.49".parse().unwrap(),
            "2.22.228.34".parse().unwrap(),
        ];
        assert_eq!(got, want);
        // a real IPv6 answer stays IPv6
        assert_eq!(
            parse_dns_results("2606:4700::6812:1a88;")[0].to_string(),
            "2606:4700::6812:1a88"
        );
        // and a dual-stack socket's mapped remote address keys the row as IPv4
        let ev = NetEvent {
            ts: 0,
            pid: 1,
            proto: Proto::Tcp,
            direction: Direction::In,
            remote: Some("::ffff:2.22.228.49".parse().unwrap()),
            remote_port: 443,
            size: 1,
        };
        assert_eq!(ev.row_key("a".into()).host, "2.22.228.49");
        let mut cache = DnsCache::default();
        cache.insert("Example.org.", ["::ffff:2.22.228.49".parse().unwrap()]);
        assert_eq!(
            cache.get("2.22.228.49".parse().unwrap()),
            Some("example.org")
        );
    }

    #[test]
    fn dns_cache_maps_ips_to_names() {
        let mut d = DnsCache::default();
        d.insert(
            "Example.COM.",
            [IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))],
        );
        assert_eq!(
            d.get(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))),
            Some("example.com")
        );
        d.insert("later.test", [IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))]);
        assert_eq!(
            d.get(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))),
            Some("example.com"),
            "first name wins"
        );
        assert_eq!(d.len(), 1);
    }
}
