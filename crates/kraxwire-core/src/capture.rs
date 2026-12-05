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
            host: self
                .remote
                .map(|ip| ip.to_string())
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

/// Parse the DNS-Client `QueryResults` string ("1.2.3.4;2606:...;") into addresses.
pub fn parse_dns_results(s: &str) -> Vec<IpAddr> {
    s.split([';', ','])
        .filter_map(|part| {
            let part = part.trim().trim_end_matches('\0');
            // Scoped IPv6 literals ("fe80::1%12") are not routable here; drop the scope.
            let part = part.split('%').next().unwrap_or(part);
            part.parse().ok()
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
            self.by_ip.entry(ip).or_insert_with(|| name.clone());
        }
    }
    pub fn get(&self, ip: IpAddr) -> Option<&str> {
        self.by_ip.get(&ip).map(String::as_str)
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
}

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

    /// The cached app of `pid`, if it was resolved (no resolver call).
    pub fn peek(&self, pid: u32) -> Option<&str> {
        self.map.get(&pid).map(|p| p.app.as_str())
    }

    /// Drop a cached entry (process start/stop event), so a reused PID is re-resolved.
    pub fn forget(&mut self, pid: u32) {
        self.map.remove(&pid);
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

    pub fn on_process_start(&mut self, pid: u32) {
        self.procs.forget(pid);
    }

    pub fn on_process_stop(&mut self, pid: u32) {
        self.procs.forget(pid);
    }

    /// App key last resolved for `pid`, used to end temporary Ask answers on app exit.
    pub fn app_for_pid(&self, pid: u32) -> Option<String> {
        self.procs.peek(pid).map(str::to_owned)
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
    fn app_for_pid_peeks_the_resolved_process() {
        let c = FakeClock::at(1_000);
        let mut cap = Capture::new(c, 300);
        let mut r = resolver();
        assert_eq!(cap.app_for_pid(100), None);
        cap.on_net_event(
            &ev(
                1_000,
                100,
                Direction::Out,
                Ipv4Addr::new(1, 1, 1, 1),
                443,
                1,
            ),
            &mut r,
        );
        assert_eq!(cap.app_for_pid(100).as_deref(), Some(r"c:\tools\curl.exe"));
        cap.on_process_stop(100);
        assert_eq!(cap.app_for_pid(100), None);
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
        cap.on_process_start(7);
        cap.on_net_event(
            &ev(0, 7, Direction::Out, Ipv4Addr::new(1, 1, 1, 1), 80, 1),
            &mut r,
        );
        assert_eq!(n.load(Ordering::SeqCst), 2);
        cap.on_process_stop(7);
        assert!(cap.procs.is_empty());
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
