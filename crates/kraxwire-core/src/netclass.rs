//! Remote address classification: WAN vs LAN (GlassWire's "Connection type" WAN / LAN).

use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum NetClass {
    Loopback,
    Lan,
    Wan,
}

/// Which connection types a query includes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
pub enum NetFilter {
    Wan,
    Lan,
    #[default]
    Both,
}

impl NetFilter {
    /// Loopback counts as LAN.
    pub fn accepts(self, c: NetClass) -> bool {
        match self {
            NetFilter::Both => true,
            NetFilter::Wan => c == NetClass::Wan,
            NetFilter::Lan => c != NetClass::Wan,
        }
    }
}

fn v4(a: Ipv4Addr) -> NetClass {
    let o = a.octets();
    if a.is_loopback() {
        NetClass::Loopback
    } else if a.is_private()
        || a.is_link_local()
        || a.is_multicast()
        || a.is_broadcast()
        || a.is_unspecified()
        || (o[0] == 100 && (o[1] & 0xC0) == 64)
    {
        // RFC1918, 169.254/16, 224/4, 255.255.255.255, 0.0.0.0, CGNAT 100.64/10
        NetClass::Lan
    } else {
        NetClass::Wan
    }
}

fn v6(a: Ipv6Addr) -> NetClass {
    if a.is_loopback() {
        return NetClass::Loopback;
    }
    if let Some(m) = a.to_ipv4_mapped() {
        return v4(m);
    }
    let s = a.segments()[0];
    if a.is_unspecified() || a.is_multicast() || (s & 0xffc0) == 0xfe80 || (s & 0xfe00) == 0xfc00 {
        NetClass::Lan // link-local fe80::/10, ULA fc00::/7
    } else {
        NetClass::Wan
    }
}

pub fn classify(ip: IpAddr) -> NetClass {
    match ip {
        IpAddr::V4(a) => v4(a),
        IpAddr::V6(a) => v6(a),
    }
}

/// Classify textual addresses; unparsable text counts as WAN.
pub fn classify_str(ip: &str) -> NetClass {
    ip.parse().map(classify).unwrap_or(NetClass::Wan)
}

/// Remote networks "Allow all local connections" permits (1.2.0), as (network, prefix).
/// The WFP `LocalPermit` filters are built from exactly these lists.
pub const LOCAL_V4: [(Ipv4Addr, u8); 7] = [
    (Ipv4Addr::new(127, 0, 0, 0), 8),
    (Ipv4Addr::new(10, 0, 0, 0), 8),
    (Ipv4Addr::new(172, 16, 0, 0), 12),
    (Ipv4Addr::new(192, 168, 0, 0), 16),
    (Ipv4Addr::new(169, 254, 0, 0), 16),
    (Ipv4Addr::new(224, 0, 0, 0), 4),
    (Ipv4Addr::new(255, 255, 255, 255), 32),
];
pub const LOCAL_V6: [(Ipv6Addr, u8); 4] = [
    (Ipv6Addr::LOCALHOST, 128),
    (Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10),
    (Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0), 7),
    (Ipv6Addr::new(0xff00, 0, 0, 0, 0, 0, 0, 0), 8),
];

fn in_v4(a: Ipv4Addr, (net, len): (Ipv4Addr, u8)) -> bool {
    let mask = if len == 0 { 0 } else { u32::MAX << (32 - len) };
    u32::from(a) & mask == u32::from(net) & mask
}

fn in_v6(a: Ipv6Addr, (net, len): (Ipv6Addr, u8)) -> bool {
    let mask = if len == 0 {
        0
    } else {
        u128::MAX << (128 - len)
    };
    u128::from(a) & mask == u128::from(net) & mask
}

/// Whether a remote address is in [`LOCAL_V4`] / [`LOCAL_V6`] (IPv4-mapped IPv6 counts as v4).
pub fn is_local(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => LOCAL_V4.iter().any(|n| in_v4(a, *n)),
        IpAddr::V6(a) => match a.to_ipv4_mapped() {
            Some(m) => is_local(IpAddr::V4(m)),
            None => LOCAL_V6.iter().any(|n| in_v6(a, *n)),
        },
    }
}

/// [`is_local`] for `ip`, `ip:port` or `[v6]:port` text; unparsable text is not local.
pub fn is_local_str(remote: &str) -> bool {
    let host = if let Some(rest) = remote.strip_prefix('[') {
        rest.split(']').next().unwrap_or("")
    } else if remote.matches(':').count() == 1 {
        remote.split(':').next().unwrap_or("")
    } else {
        remote
    };
    host.parse().map(is_local).unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn local_networks_for_allow_all_local() {
        for ip in [
            "127.0.0.1",
            "10.9.8.7",
            "172.16.0.1",
            "172.31.255.255",
            "192.168.1.20:445",
            "169.254.1.1",
            "224.0.0.251",
            "239.255.255.250:1900",
            "255.255.255.255",
            "::1",
            "[fe80::1]:5353",
            "fd00::5",
            "ff02::fb",
            "::ffff:192.168.0.5",
        ] {
            assert!(is_local_str(ip), "{ip} is local");
        }
        for ip in [
            "8.8.8.8",
            "172.32.0.1",
            "100.64.0.1",
            "192.169.0.1:443",
            "[2606:4700::1111]:443",
            "fec0::1",
            "garbage",
        ] {
            assert!(!is_local_str(ip), "{ip} is not local");
        }
    }
    #[test]
    fn u6_wan_lan_classification() {
        for (ip, c) in [
            ("127.0.0.1", NetClass::Loopback),
            ("::1", NetClass::Loopback),
            ("10.1.2.3", NetClass::Lan),
            ("172.16.0.1", NetClass::Lan),
            ("172.32.0.1", NetClass::Wan),
            ("192.168.1.1", NetClass::Lan),
            ("169.254.3.4", NetClass::Lan),
            ("224.0.0.251", NetClass::Lan),
            ("100.64.0.1", NetClass::Lan),
            ("100.128.0.1", NetClass::Wan),
            ("8.8.8.8", NetClass::Wan),
            ("fe80::1", NetClass::Lan),
            ("fd12::1", NetClass::Lan),
            ("ff02::fb", NetClass::Lan),
            ("2606:4700::1111", NetClass::Wan),
            ("::ffff:192.168.0.5", NetClass::Lan),
            ("garbage", NetClass::Wan),
        ] {
            assert_eq!(classify_str(ip), c, "{ip}");
        }
    }
    #[test]
    fn net_filter() {
        assert!(NetFilter::Lan.accepts(NetClass::Loopback));
        assert!(!NetFilter::Wan.accepts(NetClass::Lan));
        assert!(NetFilter::Both.accepts(NetClass::Wan));
    }
}
