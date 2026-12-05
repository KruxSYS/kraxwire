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

#[cfg(test)]
mod tests {
    use super::*;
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
