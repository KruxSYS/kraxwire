//! Port/protocol → traffic type (GlassWire's "Traffic" graph filter and "Traffic Type" usage tab).

use serde::{Deserialize, Serialize};

use crate::model::Proto;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum TrafficType {
    Http,
    Https,
    Quic,
    Dns,
    Dhcp,
    Ntp,
    Mail,
    Ssh,
    Rdp,
    Smb,
    Ftp,
    LocalDiscovery,
    Other,
}

impl TrafficType {
    pub const ALL: [TrafficType; 13] = [
        TrafficType::Http,
        TrafficType::Https,
        TrafficType::Quic,
        TrafficType::Dns,
        TrafficType::Dhcp,
        TrafficType::Ntp,
        TrafficType::Mail,
        TrafficType::Ssh,
        TrafficType::Rdp,
        TrafficType::Smb,
        TrafficType::Ftp,
        TrafficType::LocalDiscovery,
        TrafficType::Other,
    ];

    pub fn name(self) -> &'static str {
        match self {
            TrafficType::Http => "HTTP",
            TrafficType::Https => "HTTPS",
            TrafficType::Quic => "QUIC",
            TrafficType::Dns => "DNS",
            TrafficType::Dhcp => "DHCP",
            TrafficType::Ntp => "NTP",
            TrafficType::Mail => "Mail",
            TrafficType::Ssh => "SSH",
            TrafficType::Rdp => "Remote Desktop",
            TrafficType::Smb => "File sharing (SMB)",
            TrafficType::Ftp => "FTP",
            TrafficType::LocalDiscovery => "Local discovery",
            TrafficType::Other => "Other",
        }
    }

    pub fn from_name(s: &str) -> Option<TrafficType> {
        TrafficType::ALL
            .into_iter()
            .find(|t| t.name().eq_ignore_ascii_case(s) || format!("{t:?}").eq_ignore_ascii_case(s))
    }
}

/// Classify by protocol and *remote* port.
pub fn classify(proto: Proto, rport: u16) -> TrafficType {
    use TrafficType::*;
    match (proto, rport) {
        (Proto::Tcp, 80 | 8080) => Http,
        (Proto::Tcp, 443 | 8443) => Https,
        (Proto::Udp, 443) => Quic,
        (_, 53) | (Proto::Tcp, 853) => Dns,
        (Proto::Udp, 67 | 68 | 546 | 547) => Dhcp,
        (Proto::Udp, 123) => Ntp,
        (Proto::Tcp, 25 | 110 | 143 | 465 | 587 | 993 | 995) => Mail,
        (Proto::Tcp, 22) => Ssh,
        (_, 3389) => Rdp,
        (Proto::Tcp, 445 | 139) | (Proto::Udp, 137 | 138) => Smb,
        (Proto::Tcp, 20 | 21) => Ftp,
        (Proto::Udp, 5353 | 5355 | 1900 | 3702) => LocalDiscovery,
        _ => Other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn g4_u3_classification() {
        assert_eq!(classify(Proto::Tcp, 443), TrafficType::Https);
        assert_eq!(classify(Proto::Udp, 443), TrafficType::Quic);
        assert_eq!(classify(Proto::Tcp, 80), TrafficType::Http);
        assert_eq!(classify(Proto::Udp, 53), TrafficType::Dns);
        assert_eq!(classify(Proto::Tcp, 53), TrafficType::Dns);
        assert_eq!(classify(Proto::Udp, 123), TrafficType::Ntp);
        assert_eq!(classify(Proto::Udp, 5353), TrafficType::LocalDiscovery);
        assert_eq!(classify(Proto::Tcp, 445), TrafficType::Smb);
        assert_eq!(classify(Proto::Tcp, 50000), TrafficType::Other);
        assert_eq!(classify(Proto::Other, 0), TrafficType::Other);
    }
    #[test]
    fn names_round_trip() {
        for t in TrafficType::ALL {
            assert_eq!(TrafficType::from_name(t.name()), Some(t));
        }
        assert_eq!(TrafficType::from_name("https"), Some(TrafficType::Https));
        assert_eq!(TrafficType::from_name("nope"), None);
    }
}
