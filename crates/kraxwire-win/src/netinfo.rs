//! Connection tables (`GetExtendedTcpTable` / `GetExtendedUdpTable`) and adapter totals
//! (`GetIfTable2`).

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

use kraxwire_core::model::{Connection, Proto};
use windows::Win32::NetworkManagement::IpHelper::{
    FreeMibTable, GetExtendedTcpTable, GetExtendedUdpTable, GetIfTable2, MIB_IF_TABLE2,
    MIB_TCP6ROW_OWNER_PID, MIB_TCPROW_OWNER_PID, MIB_UDP6ROW_OWNER_PID, MIB_UDPROW_OWNER_PID,
    TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
};
use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6};

/// MIB_IF_TYPE_LOOPBACK: the loopback pseudo-adapter, whose counters must not be counted.
const IF_TYPE_LOOPBACK: u32 = 24;

fn v4_addr(raw: u32) -> Ipv4Addr {
    // The MIB stores the address in network byte order in a DWORD.
    Ipv4Addr::from(raw.to_ne_bytes())
}

fn mib_port(raw: u32) -> u16 {
    u16::from_be((raw & 0xffff) as u16)
}

fn v4_sock(addr: u32, port: u32) -> String {
    SocketAddr::new(v4_addr(addr).into(), mib_port(port)).to_string()
}

fn v6_sock(addr: &[u8; 16], scope: u32, port: u32) -> String {
    let ip = Ipv6Addr::from(*addr);
    if scope == 0 {
        SocketAddr::new(ip.into(), mib_port(port)).to_string()
    } else {
        format!("[{ip}%{scope}]:{}", mib_port(port))
    }
}

fn tcp_state_name(state: u32) -> &'static str {
    match state {
        1 => "Closed",
        2 => "Listen",
        3 => "SynSent",
        4 => "SynReceived",
        5 => "Established",
        6 => "FinWait1",
        7 => "FinWait2",
        8 => "CloseWait",
        9 => "Closing",
        10 => "LastAck",
        11 => "TimeWait",
        12 => "DeleteTcb",
        _ => "Unknown",
    }
}

/// Fetch a table via the usual "call twice, grow the buffer" pattern.
fn query_table(mut call: impl FnMut(*mut core::ffi::c_void, *mut u32) -> u32) -> Option<Vec<u8>> {
    let mut size = 0u32;
    let first = call(std::ptr::null_mut(), &mut size);
    // ERROR_INSUFFICIENT_BUFFER (122) is expected; an empty table returns 0 with size 0.
    if first != 0 && first != 122 {
        return None;
    }
    if size == 0 {
        return Some(Vec::new());
    }
    loop {
        let mut buf = vec![0u8; size as usize];
        let rc = call(buf.as_mut_ptr() as *mut _, &mut size);
        if rc == 0 {
            return Some(buf);
        }
        if rc != 122 {
            return None;
        }
        // The table grew between the calls: retry with the new size.
    }
}

pub fn tcp_connections() -> Vec<Connection> {
    let mut out = Vec::new();
    if let Some(buf) = query_table(|p, s| unsafe {
        GetExtendedTcpTable(
            (!p.is_null()).then_some(p),
            s,
            false,
            AF_INET.0 as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        )
    }) {
        if buf.len() >= 4 {
            let n = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
            let rows = unsafe {
                std::slice::from_raw_parts(buf.as_ptr().add(4) as *const MIB_TCPROW_OWNER_PID, n)
            };
            for r in rows {
                out.push(Connection {
                    app: String::new(),
                    pid: r.dwOwningPid,
                    proto: Proto::Tcp,
                    local: v4_sock(r.dwLocalAddr, r.dwLocalPort),
                    remote: if r.dwRemoteAddr == 0 && r.dwRemotePort == 0 {
                        String::new()
                    } else {
                        v4_sock(r.dwRemoteAddr, r.dwRemotePort)
                    },
                    state: tcp_state_name(r.dwState).into(),
                    direction: None,
                });
            }
        }
    }
    if let Some(buf) = query_table(|p, s| unsafe {
        GetExtendedTcpTable(
            (!p.is_null()).then_some(p),
            s,
            false,
            AF_INET6.0 as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        )
    }) {
        if buf.len() >= 4 {
            let n = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
            let rows = unsafe {
                std::slice::from_raw_parts(buf.as_ptr().add(4) as *const MIB_TCP6ROW_OWNER_PID, n)
            };
            for r in rows {
                let remote_zero = r.ucRemoteAddr.iter().all(|b| *b == 0) && r.dwRemotePort == 0;
                out.push(Connection {
                    app: String::new(),
                    pid: r.dwOwningPid,
                    proto: Proto::Tcp,
                    local: v6_sock(&r.ucLocalAddr, r.dwLocalScopeId, r.dwLocalPort),
                    remote: if remote_zero {
                        String::new()
                    } else {
                        v6_sock(&r.ucRemoteAddr, r.dwRemoteScopeId, r.dwRemotePort)
                    },
                    state: tcp_state_name(r.dwState).into(),
                    direction: None,
                });
            }
        }
    }
    out
}

pub fn udp_connections() -> Vec<Connection> {
    let mut out = Vec::new();
    if let Some(buf) = query_table(|p, s| unsafe {
        GetExtendedUdpTable(
            (!p.is_null()).then_some(p),
            s,
            false,
            AF_INET.0 as u32,
            UDP_TABLE_OWNER_PID,
            0,
        )
    }) {
        if buf.len() >= 4 {
            let n = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
            let rows = unsafe {
                std::slice::from_raw_parts(buf.as_ptr().add(4) as *const MIB_UDPROW_OWNER_PID, n)
            };
            for r in rows {
                out.push(Connection {
                    app: String::new(),
                    pid: r.dwOwningPid,
                    proto: Proto::Udp,
                    local: v4_sock(r.dwLocalAddr, r.dwLocalPort),
                    remote: String::new(),
                    state: String::new(),
                    direction: None,
                });
            }
        }
    }
    if let Some(buf) = query_table(|p, s| unsafe {
        GetExtendedUdpTable(
            (!p.is_null()).then_some(p),
            s,
            false,
            AF_INET6.0 as u32,
            UDP_TABLE_OWNER_PID,
            0,
        )
    }) {
        if buf.len() >= 4 {
            let n = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
            let rows = unsafe {
                std::slice::from_raw_parts(buf.as_ptr().add(4) as *const MIB_UDP6ROW_OWNER_PID, n)
            };
            for r in rows {
                out.push(Connection {
                    app: String::new(),
                    pid: r.dwOwningPid,
                    proto: Proto::Udp,
                    local: v6_sock(&r.ucLocalAddr, r.dwLocalScopeId, r.dwLocalPort),
                    remote: String::new(),
                    state: String::new(),
                    direction: None,
                });
            }
        }
    }
    out
}

pub fn connections() -> Vec<Connection> {
    let mut c = tcp_connections();
    c.extend(udp_connections());
    c.sort_by(|a, b| a.app.cmp(&b.app).then_with(|| a.local.cmp(&b.local)));
    c
}

/// A physical network interface: hardware, and not one of the filter interfaces (WFP MAC-layer
/// LWF, QoS packet scheduler, 802.3 LWF…) that Windows stacks on each NIC. Those repeat the
/// NIC's own counters, so summing every row counted the traffic up to four times (seen on the
/// Windows 11 VM: 402 MB for a 100 MB download). Tunnels and virtual adapters are skipped too:
/// their traffic also crosses a physical NIC.
pub fn is_physical(r: &windows::Win32::NetworkManagement::IpHelper::MIB_IF_ROW2) -> bool {
    let bits = r.InterfaceAndOperStatusFlags._bitfield;
    let hardware = bits & 0x01 != 0;
    let filter = bits & 0x02 != 0;
    hardware && !filter && r.Type != IF_TYPE_LOOPBACK
}

/// Total bytes in/out across physical adapters (GlassWire's ±10 % reference).
pub fn adapter_totals() -> (u64, u64) {
    unsafe {
        let mut table: *mut MIB_IF_TABLE2 = std::ptr::null_mut();
        if GetIfTable2(&mut table).0 != 0 || table.is_null() {
            return (0, 0);
        }
        let n = (*table).NumEntries as usize;
        let rows = std::slice::from_raw_parts((*table).Table.as_ptr(), n);
        let (mut bin, mut bout) = (0u64, 0u64);
        for r in rows.iter().filter(|r| is_physical(r)) {
            bin += r.InOctets;
            bout += r.OutOctets;
        }
        FreeMibTable(table as *const _);
        (bin, bout)
    }
}
