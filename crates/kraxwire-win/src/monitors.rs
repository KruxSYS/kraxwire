//! Readers for the system monitors (features.md A4, A6–A12).
//!
//! [`snapshot`] collects the watched state into a [`kraxwire_core::monitors::Snapshot`]; the
//! diffing and alert texts are pure code in the core. Every reader returns `None` when it
//! cannot read its category, which the core treats as "no information" (never an alert).
//!
//! Connectivity (A4) is separate: [`Connectivity`] asks `INetworkListManager` whether IPv4 or
//! IPv6 Internet access is available, and [`IfChangeNotifier`] wakes the service on every IP
//! interface change (`NotifyIpInterfaceChange`) so it does not depend on polling alone.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;

use crossbeam_channel::Sender;
use kraxwire_core::model::app_key;
use kraxwire_core::monitors::{RdpSession, Snapshot};
use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{GlobalFree, HANDLE, HGLOBAL, WIN32_ERROR};
use windows::Win32::NetworkManagement::IpHelper::{
    CancelMibChangeNotify2, FreeMibTable, GetAdaptersAddresses, GetIfTable2, GetIpNetTable2,
    NotifyIpInterfaceChange, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_MULTICAST, GAA_FLAG_SKIP_UNICAST,
    IP_ADAPTER_ADDRESSES_LH, MIB_IF_TABLE2, MIB_IPINTERFACE_ROW, MIB_IPNET_TABLE2,
    MIB_NOTIFICATION_TYPE,
};
use windows::Win32::NetworkManagement::Ndis::IfOperStatusUp;
use windows::Win32::Networking::NetworkListManager::{
    INetworkListManager, NetworkListManager, NLM_CONNECTIVITY_IPV4_INTERNET,
    NLM_CONNECTIVITY_IPV6_INTERNET,
};
use windows::Win32::Networking::WinHttp::{
    WinHttpGetDefaultProxyConfiguration, WINHTTP_PROXY_INFO,
};
use windows::Win32::Networking::WinSock::{
    NlnsDelay, NlnsPermanent, NlnsProbe, NlnsReachable, NlnsStale, AF_INET, AF_INET6, AF_UNSPEC,
    SOCKADDR, SOCKADDR_IN, SOCKADDR_IN6,
};
use windows::Win32::System::Com::{
    CoCreateInstance, CoInitializeEx, CoUninitialize, CLSCTX_ALL, COINIT_MULTITHREADED,
};
use windows::Win32::System::Registry::{
    RegCloseKey, RegEnumKeyExW, RegGetValueW, RegOpenKeyExW, HKEY, HKEY_LOCAL_MACHINE, HKEY_USERS,
    KEY_READ, RRF_RT_REG_DWORD, RRF_RT_REG_SZ,
};
use windows::Win32::System::RemoteDesktop::{
    WTSActive, WTSClientName, WTSClientProtocolType, WTSEnumerateSessionsW, WTSFreeMemory,
    WTSQuerySessionInformationW, WTSUserName, WTS_INFO_CLASS, WTS_SESSION_INFOW,
};

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn pwstr(p: PWSTR) -> String {
    if p.is_null() {
        String::new()
    } else {
        unsafe { p.to_string().unwrap_or_default() }
    }
}

/// Take every monitor reading.
pub fn snapshot() -> Snapshot {
    Snapshot {
        files: Some(system_files()),
        dns: dns_servers(),
        proxy: proxy_settings(),
        arp: arp_table(),
        adapters: adapters(),
        rdp: rdp_sessions(),
        security: security_settings(),
    }
}

// ---------------------------------------------------------------------------------------------
// A6 system files

/// `%SystemRoot%\System32\drivers\etc\{hosts,lmhosts}` → SHA-256 ("" when missing).
pub fn system_files() -> BTreeMap<String, String> {
    let root = std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    let etc = root.join(r"System32\drivers\etc");
    ["hosts", "lmhosts"]
        .iter()
        .map(|n| {
            let p = etc.join(n);
            let h = crate::procinfo::sha256_file(&p).unwrap_or_default();
            (app_key(&p.to_string_lossy()), h)
        })
        .collect()
}

// ---------------------------------------------------------------------------------------------
// A7 DNS servers

fn sockaddr_ip(sa: *const SOCKADDR) -> Option<IpAddr> {
    if sa.is_null() {
        return None;
    }
    unsafe {
        let fam = (*sa).sa_family;
        if fam == AF_INET {
            let v4 = &*(sa as *const SOCKADDR_IN);
            Some(IpAddr::V4(Ipv4Addr::from(u32::from_be(
                v4.sin_addr.S_un.S_addr,
            ))))
        } else if fam == AF_INET6 {
            let v6 = &*(sa as *const SOCKADDR_IN6);
            Some(IpAddr::V6(Ipv6Addr::from(v6.sin6_addr.u.Byte)))
        } else {
            None
        }
    }
}

/// Friendly name of each connected adapter → its DNS servers.
pub fn dns_servers() -> Option<BTreeMap<String, Vec<String>>> {
    let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_UNICAST;
    let mut size = 16 * 1024u32;
    for _ in 0..4 {
        let mut buf = vec![0u64; (size as usize).div_ceil(8)];
        let p = buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH;
        let rc =
            unsafe { GetAdaptersAddresses(AF_UNSPEC.0 as u32, flags, None, Some(p), &mut size) };
        if rc == 111 {
            // ERROR_BUFFER_OVERFLOW: `size` now holds the required size.
            continue;
        }
        if rc != 0 {
            return None;
        }
        let mut out = BTreeMap::new();
        let mut a = p as *const IP_ADAPTER_ADDRESSES_LH;
        while let Some(ad) = unsafe { a.as_ref() } {
            if ad.OperStatus == IfOperStatusUp && ad.IfType != 24 {
                let mut servers = Vec::new();
                let mut d = ad.FirstDnsServerAddress;
                while let Some(ds) = unsafe { d.as_ref() } {
                    if let Some(ip) = sockaddr_ip(ds.Address.lpSockaddr) {
                        servers.push(ip.to_string());
                    }
                    d = ds.Next;
                }
                out.insert(pwstr(ad.FriendlyName), servers);
            }
            a = ad.Next;
        }
        return Some(out);
    }
    None
}

// ---------------------------------------------------------------------------------------------
// A8 proxy

fn reg_open(root: HKEY, path: &str) -> Option<HKEY> {
    let w = wide(path);
    let mut h = HKEY::default();
    let rc = unsafe { RegOpenKeyExW(root, PCWSTR(w.as_ptr()), None, KEY_READ, &mut h) };
    (rc.0 == 0).then_some(h)
}

fn reg_dword(root: HKEY, path: &str, name: &str) -> Option<u32> {
    let (p, n) = (wide(path), wide(name));
    let mut v = 0u32;
    let mut sz = 4u32;
    let rc = unsafe {
        RegGetValueW(
            root,
            PCWSTR(p.as_ptr()),
            PCWSTR(n.as_ptr()),
            RRF_RT_REG_DWORD,
            None,
            Some(&mut v as *mut u32 as *mut _),
            Some(&mut sz),
        )
    };
    (rc.0 == 0).then_some(v)
}

fn reg_string(root: HKEY, path: &str, name: &str) -> Option<String> {
    let (p, n) = (wide(path), wide(name));
    let mut buf = vec![0u16; 2048];
    let mut sz = (buf.len() * 2) as u32;
    let rc = unsafe {
        RegGetValueW(
            root,
            PCWSTR(p.as_ptr()),
            PCWSTR(n.as_ptr()),
            RRF_RT_REG_SZ,
            None,
            Some(buf.as_mut_ptr() as *mut _),
            Some(&mut sz),
        )
    };
    if rc.0 != 0 {
        return None;
    }
    let len = (sz as usize / 2).min(buf.len());
    let end = buf[..len].iter().position(|c| *c == 0).unwrap_or(len);
    Some(String::from_utf16_lossy(&buf[..end]))
}

/// Loaded user hives (`HKEY_USERS\S-1-5-21-…`, without the `_Classes` keys).
fn user_sids() -> Vec<String> {
    let mut out = Vec::new();
    for i in 0..256u32 {
        let mut name = [0u16; 256];
        let mut len = name.len() as u32;
        let rc = unsafe {
            RegEnumKeyExW(
                HKEY_USERS,
                i,
                Some(PWSTR(name.as_mut_ptr())),
                &mut len,
                None,
                None,
                None,
                None,
            )
        };
        if rc.0 != 0 {
            break;
        }
        let sid = String::from_utf16_lossy(&name[..len as usize]);
        if sid.starts_with("S-1-5-21-") && !sid.ends_with("_Classes") {
            out.push(sid);
        }
    }
    out
}

/// WinHTTP default proxy and each logged-on user's WinINet proxy / PAC settings.
pub fn proxy_settings() -> Option<BTreeMap<String, String>> {
    let mut out = BTreeMap::new();
    let mut info = WINHTTP_PROXY_INFO::default();
    if unsafe { WinHttpGetDefaultProxyConfiguration(&mut info) }.is_ok() {
        let proxy = pwstr(info.lpszProxy);
        let bypass = pwstr(info.lpszProxyBypass);
        for p in [info.lpszProxy, info.lpszProxyBypass] {
            if !p.is_null() {
                unsafe {
                    let _ = GlobalFree(Some(HGLOBAL(p.0 as *mut _)));
                }
            }
        }
        let desc = if proxy.is_empty() {
            String::new()
        } else if bypass.is_empty() {
            format!("proxy {proxy}")
        } else {
            format!("proxy {proxy} (bypass {bypass})")
        };
        out.insert("WinHTTP".to_string(), desc);
    }
    const IS: &str = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
    for sid in user_sids() {
        let key = format!(r"{sid}\{IS}");
        let mut parts = Vec::new();
        if reg_dword(HKEY_USERS, &key, "ProxyEnable") == Some(1) {
            parts.push(format!(
                "proxy {}",
                reg_string(HKEY_USERS, &key, "ProxyServer").unwrap_or_default()
            ));
        }
        if let Some(pac) = reg_string(HKEY_USERS, &key, "AutoConfigURL").filter(|s| !s.is_empty()) {
            parts.push(format!("PAC {pac}"));
        }
        out.insert(format!("user {sid}"), parts.join("; "));
    }
    Some(out)
}

// ---------------------------------------------------------------------------------------------
// A9 ARP

/// IPv4 neighbours with a resolved MAC address.
pub fn arp_table() -> Option<BTreeMap<String, String>> {
    let mut out = BTreeMap::new();
    unsafe {
        let mut t: *mut MIB_IPNET_TABLE2 = std::ptr::null_mut();
        if GetIpNetTable2(AF_INET, &mut t) != WIN32_ERROR(0) || t.is_null() {
            return None;
        }
        let rows = std::slice::from_raw_parts((*t).Table.as_ptr(), (*t).NumEntries as usize);
        for r in rows {
            let st = r.State;
            if !(st == NlnsReachable
                || st == NlnsStale
                || st == NlnsDelay
                || st == NlnsProbe
                || st == NlnsPermanent)
            {
                continue;
            }
            if r.PhysicalAddressLength != 6 {
                continue;
            }
            let mac = &r.PhysicalAddress[..6];
            if mac.iter().all(|b| *b == 0) || mac.iter().all(|b| *b == 0xff) || mac[0] & 1 == 1 {
                continue; // incomplete, broadcast or multicast
            }
            let ip = Ipv4Addr::from(u32::from_be(r.Address.Ipv4.sin_addr.S_un.S_addr));
            if ip.is_multicast() || ip.is_broadcast() || ip.octets()[3] == 255 {
                continue;
            }
            let mac = mac
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<Vec<_>>()
                .join("-");
            out.insert(ip.to_string(), mac);
        }
        FreeMibTable(t as *const _);
    }
    Some(out)
}

// ---------------------------------------------------------------------------------------------
// A10 adapters

/// Physical (hardware, non-filter) network interfaces: GUID → name.
pub fn adapters() -> Option<BTreeMap<String, String>> {
    let mut out = BTreeMap::new();
    unsafe {
        let mut t: *mut MIB_IF_TABLE2 = std::ptr::null_mut();
        if GetIfTable2(&mut t).0 != 0 || t.is_null() {
            return None;
        }
        let rows = std::slice::from_raw_parts((*t).Table.as_ptr(), (*t).NumEntries as usize);
        for r in rows.iter().filter(|r| crate::netinfo::is_physical(r)) {
            let alias = String::from_utf16_lossy(
                &r.Alias[..r.Alias.iter().position(|c| *c == 0).unwrap_or(0)],
            );
            let desc = String::from_utf16_lossy(
                &r.Description[..r.Description.iter().position(|c| *c == 0).unwrap_or(0)],
            );
            let name = match (alias.is_empty(), desc.is_empty()) {
                (false, false) => format!("{alias} ({desc})"),
                (false, true) => alias,
                _ => desc,
            };
            out.insert(format!("{:?}", r.InterfaceGuid), name);
        }
        FreeMibTable(t as *const _);
    }
    Some(out)
}

// ---------------------------------------------------------------------------------------------
// A11 RDP

fn wts_string(session: u32, class: WTS_INFO_CLASS) -> Option<String> {
    let mut p = PWSTR::null();
    let mut n = 0u32;
    unsafe {
        WTSQuerySessionInformationW(None, session, class, &mut p, &mut n).ok()?;
        let s = pwstr(p);
        WTSFreeMemory(p.0 as *mut _);
        Some(s)
    }
}

fn wts_protocol(session: u32) -> Option<u16> {
    let mut p = PWSTR::null();
    let mut n = 0u32;
    unsafe {
        WTSQuerySessionInformationW(None, session, WTSClientProtocolType, &mut p, &mut n).ok()?;
        let v = if n >= 2 && !p.is_null() {
            Some(*(p.0 as *const u16))
        } else {
            None
        };
        WTSFreeMemory(p.0 as *mut _);
        v
    }
}

/// Active sessions connected over RDP (protocol type 2).
pub fn rdp_sessions() -> Option<BTreeMap<u32, RdpSession>> {
    let mut out = BTreeMap::new();
    unsafe {
        let mut info: *mut WTS_SESSION_INFOW = std::ptr::null_mut();
        let mut count = 0u32;
        WTSEnumerateSessionsW(None, 0, 1, &mut info, &mut count).ok()?;
        let sessions = std::slice::from_raw_parts(info, count as usize);
        for s in sessions {
            if s.State != WTSActive || wts_protocol(s.SessionId) != Some(2) {
                continue;
            }
            out.insert(
                s.SessionId,
                RdpSession {
                    user: wts_string(s.SessionId, WTSUserName).unwrap_or_default(),
                    client: wts_string(s.SessionId, WTSClientName).filter(|c| !c.is_empty()),
                },
            );
        }
        WTSFreeMemory(info as *mut _);
    }
    Some(out)
}

// ---------------------------------------------------------------------------------------------
// A12 security settings

/// Windows Firewall per profile (group policy wins over the local setting) and Microsoft
/// Defender real-time protection.
pub fn security_settings() -> Option<BTreeMap<String, bool>> {
    const LOCAL: &str = r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy";
    const POLICY: &str = r"SOFTWARE\Policies\Microsoft\WindowsFirewall";
    let mut out = BTreeMap::new();
    for (label, local, policy) in [
        ("Domain", "DomainProfile", "DomainProfile"),
        ("Private", "StandardProfile", "PrivateProfile"),
        ("Public", "PublicProfile", "PublicProfile"),
    ] {
        let v = reg_dword(
            HKEY_LOCAL_MACHINE,
            &format!(r"{POLICY}\{policy}"),
            "EnableFirewall",
        )
        .or_else(|| {
            reg_dword(
                HKEY_LOCAL_MACHINE,
                &format!(r"{LOCAL}\{local}"),
                "EnableFirewall",
            )
        });
        if let Some(v) = v {
            out.insert(format!("Windows Firewall ({label})"), v != 0);
        }
    }
    let rtp = r"SOFTWARE\Microsoft\Windows Defender\Real-Time Protection";
    if reg_open(HKEY_LOCAL_MACHINE, rtp).is_some_and(|h| unsafe { RegCloseKey(h) }.0 == 0) {
        let off = reg_dword(HKEY_LOCAL_MACHINE, rtp, "DisableRealtimeMonitoring") == Some(1);
        out.insert("Microsoft Defender real-time protection".to_string(), !off);
    }
    (!out.is_empty()).then_some(out)
}

// ---------------------------------------------------------------------------------------------
// Time zone

/// Current local UTC offset in seconds (local − UTC), from the system clock, rounded to 15 min.
pub fn local_utc_offset_s() -> i32 {
    use windows::Win32::System::SystemInformation::{GetLocalTime, GetSystemTime};
    let (l, u) = unsafe { (GetLocalTime(), GetSystemTime()) };
    let secs = |t: &windows::Win32::Foundation::SYSTEMTIME| {
        t.wHour as i32 * 3600 + t.wMinute as i32 * 60 + t.wSecond as i32
    };
    let mut d = secs(&l) - secs(&u);
    // Different calendar days: the offset crosses midnight.
    let day = |t: &windows::Win32::Foundation::SYSTEMTIME| {
        (t.wYear as i32, t.wMonth as i32, t.wDay as i32)
    };
    match day(&l).cmp(&day(&u)) {
        std::cmp::Ordering::Greater => d += 86_400,
        std::cmp::Ordering::Less => d -= 86_400,
        std::cmp::Ordering::Equal => {}
    }
    ((d as f64 / 900.0).round() as i32) * 900
}

// ---------------------------------------------------------------------------------------------
// A4 connectivity

/// `INetworkListManager` on a COM multithreaded apartment owned by the calling thread.
pub struct Connectivity {
    /// Released by hand in `drop`, before `CoUninitialize` (a field would be released after
    /// it, with COM already torn down: the access violation every service stop hit up to 1.2.0).
    nlm: std::mem::ManuallyDrop<INetworkListManager>,
}

impl Connectivity {
    /// Must be called on the thread that will use it (it initialises COM there).
    pub fn new() -> Result<Connectivity, String> {
        unsafe {
            CoInitializeEx(None, COINIT_MULTITHREADED)
                .ok()
                .map_err(|e| format!("CoInitializeEx: {e}"))?;
            let nlm: INetworkListManager = CoCreateInstance(&NetworkListManager, None, CLSCTX_ALL)
                .map_err(|e| {
                    CoUninitialize();
                    format!("NetworkListManager: {e}")
                })?;
            Ok(Connectivity {
                nlm: std::mem::ManuallyDrop::new(nlm),
            })
        }
    }

    /// Internet access over IPv4 or IPv6 (Windows' NCSI verdict).
    pub fn internet(&self) -> Option<bool> {
        let c = unsafe { self.nlm.GetConnectivity() }.ok()?;
        Some(c.0 & (NLM_CONNECTIVITY_IPV4_INTERNET.0 | NLM_CONNECTIVITY_IPV6_INTERNET.0) != 0)
    }
}

impl Drop for Connectivity {
    fn drop(&mut self) {
        unsafe {
            std::mem::ManuallyDrop::drop(&mut self.nlm);
            CoUninitialize();
        }
    }
}

unsafe extern "system" fn on_if_change(
    ctx: *const core::ffi::c_void,
    _row: *const MIB_IPINTERFACE_ROW,
    _kind: MIB_NOTIFICATION_TYPE,
) {
    if let Some(tx) = unsafe { (ctx as *const Sender<()>).as_ref() } {
        let _ = tx.try_send(());
    }
}

/// Registration of `NotifyIpInterfaceChange`; every IP interface change sends `()`.
pub struct IfChangeNotifier {
    handle: HANDLE,
    _tx: Box<Sender<()>>,
}

impl IfChangeNotifier {
    pub fn new(tx: Sender<()>) -> Result<IfChangeNotifier, String> {
        let tx = Box::new(tx);
        let mut handle = HANDLE::default();
        let rc = unsafe {
            NotifyIpInterfaceChange(
                AF_UNSPEC,
                Some(on_if_change),
                Some(&*tx as *const Sender<()> as *const _),
                false,
                &mut handle,
            )
        };
        if rc.0 != 0 {
            return Err(format!("NotifyIpInterfaceChange failed: {}", rc.0));
        }
        Ok(IfChangeNotifier { handle, _tx: tx })
    }
}

impl Drop for IfChangeNotifier {
    fn drop(&mut self) {
        // Waits for running callbacks, so the boxed sender outlives them.
        unsafe {
            let _ = CancelMibChangeNotify2(self.handle);
        }
    }
}

unsafe impl Send for IfChangeNotifier {}
