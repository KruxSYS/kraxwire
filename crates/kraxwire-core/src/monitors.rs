//! System monitors (features.md A6–A12): snapshot diffing.
//!
//! The service takes a [`Snapshot`] of the watched system state every few seconds (Windows
//! code in `kraxwire-win::monitors`) and [`diff`] turns two consecutive snapshots into alerts.
//! Every category is optional: `None` means "could not be read this time", which never
//! produces an alert (and keeps the previous value as the baseline). The first successful
//! reading of a category is the baseline and is silent too.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::alerts::{Alert, AlertEngine};

/// An RDP session as seen by WTS.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RdpSession {
    pub user: String,
    pub client: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Snapshot {
    /// A6: watched system file → content hash ("" when the file does not exist).
    pub files: Option<BTreeMap<String, String>>,
    /// A7: interface name → DNS servers (in configured order).
    pub dns: Option<BTreeMap<String, Vec<String>>>,
    /// A8: proxy scope ("WinHTTP", "user S-1-5-21-…") → description ("" = direct).
    pub proxy: Option<BTreeMap<String, String>>,
    /// A9: IP → MAC of resolved neighbours.
    pub arp: Option<BTreeMap<String, String>>,
    /// A10: adapter id (interface GUID) → display name.
    pub adapters: Option<BTreeMap<String, String>>,
    /// A11: RDP session id → session.
    pub rdp: Option<BTreeMap<u32, RdpSession>>,
    /// A12: security setting ("Windows Firewall (Public)") → on.
    pub security: Option<BTreeMap<String, bool>>,
}

/// Merge a new reading into the baseline: categories that could not be read keep their old
/// value.
pub fn merge(old: &Snapshot, new: Snapshot) -> Snapshot {
    Snapshot {
        files: new.files.or_else(|| old.files.clone()),
        dns: new.dns.or_else(|| old.dns.clone()),
        proxy: new.proxy.or_else(|| old.proxy.clone()),
        arp: new.arp.or_else(|| old.arp.clone()),
        adapters: new.adapters.or_else(|| old.adapters.clone()),
        rdp: new.rdp.or_else(|| old.rdp.clone()),
        security: new.security.or_else(|| old.security.clone()),
    }
}

type Pair<'a, K, V> = (&'a BTreeMap<K, V>, &'a BTreeMap<K, V>);

fn pairs<'a, K: Ord, V>(
    old: &'a Option<BTreeMap<K, V>>,
    new: &'a Option<BTreeMap<K, V>>,
) -> Option<Pair<'a, K, V>> {
    match (old, new) {
        (Some(o), Some(n)) => Some((o, n)),
        _ => None,
    }
}

/// Alerts for the changes from `old` to `new`.
pub fn diff(e: &AlertEngine, old: &Snapshot, new: &Snapshot) -> Vec<Alert> {
    let mut out = Vec::new();

    if let Some((o, n)) = pairs(&old.files, &new.files) {
        for (path, hash) in n {
            if o.get(path).is_some_and(|h| h != hash) {
                out.extend(e.system_file_changed(path));
            }
        }
    }

    if let Some((o, n)) = pairs(&old.dns, &new.dns) {
        for (iface, servers) in n {
            // An interface that appears or disappears is a device change, not a DNS change.
            let Some(before) = o.get(iface) else { continue };
            let added: Vec<String> = servers
                .iter()
                .filter(|s| !before.contains(s))
                .cloned()
                .collect();
            let removed: Vec<String> = before
                .iter()
                .filter(|s| !servers.contains(s))
                .cloned()
                .collect();
            if !added.is_empty() || !removed.is_empty() {
                out.extend(e.dns_servers_changed(iface, &added, &removed));
            }
        }
    }

    if let Some((o, n)) = pairs(&old.proxy, &new.proxy) {
        // Only scopes present in both readings: a user hive that is loaded or unloaded at
        // logon/logoff is not a settings change.
        for (scope, desc) in n {
            let Some(before) = o.get(scope) else { continue };
            if before != desc {
                let what = if desc.is_empty() {
                    format!("{scope}: proxy removed (was {before})")
                } else {
                    format!("{scope}: {desc}")
                };
                out.extend(e.proxy_changed(&what));
            }
        }
    }

    if let Some((o, n)) = pairs(&old.arp, &new.arp) {
        for (ip, mac) in n {
            if let Some(prev) = o.get(ip) {
                if prev != mac {
                    out.extend(e.arp_changed(ip, prev, mac));
                }
            }
        }
    }

    if let Some((o, n)) = pairs(&old.adapters, &new.adapters) {
        for (id, name) in n {
            if !o.contains_key(id) {
                out.extend(e.device_changed(name, true));
            }
        }
        for (id, name) in o {
            if !n.contains_key(id) {
                out.extend(e.device_changed(name, false));
            }
        }
    }

    if let Some((o, n)) = pairs(&old.rdp, &new.rdp) {
        for (id, s) in n {
            if o.get(id) != Some(s) {
                out.extend(e.rdp_session(&s.user, s.client.as_deref(), true));
            }
        }
        for (id, s) in o {
            if !n.contains_key(id) {
                out.extend(e.rdp_session(&s.user, s.client.as_deref(), false));
            }
        }
    }

    if let Some((o, n)) = pairs(&old.security, &new.security) {
        for (name, on) in n {
            if o.get(name).is_some_and(|b| b != on) {
                out.extend(e.security_setting(name, *on));
            }
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::alerts::{AlertKind, AlertSettings};
    use crate::clock::FakeClock;

    fn engine() -> AlertEngine {
        AlertEngine::new(FakeClock::at(1_000), AlertSettings::default(), 5)
    }

    fn map<K: Ord + Clone, V: Clone>(v: &[(K, V)]) -> Option<BTreeMap<K, V>> {
        Some(v.iter().cloned().collect())
    }

    fn kinds(a: &[Alert]) -> Vec<AlertKind> {
        a.iter().map(|x| x.kind).collect()
    }

    const HOSTS: &str = r"c:\windows\system32\drivers\etc\hosts";

    #[test]
    fn a6_system_file_change_but_not_on_baseline() {
        let e = engine();
        let base = Snapshot::default();
        let s1 = Snapshot {
            files: map(&[(HOSTS.to_string(), "h1".to_string())]),
            ..Default::default()
        };
        assert!(
            diff(&e, &base, &s1).is_empty(),
            "first reading is the baseline"
        );
        let s2 = Snapshot {
            files: map(&[(HOSTS.to_string(), "h2".to_string())]),
            ..Default::default()
        };
        let a = diff(&e, &s1, &s2);
        assert_eq!(kinds(&a), vec![AlertKind::SystemFileChanged]);
        assert!(a[0].body.contains("hosts"));
        // reverting is a change too
        assert_eq!(diff(&e, &s2, &s1).len(), 1);
        assert!(diff(&e, &s2, &s2).is_empty());
    }

    #[test]
    fn a7_dns_servers_added_and_removed() {
        let e = engine();
        let s1 = Snapshot {
            dns: map(&[("Ethernet".to_string(), vec!["10.0.0.1".to_string()])]),
            ..Default::default()
        };
        let s2 = Snapshot {
            dns: map(&[
                ("Ethernet".to_string(), vec!["1.1.1.1".to_string()]),
                ("Wi-Fi".to_string(), vec!["8.8.8.8".to_string()]),
            ]),
            ..Default::default()
        };
        let a = diff(&e, &s1, &s2);
        assert_eq!(a.len(), 1, "new interface is not a DNS change");
        assert_eq!(a[0].data["added"][0], "1.1.1.1");
        assert_eq!(a[0].data["removed"][0], "10.0.0.1");
    }

    #[test]
    fn a8_proxy_set_and_removed() {
        let e = engine();
        let s1 = Snapshot {
            proxy: map(&[("WinHTTP".to_string(), String::new())]),
            ..Default::default()
        };
        let s2 = Snapshot {
            proxy: map(&[("WinHTTP".to_string(), "proxy:8080".to_string())]),
            ..Default::default()
        };
        assert_eq!(kinds(&diff(&e, &s1, &s2)), vec![AlertKind::ProxyChanged]);
        let a = diff(&e, &s2, &s1);
        assert!(a[0].body.contains("removed"));
        // a user hive that appears (logon, even with a proxy set) or disappears is silent
        let s3 = Snapshot {
            proxy: map(&[
                ("WinHTTP".to_string(), String::new()),
                ("user S-1-5-21-1".to_string(), "corp:3128".to_string()),
            ]),
            ..Default::default()
        };
        assert!(diff(&e, &s1, &s3).is_empty());
        assert!(diff(&e, &s3, &s1).is_empty());
    }

    #[test]
    fn a9_arp_mac_change_only() {
        let e = engine();
        let s1 = Snapshot {
            arp: map(&[("192.168.1.1".to_string(), "aa-aa".to_string())]),
            ..Default::default()
        };
        let s2 = Snapshot {
            arp: map(&[
                ("192.168.1.1".to_string(), "bb-bb".to_string()),
                ("192.168.1.7".to_string(), "cc-cc".to_string()),
            ]),
            ..Default::default()
        };
        let a = diff(&e, &s1, &s2);
        assert_eq!(
            kinds(&a),
            vec![AlertKind::ArpChanged],
            "new neighbour is silent"
        );
        assert_eq!(a[0].host.as_deref(), Some("192.168.1.1"));
        // an entry that ages out is silent
        assert!(diff(&e, &s2, &s1).iter().all(|x| x.data["new"] == "aa-aa"));
    }

    #[test]
    fn a10_adapter_added_and_removed() {
        let e = engine();
        let s1 = Snapshot {
            adapters: map(&[("{1}".to_string(), "Ethernet".to_string())]),
            ..Default::default()
        };
        let s2 = Snapshot {
            adapters: map(&[("{2}".to_string(), "USB Wi-Fi".to_string())]),
            ..Default::default()
        };
        let a = diff(&e, &s1, &s2);
        assert_eq!(a.len(), 2);
        assert!(a
            .iter()
            .any(|x| x.body.contains("USB Wi-Fi") && x.body.contains("added")));
        assert!(a
            .iter()
            .any(|x| x.body.contains("Ethernet") && x.body.contains("removed")));
    }

    #[test]
    fn a11_rdp_login_and_logout() {
        let e = engine();
        let sess = RdpSession {
            user: "pipe".into(),
            client: Some("LAPTOP".into()),
        };
        let s0 = Snapshot {
            rdp: map(&[]),
            ..Default::default()
        };
        let s1 = Snapshot {
            rdp: map(&[(2u32, sess)]),
            ..Default::default()
        };
        let a = diff(&e, &s0, &s1);
        assert_eq!(a.len(), 1);
        assert_eq!(a[0].data["login"], true);
        let a = diff(&e, &s1, &s0);
        assert_eq!(a[0].data["login"], false);
    }

    #[test]
    fn a12_firewall_profile_toggle() {
        let e = engine();
        let s1 = Snapshot {
            security: map(&[("Windows Firewall (Public)".to_string(), true)]),
            ..Default::default()
        };
        let s2 = Snapshot {
            security: map(&[("Windows Firewall (Public)".to_string(), false)]),
            ..Default::default()
        };
        let a = diff(&e, &s1, &s2);
        assert_eq!(kinds(&a), vec![AlertKind::SecuritySettings]);
        assert!(a[0].body.contains("is now off"));
    }

    #[test]
    fn unreadable_category_keeps_baseline_and_is_silent() {
        let e = engine();
        let s1 = Snapshot {
            files: map(&[(HOSTS.to_string(), "h1".to_string())]),
            ..Default::default()
        };
        let failed = Snapshot::default();
        assert!(diff(&e, &s1, &failed).is_empty());
        let base = merge(&s1, failed);
        assert_eq!(base.files, s1.files);
        let s2 = Snapshot {
            files: map(&[(HOSTS.to_string(), "h2".to_string())]),
            ..Default::default()
        };
        assert_eq!(diff(&e, &base, &s2).len(), 1);
    }

    #[test]
    fn disabled_monitor_type_is_silent() {
        let mut st = AlertSettings::default();
        st.set(AlertKind::SystemFileChanged, false);
        let e = AlertEngine::new(FakeClock::at(1), st, 5);
        let s1 = Snapshot {
            files: map(&[(HOSTS.to_string(), "h1".to_string())]),
            ..Default::default()
        };
        let s2 = Snapshot {
            files: map(&[(HOSTS.to_string(), "h2".to_string())]),
            ..Default::default()
        };
        assert!(diff(&e, &s1, &s2).is_empty());
    }
}
