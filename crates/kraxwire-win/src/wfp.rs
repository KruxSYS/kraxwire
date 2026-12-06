//! Windows Filtering Platform (WFP) backend for the firewall.
//!
//! Kraxwire installs one persistent provider and sublayer with fixed GUIDs, and persistent
//! filters whose keys are the deterministic UUIDs from [`kraxwire_core::rules`]. The filter
//! set is always derived from the rules DB, and [`Wfp::reconcile`] makes the installed set
//! match it exactly, so a crash or a reboot cannot leave stale rules behind.
//!
//! Ask-to-connect works through WFP net events: the engine is told to collect them, a
//! subscription delivers CLASSIFY_DROP events for Kraxwire's own filters, and the callback
//! maps the filter id back to the catch-all spec and pushes the app/direction/remote to the
//! service.
//!
//! Loopback and essential apps are permit filters above the Block-all catch-all in the same
//! sublayer, so their higher weight wins without a packet-level exception list.

use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex};

use crossbeam_channel::Sender;
use kraxwire_core::model::Direction;
use kraxwire_core::rules::{
    wfp_app_match, FilterKind, FilterSpec, Layer, WfpAppMatch, PROVIDER_KEY, SUBLAYER_KEY,
};
use uuid::Uuid;
use windows::core::{GUID, PCWSTR, PWSTR};
use windows::Win32::Foundation::HANDLE;
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::*;
use windows::Win32::System::Rpc::SEC_WINNT_AUTH_IDENTITY_W;

/// `ERROR_SUCCESS`.
const SUCCESS: u32 = 0;
/// `RPC_C_AUTHN_WINNT`: the authentication service `FwpmEngineOpen0` expects (0 = NONE fails
/// with ERROR_NOT_SUPPORTED).
const RPC_C_AUTHN_WINNT: u32 = 10;
/// `FWP_E_PROVIDER_NOT_FOUND`, `FWP_E_SUBLAYER_NOT_FOUND`, `FWP_E_FILTER_NOT_FOUND`: already gone.
const FWP_E_PROVIDER_NOT_FOUND: u32 = 0x8032_0005;
const FWP_E_SUBLAYER_NOT_FOUND: u32 = 0x8032_0007;
const FWP_E_FILTER_NOT_FOUND: u32 = 0x8032_0003;
/// `FWP_E_ALREADY_EXISTS`: provider/sublayer from an earlier run.
const FWP_E_ALREADY_EXISTS: u32 = 0x8032_0009;
/// `ERROR_ALREADY_EXISTS` — provider/sublayer are already installed.
const ERROR_ALREADY_EXISTS: u32 = 183;

/// Weight of the Kraxwire sublayer: above the built-in endpoint sublayers.
const SUBLAYER_WEIGHT: u16 = 0x7000;

/// Message from the WFP event callback to the service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WfpEvent {
    /// A connection of `app` was dropped by the Ask-to-connect catch-all.
    AskDrop {
        app: String,
        direction: Direction,
        remote: String,
    },
}

struct CbCtx {
    tx: Sender<WfpEvent>,
    /// filter id → (kind, layer) of every installed Kraxwire filter.
    filters: Mutex<HashMap<u64, (FilterKind, Layer)>>,
    /// (`C:`, `\Device\HarddiskVolume3`) pairs to turn WFP app ids into DOS paths.
    drives: Mutex<Vec<(String, String)>>,
}

fn guid(u: Uuid) -> GUID {
    GUID::from_u128(u.as_u128())
}

fn uuid(g: &GUID) -> Uuid {
    Uuid::from_u128(g.to_u128())
}

fn layer_key(l: Layer) -> GUID {
    match l {
        Layer::ConnectV4 => FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        Layer::ConnectV6 => FWPM_LAYER_ALE_AUTH_CONNECT_V6,
        Layer::RecvAcceptV4 => FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
        Layer::RecvAcceptV6 => FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
    }
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn err(what: &str, rc: u32) -> String {
    format!("{what} failed with WFP error {rc}")
}

/// Decode an app-id blob (a NUL-terminated UTF-16 file name).
fn blob_path(blob: &FWP_BYTE_BLOB) -> Option<String> {
    if blob.data.is_null() || blob.size < 2 {
        return None;
    }
    let n = blob.size as usize / 2;
    let words = unsafe { std::slice::from_raw_parts(blob.data as *const u16, n) };
    let end = words.iter().position(|w| *w == 0).unwrap_or(n);
    if end == 0 {
        return None;
    }
    Some(String::from_utf16_lossy(&words[..end]))
}

unsafe extern "system" fn on_net_event(
    context: *mut core::ffi::c_void,
    event: *const FWPM_NET_EVENT5,
) {
    if context.is_null() || event.is_null() {
        return;
    }
    let ctx = unsafe { &*(context as *const CbCtx) };
    let ev = unsafe { &*event };
    if ev.r#type != FWPM_NET_EVENT_TYPE_CLASSIFY_DROP {
        return;
    }
    let classify = unsafe { ev.Anonymous.classifyDrop.as_ref() };
    let Some(drop_info) = classify else { return };
    let kind = {
        let map = match ctx.filters.lock() {
            Ok(m) => m,
            Err(p) => p.into_inner(),
        };
        map.get(&drop_info.filterId).copied()
    };
    // Only the Ask catch-all needs a prompt; blocks installed from rules are silent.
    let Some((FilterKind::AskCatchAll, layer)) = kind else {
        return;
    };
    let Some(raw) = blob_path(&ev.header.appId) else {
        return;
    };
    let app = {
        let drives = ctx.drives.lock().unwrap_or_else(|e| e.into_inner());
        let mapped = kraxwire_core::model::nt_to_dos(&raw, &drives);
        if mapped == raw {
            drop(drives);
            // A drive that appeared after start (USB stick, mapped volume): refresh once.
            let fresh = crate::procinfo::dos_drives();
            let mapped = kraxwire_core::model::nt_to_dos(&raw, &fresh);
            *ctx.drives.lock().unwrap_or_else(|e| e.into_inner()) = fresh;
            mapped
        } else {
            mapped
        }
    };
    let remote = remote_endpoint(&ev.header);
    let _ = ctx.tx.send(WfpEvent::AskDrop {
        app,
        direction: layer.direction(),
        remote,
    });
}

/// `ip:port` of the remote side of a net event.
fn remote_endpoint(h: &FWPM_NET_EVENT_HEADER3) -> String {
    // Net event headers carry the port and the IPv4 address in host byte order (unlike the
    // MIB tables); verified on the VM against a known HTTPS connection.
    let port = h.remotePort;
    if h.ipVersion == FWP_IP_VERSION_V4 {
        let raw = unsafe { h.Anonymous2.remoteAddrV4 };
        let ip = Ipv4Addr::from(raw);
        format!("{ip}:{port}")
    } else if h.ipVersion == FWP_IP_VERSION_V6 {
        let raw = unsafe { h.Anonymous2.remoteAddrV6 };
        let ip = Ipv6Addr::from(raw.byteArray16);
        format!("[{ip}]:{port}")
    } else {
        String::new()
    }
}

/// An open WFP engine with Kraxwire's provider/sublayer installed.
///
/// The engine handle is a plain `HANDLE` (a raw pointer), which the compiler cannot prove
/// `Send`. The WFP engine handle is usable from any thread; the service only touches a `Wfp`
/// while holding the state mutex.
pub struct Wfp {
    engine: HANDLE,
    provider: GUID,
    /// filter key → filter id.
    filter_ids: HashMap<Uuid, u64>,
    ctx: Arc<CbCtx>,
    sub_handle: Option<HANDLE>,
}

fn open_engine() -> Result<HANDLE, String> {
    let session = FWPM_SESSION0 {
        flags: 0,
        txnWaitTimeoutInMSec: 0,
        ..Default::default()
    };
    let mut engine = HANDLE::default();
    let rc = unsafe {
        FwpmEngineOpen0(
            PCWSTR::null(),
            RPC_C_AUTHN_WINNT,
            None::<*const SEC_WINNT_AUTH_IDENTITY_W>,
            Some(&session),
            &mut engine,
        )
    };
    if rc != SUCCESS {
        return Err(err("FwpmEngineOpen0", rc));
    }
    Ok(engine)
}

fn set_uint32_option(engine: HANDLE, option: FWPM_ENGINE_OPTION, value: u32) -> u32 {
    let v = FWP_VALUE0 {
        r#type: FWP_UINT32,
        Anonymous: FWP_VALUE0_0 { uint32: value },
    };
    unsafe { FwpmEngineSetOption0(engine, option, &v) }
}

impl Wfp {
    /// Open the engine, install the provider/sublayer and subscribe to drop events.
    pub fn open(tx: Sender<WfpEvent>) -> Result<Wfp, String> {
        let engine = open_engine()?;
        // Net events are what makes Ask to connect possible.
        let rc = set_uint32_option(engine, FWPM_ENGINE_COLLECT_NET_EVENTS, 1);
        if rc != SUCCESS {
            log::warn!(
                "enabling WFP net events failed ({}); Ask to connect will not prompt",
                rc
            );
        }
        let rc = set_uint32_option(engine, FWPM_ENGINE_NET_EVENT_MATCH_ANY_KEYWORDS, 1);
        if rc != SUCCESS {
            log::warn!("WFP match-any-keywords failed ({rc})");
        }

        let provider = guid(PROVIDER_KEY);
        ensure_provider(engine, provider)?;
        ensure_sublayer(engine, provider)?;

        let ctx = Arc::new(CbCtx {
            tx,
            filters: Mutex::new(HashMap::new()),
            drives: Mutex::new(crate::procinfo::dos_drives()),
        });
        let mut sub = HANDLE::default();
        let subscription = FWPM_NET_EVENT_SUBSCRIPTION0 {
            enumTemplate: std::ptr::null_mut(),
            ..Default::default()
        };
        let rc = unsafe {
            FwpmNetEventSubscribe4(
                engine,
                &subscription,
                Some(on_net_event),
                Some(Arc::as_ptr(&ctx) as *const core::ffi::c_void),
                &mut sub,
            )
        };
        if rc != SUCCESS {
            log::warn!("WFP net event subscription failed ({rc}); Ask to connect will not prompt");
        }
        Ok(Wfp {
            engine,
            provider,
            filter_ids: HashMap::new(),
            ctx,
            sub_handle: (rc == SUCCESS).then_some(sub),
        })
    }

    /// Make the installed filter set exactly `desired`.
    pub fn reconcile(&mut self, desired: &[FilterSpec]) -> Result<(), String> {
        let installed = self.installed()?;
        let installed_keys: std::collections::BTreeSet<Uuid> =
            installed.iter().map(|(_, k)| *k).collect();
        let want: std::collections::BTreeSet<Uuid> = desired.iter().map(|s| s.key).collect();

        // Remove anything Kraxwire installed that the rules no longer ask for.
        for (id, key) in &installed {
            if !want.contains(key) {
                let rc = unsafe { FwpmFilterDeleteById0(self.engine, *id) };
                if rc != SUCCESS {
                    log::warn!("deleting filter {key} ({id}) failed: {rc}");
                }
            }
        }

        self.filter_ids.clear();
        {
            let mut map = self.ctx.filters.lock().unwrap_or_else(|e| e.into_inner());
            map.clear();
        }
        let mut first_err = None;
        for spec in desired {
            // System (PID 4) traffic does go through ALE authorization (SMB, NetBIOS, ...) and
            // is matched by its literal app id "System". Other pseudo-apps without a file
            // ("unknown") have no app id WFP could match, so their specs are skipped.
            if wfp_app_match(spec.app.as_deref()).is_none() {
                continue;
            }
            let id = match installed.iter().find(|(_, k)| *k == spec.key) {
                Some((id, _)) => *id,
                None => match self.add_filter(spec) {
                    Ok(id) => id,
                    Err(e) => {
                        log::error!("installing filter {spec:?} failed: {e}");
                        if first_err.is_none() {
                            first_err = Some(e);
                        }
                        continue;
                    }
                },
            };
            self.filter_ids.insert(spec.key, id);
            let mut map = self.ctx.filters.lock().unwrap_or_else(|e| e.into_inner());
            map.insert(id, (spec.kind, spec.layer));
        }

        let removed = installed.iter().filter(|(_, k)| !want.contains(k)).count();
        let kept = installed_keys.intersection(&want).count();
        let skipped = desired.len() - self.filter_ids.len();
        log::info!(
            "WFP reconciled: {} active ({kept} kept, {} added, {removed} removed, {skipped} skipped or failed)",
            self.filter_ids.len(),
            self.filter_ids.len() - kept,
        );
        match first_err {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    /// Number of Kraxwire filters installed by the last reconcile.
    pub fn active(&self) -> usize {
        self.filter_ids.len()
    }

    /// Filters currently installed under the Kraxwire provider.
    fn installed(&self) -> Result<Vec<(u64, Uuid)>, String> {
        enum_provider_filters(self.engine)
    }

    fn add_filter(&self, spec: &FilterSpec) -> Result<u64, String> {
        let mut name = wide(&format!("Kraxwire {:?}", spec.kind));
        let mut desc = wide(&format!("{:?} on {:?}", spec.kind, spec.layer));

        let mut conditions: Vec<FWPM_FILTER_CONDITION0> = Vec::new();
        let mut appid: *mut FWP_BYTE_BLOB = std::ptr::null_mut();
        // For a file that does not exist right now (deleted, mid-update, drive not mounted)
        // FwpmGetAppIdFromFileName0 fails; the app id is then built from the drive's device
        // path, so a Block rule stays enforced when the file comes back.
        let mut own_units: Vec<u16>;
        let mut own_bytes: Vec<u8>;
        let mut own_blob = FWP_BYTE_BLOB::default();
        let mut appid_from_wfp = false;
        // "Allow all local connections": one condition per local network (conditions on the
        // same field are OR'ed by WFP). The address structs must outlive FwpmFilterAdd0.
        let mut v4_nets: Vec<FWP_V4_ADDR_AND_MASK> = Vec::new();
        let mut v6_nets: Vec<FWP_V6_ADDR_AND_MASK> = Vec::new();
        if matches!(spec.kind, FilterKind::LocalPermit | FilterKind::GateLocal) {
            if matches!(spec.layer, Layer::ConnectV4 | Layer::RecvAcceptV4) {
                v4_nets = kraxwire_core::netclass::LOCAL_V4
                    .iter()
                    .map(|(net, len)| FWP_V4_ADDR_AND_MASK {
                        addr: u32::from(*net),
                        mask: if *len == 0 { 0 } else { u32::MAX << (32 - len) },
                    })
                    .collect();
            } else {
                v6_nets = kraxwire_core::netclass::LOCAL_V6
                    .iter()
                    .map(|(net, len)| FWP_V6_ADDR_AND_MASK {
                        addr: net.octets(),
                        prefixLength: *len,
                    })
                    .collect();
            }
        }
        let app_match = wfp_app_match(spec.app.as_deref())
            .ok_or_else(|| format!("no WFP app id for {:?}", spec.app))?;
        if let WfpAppMatch::Literal(bytes) = app_match {
            // A fixed app id (System): the same bytes WFP reports in its net events.
            own_bytes = bytes.to_vec();
            own_blob.size = own_bytes.len() as u32;
            own_blob.data = own_bytes.as_mut_ptr();
            appid = &mut own_blob;
            conditions.push(FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_ALE_APP_ID,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_BYTE_BLOB_TYPE,
                    Anonymous: FWP_CONDITION_VALUE0_0 { byteBlob: appid },
                },
            });
        } else if let WfpAppMatch::File(app) = app_match {
            let path = wide(app);
            let rc = unsafe { FwpmGetAppIdFromFileName0(PCWSTR(path.as_ptr()), &mut appid) };
            if rc == SUCCESS {
                appid_from_wfp = true;
            } else {
                let drives = crate::procinfo::dos_drives();
                let Some(nt) = kraxwire_core::model::dos_to_nt(app, &drives) else {
                    return Err(err(&format!("FwpmGetAppIdFromFileName0({app})"), rc));
                };
                log::info!("{app} is not there now ({rc}); filter uses the app id {nt}");
                own_units = nt.encode_utf16().chain(std::iter::once(0)).collect();
                own_blob.size = (own_units.len() * 2) as u32;
                own_blob.data = own_units.as_mut_ptr() as *mut u8;
                appid = &mut own_blob;
            }
            conditions.push(FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_ALE_APP_ID,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_BYTE_BLOB_TYPE,
                    Anonymous: FWP_CONDITION_VALUE0_0 { byteBlob: appid },
                },
            });
        } else if matches!(spec.kind, FilterKind::LocalPermit | FilterKind::GateLocal) {
            for n in v4_nets.iter_mut() {
                conditions.push(FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_V4_ADDR_MASK,
                        Anonymous: FWP_CONDITION_VALUE0_0 { v4AddrMask: n },
                    },
                });
            }
            for n in v6_nets.iter_mut() {
                conditions.push(FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_V6_ADDR_MASK,
                        Anonymous: FWP_CONDITION_VALUE0_0 { v6AddrMask: n },
                    },
                });
            }
        } else if spec.kind == FilterKind::GateDns {
            conditions.push(port_condition(53));
        } else if spec.kind == FilterKind::GateDhcp {
            conditions.push(FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_IP_PROTOCOL,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_UINT8,
                    Anonymous: FWP_CONDITION_VALUE0_0 { uint8: 17 }, // UDP
                },
            });
            conditions.push(port_condition(67)); // DHCP server
            conditions.push(port_condition(547)); // DHCPv6 server
        } else if matches!(
            spec.kind,
            FilterKind::LoopbackPermit | FilterKind::GateLoopback
        ) {
            conditions.push(FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_FLAGS,
                matchType: FWP_MATCH_FLAGS_ALL_SET,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_UINT32,
                    Anonymous: FWP_CONDITION_VALUE0_0 {
                        uint32: FWP_CONDITION_FLAG_IS_LOOPBACK,
                    },
                },
            });
        }

        let mut provider = self.provider;
        let filter = FWPM_FILTER0 {
            filterKey: guid(spec.key),
            displayData: FWPM_DISPLAY_DATA0 {
                name: PWSTR(name.as_mut_ptr()),
                description: PWSTR(desc.as_mut_ptr()),
            },
            // Boot-time filters (startup gate) act from TCP/IP start until BFE starts; every
            // other filter is persistent (survives reboots, enforced from BFE start).
            flags: if spec.boot {
                FWPM_FILTER_FLAG_BOOTTIME
            } else {
                FWPM_FILTER_FLAGS(FWPM_FILTER_FLAG_PERSISTENT.0 | FWPM_FILTER_FLAG_INDEXED.0)
            },
            providerKey: &mut provider,
            layerKey: layer_key(spec.layer),
            subLayerKey: guid(SUBLAYER_KEY),
            weight: FWP_VALUE0 {
                r#type: FWP_UINT8,
                Anonymous: FWP_VALUE0_0 { uint8: spec.weight },
            },
            numFilterConditions: conditions.len() as u32,
            filterCondition: conditions.as_mut_ptr(),
            action: FWPM_ACTION0 {
                r#type: if spec.action == kraxwire_core::rules::FilterAction::Permit {
                    FWP_ACTION_PERMIT
                } else {
                    FWP_ACTION_BLOCK
                },
                Anonymous: FWPM_ACTION0_0 {
                    filterType: GUID::default(),
                },
            },
            ..Default::default()
        };

        let mut id = 0u64;
        let rc = unsafe { FwpmFilterAdd0(self.engine, &filter, None, Some(&mut id)) };
        // A blob from FwpmGetAppIdFromFileName0 is ours to free (own_blob is on the stack).
        if appid_from_wfp && !appid.is_null() {
            let mut p = appid as *mut core::ffi::c_void;
            unsafe { FwpmFreeMemory0(&mut p) };
        }
        if rc != SUCCESS {
            return Err(err(&format!("FwpmFilterAdd0({:?})", spec.kind), rc));
        }
        Ok(id)
    }

    /// Delete every filter, the sublayer and the provider. Used by uninstall and by the
    /// `wfp-cleanup` emergency revert.
    pub fn cleanup_all() -> Result<(), String> {
        let engine = open_engine()?;
        let result = cleanup_with(engine);
        unsafe {
            let _ = FwpmEngineClose0(engine);
        }
        result
    }
}

/// `remote port == port` (conditions on the same field are OR'ed).
fn port_condition(port: u16) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 {
        fieldKey: FWPM_CONDITION_IP_REMOTE_PORT,
        matchType: FWP_MATCH_EQUAL,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: FWP_UINT16,
            Anonymous: FWP_CONDITION_VALUE0_0 { uint16: port },
        },
    }
}

fn cleanup_with(engine: HANDLE) -> Result<(), String> {
    // Filters first: a sublayer cannot be deleted while filters reference it.
    let mut failures = Vec::new();
    // Startup gate filters by key as well (a boot-time filter is not always listed under the
    // provider).
    for key in kraxwire_core::rules::gate_net_keys() {
        let g = guid(key);
        let rc = unsafe { FwpmFilterDeleteByKey0(engine, &g) };
        if rc != SUCCESS && rc != FWP_E_FILTER_NOT_FOUND {
            failures.push(format!("gate filter {key}: {rc:#x}"));
        }
    }
    for (id, key) in enum_provider_filters(engine)? {
        let rc = unsafe { FwpmFilterDeleteById0(engine, id) };
        if rc != SUCCESS && rc != FWP_E_FILTER_NOT_FOUND {
            failures.push(format!("filter {key}: {rc:#x}"));
        }
    }
    let sub = guid(SUBLAYER_KEY);
    let rc = unsafe { FwpmSubLayerDeleteByKey0(engine, &sub) };
    if rc != SUCCESS && rc != FWP_E_SUBLAYER_NOT_FOUND {
        failures.push(format!("sublayer: {rc:#x}"));
    }
    let prov = guid(PROVIDER_KEY);
    let rc = unsafe { FwpmProviderDeleteByKey0(engine, &prov) };
    if rc != SUCCESS && rc != FWP_E_PROVIDER_NOT_FOUND {
        failures.push(format!("provider: {rc:#x}"));
    }
    if failures.is_empty() {
        Ok(())
    } else {
        Err(format!("WFP cleanup incomplete: {}", failures.join(", ")))
    }
}

/// (filter id, filter key) of every filter owned by the Kraxwire provider.
///
/// The enum template cannot filter by provider alone (it insists on a layer key and fails
/// with FWP_E_LAYER_NOT_FOUND for a nil one), so this walks every filter and keeps ours.
fn enum_provider_filters(engine: HANDLE) -> Result<Vec<(u64, Uuid)>, String> {
    let provider = guid(PROVIDER_KEY);
    let mut eh = HANDLE::default();
    let rc = unsafe { FwpmFilterCreateEnumHandle0(engine, None, &mut eh) };
    if rc != SUCCESS {
        return Err(err("FwpmFilterCreateEnumHandle0", rc));
    }
    let mut out = Vec::new();
    let mut result = Ok(());
    loop {
        let mut entries: *mut *mut FWPM_FILTER0 = std::ptr::null_mut();
        let mut n = 0u32;
        let rc = unsafe { FwpmFilterEnum0(engine, eh, 128, &mut entries, &mut n) };
        if rc != SUCCESS {
            result = Err(err("FwpmFilterEnum0", rc));
            break;
        }
        for i in 0..n as usize {
            let f = unsafe { *entries.add(i) };
            if let Some(f) = unsafe { f.as_ref() } {
                let ours = unsafe { f.providerKey.as_ref() }.is_some_and(|k| *k == provider);
                if ours {
                    out.push((f.filterId, uuid(&f.filterKey)));
                }
            }
        }
        if !entries.is_null() {
            let mut p = entries as *mut core::ffi::c_void;
            unsafe { FwpmFreeMemory0(&mut p) };
        }
        if n == 0 {
            break;
        }
    }
    unsafe {
        let _ = FwpmFilterDestroyEnumHandle0(engine, eh);
    }
    result.map(|()| out)
}

unsafe impl Send for Wfp {}

impl Drop for Wfp {
    fn drop(&mut self) {
        if let Some(sub) = self.sub_handle.take() {
            unsafe {
                let _ = FwpmNetEventUnsubscribe0(self.engine, sub);
            }
        }
        unsafe {
            let _ = FwpmEngineClose0(self.engine);
        }
        // Persistent filters stay installed on purpose: blocked apps must stay blocked while
        // the service is down. `cleanup_all` removes them on uninstall.
    }
}

fn ensure_provider(engine: HANDLE, key: GUID) -> Result<(), String> {
    let mut name = wide("Kraxwire Firewall");
    let mut desc = wide("Firewall rules and Ask to connect");
    let provider = FWPM_PROVIDER0 {
        providerKey: key,
        displayData: FWPM_DISPLAY_DATA0 {
            name: PWSTR(name.as_mut_ptr()),
            description: PWSTR(desc.as_mut_ptr()),
        },
        flags: FWPM_PROVIDER_FLAG_PERSISTENT,
        serviceName: PWSTR(std::ptr::null_mut()),
        ..Default::default()
    };
    let rc = unsafe { FwpmProviderAdd0(engine, &provider, None) };
    if rc == SUCCESS || rc == FWP_E_ALREADY_EXISTS || rc == ERROR_ALREADY_EXISTS {
        Ok(())
    } else {
        Err(err("FwpmProviderAdd0", rc))
    }
}

fn ensure_sublayer(engine: HANDLE, provider: GUID) -> Result<(), String> {
    let mut name = wide("Kraxwire Firewall Sublayer");
    let mut desc = wide("Kraxwire per-app filters");
    let mut provider = provider;
    let mut key = guid(SUBLAYER_KEY);
    let sublayer = FWPM_SUBLAYER0 {
        subLayerKey: key,
        displayData: FWPM_DISPLAY_DATA0 {
            name: PWSTR(name.as_mut_ptr()),
            description: PWSTR(desc.as_mut_ptr()),
        },
        flags: FWPM_SUBLAYER_FLAG_PERSISTENT,
        providerKey: &mut provider,
        weight: SUBLAYER_WEIGHT,
        ..Default::default()
    };
    let rc = unsafe { FwpmSubLayerAdd0(engine, &sublayer, None) };
    let _ = &mut key;
    if rc == SUCCESS || rc == FWP_E_ALREADY_EXISTS || rc == ERROR_ALREADY_EXISTS {
        Ok(())
    } else {
        Err(err("FwpmSubLayerAdd0", rc))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The fallback app id for missing files must be byte-identical to WFP's own for the
    /// same path. Run on real Windows (the VM), not Wine.
    #[test]
    fn device_path_app_id_equals_wfps() {
        let app = r"c:\windows\system32\curl.exe";
        let path = wide(app);
        let mut blob: *mut FWP_BYTE_BLOB = std::ptr::null_mut();
        let rc = unsafe { FwpmGetAppIdFromFileName0(PCWSTR(path.as_ptr()), &mut blob) };
        assert_eq!(rc, SUCCESS);
        let theirs =
            unsafe { std::slice::from_raw_parts((*blob).data, (*blob).size as usize).to_vec() };
        let mut p = blob as *mut core::ffi::c_void;
        unsafe { FwpmFreeMemory0(&mut p) };
        let nt = kraxwire_core::model::dos_to_nt(app, &crate::procinfo::dos_drives()).unwrap();
        let ours: Vec<u8> = nt
            .encode_utf16()
            .chain(std::iter::once(0))
            .flat_map(|u| u.to_le_bytes())
            .collect();
        assert_eq!(
            String::from_utf16_lossy(
                &theirs
                    .chunks(2)
                    .map(|c| u16::from_le_bytes([c[0], c[1]]))
                    .collect::<Vec<_>>()
            ),
            nt + "\0"
        );
        assert_eq!(theirs, ours);
    }
}
