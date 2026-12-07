//! Real-time ETW capture.
//!
//! One session enables three providers:
//! - `Microsoft-Windows-Kernel-Network` (TCP/UDP send/receive bytes per PID),
//! - `Microsoft-Windows-Kernel-Process` (process start/stop, used to invalidate the PID cache),
//! - `Microsoft-Windows-DNS-Client` (queried name → addresses).
//!
//! The callbacks run on the ETW consumer thread and only parse the event and push a
//! [`CaptureMsg`] onto a channel; aggregation and storage happen on the service thread.

use std::net::IpAddr;
use std::time::{SystemTime, UNIX_EPOCH};

use crossbeam_channel::Sender;
use ferrisetw::parser::Parser;
use ferrisetw::provider::Provider;
use ferrisetw::schema_locator::SchemaLocator;
use ferrisetw::trace::{TraceProperties, TraceTrait, UserTrace};
use ferrisetw::EventRecord;
use kraxwire_core::capture::{net_event_kind, parse_dns_results, NetEvent};
use kraxwire_core::dnsdiag;
use kraxwire_core::model::DnsAnswer;
use windows::core::PCWSTR;
use windows::Win32::Foundation::WIN32_ERROR;
use windows::Win32::System::Diagnostics::Etw::{
    ControlTraceW, CONTROLTRACE_HANDLE, EVENT_TRACE_CONTROL_STOP, EVENT_TRACE_PROPERTIES,
};

const KERNEL_NETWORK: &str = "7dd42a49-5329-4832-8dfd-43d979153a88";
const KERNEL_PROCESS: &str = "22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716";
const DNS_CLIENT: &str = "1c95126e-7eea-49a9-a3fe-a378b03ddb4d";

/// Session name; also used to stop a session left behind by a crashed service.
pub const SESSION_NAME: &str = "KraxwireCapture";

/// Messages from the ETW callbacks to the service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CaptureMsg {
    Net(NetEvent),
    /// A process started; `image` is its executable as a DOS path when the event carried it.
    ProcessStart {
        pid: u32,
        image: Option<String>,
    },
    ProcessStop(u32),
    Dns(DnsAnswer),
}

fn now_ts() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn provider_network(tx: Sender<CaptureMsg>) -> Provider {
    Provider::by_guid(KERNEL_NETWORK)
        .add_callback(
            move |record: &EventRecord, schema_locator: &SchemaLocator| {
                let Some((proto, direction)) = net_event_kind(record.event_id()) else {
                    return;
                };
                let Ok(schema) = schema_locator.event_schema(record) else {
                    return;
                };
                let parser = Parser::create(record, &schema);
                let size: u32 = parser.try_parse("size").unwrap_or(0);
                if size == 0 {
                    return;
                }
                // The payload describes the connection from the local side in both
                // directions: `daddr`/`dport` is always the remote end, `saddr`/`sport` the
                // local one (verified on the VM: receive bytes keyed by `saddr` all landed on
                // the machine's own address).
                let remote = parser.try_parse::<IpAddr>("daddr").ok();
                // `dport` is in network byte order (big-endian). Before 1.3.1 it was read as
                // little-endian, so 443 became 47873 and every row classified as "Other".
                let port = u16::from_be(parser.try_parse::<u16>("dport").unwrap_or(0));
                // Kernel-Network events are emitted by the network stack, so the header PID is
                // typically System; the payload carries the socket owner in "PID".
                let parsed = parser
                    .try_parse::<u32>("PID")
                    .or_else(|_| parser.try_parse::<u32>("ProcessId"))
                    .or_else(|_| parser.try_parse::<u32>("ProcessID"));
                let _ = tx.send(CaptureMsg::Net(NetEvent {
                    ts: now_ts(),
                    pid: parsed.unwrap_or_else(|_| record.process_id()),
                    proto,
                    direction,
                    remote,
                    remote_port: port,
                    size: size as u64,
                }));
            },
        )
        .build()
}

fn provider_process(tx: Sender<CaptureMsg>) -> Provider {
    let drives = crate::procinfo::dos_drives();
    Provider::by_guid(KERNEL_PROCESS)
        .add_callback(
            move |record: &EventRecord, schema_locator: &SchemaLocator| {
                let id = record.event_id();
                if id != 1 && id != 2 {
                    return;
                }
                let (pid, image) = match schema_locator.event_schema(record) {
                    Ok(schema) => {
                        let parser = Parser::create(record, &schema);
                        let pid = parser
                            .try_parse::<u32>("ProcessID")
                            .unwrap_or_else(|_| record.process_id());
                        // ImageName is an NT path (\Device\HarddiskVolume3\...).
                        let image = (id == 1)
                            .then(|| parser.try_parse::<String>("ImageName").ok())
                            .flatten()
                            .filter(|s| !s.is_empty())
                            .map(|nt| kraxwire_core::model::nt_to_dos(&nt, &drives));
                        (pid, image)
                    }
                    Err(_) => (record.process_id(), None),
                };
                let _ = tx.send(if id == 1 {
                    CaptureMsg::ProcessStart { pid, image }
                } else {
                    CaptureMsg::ProcessStop(pid)
                });
            },
        )
        .build()
}

fn provider_dns(tx: Sender<CaptureMsg>) -> Provider {
    Provider::by_guid(DNS_CLIENT)
        .add_callback(
            move |record: &EventRecord, schema_locator: &SchemaLocator| {
                let id = record.event_id();
                dnsdiag::event(id);
                if id != 3006 && id != 3008 {
                    return;
                }
                let Ok(schema) = schema_locator.event_schema(record) else {
                    dnsdiag::inc(&dnsdiag::c::SCHEMA_FAILURES);
                    return;
                };
                let parser = Parser::create(record, &schema);
                let name = match parser.try_parse::<String>("QueryName") {
                    Ok(n) => n,
                    Err(e) => {
                        dnsdiag::inc(&dnsdiag::c::QUERY_NAME_FAILURES);
                        if dnsdiag::debug_enabled() {
                            log::info!("dns-debug {id}: QueryName unreadable: {e:?}");
                        }
                        return;
                    }
                };
                // 3006 (query started) has no results; only 3008 (completed) is an answer.
                let results: String = match parser.try_parse("QueryResults") {
                    Ok(r) => r,
                    Err(e) => {
                        if id == 3008 {
                            dnsdiag::inc(&dnsdiag::c::QUERY_RESULTS_MISSING);
                            if dnsdiag::debug_enabled() {
                                log::info!("dns-debug {id} {name}: QueryResults unreadable: {e:?}");
                            }
                        }
                        String::new()
                    }
                };
                if id == 3008 {
                    dnsdiag::answer_sample(format!("{name} -> [{results}]"));
                }
                if dnsdiag::debug_enabled() {
                    log::info!("dns-debug {id} {name} -> [{results}]");
                }
                let ips = parse_dns_results(&results);
                if ips.is_empty() {
                    if id == 3008 {
                        dnsdiag::inc(&dnsdiag::c::RESULTS_EMPTY);
                    }
                    return;
                }
                dnsdiag::inc(&dnsdiag::c::ANSWERS_SENT);
                let _ = tx.send(CaptureMsg::Dns(DnsAnswer { name, ips }));
            },
        )
        .build()
}

/// Stop a stale session of the same name (e.g. left by a previous crash).
fn stop_stale_session(name: &str) {
    let wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
    let name_bytes = wide.len() * 2;
    let size = std::mem::size_of::<EVENT_TRACE_PROPERTIES>() + name_bytes;
    let mut buf = vec![0u8; size];
    unsafe {
        let props = buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES;
        (*props).Wnode.BufferSize = size as u32;
        (*props).LoggerNameOffset = std::mem::size_of::<EVENT_TRACE_PROPERTIES>() as u32;
        let offset = (*props).LoggerNameOffset as usize;
        std::ptr::copy_nonoverlapping(
            wide.as_ptr() as *const u8,
            buf.as_mut_ptr().add(offset),
            name_bytes,
        );
        let _: WIN32_ERROR = ControlTraceW(
            CONTROLTRACE_HANDLE { Value: 0 },
            PCWSTR(wide.as_ptr()),
            props,
            EVENT_TRACE_CONTROL_STOP,
        );
    }
}

/// A running capture session. Dropping it stops the trace and joins the consumer thread.
pub struct CaptureSession {
    trace: Option<UserTrace>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl CaptureSession {
    /// Start the ETW session and process events on a background thread.
    pub fn start(tx: Sender<CaptureMsg>) -> Result<CaptureSession, String> {
        stop_stale_session(SESSION_NAME);
        // The default 32 KiB buffer drops events on a fast link (a 300 MB/s download loses most of
        // its samples), which would make stored usage diverge from the adapter counters.
        let properties = TraceProperties {
            buffer_size: 256,
            min_buffer: 16,
            max_buffer: 128,
            ..Default::default()
        };
        let trace = UserTrace::new()
            .set_trace_properties(properties)
            .named(SESSION_NAME.to_string())
            .enable(provider_network(tx.clone()))
            .enable(provider_process(tx.clone()))
            .enable(provider_dns(tx))
            .start()
            .map_err(|e| format!("ETW session start failed: {e:?}"))?;
        let (trace, handle) = trace;
        let thread = std::thread::Builder::new()
            .name("etw-consumer".into())
            .spawn(move || {
                let _ = UserTrace::process_from_handle(handle);
            })
            .map_err(|e| format!("ETW consumer thread: {e}"))?;
        Ok(CaptureSession {
            trace: Some(trace),
            thread: Some(thread),
        })
    }

    pub fn stop(mut self) {
        if let Some(t) = self.trace.take() {
            let _ = t.stop();
        }
        if let Some(h) = self.thread.take() {
            let _ = h.join();
        }
    }
}

impl Drop for CaptureSession {
    fn drop(&mut self) {
        if let Some(t) = self.trace.take() {
            let _ = t.stop();
        }
        if let Some(h) = self.thread.take() {
            let _ = h.join();
        }
    }
}
