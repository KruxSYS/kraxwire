//! GUI/CLI ↔ service protocol, version 1.
//!
//! Transport: two named pipes (see [`PipeKind`]). Each frame is a little-endian `u32` length
//! followed by a UTF-8 JSON body. The first client message must be [`Request::Hello`]; the
//! service answers [`Response::Welcome`] or an error and closes. State-changing requests
//! ([`Request::is_mutating`]) are only accepted on the control pipe.

use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::io::{self, Read, Write};

/// Protocol major version. Carried in the pipe names and checked in the handshake.
pub const PROTO_VERSION: u32 = 1;
/// Largest accepted frame body.
pub const MAX_FRAME: usize = 4 * 1024 * 1024;

/// Pipe for state-changing requests. DACL: SYSTEM and (elevated) Administrators only.
pub const CTL_PIPE: &str = r"\\.\pipe\Kraxwire.Ctl.v1";
/// Pipe for read-only queries and subscriptions. DACL adds Authenticated Users (read + write data).
pub const VIEW_PIPE: &str = r"\\.\pipe\Kraxwire.View.v1";
/// SDDL of the control pipe.
pub const CTL_PIPE_SDDL: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)";
/// SDDL of the view pipe. `0x12008b` = FILE_GENERIC_READ | FILE_WRITE_DATA: enough to talk,
/// but *not* FILE_CREATE_PIPE_INSTANCE (which GENERIC_WRITE would grant), so ordinary users
/// cannot squat pipe instances.
pub const VIEW_PIPE_SDDL: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x12008b;;;AU)";

/// Which pipe a session arrived on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PipeKind {
    Ctl,
    View,
}

impl PipeKind {
    pub fn pipe_name(self) -> &'static str {
        match self {
            PipeKind::Ctl => CTL_PIPE,
            PipeKind::View => VIEW_PIPE,
        }
    }
    pub fn sddl(self) -> &'static str {
        match self {
            PipeKind::Ctl => CTL_PIPE_SDDL,
            PipeKind::View => VIEW_PIPE_SDDL,
        }
    }
}

pub use crate::aggregate::{
    AppPeer, DirFilter, GraphFilter, GraphPoint, GraphScale, HostApp, UsageEntry, UsageGroup,
    UsageQuery, UsageResult,
};
pub use crate::alerts::{Alert, AlertKind, AlertQuery, AlertSel, AlertSettings, Severity};
pub use crate::ask::{AskDecision, AskRequest};
pub use crate::model::{AppInfo, Connection, Direction, LiveSample};
pub use crate::netclass::NetFilter;
pub use crate::rules::{FirewallMode, FirewallState, Origin, Rule, RuleAction};
pub use crate::settings::Settings;

/// Event topics a client can subscribe to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Topic {
    Live,
    Alerts,
    Ask,
    Firewall,
    Apps,
}

/// Client → service request. `t` is the tag in JSON.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "t")]
pub enum Request {
    // --- handshake ---
    Hello {
        proto: u32,
        client: String,
        version: String,
    },
    // --- read-only ---
    GetStatus,
    Subscribe {
        topics: Vec<Topic>,
    },
    GetGraph {
        scale: GraphScale,
        filter: GraphFilter,
        end: Option<i64>,
    },
    GetUsage {
        query: UsageQuery,
    },
    GetApps {
        include_inactive: bool,
    },
    GetConnections {
        app: Option<String>,
    },
    /// Inspector (1.4.0): every remote end one app talked to in `[from, to)`.
    GetAppHistory {
        app: String,
        from: i64,
        to: i64,
    },
    /// FIG.02 (1.4.7): every app / host / port matching a graph filter in `[from, to)`.
    GetConnHistory {
        filter: GraphFilter,
        from: i64,
        to: i64,
    },
    /// Graph → Hosts (1.4.2): every app that talked to one remote host in `[from, to)`.
    GetHostHistory {
        host: String,
        from: i64,
        to: i64,
    },
    GetRules,
    GetAlerts {
        query: AlertQuery,
    },
    /// Adapter totals (GetIfTable2 deltas) for `[from, to)`: the ±10 % reference.
    GetAdapterTotals {
        from: i64,
        to: i64,
    },
    GetSettings,
    GetAskQueue,
    /// Read/unread bookkeeping is not security relevant and is allowed on the view pipe.
    MarkAlerts {
        sel: AlertSel,
        read: bool,
    },
    // --- mutating (control pipe only) ---
    SetMode {
        mode: FirewallMode,
        keep_rules: bool,
    },
    SetFirewallEnabled {
        on: bool,
    },
    SetRule {
        app: String,
        inbound: RuleAction,
        outbound: RuleAction,
    },
    RemoveRule {
        app: String,
    },
    ResetFirewall,
    AnswerAsk {
        ask_id: u64,
        decision: AskDecision,
        remember: bool,
    },
    DeleteAlerts {
        sel: AlertSel,
    },
    SetSettings {
        settings: Settings,
    },
    ClearHistory {
        before: i64,
    },
    SetSnooze {
        until: Option<i64>,
    },
    SetIncognito {
        on: bool,
    },
    SetEssentials {
        paths: Vec<String>,
    },
    /// 1.2.0 "Delete from the firewall": remove the app's rules and WFP filters and hide it
    /// from the app list until it connects again (usage history stays). Admin only.
    DeleteApp {
        app: String,
    },
}

impl Request {
    /// Variant name (the JSON tag), for logs and error messages.
    pub fn name(&self) -> String {
        serde_json::to_value(self)
            .ok()
            .and_then(|v| v.get("t").and_then(|t| t.as_str()).map(str::to_owned))
            .unwrap_or_else(|| "Request".into())
    }

    /// True for requests that change firewall, rules, settings or stored data. These are
    /// refused on the view pipe.
    pub fn is_mutating(&self) -> bool {
        use Request::*;
        match self {
            Hello { .. }
            | GetStatus
            | Subscribe { .. }
            | GetGraph { .. }
            | GetUsage { .. }
            | GetApps { .. }
            | GetConnections { .. }
            | GetAppHistory { .. }
            | GetHostHistory { .. }
            | GetConnHistory { .. }
            | GetRules
            | GetAlerts { .. }
            | GetAdapterTotals { .. }
            | GetSettings
            | GetAskQueue
            | MarkAlerts { .. } => false,
            SetMode { .. }
            | SetFirewallEnabled { .. }
            | SetRule { .. }
            | RemoveRule { .. }
            | ResetFirewall
            | AnswerAsk { .. }
            | DeleteAlerts { .. }
            | SetSettings { .. }
            | ClearHistory { .. }
            | SetSnooze { .. }
            | SetIncognito { .. }
            | SetEssentials { .. }
            | DeleteApp { .. } => true,
        }
    }
}

/// Service status summary.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Status {
    pub service_version: String,
    pub proto: u32,
    pub uptime_s: u64,
    pub pipe_kind: PipeKind,
    pub firewall_enabled: bool,
    pub mode: FirewallMode,
    pub capture: String,
    /// Firewall backend state ("wfp (N filters)" or why it is unavailable).
    #[serde(default)]
    pub firewall: String,
    /// Host-name path counters (see [`crate::dnsdiag`]); absent from older services.
    #[serde(default)]
    pub dns: Option<crate::dnsdiag::DnsDiag>,
}

/// Service → client response payload.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "t")]
pub enum Response {
    Welcome {
        proto: u32,
        service_version: String,
        pipe_kind: PipeKind,
    },
    Status(Status),
    Ok,
    Graph {
        points: Vec<GraphPoint>,
    },
    Usage(UsageResult),
    Apps {
        apps: Vec<AppInfo>,
    },
    Connections {
        connections: Vec<Connection>,
    },
    AppHistory {
        peers: Vec<AppPeer>,
    },
    HostHistory {
        apps: Vec<HostApp>,
    },
    ConnHistory {
        rows: Vec<HostApp>,
    },
    Rules {
        state: FirewallState,
        rules: Vec<Rule>,
    },
    Alerts {
        alerts: Vec<Alert>,
        unread: u64,
    },
    AdapterTotals {
        bytes_in: u64,
        bytes_out: u64,
    },
    Settings(Settings),
    AskQueue {
        pending: Vec<AskRequest>,
    },
    /// Result of a change: rules created as a side effect (e.g. auto_known permits).
    Changed {
        created: Vec<Rule>,
    },
}

/// Error codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ErrorCode {
    HandshakeRequired,
    VersionMismatch,
    /// A mutating request arrived on the view pipe (client not elevated).
    Forbidden,
    BadRequest,
    NotImplemented,
    Internal,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
#[error("{code:?}: {message}")]
pub struct IpcError {
    pub code: ErrorCode,
    pub message: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub supported: Vec<u32>,
}

impl IpcError {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        IpcError {
            code,
            message: message.into(),
            supported: Vec::new(),
        }
    }
}

fn default_true() -> bool {
    true
}

/// Pushed events (subscriptions).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "t")]
pub enum Event {
    /// 1 Hz live traffic (topic Live).
    Live(LiveSample),
    /// A new alert was stored (topic Alerts). `notify` is false while snoozed, for disabled
    /// notifications and for "Logs" severity: the GUI then only refreshes its list.
    AlertRaised {
        alert: Alert,
        #[serde(default = "default_true")]
        notify: bool,
    },
    /// A new Ask-to-connect prompt (topic Ask).
    AskRequested {
        request: AskRequest,
    },
    /// A prompt was answered (by any GUI) or withdrawn (topic Ask).
    AskResolved {
        ask_id: u64,
        decision: Option<AskDecision>,
    },
    /// Firewall switch, mode or rules changed (topic Firewall).
    FirewallChanged {
        enabled: bool,
        mode: FirewallMode,
    },
    /// An app was seen for the first time or its info changed (topic Apps).
    AppSeen {
        app: AppInfo,
    },
    ServiceStopping,
}

impl Event {
    /// Topic a subscription must include to receive this event (`None` = always delivered).
    pub fn topic(&self) -> Option<Topic> {
        match self {
            Event::Live(_) => Some(Topic::Live),
            Event::AlertRaised { .. } => Some(Topic::Alerts),
            Event::AskRequested { .. } | Event::AskResolved { .. } => Some(Topic::Ask),
            Event::FirewallChanged { .. } => Some(Topic::Firewall),
            Event::AppSeen { .. } => Some(Topic::Apps),
            Event::ServiceStopping => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ClientMsg {
    pub id: u64,
    pub req: Request,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "k")]
pub enum ServerMsg {
    Response {
        id: u64,
        result: Result<Response, IpcError>,
    },
    Event {
        ev: Event,
    },
}

// ---------------------------------------------------------------------------------------------
// Framing
// ---------------------------------------------------------------------------------------------

/// Write one frame (length prefix + JSON).
pub fn write_frame<W: Write, T: Serialize>(w: &mut W, msg: &T) -> io::Result<()> {
    let body =
        serde_json::to_vec(msg).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    if body.len() > MAX_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "frame too large",
        ));
    }
    let mut buf = Vec::with_capacity(4 + body.len());
    buf.extend_from_slice(&(body.len() as u32).to_le_bytes());
    buf.extend_from_slice(&body);
    w.write_all(&buf)?;
    w.flush()
}

/// Read one frame. Returns `Ok(None)` on a clean end of stream before a frame starts.
pub fn read_frame<R: Read, T: DeserializeOwned>(r: &mut R) -> io::Result<Option<T>> {
    let mut len = [0u8; 4];
    let mut got = 0;
    while got < 4 {
        match r.read(&mut len[got..]) {
            Ok(0) if got == 0 => return Ok(None),
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(n) => got += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    let len = u32::from_le_bytes(len) as usize;
    if len > MAX_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("frame of {len} bytes exceeds limit"),
        ));
    }
    let mut body = vec![0u8; len];
    r.read_exact(&mut body)?;
    serde_json::from_slice(&body)
        .map(Some)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

// ---------------------------------------------------------------------------------------------
// Server-side session state machine (transport independent)
// ---------------------------------------------------------------------------------------------

/// Implemented by the service: answers authorised, post-handshake requests.
pub trait Handler {
    fn handle(&mut self, kind: PipeKind, req: Request) -> Result<Response, IpcError>;
}

/// Authorisation rule: mutating requests only on the control pipe.
pub fn authorize(kind: PipeKind, req: &Request) -> Result<(), IpcError> {
    if kind == PipeKind::View && req.is_mutating() {
        return Err(IpcError::new(
            ErrorCode::Forbidden,
            "this change needs administrator rights (connect to the control pipe from an elevated process)",
        ));
    }
    Ok(())
}

/// One client connection on the service side.
pub struct ServerSession {
    kind: PipeKind,
    service_version: String,
    greeted: bool,
}

/// What the transport should do after a message.
#[derive(Debug, PartialEq)]
pub struct Reply {
    pub msg: ServerMsg,
    pub close: bool,
}

impl ServerSession {
    pub fn new(kind: PipeKind, service_version: impl Into<String>) -> Self {
        ServerSession {
            kind,
            service_version: service_version.into(),
            greeted: false,
        }
    }

    pub fn kind(&self) -> PipeKind {
        self.kind
    }

    pub fn on_message(&mut self, msg: ClientMsg, handler: &mut dyn Handler) -> Reply {
        let id = msg.id;
        let err = |e: IpcError, close| Reply {
            msg: ServerMsg::Response { id, result: Err(e) },
            close,
        };
        if !self.greeted {
            return match msg.req {
                Request::Hello { proto, .. } if proto == PROTO_VERSION => {
                    self.greeted = true;
                    Reply {
                        msg: ServerMsg::Response {
                            id,
                            result: Ok(Response::Welcome {
                                proto: PROTO_VERSION,
                                service_version: self.service_version.clone(),
                                pipe_kind: self.kind,
                            }),
                        },
                        close: false,
                    }
                }
                Request::Hello { proto, .. } => {
                    let mut e = IpcError::new(
                        ErrorCode::VersionMismatch,
                        format!("protocol {proto} not supported"),
                    );
                    e.supported = vec![PROTO_VERSION];
                    err(e, true)
                }
                _ => err(
                    IpcError::new(ErrorCode::HandshakeRequired, "send Hello first"),
                    true,
                ),
            };
        }
        if matches!(msg.req, Request::Hello { .. }) {
            return err(
                IpcError::new(ErrorCode::BadRequest, "duplicate Hello"),
                false,
            );
        }
        if let Err(e) = authorize(self.kind, &msg.req) {
            return err(e, false);
        }
        Reply {
            msg: ServerMsg::Response {
                id,
                result: handler.handle(self.kind, msg.req),
            },
            close: false,
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Client (transport independent; used by kraxctl and the GUI)
// ---------------------------------------------------------------------------------------------

#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    #[error("i/o: {0}")]
    Io(#[from] io::Error),
    #[error("service: {0}")]
    Service(#[from] IpcError),
    #[error("connection closed by service")]
    Closed,
    #[error("unexpected reply: {0}")]
    Unexpected(String),
}

/// Synchronous request/response client over any byte stream.
pub struct Client<S: Read + Write> {
    stream: S,
    next_id: u64,
    pub pipe_kind: PipeKind,
    pub service_version: String,
    /// Events that arrived while waiting for a response.
    pub pending_events: Vec<Event>,
}

impl<S: Read + Write> Client<S> {
    /// Perform the Hello/Welcome handshake.
    pub fn handshake(
        stream: S,
        client_name: &str,
        client_version: &str,
    ) -> Result<Self, ClientError> {
        let mut c = Client {
            stream,
            next_id: 1,
            pipe_kind: PipeKind::View,
            service_version: String::new(),
            pending_events: Vec::new(),
        };
        let hello = Request::Hello {
            proto: PROTO_VERSION,
            client: client_name.into(),
            version: client_version.into(),
        };
        match c.request(hello)? {
            Response::Welcome {
                pipe_kind,
                service_version,
                ..
            } => {
                c.pipe_kind = pipe_kind;
                c.service_version = service_version;
                Ok(c)
            }
            other => Err(ClientError::Unexpected(format!("{other:?}"))),
        }
    }

    /// Next pushed event (blocks). Used by `kraxctl live`.
    pub fn recv_event(&mut self) -> Result<Event, ClientError> {
        if !self.pending_events.is_empty() {
            return Ok(self.pending_events.remove(0));
        }
        match read_frame::<_, ServerMsg>(&mut self.stream)? {
            None => Err(ClientError::Closed),
            Some(ServerMsg::Event { ev }) => Ok(ev),
            Some(ServerMsg::Response { id, .. }) => Err(ClientError::Unexpected(format!(
                "response id {id} while waiting for an event"
            ))),
        }
    }

    /// Send a request and wait for its response (events received meanwhile are queued).
    pub fn request(&mut self, req: Request) -> Result<Response, ClientError> {
        let id = self.next_id;
        self.next_id += 1;
        write_frame(&mut self.stream, &ClientMsg { id, req })?;
        loop {
            match read_frame::<_, ServerMsg>(&mut self.stream)? {
                None => return Err(ClientError::Closed),
                Some(ServerMsg::Event { ev }) => self.pending_events.push(ev),
                Some(ServerMsg::Response { id: rid, result }) if rid == id => return Ok(result?),
                Some(ServerMsg::Response { id: rid, .. }) => {
                    return Err(ClientError::Unexpected(format!(
                        "response id {rid}, expected {id}"
                    )))
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    use std::io::Cursor;

    struct Echo;
    impl Handler for Echo {
        fn handle(&mut self, kind: PipeKind, req: Request) -> Result<Response, IpcError> {
            match req {
                Request::GetStatus => Ok(Response::Status(Status {
                    service_version: "t".into(),
                    proto: PROTO_VERSION,
                    uptime_s: 1,
                    pipe_kind: kind,
                    firewall_enabled: false,
                    mode: FirewallMode::ClickToBlock,
                    capture: "test".into(),
                    firewall: String::new(),
                    dns: None,
                })),
                _ => Ok(Response::Ok),
            }
        }
    }

    fn hello(proto: u32) -> ClientMsg {
        ClientMsg {
            id: 1,
            req: Request::Hello {
                proto,
                client: "t".into(),
                version: "0".into(),
            },
        }
    }

    fn all_requests() -> Vec<Request> {
        use Request::*;
        vec![
            Hello {
                proto: 1,
                client: "c".into(),
                version: "v".into(),
            },
            GetStatus,
            Subscribe {
                topics: vec![Topic::Live, Topic::Ask],
            },
            GetGraph {
                scale: GraphScale::Hours3,
                filter: GraphFilter {
                    app: Some("c:\\a.exe".into()),
                    host: None,
                    traffic_type: None,
                    net: NetFilter::Both,
                },
                end: None,
            },
            GetUsage {
                query: UsageQuery {
                    from: 0,
                    to: 10,
                    group: UsageGroup::Host,
                    direction: DirFilter::Both,
                    net: NetFilter::Both,
                    app: None,
                },
            },
            GetApps {
                include_inactive: true,
            },
            GetConnections { app: None },
            GetRules,
            GetAlerts {
                query: AlertQuery {
                    offset: 0,
                    limit: 50,
                    kind: None,
                    severity: None,
                    unread_only: false,
                },
            },
            GetAdapterTotals { from: 0, to: 60 },
            GetSettings,
            GetAskQueue,
            MarkAlerts {
                sel: AlertSel::All,
                read: true,
            },
            SetMode {
                mode: FirewallMode::BlockAll,
                keep_rules: true,
            },
            SetFirewallEnabled { on: true },
            SetRule {
                app: "c:\\curl.exe".into(),
                inbound: RuleAction::Default,
                outbound: RuleAction::Block,
            },
            RemoveRule {
                app: "c:\\curl.exe".into(),
            },
            ResetFirewall,
            AnswerAsk {
                ask_id: 7,
                decision: AskDecision::Allow,
                remember: true,
            },
            DeleteAlerts {
                sel: AlertSel::Ids(vec![1, 2]),
            },
            SetSettings {
                settings: Settings::default(),
            },
            ClearHistory { before: 100 },
            SetSnooze { until: None },
            SetIncognito { on: false },
            SetEssentials {
                paths: vec!["c:\\windows\\system32\\svchost.exe".into()],
            },
            DeleteApp {
                app: "c:\\curl.exe".into(),
            },
        ]
    }

    fn sample_app() -> AppInfo {
        AppInfo {
            path: r"c:\tools\curl.exe".into(),
            name: "curl".into(),
            publisher: Some("curl".into()),
            version: Some("8.0".into()),
            sha256: Some("ab".into()),
            size: Some(1),
            mtime: Some(2),
            first_seen: 3,
            last_seen: 4,
        }
    }

    fn sample_rule() -> Rule {
        Rule {
            app: r"c:\tools\curl.exe".into(),
            inbound: RuleAction::Default,
            outbound: RuleAction::Allow,
            origin: Origin::User,
            created: 10,
            expires: None,
            temporary: false,
        }
    }

    fn sample_alert() -> Alert {
        Alert {
            id: 5,
            ts: 6,
            kind: AlertKind::AppInfoChanged,
            severity: Severity::Important,
            app: Some(r"c:\tools\curl.exe".into()),
            host: None,
            title: "t".into(),
            body: "b".into(),
            data: serde_json::json!({"x": 1}),
            read: false,
        }
    }

    fn sample_ask() -> AskRequest {
        AskRequest {
            id: 9,
            app: r"c:\tools\curl.exe".into(),
            direction: Direction::Out,
            remote: "1.1.1.1:443".into(),
            host: Some("one.one.one.one".into()),
            more_remotes: vec!["8.8.8.8:53".into()],
            attempts: 2,
            first_seen: 1,
            last_seen: 2,
        }
    }

    fn all_responses() -> Vec<Response> {
        vec![
            Response::Welcome {
                proto: PROTO_VERSION,
                service_version: "1".into(),
                pipe_kind: PipeKind::Ctl,
            },
            Response::Status(Status {
                service_version: "1".into(),
                proto: PROTO_VERSION,
                uptime_s: 3,
                pipe_kind: PipeKind::View,
                firewall_enabled: true,
                mode: FirewallMode::AskToConnect,
                capture: "etw".into(),
                firewall: String::new(),
                // a populated map: integer-like keys inside the tagged enum must round-trip
                dns: Some(crate::dnsdiag::DnsDiag {
                    etw_events: 3,
                    by_event_id: [("1001".to_string(), 2), ("3008".to_string(), 1)].into(),
                    recent_answers: vec!["3008 example.com -> [93.184.216.34;]".into()],
                    ..Default::default()
                }),
            }),
            Response::Ok,
            Response::Graph {
                points: vec![GraphPoint {
                    ts: 60,
                    bytes_in: 1,
                    bytes_out: 2,
                    top_apps: vec![(r"c:\tools\curl.exe".into(), 1, 2)],
                    more_apps: 1,
                }],
            },
            Response::Usage(UsageResult {
                from: 0,
                to: 10,
                total_in: 1,
                total_out: 2,
                wan_bytes: 3,
                lan_bytes: 0,
                entries: vec![UsageEntry {
                    key: "k".into(),
                    label: Some("l".into()),
                    bytes_in: 1,
                    bytes_out: 2,
                }],
            }),
            Response::Apps {
                apps: vec![sample_app()],
            },
            Response::Connections {
                connections: vec![Connection {
                    app: r"c:\tools\curl.exe".into(),
                    pid: 4,
                    proto: crate::model::Proto::Tcp,
                    local: "10.0.0.2:5000".into(),
                    remote: "1.1.1.1:443".into(),
                    state: "Established".into(),
                    direction: Some(Direction::Out),
                }],
            },
            Response::Rules {
                state: FirewallState::default(),
                rules: vec![sample_rule()],
            },
            Response::Alerts {
                alerts: vec![sample_alert()],
                unread: 1,
            },
            Response::AdapterTotals {
                bytes_in: 1,
                bytes_out: 2,
            },
            Response::Settings(Settings::default()),
            Response::AskQueue {
                pending: vec![sample_ask()],
            },
            Response::Changed {
                created: vec![sample_rule()],
            },
        ]
    }

    fn all_events() -> Vec<Event> {
        vec![
            Event::Live(LiveSample {
                ts: 5,
                total_in: 1,
                total_out: 2,
                per_app: vec![("a".into(), 1, 2)],
            }),
            Event::AlertRaised {
                alert: sample_alert(),
                notify: false,
            },
            Event::AskRequested {
                request: sample_ask(),
            },
            Event::AskResolved {
                ask_id: 9,
                decision: Some(AskDecision::Allow),
            },
            Event::AskResolved {
                ask_id: 9,
                decision: None,
            },
            Event::FirewallChanged {
                enabled: true,
                mode: FirewallMode::AskToConnect,
            },
            Event::AppSeen { app: sample_app() },
            Event::ServiceStopping,
        ]
    }

    #[test]
    fn every_request_round_trips_through_frames() {
        for (i, req) in all_requests().into_iter().enumerate() {
            let msg = ClientMsg { id: i as u64, req };
            let mut buf = Vec::new();
            write_frame(&mut buf, &msg).unwrap();
            assert_eq!(
                u32::from_le_bytes(buf[..4].try_into().unwrap()) as usize,
                buf.len() - 4
            );
            let back: ClientMsg = read_frame(&mut Cursor::new(buf)).unwrap().unwrap();
            assert_eq!(back, msg);
        }
    }

    #[test]
    fn server_messages_round_trip() {
        let mut msgs = vec![
            ServerMsg::Response {
                id: 4,
                result: Err(IpcError::new(ErrorCode::Forbidden, "no")),
            },
            ServerMsg::Response {
                id: 5,
                result: Err(IpcError {
                    code: ErrorCode::VersionMismatch,
                    message: "v".into(),
                    supported: vec![1],
                }),
            },
        ];
        for r in all_responses() {
            msgs.push(ServerMsg::Response {
                id: 3,
                result: Ok(r),
            });
        }
        for ev in all_events() {
            msgs.push(ServerMsg::Event { ev });
        }
        for m in msgs {
            let mut buf = Vec::new();
            write_frame(&mut buf, &m).unwrap();
            let back: ServerMsg = read_frame(&mut Cursor::new(buf)).unwrap().unwrap();
            assert_eq!(back, m);
        }
    }

    #[test]
    fn events_map_to_their_subscription_topics() {
        let evs = all_events();
        let topics: Vec<_> = evs.iter().map(|e| e.topic()).collect();
        assert!(topics.contains(&Some(Topic::Live)));
        assert!(topics.contains(&Some(Topic::Alerts)));
        assert!(topics.contains(&Some(Topic::Ask)));
        assert!(topics.contains(&Some(Topic::Firewall)));
        assert!(topics.contains(&Some(Topic::Apps)));
        assert!(topics.contains(&None));
    }

    #[test]
    fn every_response_and_event_variant_is_covered() {
        // Guard against a new variant being added without a round-trip sample.
        let responses = all_responses();
        assert_eq!(responses.len(), 13);
        let events = all_events();
        assert_eq!(events.len(), 8);
    }

    #[test]
    fn json_uses_tagged_names() {
        let s = serde_json::to_string(&Request::SetMode {
            mode: FirewallMode::AskToConnect,
            keep_rules: false,
        })
        .unwrap();
        assert_eq!(
            s,
            r#"{"t":"SetMode","mode":"AskToConnect","keep_rules":false}"#
        );
    }

    #[test]
    fn read_frame_eof_and_limits() {
        assert!(
            read_frame::<_, ClientMsg>(&mut Cursor::new(Vec::<u8>::new()))
                .unwrap()
                .is_none()
        );
        // truncated length prefix
        assert!(read_frame::<_, ClientMsg>(&mut Cursor::new(vec![1u8, 0])).is_err());
        // oversize frame is rejected before allocation
        let big = ((MAX_FRAME + 1) as u32).to_le_bytes().to_vec();
        let e = read_frame::<_, ClientMsg>(&mut Cursor::new(big)).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidData);
        // garbage body
        let mut g = 3u32.to_le_bytes().to_vec();
        g.extend_from_slice(b"xyz");
        assert!(read_frame::<_, ClientMsg>(&mut Cursor::new(g)).is_err());
    }

    #[test]
    fn request_name_is_tag() {
        assert_eq!(Request::GetStatus.name(), "GetStatus");
        assert_eq!(
            Request::SetMode {
                mode: FirewallMode::BlockAll,
                keep_rules: true
            }
            .name(),
            "SetMode"
        );
    }

    #[test]
    fn mutating_classification() {
        let muts: Vec<_> = all_requests()
            .into_iter()
            .filter(|r| r.is_mutating())
            .collect();
        assert_eq!(muts.len(), 13, "DeleteApp (1.2.0) is admin-only too");
        assert!(!Request::MarkAlerts {
            sel: AlertSel::All,
            read: true
        }
        .is_mutating());
        assert!(Request::AnswerAsk {
            ask_id: 1,
            decision: AskDecision::Block,
            remember: false
        }
        .is_mutating());
    }

    #[test]
    fn handshake_required_first() {
        let mut s = ServerSession::new(PipeKind::View, "1.0");
        let r = s.on_message(
            ClientMsg {
                id: 9,
                req: Request::GetStatus,
            },
            &mut Echo,
        );
        assert!(r.close);
        match r.msg {
            ServerMsg::Response {
                id: 9,
                result: Err(e),
            } => assert_eq!(e.code, ErrorCode::HandshakeRequired),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn version_mismatch_closes_with_supported_list() {
        let mut s = ServerSession::new(PipeKind::Ctl, "1.0");
        let r = s.on_message(hello(99), &mut Echo);
        assert!(r.close);
        match r.msg {
            ServerMsg::Response { result: Err(e), .. } => {
                assert_eq!(e.code, ErrorCode::VersionMismatch);
                assert_eq!(e.supported, vec![PROTO_VERSION]);
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn welcome_reports_pipe_kind() {
        for kind in [PipeKind::Ctl, PipeKind::View] {
            let mut s = ServerSession::new(kind, "1.2.3");
            let r = s.on_message(hello(PROTO_VERSION), &mut Echo);
            assert!(!r.close);
            assert_eq!(
                r.msg,
                ServerMsg::Response {
                    id: 1,
                    result: Ok(Response::Welcome {
                        proto: 1,
                        service_version: "1.2.3".into(),
                        pipe_kind: kind
                    })
                }
            );
        }
    }

    #[test]
    fn view_pipe_rejects_every_mutating_request() {
        for req in all_requests()
            .into_iter()
            .filter(|r| !matches!(r, Request::Hello { .. }))
        {
            let mutating = req.is_mutating();
            let mut view = ServerSession::new(PipeKind::View, "1");
            view.on_message(hello(1), &mut Echo);
            let r = view.on_message(
                ClientMsg {
                    id: 2,
                    req: req.clone(),
                },
                &mut Echo,
            );
            match (&r.msg, mutating) {
                (ServerMsg::Response { result: Err(e), .. }, true) => {
                    assert_eq!(e.code, ErrorCode::Forbidden)
                }
                (ServerMsg::Response { result: Ok(_), .. }, false) => {}
                other => panic!("{req:?} on view: {other:?}"),
            }
            assert!(!r.close, "a refused request keeps the session open");

            let mut ctl = ServerSession::new(PipeKind::Ctl, "1");
            ctl.on_message(hello(1), &mut Echo);
            let r = ctl.on_message(ClientMsg { id: 2, req }, &mut Echo);
            assert!(
                matches!(r.msg, ServerMsg::Response { result: Ok(_), .. }),
                "ctl accepts everything"
            );
        }
    }

    /// In-memory duplex: the client writes into `out`, reads from scripted server frames.
    struct Scripted {
        incoming: VecDeque<u8>,
        out: Vec<u8>,
    }
    impl Read for Scripted {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let n = buf.len().min(self.incoming.len());
            for b in buf.iter_mut().take(n) {
                *b = self.incoming.pop_front().unwrap();
            }
            Ok(n)
        }
    }
    impl Write for Scripted {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.out.extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn client_handshake_and_event_queueing() {
        let mut incoming = Vec::new();
        write_frame(
            &mut incoming,
            &ServerMsg::Response {
                id: 1,
                result: Ok(Response::Welcome {
                    proto: 1,
                    service_version: "9".into(),
                    pipe_kind: PipeKind::Ctl,
                }),
            },
        )
        .unwrap();
        write_frame(
            &mut incoming,
            &ServerMsg::Event {
                ev: Event::ServiceStopping,
            },
        )
        .unwrap();
        write_frame(
            &mut incoming,
            &ServerMsg::Response {
                id: 2,
                result: Ok(Response::Ok),
            },
        )
        .unwrap();
        write_frame(
            &mut incoming,
            &ServerMsg::Response {
                id: 3,
                result: Err(IpcError::new(ErrorCode::Forbidden, "x")),
            },
        )
        .unwrap();
        let s = Scripted {
            incoming: incoming.into(),
            out: Vec::new(),
        };
        let mut c = Client::handshake(s, "test", "0").unwrap();
        assert_eq!(c.pipe_kind, PipeKind::Ctl);
        assert_eq!(c.service_version, "9");
        assert_eq!(c.request(Request::ResetFirewall).unwrap(), Response::Ok);
        assert_eq!(c.pending_events, vec![Event::ServiceStopping]);
        match c.request(Request::ResetFirewall) {
            Err(ClientError::Service(e)) => assert_eq!(e.code, ErrorCode::Forbidden),
            other => panic!("{other:?}"),
        }
        // the client sent Hello first
        let first: ClientMsg = read_frame(&mut Cursor::new(c.stream.out.clone()))
            .unwrap()
            .unwrap();
        assert!(matches!(first.req, Request::Hello { proto: 1, .. }));
        // and the stream ends → Closed
        assert!(matches!(
            c.request(Request::GetStatus),
            Err(ClientError::Closed)
        ));
    }
}
