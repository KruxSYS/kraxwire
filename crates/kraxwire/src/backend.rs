//! Data access for the GUI.
//!
//! A [`Service`] is either the real Kraxwire service over the named pipes (Windows) or the
//! in-process [`crate::demo::DemoService`] (`--demo`, and on other OSes). A background worker
//! owns the service, keeps a shared [`Model`] fresh for what the UI currently shows
//! ([`Wants`]) and executes the UI's change requests. The UI thread only reads the model and
//! never blocks on I/O.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use crossbeam_channel::{bounded, unbounded, Receiver, Sender};
use kraxwire_core::aggregate::{
    AppPeer, DirFilter, GraphFilter, GraphScale, HostApp, UsageGroup, UsageQuery,
};
use kraxwire_core::ipc::{
    Alert, AlertQuery, AppInfo, AskRequest, Connection, ErrorCode, Event, FirewallState,
    GraphPoint, LiveSample, Request, Response, Rule, Settings, Status, UsageResult,
};
use kraxwire_core::netclass::NetFilter;

/// A source of data and the target of changes.
pub trait Service: Send {
    fn request(&mut self, req: Request) -> Result<Response, ServiceError>;
    /// Events received since the last call (never blocks).
    fn events(&mut self) -> Vec<Event>;
    /// Whether changes are possible (elevated control pipe or demo).
    fn can_change(&self) -> bool;
    /// Publisher and version of an executable that may not be in the apps table yet (an app
    /// blocked by Ask to connect has no traffic, so the service never looked at it).
    fn app_meta(&mut self, _path: &str) -> AppMeta {
        AppMeta::default()
    }
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct AppMeta {
    pub publisher: Option<String>,
    pub version: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum ServiceError {
    /// The service is not running (pipe not found).
    #[cfg_attr(not(windows), allow(dead_code))]
    NotRunning,
    /// The service refused a change (non-elevated client).
    Forbidden(String),
    Other(String),
}

impl std::fmt::Display for ServiceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ServiceError::NotRunning => write!(f, "the Kraxwire service is not running"),
            ServiceError::Forbidden(m) => write!(f, "administrator rights needed: {m}"),
            ServiceError::Other(m) => write!(f, "{m}"),
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum Conn {
    Connecting,
    Connected,
    ServiceNotRunning,
    Error(String),
    Demo,
}

/// Usage page period.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Period {
    Day,
    Week,
    Month,
    /// Last N days ending today.
    Custom(u32),
}

/// What the UI is showing (the worker refreshes exactly that).
#[derive(Clone, Debug, PartialEq)]
pub struct Wants {
    pub tab: Tab,
    pub scale: GraphScale,
    pub filter: GraphFilter,
    /// `Some(end)` while the graph is paused.
    pub paused_at: Option<i64>,
    /// The left column of the graph page lists apps / traffic types / hosts.
    pub side: UsageGroup,
    pub usage: UsageQuery,
    pub alerts: AlertQuery,
    /// Inspector (1.4.0): the app being traced and the history span in seconds (0 = all).
    pub inspect: Option<String>,
    pub inspect_span: i64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tab {
    Graph,
    Usage,
    Firewall,
    Alerts,
    Inspector,
    Settings,
}

/// Everything the views draw from.
#[derive(Default)]
pub struct Model {
    pub conn: Option<Conn>,
    pub status: Option<Status>,
    /// Last five minutes of 1 s samples (for the app rate list).
    pub live: VecDeque<LiveSample>,
    pub graph: Vec<GraphPoint>,
    pub graph_for: Option<(GraphScale, GraphFilter, Option<i64>)>,
    pub graph_end: i64,
    /// Breakdowns for the graph page's left column (Apps / Traffic / Hosts) over the
    /// visible span, one per group, so switching draws at once.
    pub side: Vec<(UsageGroup, UsageResult)>,
    pub usage: Option<UsageResult>,
    pub usage_for: Option<UsageQuery>,
    /// Recent usage results by query, newest last (Apps / Hosts / Traffic Type of the shown
    /// period are prefetched), so switching the breakdown draws at once.
    pub usage_cache: VecDeque<(UsageQuery, UsageResult)>,
    pub apps: Vec<AppInfo>,
    pub fw_state: Option<FirewallState>,
    pub rules: Vec<Rule>,
    pub connections: Vec<Connection>,
    /// Traffic per app over the last 24 h (firewall table).
    pub app_traffic: HashMap<String, (u64, u64)>,
    pub alerts: Vec<Alert>,
    pub alerts_for: Option<AlertQuery>,
    pub unread: u64,
    pub settings: Option<Settings>,
    pub ask: Vec<AskRequest>,
    /// Alerts to show as popups (`AlertRaised` with `notify = true`); the UI drains this.
    pub new_toasts: Vec<Alert>,
    /// Publisher/version of the apps in the Ask queue.
    pub ask_meta: HashMap<String, AppMeta>,
    /// Last failed change (shown as a banner until dismissed).
    pub error: Option<String>,
    /// The last change was refused for lack of rights.
    pub forbidden: bool,
    pub can_change: bool,
    /// A hint to show on the Settings page (and go there), e.g. "enter a VirusTotal key".
    pub settings_hint: Option<String>,
    /// The app whose VirusTotal result window is open.
    pub vt_focus: Option<String>,
    /// Inspector: (app, span, from) the history is for, the history and the app's live
    /// connections and listening ports.
    pub inspect_for: Option<(String, i64)>,
    pub inspect_peers: Vec<AppPeer>,
    pub inspect_conns: Vec<Connection>,
    /// Bumped when the Inspector data / the apps list change (views rebuild caches on change).
    pub inspect_gen: u64,
    pub apps_gen: u64,
    /// Graph → Hosts with a host selected (1.4.2): (host, scale, paused end) the list is for,
    /// the apps that talked to it over the graph's span and their live connections to it.
    pub host_for: Option<(GraphFilter, GraphScale, Option<i64>)>,
    pub host_apps: Vec<HostApp>,
    pub host_conns: Vec<Connection>,
    /// Bumped on every host fetch, so the view rebuilds its sorted rows only on new data.
    pub host_gen: u64,
    /// A tab a view asked to switch to (the window switches on the next frame).
    pub nav: Option<Tab>,
}

/// How many usage results [`Model::usage_cache`] keeps.
const USAGE_CACHE: usize = 9;

impl Model {
    /// The graph page's left column for `group`.
    pub fn side_for(&self, group: UsageGroup) -> Option<&UsageResult> {
        self.side.iter().find(|(g, _)| *g == group).map(|(_, u)| u)
    }

    fn set_side(&mut self, group: UsageGroup, u: UsageResult) {
        self.side.retain(|(g, _)| *g != group);
        self.side.push((group, u));
    }

    /// The usage result for `q`: the current one if it matches, else a cached one.
    pub fn usage_matching(&self, q: &UsageQuery) -> Option<UsageResult> {
        if self.usage_for.as_ref() == Some(q) {
            return self.usage.clone();
        }
        self.usage_cache
            .iter()
            .rev()
            .find(|(k, _)| k == q)
            .map(|(_, u)| u.clone())
    }

    fn cache_usage(&mut self, q: UsageQuery, u: UsageResult) {
        self.usage_cache.retain(|(k, _)| *k != q);
        self.usage_cache.push_back((q, u));
        while self.usage_cache.len() > USAGE_CACHE {
            self.usage_cache.pop_front();
        }
    }
}

#[derive(Clone)]
pub struct Backend {
    model: Arc<Mutex<Model>>,
    wants: Arc<Mutex<Wants>>,
    tx: Sender<Request>,
    /// Wakes the worker at once when the UI wants something new (instead of at its next
    /// 200 ms tick).
    wake: Sender<()>,
    repaint: Arc<dyn Fn() + Send + Sync>,
    demo: bool,
    /// VirusTotal lookups (1.2.0).
    pub vt: crate::vt::VtJobs,
}

pub fn now_s() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// `[from, to)` of a usage period that ends with the period containing `now`, shifted back by
/// `back` periods (‹ › navigation). Local-midnight boundaries; weeks start on Monday.
pub fn period_range(p: Period, back: i32, now: i64) -> (i64, i64) {
    use chrono::{Datelike, Days, Months, TimeZone};
    let today = crate::theme::local(now).date_naive();
    let midnight = |d: chrono::NaiveDate| {
        chrono::Local
            .from_local_datetime(&d.and_hms_opt(0, 0, 0).expect("midnight"))
            .earliest()
            .map(|t| t.timestamp())
            .unwrap_or(now)
    };
    let back = back.max(0) as u64;
    let (start, end) = match p {
        Period::Day => {
            let s = today - Days::new(back);
            (s, s + Days::new(1))
        }
        Period::Week => {
            let monday = today - Days::new(today.weekday().num_days_from_monday() as u64);
            let s = monday - Days::new(7 * back);
            (s, s + Days::new(7))
        }
        Period::Month => {
            let first = today.with_day(1).expect("day 1");
            let s = first - Months::new(back as u32);
            (s, s + Months::new(1))
        }
        Period::Custom(n) => {
            let end = today + Days::new(1) - Days::new(back * n as u64);
            (end - Days::new(n.max(1) as u64), end)
        }
    };
    (midnight(start), midnight(end))
}

impl Backend {
    pub fn start(demo: bool, repaint: impl Fn() + Send + Sync + 'static) -> Backend {
        let elevated = is_elevated();
        let now = now_s();
        let (from, to) = period_range(Period::Day, 0, now);
        let wants = Arc::new(Mutex::new(Wants {
            tab: Tab::Graph,
            scale: GraphScale::Min5,
            filter: GraphFilter::default(),
            paused_at: None,
            side: UsageGroup::App,
            usage: UsageQuery {
                from,
                to,
                group: UsageGroup::App,
                direction: DirFilter::Both,
                net: NetFilter::Both,
                app: None,
            },
            alerts: AlertQuery {
                limit: 500,
                ..Default::default()
            },
            inspect: None,
            inspect_span: 86_400,
        }));
        let model = Arc::new(Mutex::new(Model {
            conn: Some(if demo { Conn::Demo } else { Conn::Connecting }),
            ..Default::default()
        }));
        let (tx, rx) = unbounded::<Request>();
        let (wake, wake_rx) = bounded::<()>(1);
        let repaint: Arc<dyn Fn() + Send + Sync> = Arc::new(repaint);
        {
            let model = model.clone();
            let wants = wants.clone();
            let repaint = repaint.clone();
            std::thread::Builder::new()
                .name("gui-backend".into())
                .spawn(move || {
                    let svc: Box<dyn Service> = if demo {
                        Box::new(crate::demo::DemoService::new())
                    } else {
                        open_service(elevated)
                    };
                    Worker::new(svc, model, wants, rx, repaint, demo)
                        .with_wake(wake_rx)
                        .run();
                })
                .expect("spawn backend thread");
        }
        Backend {
            model,
            wants,
            tx,
            wake,
            repaint,
            demo,
            vt: Default::default(),
        }
    }

    pub fn demo(&self) -> bool {
        self.demo
    }

    /// The stored VirusTotal key, decrypted for this user (the demo works without one).
    pub fn vt_key(&self) -> Option<String> {
        let stored = self.model().settings.as_ref()?.vt_key_dpapi.clone();
        stored
            .as_deref()
            .and_then(crate::secret::unprotect)
            .or_else(|| self.demo.then(|| "demo".to_string()))
    }

    /// "Analyse on VirusTotal" for an app: opens the result window and starts the lookup, or
    /// sends the user to Settings when there is no API key.
    pub fn vt_analyse(&self, app: &str) {
        let Some(key) = self.vt_key() else {
            self.model().settings_hint = Some(
                "Enter your VirusTotal API key under 10 VirusTotal to analyse apps \
                 (free at virustotal.com: Profile, API key)."
                    .into(),
            );
            return;
        };
        let sha = {
            let mut m = self.model();
            m.vt_focus = Some(app.to_string());
            m.apps
                .iter()
                .find(|a| a.path == app)
                .and_then(|a| a.sha256.clone())
        };
        let r = self.repaint.clone();
        self.vt.analyse(app, sha, key, self.demo, move || r());
    }

    /// Upload an app VirusTotal does not know.
    pub fn vt_upload(&self, app: &str, sha256: String) {
        let Some(key) = self.vt_key() else {
            return;
        };
        let r = self.repaint.clone();
        self.vt.upload(app, sha256, key, self.demo, move || r());
    }

    pub fn model(&self) -> MutexGuard<'_, Model> {
        self.model.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Open the Inspector for an app (double click or "Inspect connections").
    pub fn inspect(&self, app: &str) {
        let app = app.to_string();
        self.set_wants(|w| w.inspect = Some(app));
        self.model().nav = Some(Tab::Inspector);
    }

    pub fn wants(&self) -> Wants {
        self.wants.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub fn set_wants(&self, f: impl FnOnce(&mut Wants)) {
        let changed = {
            let mut w = self.wants.lock().unwrap_or_else(|e| e.into_inner());
            let before = w.clone();
            f(&mut w);
            *w != before
        };
        if changed {
            let _ = self.wake.try_send(());
        }
    }

    /// Queue a change; the result shows up in the model (or as `error`).
    pub fn send(&self, req: Request) {
        let _ = self.tx.send(req);
        let _ = self.wake.try_send(());
    }
}

#[cfg(windows)]
fn open_service(elevated: bool) -> Box<dyn Service> {
    Box::new(pipe::PipeService::new(elevated))
}
#[cfg(not(windows))]
fn open_service(_elevated: bool) -> Box<dyn Service> {
    Box::new(crate::demo::DemoService::new())
}

struct Worker {
    svc: Box<dyn Service>,
    model: Arc<Mutex<Model>>,
    wants: Arc<Mutex<Wants>>,
    rx: Receiver<Request>,
    /// See [`Backend::wake`]; `None` in tests that drive the worker by hand.
    wake: Option<Receiver<()>>,
    repaint: Arc<dyn Fn() + Send + Sync>,
    demo: bool,
    last: HashMap<&'static str, Instant>,
    /// Data changed by an event or a change: refresh at once.
    dirty_rules: bool,
    dirty_alerts: bool,
    dirty_apps: bool,
    dirty_ask: bool,
}

impl Worker {
    fn new(
        svc: Box<dyn Service>,
        model: Arc<Mutex<Model>>,
        wants: Arc<Mutex<Wants>>,
        rx: Receiver<Request>,
        repaint: Arc<dyn Fn() + Send + Sync>,
        demo: bool,
    ) -> Worker {
        Worker {
            svc,
            model,
            wants,
            rx,
            wake: None,
            repaint,
            demo,
            last: HashMap::new(),
            dirty_rules: true,
            dirty_alerts: true,
            dirty_apps: true,
            dirty_ask: true,
        }
    }

    fn with_wake(mut self, wake: Receiver<()>) -> Worker {
        self.wake = Some(wake);
        self
    }

    fn model(&self) -> MutexGuard<'_, Model> {
        self.model.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Whether `key` was last refreshed more than `every` ago (and mark it refreshed).
    fn due(&mut self, key: &'static str, every: Duration) -> bool {
        let now = Instant::now();
        match self.last.get(key) {
            Some(t) if now.duration_since(*t) < every => false,
            _ => {
                self.last.insert(key, now);
                true
            }
        }
    }

    fn ask(&mut self, req: Request) -> Option<Response> {
        match self.svc.request(req) {
            Ok(r) => {
                let mut m = self.model();
                m.conn = Some(if self.demo {
                    Conn::Demo
                } else {
                    Conn::Connected
                });
                Some(r)
            }
            Err(ServiceError::NotRunning) => {
                let mut m = self.model();
                m.conn = Some(Conn::ServiceNotRunning);
                // The last live second would otherwise stay on screen as "Active now".
                m.live.clear();
                None
            }
            Err(e) => {
                self.model().conn = Some(Conn::Error(e.to_string()));
                None
            }
        }
    }

    fn run(mut self) {
        loop {
            let mut changed = false;
            // Changes from the UI first.
            while let Ok(req) = self.rx.try_recv() {
                let name = req.name();
                let result = self.svc.request(req);
                let mut m = self.model();
                match result {
                    Ok(_) => {
                        m.error = None;
                        m.forbidden = false;
                    }
                    Err(ServiceError::Forbidden(msg)) => {
                        m.forbidden = true;
                        m.error = Some(format!("{name}: {msg}"));
                    }
                    Err(e) => m.error = Some(format!("{name}: {e}")),
                }
                drop(m);
                self.dirty_rules = true;
                self.dirty_alerts = true;
                self.last.remove("graph");
                self.last.remove("usage");
                changed = true;
            }
            for ev in self.svc.events() {
                changed = true;
                match ev {
                    Event::Live(s) => {
                        let mut m = self.model();
                        m.live.push_back(s);
                        while m.live.len() > 300 {
                            m.live.pop_front();
                        }
                    }
                    Event::AlertRaised { alert, notify } => {
                        self.dirty_alerts = true;
                        if notify {
                            self.model().new_toasts.push(alert);
                        }
                    }
                    Event::FirewallChanged { enabled, mode } => {
                        // Top bar and tray icon follow at once (a change made with kraxctl or
                        // another window used to wait for the next status poll).
                        let mut m = self.model();
                        if let Some(s) = m.status.as_mut() {
                            s.firewall_enabled = enabled;
                            s.mode = mode;
                        }
                        if let Some(st) = m.fw_state.as_mut() {
                            st.enabled = enabled;
                            st.mode = mode;
                        }
                        drop(m);
                        self.last.remove("status");
                        self.dirty_rules = true;
                    }
                    Event::AppSeen { .. } => self.dirty_apps = true,
                    Event::AskRequested { .. } | Event::AskResolved { .. } => {
                        self.dirty_rules = true;
                        self.dirty_ask = true;
                    }
                    Event::ServiceStopping => {
                        let mut m = self.model();
                        m.conn = Some(Conn::ServiceNotRunning);
                        m.live.clear();
                    }
                }
            }
            let wants = self.wants.lock().unwrap_or_else(|e| e.into_inner()).clone();
            changed |= self.refresh(&wants);
            changed |= crate::icons::extract_requested(4);
            {
                let can = self.svc.can_change();
                self.model().can_change = can;
            }
            if changed {
                (self.repaint)();
            }
            // Tab switches, filter changes and requests wake the worker at once.
            match &self.wake {
                Some(w) => {
                    let _ = w.recv_timeout(Duration::from_millis(200));
                }
                None => std::thread::sleep(Duration::from_millis(200)),
            }
        }
    }

    /// Refresh what the current view needs; returns whether anything was fetched.
    ///
    /// 1.2.0: what the shown view needs is fetched first (and painted at once); the status,
    /// unread-count and Ask polls follow. Before, a tab or breakdown switch waited for the
    /// next 200 ms tick, then behind those polls, and an Alerts filter change took a second
    /// pass, so the new view appeared up to about a second late.
    fn refresh(&mut self, w: &Wants) -> bool {
        let fetched = self.refresh_view(w);
        if fetched {
            (self.repaint)();
        }
        let polled = self.refresh_background(w);
        let prefetched = self.prefetch(w);
        fetched || polled || prefetched
    }

    fn refresh_view(&mut self, w: &Wants) -> bool {
        let mut fetched = false;
        let now = now_s();
        match w.tab {
            Tab::Settings => {
                if self.dirty_rules || self.due("rules", Duration::from_secs(3)) {
                    self.dirty_rules = false;
                    if let Some(Response::Rules { state, rules }) = self.ask(Request::GetRules) {
                        let mut m = self.model();
                        m.fw_state = Some(state);
                        m.rules = rules;
                        fetched = true;
                    }
                }
            }
            Tab::Graph => {
                let key = (w.scale, w.filter.clone(), w.paused_at);
                let (stale, new_span) = {
                    let m = self.model();
                    let prev = m.graph_for.as_ref();
                    (
                        prev != Some(&key),
                        prev.is_none_or(|(s, _, p)| (*s, *p) != (w.scale, w.paused_at)),
                    )
                };
                // A left-column switch (Apps / Traffic / Hosts) never seen yet is fetched now
                // instead of with the next graph tick (up to 1 s later, 5 s on long scales).
                if !stale && self.model().side_for(w.side).is_none() {
                    let end = self.model().graph_end;
                    fetched |= self.fetch_side(w, w.side, end);
                }
                let every = if w.scale == GraphScale::Min5 {
                    Duration::from_secs(1)
                } else {
                    Duration::from_secs(5)
                };
                if (stale || (w.paused_at.is_none() && self.due("graph", every)))
                    && (w.paused_at.is_none() || stale)
                {
                    let end = w.paused_at.unwrap_or(now - 1);
                    if let Some(Response::Graph { points }) = self.ask(Request::GetGraph {
                        scale: w.scale,
                        filter: w.filter.clone(),
                        end: Some(end),
                    }) {
                        let mut m = self.model();
                        m.graph = points;
                        m.graph_for = Some(key);
                        m.graph_end = end;
                        fetched = true;
                    }
                    if new_span {
                        // New span: the other groups' lists are out of date. Not on a filter
                        // change (selecting an entry): the lists do not depend on the filter,
                        // and clearing them flashed the list empty and scrolled it back to the
                        // top (1.4.6).
                        self.model().side.clear();
                    }
                    self.fetch_side(w, w.side, end);
                }
                // 1.4.7: FIG.02 lists the connections behind any selection (app, traffic
                // type, internet / local, host).
                if w.filter != GraphFilter::default() {
                    let hkey = (w.filter.clone(), w.scale, w.paused_at);
                    let hstale = self.model().host_for.as_ref() != Some(&hkey);
                    if hstale || (w.paused_at.is_none() && self.due("host-apps", every)) {
                        let end = if hstale {
                            w.paused_at.unwrap_or(now - 1)
                        } else {
                            self.model().graph_end.max(now - 1)
                        };
                        fetched |= self.fetch_host(w, end, hkey);
                    }
                }
            }
            Tab::Usage => {
                let stale = self.model().usage_for.as_ref() != Some(&w.usage);
                if stale || self.due("usage", Duration::from_secs(10)) {
                    if let Some(Response::Usage(u)) = self.ask(Request::GetUsage {
                        query: w.usage.clone(),
                    }) {
                        let mut m = self.model();
                        m.cache_usage(w.usage.clone(), u.clone());
                        m.usage = Some(u);
                        m.usage_for = Some(w.usage.clone());
                        fetched = true;
                    }
                }
            }
            Tab::Firewall => {
                if self.dirty_rules || self.due("rules", Duration::from_secs(3)) {
                    self.dirty_rules = false;
                    if let Some(Response::Rules { state, rules }) = self.ask(Request::GetRules) {
                        let mut m = self.model();
                        m.fw_state = Some(state);
                        m.rules = rules;
                        fetched = true;
                    }
                    if let Some(Response::Connections { connections }) =
                        self.ask(Request::GetConnections { app: None })
                    {
                        self.model().connections = connections;
                    }
                }
                if self.dirty_apps || self.due("apps", Duration::from_secs(10)) {
                    self.dirty_apps = false;
                    if let Some(Response::Apps { apps }) = self.ask(Request::GetApps {
                        include_inactive: true,
                    }) {
                        let mut m = self.model();
                        m.apps = apps;
                        m.apps_gen += 1;
                    }
                    let q = UsageQuery {
                        from: now - 86_400,
                        to: now + 1,
                        group: UsageGroup::App,
                        direction: DirFilter::Both,
                        net: NetFilter::Both,
                        app: None,
                    };
                    if let Some(Response::Usage(u)) = self.ask(Request::GetUsage { query: q }) {
                        self.model().app_traffic = u
                            .entries
                            .into_iter()
                            .map(|e| (e.key, (e.bytes_in, e.bytes_out)))
                            .collect();
                    }
                    fetched = true;
                }
            }
            Tab::Alerts => {}
            Tab::Inspector => {
                if self.model().apps.is_empty() && self.due("apps", Duration::from_secs(10)) {
                    if let Some(Response::Apps { apps }) = self.ask(Request::GetApps {
                        include_inactive: true,
                    }) {
                        let mut m = self.model();
                        m.apps = apps;
                        m.apps_gen += 1;
                        fetched = true;
                    }
                }
                if let Some(app) = w.inspect.clone() {
                    let key = (app.clone(), w.inspect_span);
                    let stale = self.model().inspect_for.as_ref() != Some(&key);
                    if stale || self.due("inspect", Duration::from_secs(3)) {
                        let from = if w.inspect_span > 0 {
                            now - w.inspect_span
                        } else {
                            0
                        };
                        let peers = match self.ask(Request::GetAppHistory {
                            app: app.clone(),
                            from,
                            to: now + 1,
                        }) {
                            Some(Response::AppHistory { peers }) => Some(peers),
                            _ => None,
                        };
                        let conns = match self.ask(Request::GetConnections {
                            app: Some(app.clone()),
                        }) {
                            Some(Response::Connections { connections }) => connections,
                            _ => Vec::new(),
                        };
                        let mut m = self.model();
                        // Views rebuild their caches on a new generation: only when the data
                        // or the target changed (1.4.4).
                        let changed = peers.as_ref().is_some_and(|p| *p != m.inspect_peers)
                            || conns != m.inspect_conns
                            || m.inspect_for.as_ref() != Some(&key);
                        if let Some(p) = peers {
                            m.inspect_peers = p;
                        }
                        m.inspect_conns = conns;
                        m.inspect_for = Some(key);
                        if changed {
                            m.inspect_gen += 1;
                        }
                        fetched = true;
                    }
                }
            }
        }
        // The unread count for the tab badge, always; the list itself on the Alerts tab. A
        // changed filter is fetched in this same pass.
        let alerts_stale =
            w.tab == Tab::Alerts && self.model().alerts_for.as_ref() != Some(&w.alerts);
        if self.dirty_alerts || alerts_stale || self.due("alerts", Duration::from_secs(5)) {
            self.dirty_alerts = false;
            let q = if w.tab == Tab::Alerts {
                w.alerts.clone()
            } else {
                AlertQuery {
                    limit: 1,
                    ..Default::default()
                }
            };
            if let Some(Response::Alerts { alerts, unread }) =
                self.ask(Request::GetAlerts { query: q.clone() })
            {
                let mut m = self.model();
                m.unread = unread;
                if w.tab == Tab::Alerts {
                    m.alerts = alerts;
                    m.alerts_for = Some(q);
                }
                fetched = true;
            }
        }
        fetched
    }

    /// Status and the Ask queue (the Ask popup works on every tab and with the window hidden).
    fn refresh_background(&mut self, _w: &Wants) -> bool {
        let mut fetched = false;
        if self.due("status", Duration::from_secs(2)) {
            if let Some(Response::Status(s)) = self.ask(Request::GetStatus) {
                self.model().status = Some(s);
                fetched = true;
            }
            if let Some(Response::Settings(s)) = self.ask(Request::GetSettings) {
                self.model().settings = Some(s);
            }
        }
        if self.dirty_ask || self.due("ask", Duration::from_secs(2)) {
            self.dirty_ask = false;
            if let Some(Response::AskQueue { pending }) = self.ask(Request::GetAskQueue) {
                let missing: Vec<String> = {
                    let m = self.model();
                    pending
                        .iter()
                        .map(|r| r.app.clone())
                        .filter(|a| !m.ask_meta.contains_key(a))
                        .collect()
                };
                for app in missing {
                    let meta = self.svc.app_meta(&app);
                    self.model().ask_meta.insert(app, meta);
                }
                let mut m = self.model();
                if m.ask != pending {
                    m.ask = pending;
                    fetched = true;
                }
            }
        }
        fetched
    }

    /// Graph → Hosts: the apps that talked to `host` over the span ending at `end`, and their
    /// live connections to it.
    fn fetch_host(
        &mut self,
        w: &Wants,
        end: i64,
        key: (GraphFilter, GraphScale, Option<i64>),
    ) -> bool {
        let span = w.scale.spec().span;
        let apps = match self.ask(Request::GetConnHistory {
            filter: w.filter.clone(),
            from: end - span + 1,
            to: end + 1,
        }) {
            Some(Response::ConnHistory { rows }) => rows,
            // An older service without the request: show an empty list, not stale rows.
            _ => Vec::new(),
        };
        let conns = match self.ask(Request::GetConnections { app: None }) {
            Some(Response::Connections { connections }) => connections
                .into_iter()
                .filter(|c| {
                    let port = c.remote.rsplit_once(':').and_then(|(_, p)| p.parse().ok());
                    port.is_some_and(|p| {
                        w.filter.matches(&kraxwire_core::model::RowKey::new(
                            &c.app,
                            crate::views::remote_host(&c.remote),
                            c.proto,
                            p,
                        ))
                    })
                })
                .collect(),
            _ => Vec::new(),
        };
        let mut m = self.model();
        if m.host_apps != apps || m.host_conns != conns || m.host_for.as_ref() != Some(&key) {
            m.host_gen += 1;
        }
        m.host_apps = apps;
        m.host_conns = conns;
        m.host_for = Some(key);
        true
    }

    /// The graph page's left column for `group` over the span ending at `end`.
    fn fetch_side(&mut self, w: &Wants, group: UsageGroup, end: i64) -> bool {
        let span = w.scale.spec().span;
        let q = UsageQuery {
            from: end - span + 1,
            to: end + 1,
            group,
            direction: DirFilter::Both,
            net: NetFilter::Both,
            app: None,
        };
        if let Some(Response::Usage(u)) = self.ask(Request::GetUsage { query: q }) {
            self.model().set_side(group, u);
            return true;
        }
        false
    }

    /// Fetch the breakdowns that are not shown (one per pass): the other groups of the graph
    /// page's left column (every 5 s) and of the Usage page, so a switch draws at once.
    fn prefetch(&mut self, w: &Wants) -> bool {
        if w.tab == Tab::Graph && self.model().graph_for.is_some() {
            let end = self.model().graph_end;
            for g in [UsageGroup::App, UsageGroup::TrafficType, UsageGroup::Host] {
                if g == w.side {
                    continue;
                }
                let missing = self.model().side_for(g).is_none();
                if missing || self.due(side_key(g), Duration::from_secs(5)) {
                    if missing {
                        self.last.insert(side_key(g), Instant::now());
                    }
                    return self.fetch_side(w, g, end);
                }
            }
            return false;
        }
        if w.tab != Tab::Usage || self.model().usage_for.as_ref() != Some(&w.usage) {
            return false;
        }
        for group in usage_groups_to_prefetch(&w.usage) {
            let q = UsageQuery {
                group,
                ..w.usage.clone()
            };
            if self.model().usage_matching(&q).is_some() {
                continue;
            }
            if let Some(Response::Usage(u)) = self.ask(Request::GetUsage { query: q.clone() }) {
                self.model().cache_usage(q, u);
            }
            return true;
        }
        false
    }
}

fn side_key(g: UsageGroup) -> &'static str {
    match g {
        UsageGroup::App => "side-app",
        UsageGroup::TrafficType => "side-type",
        UsageGroup::Host => "side-host",
    }
}

/// The breakdowns of the Usage page other than the shown one.
fn usage_groups_to_prefetch(q: &UsageQuery) -> Vec<UsageGroup> {
    [UsageGroup::App, UsageGroup::Host, UsageGroup::TrafficType]
        .into_iter()
        .filter(|g| *g != q.group)
        .collect()
}

#[cfg(windows)]
fn is_elevated() -> bool {
    kraxwire_win::security::is_elevated()
}
#[cfg(not(windows))]
fn is_elevated() -> bool {
    false
}

/// Start the service through UAC (`kraxwire-service.exe start` next to this exe).
#[cfg(windows)]
pub fn start_service_elevated() -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let svc = exe.with_file_name("kraxwire-service.exe");
    kraxwire_win::security::run_elevated(&svc.to_string_lossy(), "start").map_err(|e| e.to_string())
}

/// Relaunch the GUI elevated, then the caller exits.
#[cfg(windows)]
pub fn relaunch_elevated() -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    kraxwire_win::security::run_elevated(&exe.to_string_lossy(), RELAUNCHED_ELEVATED)
        .map_err(|e| e.to_string())?;
    // This copy must exit, not hide to the tray, whichever button asked for the restart.
    QUIT_REQUESTED.store(true, std::sync::atomic::Ordering::SeqCst);
    Ok(())
}

#[cfg(not(windows))]
pub fn start_service_elevated() -> Result<(), String> {
    Err("only available on Windows".into())
}
#[cfg(not(windows))]
pub fn relaunch_elevated() -> Result<(), String> {
    Err("only available on Windows".into())
}

/// Argument of the copy started by [`relaunch_elevated`]: if Windows starts it without
/// administrator rights anyway (User Account Control turned off and a restricted token), it
/// says so instead of looking like nothing happened.
pub const RELAUNCHED_ELEVATED: &str = "--relaunched-elevated";

/// Set once this process has started its elevated replacement and must quit.
pub static QUIT_REQUESTED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

pub fn quit_requested() -> bool {
    QUIT_REQUESTED.load(std::sync::atomic::Ordering::SeqCst)
}

/// Map a service error code to [`ServiceError`].
#[cfg_attr(not(windows), allow(dead_code))]
fn service_error(e: kraxwire_core::ipc::ClientError) -> ServiceError {
    use kraxwire_core::ipc::ClientError;
    match e {
        ClientError::Service(e) if e.code == ErrorCode::Forbidden => {
            ServiceError::Forbidden(e.message)
        }
        ClientError::Service(e) => ServiceError::Other(e.message),
        other => ServiceError::Other(other.to_string()),
    }
}

#[cfg(windows)]
mod pipe {
    //! The real service over the named pipes: one connection for requests (Ctl when elevated,
    //! otherwise View) and one View connection subscribed to events, read by its own thread.

    use std::fs::File;

    use crossbeam_channel::{unbounded, Receiver};
    use kraxwire_core::ipc::{Client, Event, PipeKind, Request, Response, Topic};

    use super::{service_error, Service, ServiceError};

    pub struct PipeService {
        elevated: bool,
        client: Option<Client<File>>,
        kind: PipeKind,
        events: Option<Receiver<Event>>,
    }

    fn connect(kind: PipeKind) -> Result<Client<File>, ServiceError> {
        let pipe = match kraxwire_win::pipe::connect(kind.pipe_name()) {
            Ok(p) => p,
            Err(e) if e.raw_os_error() == Some(2) => return Err(ServiceError::NotRunning),
            Err(e) if e.raw_os_error() == Some(5) => {
                return Err(ServiceError::Forbidden("control pipe access denied".into()))
            }
            Err(e) => return Err(ServiceError::Other(format!("connect: {e}"))),
        };
        Client::handshake(pipe, "kraxwire-gui", kraxwire_core::VERSION).map_err(service_error)
    }

    impl PipeService {
        pub fn new(elevated: bool) -> PipeService {
            PipeService {
                elevated,
                client: None,
                kind: if elevated {
                    PipeKind::Ctl
                } else {
                    PipeKind::View
                },
                events: None,
            }
        }

        fn ensure_events(&mut self) {
            if self.events.is_some() {
                return;
            }
            let Ok(mut c) = connect(PipeKind::View) else {
                return;
            };
            if c.request(Request::Subscribe {
                topics: vec![
                    Topic::Live,
                    Topic::Alerts,
                    Topic::Ask,
                    Topic::Firewall,
                    Topic::Apps,
                ],
            })
            .is_err()
            {
                return;
            }
            let (tx, rx) = unbounded();
            let spawned = std::thread::Builder::new()
                .name("gui-events".into())
                .spawn(move || {
                    while let Ok(ev) = c.recv_event() {
                        if tx.send(ev).is_err() {
                            break;
                        }
                    }
                });
            if spawned.is_ok() {
                self.events = Some(rx);
            }
        }
    }

    impl Service for PipeService {
        fn request(&mut self, req: Request) -> Result<Response, ServiceError> {
            if self.client.is_none() {
                let kind = if req.is_mutating() || self.elevated {
                    PipeKind::Ctl
                } else {
                    PipeKind::View
                };
                self.client = Some(connect(kind).or_else(|e| match e {
                    // Not elevated after all: read-only on View.
                    ServiceError::Forbidden(_) if kind == PipeKind::Ctl => connect(PipeKind::View),
                    e => Err(e),
                })?);
                self.kind = self.client.as_ref().map(|c| c.pipe_kind).unwrap_or(kind);
                self.ensure_events();
            }
            let c = self.client.as_mut().expect("connected");
            match c.request(req) {
                Ok(r) => Ok(r),
                Err(kraxwire_core::ipc::ClientError::Io(e)) => {
                    // Service restarted or stopped: reconnect on the next request.
                    self.client = None;
                    self.events = None;
                    Err(ServiceError::Other(format!("pipe: {e}")))
                }
                Err(e) => Err(service_error(e)),
            }
        }

        fn events(&mut self) -> Vec<Event> {
            let mut out = Vec::new();
            if let Some(rx) = &self.events {
                while let Ok(e) = rx.try_recv() {
                    out.push(e);
                }
                if rx.is_empty() && out.is_empty() {
                    // A dead reader thread drops its sender: detect and resubscribe later.
                    if let Err(crossbeam_channel::TryRecvError::Disconnected) = rx.try_recv() {
                        self.events = None;
                    }
                }
            }
            out
        }

        fn can_change(&self) -> bool {
            self.kind == PipeKind::Ctl
        }

        fn app_meta(&mut self, path: &str) -> super::AppMeta {
            let info = kraxwire_win::procinfo::collect(std::path::Path::new(path), false);
            super::AppMeta {
                publisher: info.publisher,
                version: info.version,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn periods_cover_whole_local_days() {
        let now = now_s();
        let (a, b) = period_range(Period::Day, 0, now);
        assert!(a <= now && now < b);
        assert!(
            (82_800..=90_000).contains(&(b - a)),
            "one day (DST tolerant)"
        );
        let (c, d) = period_range(Period::Day, 1, now);
        assert_eq!(d, a, "yesterday ends where today starts");
        assert!(c < d);
        let (w0, w1) = period_range(Period::Week, 0, now);
        assert!(w0 <= now && now < w1);
        let (m0, m1) = period_range(Period::Month, 0, now);
        assert!(m0 <= now && now < m1);
        let (x0, x1) = period_range(Period::Custom(30), 0, now);
        assert!(x0 < now && now < x1);
        assert!((29 * 86_400..=31 * 86_400).contains(&(x1 - x0)));
    }

    fn demo_worker() -> (Worker, Arc<std::sync::atomic::AtomicUsize>) {
        let (_tx, rx) = unbounded::<Request>();
        let painted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let p = painted.clone();
        let backend_wants = Backend::start(true, || {}).wants();
        let w = Worker::new(
            Box::new(crate::demo::DemoService::new()),
            Arc::new(Mutex::new(Model::default())),
            Arc::new(Mutex::new(backend_wants)),
            rx,
            Arc::new(move || {
                p.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }),
            true,
        );
        (w, painted)
    }

    /// Req 2 (1.2.0): a breakdown switch is fetched and painted in the very next pass, even
    /// right after the periodic polls ran; then the other breakdowns are prefetched so the
    /// next switch draws from the cache without any fetch.
    #[test]
    fn a_usage_switch_is_fetched_and_painted_in_one_pass_then_prefetched() {
        let (mut worker, painted) = demo_worker();
        let mut w = worker.wants.lock().unwrap().clone();
        w.tab = Tab::Usage;
        worker.refresh(&w); // first visit: polls and the App breakdown
        assert_eq!(worker.model().usage_for.as_ref(), Some(&w.usage));
        let before = painted.load(std::sync::atomic::Ordering::SeqCst);
        w.usage.group = UsageGroup::Host;
        assert!(worker.refresh(&w));
        assert_eq!(worker.model().usage_for.as_ref(), Some(&w.usage));
        assert!(painted.load(std::sync::atomic::Ordering::SeqCst) > before);
        // Prefetch fills the cache for the remaining groups.
        for _ in 0..3 {
            worker.refresh(&w);
        }
        for g in [UsageGroup::App, UsageGroup::Host, UsageGroup::TrafficType] {
            let q = UsageQuery {
                group: g,
                ..w.usage.clone()
            };
            assert!(worker.model().usage_matching(&q).is_some(), "{g:?} cached");
        }
    }

    /// 1.4.6: selecting an entry (a filter change) keeps the other groups' lists, so the list
    /// neither flashes empty nor scrolls back to the top; a new scale still drops them.
    #[test]
    fn graph_filter_change_keeps_the_side_lists() {
        let (mut worker, _) = demo_worker();
        let mut w = worker.wants.lock().unwrap().clone();
        w.tab = Tab::Graph;
        for _ in 0..4 {
            worker.refresh(&w);
        }
        assert_eq!(worker.model().side.len(), 3);
        w.side = UsageGroup::Host;
        w.filter.host = Some("1.1.1.1".into());
        // Watch the pass: the side lists must never be cleared, only refreshed in place.
        worker.model().side.retain(|(g, _)| *g != UsageGroup::Host);
        worker.refresh(&w);
        assert!(worker.model().side_for(UsageGroup::App).is_some());
        assert!(worker.model().side_for(UsageGroup::TrafficType).is_some());
        // A new scale drops them; the same pass refetches them for the new span.
        let old_from = worker.model().side_for(UsageGroup::App).map(|u| u.from);
        w.scale = GraphScale::Hours3;
        worker.refresh(&w);
        let from = worker.model().side_for(UsageGroup::App).map(|u| u.from);
        assert!(from.is_none() || from < old_from);
    }

    /// Req 2: the graph page's Apps / Traffic / Hosts switch draws from data fetched ahead.
    #[test]
    fn graph_side_groups_are_ready_before_the_switch() {
        let (mut worker, _) = demo_worker();
        let mut w = worker.wants.lock().unwrap().clone();
        w.tab = Tab::Graph;
        for _ in 0..4 {
            worker.refresh(&w);
        }
        for g in [UsageGroup::App, UsageGroup::TrafficType, UsageGroup::Host] {
            assert!(worker.model().side_for(g).is_some(), "{g:?} ready");
        }
        // And a never-seen group is fetched in the very pass that sees the switch.
        worker.model().side.retain(|(g, _)| *g != UsageGroup::Host);
        w.side = UsageGroup::Host;
        worker.refresh(&w);
        assert!(worker.model().side_for(UsageGroup::Host).is_some());
    }

    #[test]
    fn an_alerts_filter_change_is_fetched_in_the_same_pass() {
        let (mut worker, _) = demo_worker();
        let mut w = worker.wants.lock().unwrap().clone();
        w.tab = Tab::Alerts;
        worker.refresh(&w);
        w.alerts.unread_only = true;
        worker.refresh(&w);
        assert_eq!(worker.model().alerts_for.as_ref(), Some(&w.alerts));
    }

    #[test]
    fn changing_what_the_ui_wants_wakes_the_worker() {
        let (tx, _rx) = unbounded::<Request>();
        let (wake, wake_rx) = bounded::<()>(1);
        let be = Backend {
            model: Default::default(),
            wants: Arc::new(Mutex::new(Backend::start(true, || {}).wants())),
            tx,
            wake,
            repaint: Arc::new(|| {}),
            demo: true,
            vt: Default::default(),
        };
        be.set_wants(|w| w.tab = Tab::Graph);
        assert!(wake_rx.try_recv().is_err(), "no change, no wake-up");
        be.set_wants(|w| w.tab = Tab::Alerts);
        assert!(wake_rx.try_recv().is_ok());
    }
}
