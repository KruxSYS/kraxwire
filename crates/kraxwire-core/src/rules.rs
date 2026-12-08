//! Firewall rules engine (F1–F13, M1–M13).
//!
//! The DB holds per-app [`Rule`]s and the [`FirewallState`]; [`RulesEngine::desired_filters`]
//! turns them into the exact WFP filter set for the current mode (plan.md §4), and [`diff`]
//! computes the minimal change against what is installed. Filter keys are deterministic
//! UUIDv5 values, so reconciliation is idempotent.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::clock::SharedClock;
use crate::model::{app_file_name, app_key, Direction, SYSTEM_APP};

/// WFP provider key of Kraxwire.
pub const PROVIDER_KEY: Uuid = Uuid::from_u128(0x3F06_7226_EB38_445C_B77B_865A_AA53_47D7);
/// WFP sublayer key of Kraxwire.
pub const SUBLAYER_KEY: Uuid = Uuid::from_u128(0x4EE6_9159_2C21_4FAB_B156_307E_A01E_02E0);
/// UUIDv5 namespace for filter keys.
pub const FILTER_NAMESPACE: Uuid = Uuid::from_u128(0x289D_93A9_7C7A_464D_AF88_BBCB_62F4_816A);

/// Firewall modes found in GlassWire (analysis.md §5b). "Off" is `FirewallState::enabled = false`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum FirewallMode {
    ClickToBlock,
    AskToConnect,
    BlockAll,
}

impl FirewallMode {
    /// Every mode in the order the GUI lists them (firewall view, tray, settings): Ask to
    /// connect first, it is the default since 1.2.0.
    pub const ORDER: [FirewallMode; 3] = [
        FirewallMode::AskToConnect,
        FirewallMode::ClickToBlock,
        FirewallMode::BlockAll,
    ];
}

/// Rule action for one direction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RuleAction {
    Default,
    Allow,
    Block,
}

/// Who created a rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Origin {
    User,
    Ask,
    /// Created when entering Ask to connect for an app that was already known.
    AutoKnown,
}

impl Origin {
    pub fn as_str(self) -> &'static str {
        match self {
            Origin::User => "user",
            Origin::Ask => "ask",
            Origin::AutoKnown => "auto_known",
        }
    }
    pub fn parse(s: &str) -> Origin {
        match s {
            "ask" => Origin::Ask,
            "auto_known" => Origin::AutoKnown,
            _ => Origin::User,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rule {
    /// App key.
    pub app: String,
    pub inbound: RuleAction,
    pub outbound: RuleAction,
    pub origin: Origin,
    pub created: i64,
    /// Expiry (Unix seconds); `None` = permanent.
    pub expires: Option<i64>,
    /// Temporary Ask answer: also ends when the app exits.
    pub temporary: bool,
}

impl Rule {
    pub fn action(&self, d: Direction) -> RuleAction {
        match d {
            Direction::In => self.inbound,
            Direction::Out => self.outbound,
        }
    }
    pub fn active(&self, now: i64) -> bool {
        self.expires.is_none_or(|e| e > now)
    }
}

/// Whether an app key names an executable file (`c:\\x\\a.exe`, `\\\\server\\x.exe`) rather
/// than a pseudo-app such as `system` or `unknown`.
pub fn is_file_key(key: &str) -> bool {
    let b = key.as_bytes();
    (b.len() > 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\')
        || key.starts_with(r"\\")
}

/// The app id WFP reports for System (PID 4) at the ALE layers and in net events: the UTF-16LE
/// string "System" with its terminating NUL (seen in `netsh wfp show netevents` on the VM).
pub const SYSTEM_APP_ID_BYTES: &[u8] =
    &[b'S', 0, b'y', 0, b's', 0, b't', 0, b'e', 0, b'm', 0, 0, 0];

/// How a filter's app condition is built in WFP.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WfpAppMatch<'a> {
    /// No app condition (catch-alls, loopback).
    Any,
    /// An executable: the app id comes from `FwpmGetAppIdFromFileName0` (or its NT path).
    File(&'a str),
    /// A fixed app-id blob (System).
    Literal(&'static [u8]),
}

/// The WFP app condition for a filter spec's app, or `None` when it cannot be expressed (a
/// pseudo-app without a file, such as `unknown`) and the filter is skipped.
pub fn wfp_app_match(app: Option<&str>) -> Option<WfpAppMatch<'_>> {
    match app {
        None => Some(WfpAppMatch::Any),
        Some(a) if a == SYSTEM_APP => Some(WfpAppMatch::Literal(SYSTEM_APP_ID_BYTES)),
        Some(a) if is_file_key(a) => Some(WfpAppMatch::File(a)),
        Some(_) => None,
    }
}

/// Persisted firewall switch, mode and essentials list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirewallState {
    pub enabled: bool,
    pub mode: FirewallMode,
    /// App keys always permitted in Ask to connect and Block all (default: System + svchost).
    pub essentials: Vec<String>,
}

/// Default essentials (amendment b): keeps DNS, DHCP and NLA working. `%systemroot%` is
/// expanded by the service.
pub fn default_essentials() -> Vec<String> {
    vec![
        SYSTEM_APP.to_string(),
        r"%systemroot%\system32\svchost.exe".to_string(),
    ]
}

impl Default for FirewallState {
    fn default() -> Self {
        FirewallState {
            enabled: true,
            // 1.2.0: new installs start in Ask to connect. An existing DB keeps its stored mode
            // (and one without a stored state keeps Click to block: see `Db::migrate`).
            mode: FirewallMode::AskToConnect,
            essentials: default_essentials(),
        }
    }
}

/// WFP layers used by Kraxwire.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Layer {
    ConnectV4,
    ConnectV6,
    RecvAcceptV4,
    RecvAcceptV6,
}

impl Layer {
    pub const ALL: [Layer; 4] = [
        Layer::ConnectV4,
        Layer::ConnectV6,
        Layer::RecvAcceptV4,
        Layer::RecvAcceptV6,
    ];
    pub fn for_dir(d: Direction) -> [Layer; 2] {
        match d {
            Direction::Out => [Layer::ConnectV4, Layer::ConnectV6],
            Direction::In => [Layer::RecvAcceptV4, Layer::RecvAcceptV6],
        }
    }
    pub fn direction(self) -> Direction {
        match self {
            Layer::ConnectV4 | Layer::ConnectV6 => Direction::Out,
            Layer::RecvAcceptV4 | Layer::RecvAcceptV6 => Direction::In,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum FilterAction {
    Permit,
    Block,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum FilterKind {
    LoopbackPermit,
    /// "Allow all local connections": remote address in [`crate::netclass::LOCAL_V4`] /
    /// [`crate::netclass::LOCAL_V6`].
    LocalPermit,
    EssentialPermit,
    BlockAllCatchAll,
    AppBlock,
    AppPermit,
    AskCatchAll,
    /// Startup gate (1.2.0): permit loopback.
    GateLoopback,
    /// Startup gate: permit DNS (remote port 53).
    GateDns,
    /// Startup gate: permit DHCP / DHCPv6 (UDP, remote port 67 or 547).
    GateDhcp,
    /// Startup gate: permit local remotes (when "Allow all local connections" is on).
    GateLocal,
    /// Startup gate: permit an essential app, System or Kraxwire itself (not at boot time).
    GateApp,
    /// Startup gate: block everything else.
    GateBlock,
    /// Kill switch (1.3.0): block everything but loopback while the service is stopped.
    KillBlock,
}

impl FilterKind {
    /// Weight inside the Kraxwire sublayer (plan.md §4).
    pub fn weight(self) -> u8 {
        match self {
            FilterKind::LoopbackPermit | FilterKind::LocalPermit => 15,
            FilterKind::EssentialPermit => 14,
            FilterKind::BlockAllCatchAll => 13,
            FilterKind::AppBlock => 10,
            FilterKind::AppPermit => 9,
            FilterKind::AskCatchAll => 1,
            FilterKind::GateLoopback
            | FilterKind::GateDns
            | FilterKind::GateDhcp
            | FilterKind::GateLocal
            | FilterKind::GateApp => 14,
            // Above every per-app permit (9) and the Ask catch-all; below the gate's permits.
            FilterKind::GateBlock => 13,
            // Only loopback permits (15) exist while the kill switch is engaged.
            FilterKind::KillBlock => 14,
        }
    }
    pub fn action(self) -> FilterAction {
        match self {
            FilterKind::LoopbackPermit
            | FilterKind::LocalPermit
            | FilterKind::EssentialPermit
            | FilterKind::AppPermit
            | FilterKind::GateLoopback
            | FilterKind::GateDns
            | FilterKind::GateDhcp
            | FilterKind::GateLocal
            | FilterKind::GateApp => FilterAction::Permit,
            FilterKind::BlockAllCatchAll
            | FilterKind::AppBlock
            | FilterKind::AskCatchAll
            | FilterKind::GateBlock
            | FilterKind::KillBlock => FilterAction::Block,
        }
    }
}

/// One WFP filter Kraxwire wants installed.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct FilterSpec {
    pub key: Uuid,
    pub kind: FilterKind,
    pub layer: Layer,
    /// App key for app-specific filters.
    pub app: Option<String>,
    pub weight: u8,
    pub action: FilterAction,
    /// A boot-time filter (`FWPM_FILTER_FLAG_BOOTTIME`): enforced from TCP/IP start until BFE
    /// starts, instead of persistent (startup gate).
    #[serde(default)]
    pub boot: bool,
}

impl FilterSpec {
    pub fn new(kind: FilterKind, layer: Layer, app: Option<&str>) -> FilterSpec {
        let name = format!("{kind:?}|{}|{layer:?}", app.unwrap_or(""));
        FilterSpec {
            key: Uuid::new_v5(&FILTER_NAMESPACE, name.as_bytes()),
            kind,
            layer,
            app: app.map(str::to_owned),
            weight: kind.weight(),
            action: kind.action(),
            boot: false,
        }
    }

    /// The boot-time twin of a gate filter (its own key).
    pub fn boot(kind: FilterKind, layer: Layer) -> FilterSpec {
        let name = format!("{kind:?}||{layer:?}|boot");
        FilterSpec {
            key: Uuid::new_v5(&FILTER_NAMESPACE, name.as_bytes()),
            boot: true,
            ..FilterSpec::new(kind, layer, None)
        }
    }

    /// Part of the startup gate?
    pub fn is_gate(&self) -> bool {
        matches!(
            self.kind,
            FilterKind::GateLoopback
                | FilterKind::GateDns
                | FilterKind::GateDhcp
                | FilterKind::GateLocal
                | FilterKind::GateApp
                | FilterKind::GateBlock
        )
    }
}

/// Every filter key the startup gate can use without an app condition (boot-time and
/// persistent), so cleanup can delete them by key even if they were added without the
/// Kraxwire provider.
pub fn gate_net_keys() -> Vec<Uuid> {
    let kinds = [
        FilterKind::GateLoopback,
        FilterKind::GateDns,
        FilterKind::GateDhcp,
        FilterKind::GateLocal,
        FilterKind::GateBlock,
    ];
    let mut v = Vec::new();
    for k in kinds {
        for l in Layer::ALL {
            v.push(FilterSpec::new(k, l, None).key);
            v.push(FilterSpec::boot(k, l).key);
        }
    }
    v
}

/// Minimal change from the installed set to the desired set.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FilterDiff {
    pub add: Vec<FilterSpec>,
    pub remove: Vec<Uuid>,
}

impl FilterDiff {
    pub fn is_empty(&self) -> bool {
        self.add.is_empty() && self.remove.is_empty()
    }
}

/// Compare installed filter keys with the desired specs.
pub fn diff(installed: &BTreeSet<Uuid>, desired: &[FilterSpec]) -> FilterDiff {
    let want: BTreeSet<Uuid> = desired.iter().map(|f| f.key).collect();
    FilterDiff {
        add: desired
            .iter()
            .filter(|f| !installed.contains(&f.key))
            .cloned()
            .collect(),
        remove: installed
            .iter()
            .filter(|k| !want.contains(k))
            .copied()
            .collect(),
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RuleError {
    #[error("{0}")]
    Unblockable(String),
    #[error("no rule for {0}")]
    NoRule(String),
}

/// Result of a mode change.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ModeChange {
    /// Rules created by the transition (auto_known permits when entering Ask to connect).
    pub created: Vec<Rule>,
}

pub struct RulesEngine {
    clock: SharedClock,
    state: FirewallState,
    rules: BTreeMap<String, Rule>,
    /// Kraxwire's own executables (never blocked, always permitted).
    self_paths: Vec<String>,
    /// Apps with a temporary answer that were seen running since the answer.
    temp_seen: BTreeSet<String>,
    /// Settings → "Allow all local connections" (not part of the stored firewall state).
    allow_local: bool,
    /// Settings → "Block connections at startup until Kraxwire is ready".
    gate_enabled: bool,
    /// The persistent part of the startup gate is wanted now: from service start until the
    /// rules are reconciled ("ready"), and again when the service stops.
    gate_armed: bool,
    /// Settings → kill switch.
    kill_enabled: bool,
    /// The kill switch is in force: set when the service stops (with the setting on), so the
    /// only filters left are loopback permits and a block for everything else.
    kill_engaged: bool,
}

/// A temporary Ask answer whose app is not running ends after this long even if the app was
/// never seen running (it had already exited when the user answered and was not restarted).
pub const TEMP_EXIT_GRACE: i64 = 60;

impl RulesEngine {
    pub fn new(
        clock: SharedClock,
        state: FirewallState,
        rules: Vec<Rule>,
        self_paths: Vec<String>,
    ) -> RulesEngine {
        let rules = rules.into_iter().map(|r| (r.app.clone(), r)).collect();
        let self_paths = self_paths.iter().map(|p| app_key(p)).collect();
        let mut e = RulesEngine {
            clock,
            state,
            rules,
            self_paths,
            temp_seen: BTreeSet::new(),
            allow_local: false,
            gate_enabled: false,
            gate_armed: false,
            kill_enabled: false,
            kill_engaged: false,
        };
        e.state.essentials = e.state.essentials.iter().map(|p| app_key(p)).collect();
        e
    }

    pub fn state(&self) -> &FirewallState {
        &self.state
    }

    pub fn rules(&self) -> impl Iterator<Item = &Rule> {
        self.rules.values()
    }

    pub fn rule(&self, app: &str) -> Option<&Rule> {
        self.rules.get(&app_key(app))
    }

    /// Reason an app can't be blocked (GlassWire's wording), if any.
    pub fn unblockable(&self, app: &str) -> Option<String> {
        let k = app_key(app);
        if k == SYSTEM_APP {
            Some("System can't be blocked.".into())
        } else if app_file_name(&k) == "msmpeng.exe" {
            Some("Antimalware Service Executable can't be blocked.".into())
        } else if self.self_paths.contains(&k) {
            Some("Kraxwire can't be blocked.".into())
        } else {
            None
        }
    }

    pub fn set_enabled(&mut self, on: bool) {
        self.state.enabled = on;
    }

    /// "Allow all local connections": permit filters for local remotes above every block.
    pub fn set_allow_local(&mut self, on: bool) {
        self.allow_local = on;
    }

    pub fn allow_local(&self) -> bool {
        self.allow_local
    }

    /// The startup gate setting. While on, its boot-time filters are always installed (they
    /// only act before BFE starts); the persistent part follows [`Self::set_gate_armed`].
    pub fn set_gate_enabled(&mut self, on: bool) {
        self.gate_enabled = on;
    }

    pub fn gate_enabled(&self) -> bool {
        self.gate_enabled
    }

    /// Arm (service start, stop, shutdown, setting turned on) or disarm (service ready) the
    /// persistent part of the startup gate.
    pub fn set_gate_armed(&mut self, armed: bool) {
        self.gate_armed = armed;
    }

    pub fn gate_armed(&self) -> bool {
        self.gate_armed
    }

    /// The kill switch setting (takes effect when the service stops, see [`Self::engage_kill`]).
    pub fn set_kill_enabled(&mut self, on: bool) {
        self.kill_enabled = on;
    }

    pub fn kill_enabled(&self) -> bool {
        self.kill_enabled
    }

    /// Engage the kill switch if the setting is on (the service is stopping). Returns whether
    /// it engaged.
    pub fn engage_kill(&mut self) -> bool {
        self.kill_engaged = self.kill_enabled;
        self.kill_engaged
    }

    /// The startup gate's filters: per layer, permits for loopback, DNS, DHCP and (if allowed)
    /// local remotes, and a block for everything else; the persistent set (`boot == false`)
    /// also permits the essentials, System and Kraxwire's own executables. The boot-time set
    /// has no app conditions (it acts before BFE runs).
    pub fn gate_filters(&self, boot: bool) -> Vec<FilterSpec> {
        let mut out = Vec::new();
        let mut kinds = vec![
            FilterKind::GateLoopback,
            FilterKind::GateDns,
            FilterKind::GateDhcp,
        ];
        if self.allow_local {
            kinds.push(FilterKind::GateLocal);
        }
        kinds.push(FilterKind::GateBlock);
        for l in Layer::ALL {
            for k in &kinds {
                out.push(if boot {
                    FilterSpec::boot(*k, l)
                } else {
                    FilterSpec::new(*k, l, None)
                });
            }
        }
        if !boot {
            let system = SYSTEM_APP.to_string();
            let mut apps: BTreeSet<&String> = self.state.essentials.iter().collect();
            apps.extend(self.self_paths.iter());
            apps.insert(&system);
            for app in apps {
                for l in Layer::ALL {
                    out.push(FilterSpec::new(FilterKind::GateApp, l, Some(app)));
                }
            }
        }
        out.sort();
        out
    }

    pub fn set_essentials(&mut self, paths: &[String]) {
        self.state.essentials = paths.iter().map(|p| app_key(p)).collect();
    }

    /// Switch mode. Entering Ask to connect turns every already-known app without a rule into
    /// an `auto_known` permit, so the machine keeps working; only never-seen apps prompt.
    pub fn set_mode(&mut self, mode: FirewallMode, known_apps: &[String]) -> ModeChange {
        let mut change = ModeChange::default();
        if mode == FirewallMode::AskToConnect && self.state.mode != FirewallMode::AskToConnect {
            let now = self.clock.now();
            for app in known_apps.iter().map(|a| app_key(a)) {
                // Only real executables get a rule: "unknown" and "system" are display keys
                // without a file, and WFP cannot build an app id for them.
                if !is_file_key(&app)
                    || self.rules.contains_key(&app)
                    || self.state.essentials.contains(&app)
                    || self.self_paths.contains(&app)
                {
                    continue;
                }
                let r = Rule {
                    app: app.clone(),
                    inbound: RuleAction::Allow,
                    outbound: RuleAction::Allow,
                    origin: Origin::AutoKnown,
                    created: now,
                    expires: None,
                    temporary: false,
                };
                self.rules.insert(app, r.clone());
                change.created.push(r);
            }
        }
        self.state.mode = mode;
        change
    }

    /// Create or replace a permanent rule.
    pub fn set_rule(
        &mut self,
        app: &str,
        inbound: RuleAction,
        outbound: RuleAction,
        origin: Origin,
    ) -> Result<Rule, RuleError> {
        self.insert(app, inbound, outbound, origin, None, false)
    }

    /// Temporary rule for one direction (Ask answer without "remember").
    pub fn set_temporary(
        &mut self,
        app: &str,
        dir: Direction,
        action: RuleAction,
        ttl: i64,
    ) -> Result<Rule, RuleError> {
        let (inb, outb) = match self.rules.get(&app_key(app)) {
            Some(r) => (r.inbound, r.outbound),
            None => (RuleAction::Default, RuleAction::Default),
        };
        let (inb, outb) = match dir {
            Direction::In => (action, outb),
            Direction::Out => (inb, action),
        };
        let exp = self.clock.now() + ttl;
        self.insert(app, inb, outb, Origin::Ask, Some(exp), true)
    }

    fn insert(
        &mut self,
        app: &str,
        inbound: RuleAction,
        outbound: RuleAction,
        origin: Origin,
        expires: Option<i64>,
        temporary: bool,
    ) -> Result<Rule, RuleError> {
        if inbound == RuleAction::Block || outbound == RuleAction::Block {
            if let Some(why) = self.unblockable(app) {
                return Err(RuleError::Unblockable(why));
            }
        }
        let k = app_key(app);
        let r = Rule {
            app: k.clone(),
            inbound,
            outbound,
            origin,
            created: self.clock.now(),
            expires,
            temporary,
        };
        self.rules.insert(k, r.clone());
        Ok(r)
    }

    pub fn remove_rule(&mut self, app: &str) -> Result<Rule, RuleError> {
        self.rules
            .remove(&app_key(app))
            .ok_or_else(|| RuleError::NoRule(app.to_string()))
    }

    /// "Delete from the firewall": forget every rule of `app` (its WFP filters go with the next
    /// reconcile). Usage history is kept; if the app connects again it is a new app (and Ask
    /// to connect prompts for it again). Returns the removed rule, if there was one.
    pub fn delete_app(&mut self, app: &str) -> Option<Rule> {
        let k = app_key(app);
        self.temp_seen.remove(&k);
        self.rules.remove(&k)
    }

    /// Whether a drop for `app` must never become an Ask prompt or A5 alert: System, an
    /// essential, or Kraxwire itself (all of them are permitted by `EssentialPermit`).
    pub fn suppress_ask(&self, app: &str) -> bool {
        let k = app_key(app);
        k == SYSTEM_APP || self.state.essentials.contains(&k) || self.self_paths.contains(&k)
    }

    /// [`Self::suppress_ask`], plus drops to a local remote (`ip:port`) while "Allow all local
    /// connections" is on (those are permitted by `LocalPermit`).
    pub fn suppress_ask_for(&self, app: &str, remote: &str) -> bool {
        self.suppress_ask(app) || (self.allow_local && crate::netclass::is_local_str(remote))
    }

    /// Remove stale rules for System (created by answering a System prompt before 1.1.1).
    /// Returns the removed rules; every other rule is left alone.
    pub fn purge_system_rules(&mut self) -> Vec<Rule> {
        self.rules.remove(SYSTEM_APP).into_iter().collect()
    }

    /// "Reset firewall rules": removes every rule (user, ask and auto_known).
    pub fn reset(&mut self) -> Vec<Rule> {
        std::mem::take(&mut self.rules).into_values().collect()
    }

    /// The wall clock went back by `secs`: move rule expiry times back by as much, so each
    /// keeps its remaining lifetime. Returns the changed rules (to store).
    pub fn shift_deadlines(&mut self, secs: i64) -> Vec<Rule> {
        self.rules
            .values_mut()
            .filter_map(|r| {
                r.expires = Some(r.expires? - secs);
                Some(r.clone())
            })
            .collect()
    }

    /// Drop expired rules.
    pub fn expire(&mut self) -> Vec<Rule> {
        let now = self.clock.now();
        let gone: Vec<String> = self
            .rules
            .values()
            .filter(|r| !r.active(now))
            .map(|r| r.app.clone())
            .collect();
        gone.into_iter()
            .filter_map(|a| self.rules.remove(&a))
            .collect()
    }

    /// The app's last process exited: temporary Ask answers end.
    pub fn on_app_exit(&mut self, app: &str) -> Option<Rule> {
        let k = app_key(app);
        if self.rules.get(&k).is_some_and(|r| r.temporary) {
            self.rules.remove(&k)
        } else {
            None
        }
    }

    /// App keys with a temporary answer (the service checks whether they are running).
    pub fn temporary_apps(&self) -> Vec<String> {
        self.rules
            .values()
            .filter(|r| r.temporary)
            .map(|r| r.app.clone())
            .collect()
    }

    /// End temporary answers whose app has exited. An app counts as exited when it is not
    /// running now and either was seen running after the answer, or the answer is older than
    /// [`TEMP_EXIT_GRACE`] (the app had already quit when the user answered — typical for a
    /// command-line tool — and gets that long to retry).
    pub fn sweep_temporary(&mut self, running: &dyn Fn(&str) -> bool) -> Vec<Rule> {
        let now = self.clock.now();
        let mut ended = Vec::new();
        for app in self.temporary_apps() {
            if running(&app) {
                self.temp_seen.insert(app);
                continue;
            }
            let created = self.rules.get(&app).map(|r| r.created).unwrap_or(now);
            if self.temp_seen.contains(&app) || now - created >= TEMP_EXIT_GRACE {
                self.temp_seen.remove(&app);
                if let Some(r) = self.rules.remove(&app) {
                    ended.push(r);
                }
            }
        }
        // Forget apps whose temporary rule went away by other means.
        let live: BTreeSet<String> = self.temporary_apps().into_iter().collect();
        self.temp_seen.retain(|a| live.contains(a));
        ended
    }

    /// The complete filter set for the current state (sorted by key).
    pub fn desired_filters(&self) -> Vec<FilterSpec> {
        let now = self.clock.now();
        let mut out = Vec::new();
        if self.kill_engaged {
            // Kill switch: whatever the mode (even with the firewall off), only loopback.
            if self.gate_enabled {
                out.extend(self.gate_filters(true));
            }
            for l in Layer::ALL {
                out.push(FilterSpec::new(FilterKind::LoopbackPermit, l, None));
                out.push(FilterSpec::new(FilterKind::KillBlock, l, None));
            }
            out.sort();
            return out;
        }
        if !self.state.enabled {
            return out;
        }
        if self.gate_enabled {
            out.extend(self.gate_filters(true));
            if self.gate_armed {
                out.extend(self.gate_filters(false));
            }
        }
        for l in Layer::ALL {
            out.push(FilterSpec::new(FilterKind::LoopbackPermit, l, None));
            if self.allow_local {
                out.push(FilterSpec::new(FilterKind::LocalPermit, l, None));
            }
        }
        let system = SYSTEM_APP.to_string();
        let mut essentials: BTreeSet<&String> = self.state.essentials.iter().collect();
        essentials.extend(self.self_paths.iter());
        // System is always allowed where a catch-all would otherwise drop it, whatever the
        // essentials list says (it cannot be blocked, and an Ask prompt for it is meaningless).
        if self.state.mode != FirewallMode::ClickToBlock {
            essentials.insert(&system);
        }
        for app in essentials {
            for l in Layer::ALL {
                out.push(FilterSpec::new(FilterKind::EssentialPermit, l, Some(app)));
            }
        }
        match self.state.mode {
            FirewallMode::BlockAll => {
                for l in Layer::ALL {
                    out.push(FilterSpec::new(FilterKind::BlockAllCatchAll, l, None));
                }
                // per-app filters are paused: rules stay in the DB, no filters installed
            }
            mode => {
                // A `system` rule never becomes an app filter: System is covered by its permit.
                for r in self
                    .rules
                    .values()
                    .filter(|r| r.active(now) && r.app != SYSTEM_APP)
                {
                    for d in [Direction::In, Direction::Out] {
                        let kind = match (r.action(d), mode) {
                            (RuleAction::Block, _) => FilterKind::AppBlock,
                            (RuleAction::Allow, FirewallMode::AskToConnect) => {
                                FilterKind::AppPermit
                            }
                            _ => continue,
                        };
                        for l in Layer::for_dir(d) {
                            out.push(FilterSpec::new(kind, l, Some(&r.app)));
                        }
                    }
                }
                if mode == FirewallMode::AskToConnect {
                    for l in Layer::ALL {
                        out.push(FilterSpec::new(FilterKind::AskCatchAll, l, None));
                    }
                }
            }
        }
        out.sort();
        out.dedup();
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::FakeClock;
    use std::collections::BTreeSet;
    use std::sync::Arc;

    const CURL: &str = r"C:\Windows\System32\curl.exe";
    const EDGE: &str = r"c:\program files\edge\msedge.exe";
    const SVC: &str = r"c:\kraxwire\kraxwire-service.exe";

    fn engine() -> (RulesEngine, Arc<FakeClock>) {
        let clock = FakeClock::at(1_000_000);
        (
            RulesEngine::new(
                clock.clone(),
                // The plan-table tests start from Click to block (the default before 1.2.0).
                FirewallState {
                    mode: FirewallMode::ClickToBlock,
                    ..FirewallState::default()
                },
                vec![],
                vec![SVC.into()],
            ),
            clock,
        )
    }

    #[test]
    fn v120_ask_to_connect_is_the_default_and_listed_first() {
        assert_eq!(FirewallState::default().mode, FirewallMode::AskToConnect);
        assert!(FirewallState::default().enabled);
        assert_eq!(
            FirewallMode::ORDER,
            [
                FirewallMode::AskToConnect,
                FirewallMode::ClickToBlock,
                FirewallMode::BlockAll
            ]
        );
    }

    #[test]
    fn v120_delete_app_removes_its_rules_and_filters() {
        let (mut e, _) = engine();
        for mode in FirewallMode::ORDER {
            e.set_mode(mode, &[]);
            e.set_rule(CURL, RuleAction::Block, RuleAction::Allow, Origin::User)
                .unwrap();
            e.set_rule(EDGE, RuleAction::Allow, RuleAction::Allow, Origin::User)
                .unwrap();
            let before = e.desired_filters();
            if mode != FirewallMode::BlockAll {
                assert!(before
                    .iter()
                    .any(|f| f.app.as_deref() == Some(&app_key(CURL))));
            }
            let gone = e.delete_app(&CURL.to_uppercase()).expect("had a rule");
            assert_eq!(gone.app, app_key(CURL));
            assert!(e.rule(CURL).is_none());
            let after = e.desired_filters();
            assert!(
                after
                    .iter()
                    .all(|f| f.app.as_deref() != Some(&app_key(CURL))),
                "{mode:?}: no filter for the deleted app"
            );
            assert!(e.rule(EDGE).is_some(), "other apps keep their rules");
            assert!(e.delete_app(CURL).is_none(), "second delete: nothing left");
            e.delete_app(EDGE);
        }
    }

    #[test]
    fn v120_allow_local_adds_top_weight_permits_in_every_mode() {
        let (mut e, _) = engine();
        e.set_rule(CURL, RuleAction::Block, RuleAction::Block, Origin::User)
            .unwrap();
        for mode in FirewallMode::ORDER {
            e.set_mode(mode, &[]);
            e.set_allow_local(false);
            let off = e.desired_filters();
            assert_eq!(kinds(&off).get(&FilterKind::LocalPermit), None, "{mode:?}");
            e.set_allow_local(true);
            let on = e.desired_filters();
            let local: Vec<&FilterSpec> = on
                .iter()
                .filter(|f| f.kind == FilterKind::LocalPermit)
                .collect();
            assert_eq!(local.len(), 4, "{mode:?}: one per layer");
            assert!(local
                .iter()
                .all(|f| f.app.is_none() && f.action == FilterAction::Permit && f.weight == 15));
            // Above every block Kraxwire installs: per-app blocks and both catch-alls.
            let max_block = on
                .iter()
                .filter(|f| f.action == FilterAction::Block)
                .map(|f| f.weight)
                .max()
                .unwrap_or(0);
            assert!(15 > max_block, "{mode:?}");
            // Nothing else changes.
            let rest: Vec<FilterSpec> = on
                .into_iter()
                .filter(|f| f.kind != FilterKind::LocalPermit)
                .collect();
            assert_eq!(rest, off, "{mode:?}");
        }
        e.set_enabled(false);
        assert!(
            e.desired_filters().is_empty(),
            "firewall off: no filters at all"
        );
    }

    #[test]
    fn v130_kill_switch() {
        let (mut e, _) = engine();
        assert!(!e.engage_kill(), "setting off: nothing engages");
        assert!(!e
            .desired_filters()
            .iter()
            .any(|f| f.kind == FilterKind::KillBlock));
        e.set_kill_enabled(true);
        assert!(!e
            .desired_filters()
            .iter()
            .any(|f| f.kind == FilterKind::KillBlock));
        assert!(e.engage_kill());
        let d = e.desired_filters();
        let n = Layer::ALL.len();
        assert_eq!(d.len(), 2 * n);
        assert_eq!(
            d.iter().filter(|f| f.kind == FilterKind::KillBlock).count(),
            n
        );
        assert!(d
            .iter()
            .all(|f| matches!(f.kind, FilterKind::KillBlock | FilterKind::LoopbackPermit)));
        assert!(FilterKind::LoopbackPermit.weight() > FilterKind::KillBlock.weight());
    }

    #[test]
    fn v120_startup_gate_spec_list() {
        let (mut e, _) = engine();
        let count = |f: &[FilterSpec], k: FilterKind, boot: bool| {
            f.iter().filter(|x| x.kind == k && x.boot == boot).count()
        };
        // Boot-time set: loopback, DNS, DHCP and a block per layer, no app conditions.
        let boot = e.gate_filters(true);
        assert_eq!(boot.len(), 4 * 4);
        assert!(boot
            .iter()
            .all(|f| f.boot && f.app.is_none() && f.is_gate()));
        for k in [
            FilterKind::GateLoopback,
            FilterKind::GateDns,
            FilterKind::GateDhcp,
            FilterKind::GateBlock,
        ] {
            assert_eq!(count(&boot, k, true), 4, "{k:?}");
        }
        // Persistent set: the same nets plus essentials, System and Kraxwire itself.
        let pers = e.gate_filters(false);
        assert!(pers.iter().all(|f| !f.boot && f.is_gate()));
        let apps: BTreeSet<String> = pers.iter().filter_map(|f| f.app.clone()).collect();
        let want: BTreeSet<String> = [
            SYSTEM_APP.to_string(),
            app_key(r"%systemroot%\system32\svchost.exe"),
            app_key(SVC),
        ]
        .into();
        assert_eq!(apps, want);
        assert_eq!(count(&pers, FilterKind::GateApp, false), 4 * want.len());
        // Boot and persistent twins never share a key.
        let keys: BTreeSet<Uuid> = boot.iter().chain(&pers).map(|f| f.key).collect();
        assert_eq!(keys.len(), boot.len() + pers.len());
        // Weights: the gate's permits beat its block, which beats every per-app permit and
        // the Ask catch-all.
        assert!(pers
            .iter()
            .filter(|f| f.action == FilterAction::Permit)
            .all(|f| f.weight == 14));
        assert_eq!(FilterKind::GateBlock.weight(), 13);
        assert!(FilterKind::GateBlock.weight() > FilterKind::AppPermit.weight());
        // Allow local adds GateLocal to both sets.
        e.set_allow_local(true);
        assert_eq!(count(&e.gate_filters(true), FilterKind::GateLocal, true), 4);
        assert_eq!(
            count(&e.gate_filters(false), FilterKind::GateLocal, false),
            4
        );
        e.set_allow_local(false);
        // In the desired set: nothing while off; boot set while on; persistent set too while armed.
        let gate_in = |e: &RulesEngine| {
            let d = e.desired_filters();
            (
                d.iter().filter(|f| f.is_gate() && f.boot).count(),
                d.iter().filter(|f| f.is_gate() && !f.boot).count(),
            )
        };
        assert_eq!(gate_in(&e), (0, 0));
        e.set_gate_armed(true);
        assert_eq!(gate_in(&e), (0, 0), "armed but the setting is off");
        e.set_gate_enabled(true);
        assert_eq!(gate_in(&e), (boot.len(), pers.len()));
        e.set_gate_armed(false);
        assert_eq!(
            gate_in(&e),
            (boot.len(), 0),
            "ready: only the boot-time set stays"
        );
        // Every net key is known to cleanup.
        let net: BTreeSet<Uuid> = gate_net_keys().into_iter().collect();
        e.set_allow_local(true);
        e.set_gate_armed(true);
        for f in e
            .desired_filters()
            .iter()
            .filter(|f| f.is_gate() && f.app.is_none())
        {
            assert!(net.contains(&f.key), "{f:?}");
        }
    }

    #[test]
    fn v120_local_drops_do_not_prompt_while_allow_local_is_on() {
        let (mut e, _) = engine();
        e.set_mode(FirewallMode::AskToConnect, &[]);
        assert!(!e.suppress_ask_for(CURL, "192.168.1.5:445"));
        e.set_allow_local(true);
        assert!(e.suppress_ask_for(CURL, "192.168.1.5:445"));
        assert!(e.suppress_ask_for(CURL, "[fe80::1]:5353"));
        assert!(!e.suppress_ask_for(CURL, "8.8.8.8:53"));
    }

    fn kinds(f: &[FilterSpec]) -> BTreeMap<FilterKind, usize> {
        let mut m = BTreeMap::new();
        for x in f {
            *m.entry(x.kind).or_default() += 1;
        }
        m
    }

    fn app_filters(f: &[FilterSpec]) -> Vec<FilterSpec> {
        f.iter()
            .filter(|x| matches!(x.kind, FilterKind::AppBlock | FilterKind::AppPermit))
            .cloned()
            .collect()
    }

    #[test]
    fn f5_m8_off_produces_no_filters() {
        let (mut e, _) = engine();
        e.set_rule(CURL, RuleAction::Default, RuleAction::Block, Origin::User)
            .unwrap();
        for mode in [
            FirewallMode::ClickToBlock,
            FirewallMode::AskToConnect,
            FirewallMode::BlockAll,
        ] {
            e.set_mode(mode, &[]);
            e.set_enabled(false);
            assert!(e.desired_filters().is_empty(), "{mode:?}");
            e.set_enabled(true);
            assert!(!e.desired_filters().is_empty());
        }
    }

    #[test]
    fn m1_click_to_block_filters_match_plan_table() {
        let (mut e, _) = engine();
        e.set_rule(CURL, RuleAction::Default, RuleAction::Block, Origin::User)
            .unwrap();
        e.set_rule(EDGE, RuleAction::Allow, RuleAction::Allow, Origin::User)
            .unwrap();
        let f = e.desired_filters();
        let k = kinds(&f);
        assert_eq!(k.get(&FilterKind::LoopbackPermit), Some(&4));
        assert_eq!(
            k.get(&FilterKind::EssentialPermit),
            Some(&12),
            "System + svchost + service × 4 layers"
        );
        assert_eq!(
            k.get(&FilterKind::AppBlock),
            Some(&2),
            "curl outbound v4+v6 only"
        );
        assert_eq!(
            k.get(&FilterKind::AppPermit),
            None,
            "allow is the default in Click to block"
        );
        assert_eq!(k.get(&FilterKind::AskCatchAll), None);
        assert_eq!(k.get(&FilterKind::BlockAllCatchAll), None);
        let blocks: BTreeSet<_> = f
            .iter()
            .filter(|x| x.kind == FilterKind::AppBlock)
            .map(|x| x.layer)
            .collect();
        assert_eq!(blocks, BTreeSet::from([Layer::ConnectV4, Layer::ConnectV6]));
        assert!(f
            .iter()
            .all(|x| x.weight == x.kind.weight() && x.action == x.kind.action()));
    }

    #[test]
    fn m2_ask_to_connect_filters_match_plan_table() {
        let (mut e, _) = engine();
        e.set_rule(CURL, RuleAction::Block, RuleAction::Block, Origin::User)
            .unwrap();
        e.set_rule(EDGE, RuleAction::Default, RuleAction::Allow, Origin::Ask)
            .unwrap();
        e.set_mode(FirewallMode::AskToConnect, &[]);
        let k = kinds(&e.desired_filters());
        assert_eq!(k.get(&FilterKind::AppBlock), Some(&4), "curl in+out");
        assert_eq!(k.get(&FilterKind::AppPermit), Some(&2), "edge out");
        assert_eq!(k.get(&FilterKind::AskCatchAll), Some(&4));
        assert_eq!(k.get(&FilterKind::BlockAllCatchAll), None);
        // weights: block > permit > catch-all
        assert!(FilterKind::AppBlock.weight() > FilterKind::AppPermit.weight());
        assert!(FilterKind::AppPermit.weight() > FilterKind::AskCatchAll.weight());
        assert!(FilterKind::EssentialPermit.weight() > FilterKind::BlockAllCatchAll.weight());
        assert!(FilterKind::LoopbackPermit.weight() > FilterKind::EssentialPermit.weight());
    }

    #[test]
    fn m6_block_all_filters_match_plan_table() {
        let (mut e, _) = engine();
        e.set_rule(CURL, RuleAction::Block, RuleAction::Block, Origin::User)
            .unwrap();
        e.set_rule(EDGE, RuleAction::Allow, RuleAction::Allow, Origin::User)
            .unwrap();
        e.set_mode(FirewallMode::BlockAll, &[]);
        let f = e.desired_filters();
        let k = kinds(&f);
        assert_eq!(k.get(&FilterKind::BlockAllCatchAll), Some(&4));
        assert_eq!(k.get(&FilterKind::LoopbackPermit), Some(&4));
        assert_eq!(k.get(&FilterKind::EssentialPermit), Some(&12));
        assert!(app_filters(&f).is_empty(), "per-app filters paused");
        let ess: BTreeSet<_> = f.iter().filter_map(|x| x.app.clone()).collect();
        assert_eq!(
            ess,
            BTreeSet::from([
                "system".to_string(),
                r"%systemroot%\system32\svchost.exe".to_string(),
                SVC.to_string()
            ])
        );
    }

    #[test]
    fn m6_essentials_are_configurable_and_sshd_is_not_default() {
        let (mut e, _) = engine();
        assert!(!e.state().essentials.iter().any(|p| p.contains("sshd")));
        e.set_essentials(&[
            "System".into(),
            r"C:\Windows\System32\OpenSSH\sshd.exe".into(),
        ]);
        e.set_mode(FirewallMode::BlockAll, &[]);
        let apps: BTreeSet<_> = e
            .desired_filters()
            .into_iter()
            .filter_map(|x| x.app)
            .collect();
        assert!(apps.contains(r"c:\windows\system32\openssh\sshd.exe"));
        assert!(!apps.iter().any(|a| a.contains("svchost")));
    }

    #[test]
    fn m4_temporary_answer_ends_when_the_app_exits() {
        let (mut e, c) = engine();
        e.set_temporary(CURL, Direction::Out, RuleAction::Allow, 3600)
            .unwrap();
        e.set_temporary(EDGE, Direction::Out, RuleAction::Allow, 3600)
            .unwrap();
        e.set_rule(SVC, RuleAction::Allow, RuleAction::Allow, Origin::User)
            .unwrap();
        let curl = app_key(CURL);
        // curl already exited when answered: kept for the grace period so it can retry.
        assert!(e.sweep_temporary(&|a| a == EDGE).is_empty());
        c.advance(TEMP_EXIT_GRACE - 1);
        assert!(e.sweep_temporary(&|a| a == EDGE).is_empty());
        // curl retries (seen running), then exits: ends at once.
        assert!(e.sweep_temporary(&|a| a == curl || a == EDGE).is_empty());
        let ended = e.sweep_temporary(&|a| a == EDGE);
        assert_eq!(ended.len(), 1);
        assert_eq!(ended[0].app, curl);
        // edge keeps running past the grace period: its answer stays.
        c.advance(10 * TEMP_EXIT_GRACE);
        assert!(e.sweep_temporary(&|a| a == EDGE).is_empty());
        assert!(e.rule(EDGE).is_some());
        // permanent rules are never swept
        assert!(e.sweep_temporary(&|_| false).iter().all(|r| r.temporary));
        assert!(e.rule(SVC).is_some());
        assert!(e.rule(EDGE).is_none(), "edge exited after being seen");
    }

    #[test]
    fn m4_unseen_temporary_answer_ends_after_grace() {
        let (mut e, c) = engine();
        e.set_temporary(CURL, Direction::Out, RuleAction::Block, 3600)
            .unwrap();
        c.advance(TEMP_EXIT_GRACE);
        assert_eq!(e.sweep_temporary(&|_| false).len(), 1);
        assert!(e.rule(CURL).is_none());
    }

    #[test]
    fn file_keys_are_paths_only() {
        assert!(is_file_key(r"c:\windows\system32\curl.exe"));
        assert!(is_file_key(r"\\server\share\a.exe"));
        assert!(!is_file_key("system"));
        assert!(!is_file_key("unknown"));
        assert!(!is_file_key("c:"));
    }

    #[test]
    fn m5a_entering_ask_creates_auto_known_only_for_seen_apps_without_rule() {
        let (mut e, _) = engine();
        e.set_rule(CURL, RuleAction::Default, RuleAction::Block, Origin::User)
            .unwrap();
        let known = vec![
            CURL.to_string(),
            EDGE.to_string(),
            "System".to_string(),
            "unknown".to_string(),
            SVC.to_string(),
        ];
        let ch = e.set_mode(FirewallMode::AskToConnect, &known);
        assert_eq!(
            ch.created.len(),
            1,
            "only edge: curl has a rule, System is essential, unknown is no file, service is self"
        );
        let r = &ch.created[0];
        assert_eq!(
            (r.app.as_str(), r.origin, r.inbound, r.outbound),
            (
                EDGE,
                Origin::AutoKnown,
                RuleAction::Allow,
                RuleAction::Allow
            )
        );
        assert_eq!(
            e.rule(CURL).unwrap().outbound,
            RuleAction::Block,
            "existing rule untouched"
        );
        // a never-seen app has no rule → only the Ask catch-all applies to it
        assert!(e.rule(r"c:\new\tool.exe").is_none());
        let f = e.desired_filters();
        assert!(f
            .iter()
            .any(|x| x.kind == FilterKind::AppPermit && x.app.as_deref() == Some(EDGE)));
        // re-entering Ask (already in Ask) creates nothing new
        assert!(e
            .set_mode(FirewallMode::AskToConnect, &[r"c:\other.exe".into()])
            .created
            .is_empty());
    }

    #[test]
    fn m7_block_all_pauses_and_restores_per_app_filters() {
        for back in [FirewallMode::ClickToBlock, FirewallMode::AskToConnect] {
            let (mut e, _) = engine();
            e.set_rule(CURL, RuleAction::Default, RuleAction::Block, Origin::User)
                .unwrap();
            e.set_rule(EDGE, RuleAction::Allow, RuleAction::Allow, Origin::Ask)
                .unwrap();
            e.set_mode(back, &[]);
            let before_filters = e.desired_filters();
            let before_rules: Vec<Rule> = e.rules().cloned().collect();
            e.set_mode(FirewallMode::BlockAll, &[CURL.into(), EDGE.into()]);
            assert_eq!(
                e.rules().cloned().collect::<Vec<_>>(),
                before_rules,
                "rules unchanged while in Block all"
            );
            assert!(app_filters(&e.desired_filters()).is_empty());
            e.set_mode(back, &[]);
            assert_eq!(
                e.desired_filters(),
                before_filters,
                "Block all → {back:?} restores the exact filter set"
            );
            assert_eq!(
                app_filters(&e.desired_filters()),
                app_filters(&before_filters)
            );
        }
    }

    #[test]
    fn f6_reset_removes_user_ask_and_auto_known_rules() {
        let (mut e, _) = engine();
        e.set_rule(CURL, RuleAction::Default, RuleAction::Block, Origin::User)
            .unwrap();
        e.set_rule(
            r"c:\a.exe",
            RuleAction::Allow,
            RuleAction::Allow,
            Origin::Ask,
        )
        .unwrap();
        e.set_mode(FirewallMode::AskToConnect, &[EDGE.into()]);
        assert_eq!(e.rules().count(), 3);
        let removed = e.reset();
        let origins: BTreeSet<_> = removed.iter().map(|r| r.origin).collect();
        assert_eq!(
            origins,
            BTreeSet::from([Origin::User, Origin::Ask, Origin::AutoKnown])
        );
        assert_eq!(e.rules().count(), 0);
        assert!(app_filters(&e.desired_filters()).is_empty());
    }

    #[test]
    fn f4_diff_is_minimal_and_idempotent() {
        let (mut e, _) = engine();
        let empty = BTreeSet::new();
        let d0 = diff(&empty, &e.desired_filters());
        assert!(d0.remove.is_empty());
        let mut installed: BTreeSet<Uuid> = d0.add.iter().map(|f| f.key).collect();
        assert!(
            diff(&installed, &e.desired_filters()).is_empty(),
            "idempotent"
        );
        // block curl → exactly two additions
        e.set_rule(CURL, RuleAction::Default, RuleAction::Block, Origin::User)
            .unwrap();
        let d1 = diff(&installed, &e.desired_filters());
        assert_eq!(d1.add.len(), 2);
        assert!(d1.remove.is_empty());
        installed.extend(d1.add.iter().map(|f| f.key));
        // unblock → exactly those two removed
        e.remove_rule(CURL).unwrap();
        let d2 = diff(&installed, &e.desired_filters());
        assert!(d2.add.is_empty());
        assert_eq!(d2.remove.len(), 2);
        assert_eq!(
            BTreeSet::from_iter(d2.remove.iter().copied()),
            d1.add.iter().map(|f| f.key).collect()
        );
        // foreign/stale keys under our provider are removed
        let mut with_stale = installed.clone();
        with_stale.insert(Uuid::from_u128(42));
        assert!(diff(&with_stale, &e.desired_filters())
            .remove
            .contains(&Uuid::from_u128(42)));
    }

    #[test]
    fn filter_keys_are_deterministic_and_unique() {
        let a = FilterSpec::new(FilterKind::AppBlock, Layer::ConnectV4, Some("c:\\x.exe"));
        let b = FilterSpec::new(FilterKind::AppBlock, Layer::ConnectV4, Some("c:\\x.exe"));
        assert_eq!(a.key, b.key);
        assert_eq!(a.key.get_version_num(), 5);
        let (mut e, _) = engine();
        e.set_rule(CURL, RuleAction::Block, RuleAction::Block, Origin::User)
            .unwrap();
        e.set_mode(FirewallMode::AskToConnect, &[EDGE.into()]);
        let f = e.desired_filters();
        let keys: BTreeSet<_> = f.iter().map(|x| x.key).collect();
        assert_eq!(keys.len(), f.len(), "no key collisions");
        assert_ne!(
            FilterSpec::new(FilterKind::AppBlock, Layer::ConnectV6, Some("c:\\x.exe")).key,
            a.key
        );
        assert_ne!(PROVIDER_KEY, SUBLAYER_KEY);
        assert_eq!(
            PROVIDER_KEY.to_string().to_uppercase(),
            "3F067226-EB38-445C-B77B-865AAA5347D7"
        );
        assert_eq!(
            SUBLAYER_KEY.to_string().to_uppercase(),
            "4EE69159-2C21-4FAB-B156-307EA01E02E0"
        );
    }

    #[test]
    fn f7_unblockable_apps_are_refused() {
        let (mut e, _) = engine();
        for app in [
            "System",
            r"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18\MsMpEng.exe",
            SVC,
        ] {
            let err = e
                .set_rule(app, RuleAction::Default, RuleAction::Block, Origin::User)
                .unwrap_err();
            assert!(matches!(err, RuleError::Unblockable(_)), "{app}");
            assert!(e
                .set_temporary(app, Direction::Out, RuleAction::Block, 60)
                .is_err());
            // allowing is fine
            assert!(e
                .set_rule(app, RuleAction::Allow, RuleAction::Allow, Origin::User)
                .is_ok());
        }
        assert!(e.unblockable(CURL).is_none());
    }

    #[test]
    fn m4_temporary_rules_expire_after_ttl_and_on_exit() {
        let (mut e, clock) = engine();
        e.set_mode(FirewallMode::AskToConnect, &[]);
        e.set_temporary(CURL, Direction::Out, RuleAction::Allow, 3600)
            .unwrap();
        e.set_temporary(EDGE, Direction::Out, RuleAction::Allow, 3600)
            .unwrap();
        assert_eq!(app_filters(&e.desired_filters()).len(), 4);
        // curl exits → its temporary allow ends
        assert!(e.on_app_exit(CURL).is_some());
        assert!(e.rule(CURL).is_none());
        // edge: 1 h later the rule is inactive and expire() removes it
        clock.advance(3600);
        assert!(
            app_filters(&e.desired_filters()).is_empty(),
            "inactive rules produce no filters"
        );
        assert_eq!(e.expire().len(), 1);
        // permanent rules are not touched by on_app_exit
        e.set_rule(CURL, RuleAction::Default, RuleAction::Allow, Origin::Ask)
            .unwrap();
        assert!(e.on_app_exit(CURL).is_none());
        assert!(e.rule(CURL).is_some());
    }

    #[test]
    fn clock_going_back_keeps_the_remaining_rule_lifetime() {
        let (mut e, clock) = engine();
        e.set_temporary(EDGE, Direction::Out, RuleAction::Allow, 3600)
            .unwrap();
        e.set_rule(CURL, RuleAction::Default, RuleAction::Block, Origin::User)
            .unwrap();
        clock.advance(600);
        clock.advance(-28_800); // NTP: the clock was 8 h fast
        let changed = e.shift_deadlines(28_800);
        assert_eq!(changed.len(), 1, "only rules with an expiry change");
        assert_eq!(changed[0].app, app_key(EDGE));
        clock.advance(2_999);
        assert!(e.expire().is_empty(), "3000 s of the hour were left");
        clock.advance(1);
        assert_eq!(e.expire().len(), 1);
        assert!(e.rule(CURL).is_some());
    }

    fn system_permits(f: &[FilterSpec]) -> Vec<Layer> {
        f.iter()
            .filter(|x| {
                x.kind == FilterKind::EssentialPermit && x.app.as_deref() == Some(SYSTEM_APP)
            })
            .map(|x| x.layer)
            .collect()
    }

    #[test]
    fn system_is_always_permitted_in_ask_and_block_all() {
        for essentials in [default_essentials(), vec![]] {
            for mode in [FirewallMode::AskToConnect, FirewallMode::BlockAll] {
                let state = FirewallState {
                    enabled: true,
                    mode,
                    essentials: essentials.clone(),
                };
                let e = RulesEngine::new(FakeClock::at(1), state, vec![], vec![]);
                let layers = system_permits(&e.desired_filters());
                assert_eq!(layers.len(), 4, "{mode:?} essentials={essentials:?}");
                for l in Layer::ALL {
                    assert!(layers.contains(&l));
                }
            }
        }
    }

    #[test]
    fn a_system_rule_never_becomes_an_app_filter() {
        for action in [RuleAction::Allow, RuleAction::Block] {
            let r = Rule {
                app: SYSTEM_APP.into(),
                inbound: action,
                outbound: action,
                origin: Origin::Ask,
                created: 1,
                expires: None,
                temporary: false,
            };
            let state = FirewallState {
                enabled: true,
                mode: FirewallMode::AskToConnect,
                essentials: vec![],
            };
            let e = RulesEngine::new(FakeClock::at(1), state, vec![r], vec![]);
            let f = e.desired_filters();
            assert!(app_filters(&f)
                .iter()
                .all(|x| x.app.as_deref() != Some(SYSTEM_APP)));
            assert_eq!(system_permits(&f).len(), 4);
        }
    }

    #[test]
    fn purge_removes_only_the_system_rule() {
        let (mut e, _) = engine();
        e.set_rule(CURL, RuleAction::Default, RuleAction::Block, Origin::User)
            .unwrap();
        e.set_rule(EDGE, RuleAction::Allow, RuleAction::Allow, Origin::User)
            .unwrap();
        e.rules.insert(
            SYSTEM_APP.into(),
            Rule {
                app: SYSTEM_APP.into(),
                inbound: RuleAction::Allow,
                outbound: RuleAction::Allow,
                origin: Origin::Ask,
                created: 1,
                expires: None,
                temporary: false,
            },
        );
        let removed = e.purge_system_rules();
        assert_eq!(removed.len(), 1);
        assert_eq!(removed[0].app, SYSTEM_APP);
        assert!(e.rule("System").is_none());
        assert!(e.rule(CURL).is_some() && e.rule(EDGE).is_some());
        assert!(e.purge_system_rules().is_empty());
    }

    #[test]
    fn wfp_app_match_installs_system_and_skips_unknown() {
        // The exact bytes WFP reported for PID 4 on the VM: UTF-16LE "System" + NUL.
        let want: Vec<u8> = "System"
            .encode_utf16()
            .chain(std::iter::once(0))
            .flat_map(u16::to_le_bytes)
            .collect();
        assert_eq!(SYSTEM_APP_ID_BYTES, &want[..]);
        assert_eq!(
            wfp_app_match(Some(SYSTEM_APP)),
            Some(WfpAppMatch::Literal(SYSTEM_APP_ID_BYTES))
        );
        assert_eq!(wfp_app_match(Some("unknown")), None);
        assert_eq!(wfp_app_match(Some(CURL)), Some(WfpAppMatch::File(CURL)));
        assert_eq!(wfp_app_match(None), Some(WfpAppMatch::Any));
        // Every System spec the engine emits is installable.
        let (mut e, _) = engine();
        e.set_mode(FirewallMode::AskToConnect, &[]);
        for f in e.desired_filters() {
            if f.app.as_deref() == Some(SYSTEM_APP) {
                assert!(matches!(
                    wfp_app_match(f.app.as_deref()),
                    Some(WfpAppMatch::Literal(_))
                ));
            }
        }
    }
}
