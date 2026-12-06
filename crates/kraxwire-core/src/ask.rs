//! Ask-to-connect request queue (M2–M5).
//!
//! WFP drop events for the Ask catch-all arrive here. Requests are deduplicated per
//! (app, direction); "Ask later" silences an app/direction for [`ASK_LATER_COOLDOWN`]; the
//! first answer wins when several GUIs answer the same request.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use crate::alerts::{Alert, AlertEngine};
use crate::clock::SharedClock;
use crate::model::{app_key, Direction};
use crate::rules::{RuleAction, RulesEngine};

/// "Ask later" silences the prompt for this long.
pub const ASK_LATER_COOLDOWN: i64 = 600;
/// Lifetime of a decision made without "Remember my choice".
pub const TEMPORARY_TTL: i64 = 3600;
/// Extra remote endpoints remembered per request ("+N more").
pub const MAX_REMOTES: usize = 10;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AskDecision {
    Allow,
    Block,
    AskLater,
}

/// A pending prompt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AskRequest {
    pub id: u64,
    /// App key.
    pub app: String,
    pub direction: Direction,
    /// First remote endpoint `ip:port`.
    pub remote: String,
    /// Hostname of the first remote, if known.
    pub host: Option<String>,
    /// Further distinct remotes seen while pending.
    pub more_remotes: Vec<String>,
    /// Number of dropped attempts folded into this request.
    pub attempts: u32,
    pub first_seen: i64,
    pub last_seen: i64,
}

/// What the service must do after an answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AskOutcome {
    pub request: AskRequest,
    pub decision: AskDecision,
    pub remember: bool,
    /// Rule to apply: (action for `request.direction`, ttl). `None` for Ask later.
    pub rule: Option<(RuleAction, Option<i64>)>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AskError {
    #[error("request {0} was already answered or does not exist")]
    NotPending(u64),
}

pub struct AskQueue {
    clock: SharedClock,
    next_id: u64,
    pending: Vec<AskRequest>,
    cooldown: HashMap<(String, Direction), i64>,
}

impl AskQueue {
    pub fn new(clock: SharedClock) -> AskQueue {
        AskQueue {
            clock,
            next_id: 1,
            pending: Vec::new(),
            cooldown: HashMap::new(),
        }
    }

    pub fn pending(&self) -> &[AskRequest] {
        &self.pending
    }

    /// A connection of `app` was dropped by the Ask catch-all. Returns a request only when a
    /// new prompt must be shown.
    pub fn on_drop(
        &mut self,
        app: &str,
        direction: Direction,
        remote: &str,
        host: Option<&str>,
    ) -> Option<AskRequest> {
        let now = self.clock.now();
        let app = app_key(app);
        if let Some(r) = self
            .pending
            .iter_mut()
            .find(|r| r.app == app && r.direction == direction)
        {
            r.attempts += 1;
            r.last_seen = now;
            if r.remote != remote
                && !r.more_remotes.iter().any(|x| x == remote)
                && r.more_remotes.len() < MAX_REMOTES
            {
                r.more_remotes.push(remote.to_string());
            }
            return None;
        }
        if self
            .cooldown
            .get(&(app.clone(), direction))
            .is_some_and(|until| *until > now)
        {
            return None;
        }
        let r = AskRequest {
            id: self.next_id,
            app,
            direction,
            remote: remote.to_string(),
            host: host.map(str::to_owned),
            more_remotes: Vec::new(),
            attempts: 1,
            first_seen: now,
            last_seen: now,
        };
        self.next_id += 1;
        self.pending.push(r.clone());
        Some(r)
    }

    /// Answer a request. The first answer wins; later answers get [`AskError::NotPending`].
    pub fn answer(
        &mut self,
        id: u64,
        decision: AskDecision,
        remember: bool,
    ) -> Result<AskOutcome, AskError> {
        let pos = self
            .pending
            .iter()
            .position(|r| r.id == id)
            .ok_or(AskError::NotPending(id))?;
        let request = self.pending.remove(pos);
        let ttl = if remember { None } else { Some(TEMPORARY_TTL) };
        let rule = match decision {
            AskDecision::Allow => Some((RuleAction::Allow, ttl)),
            AskDecision::Block => Some((RuleAction::Block, ttl)),
            AskDecision::AskLater => {
                let until = self.clock.now() + ASK_LATER_COOLDOWN;
                self.cooldown
                    .insert((request.app.clone(), request.direction), until);
                None
            }
        };
        Ok(AskOutcome {
            request,
            decision,
            remember,
            rule,
        })
    }

    /// Forget pending requests for an app (e.g. a rule was set from the firewall tab).
    pub fn resolve_app(&mut self, app: &str) -> Vec<AskRequest> {
        let k = app_key(app);
        let (gone, keep): (Vec<_>, Vec<_>) = std::mem::take(&mut self.pending)
            .into_iter()
            .partition(|r| r.app == k);
        self.pending = keep;
        gone
    }

    /// Forget every pending request (the firewall left Ask to connect, so nothing is blocked
    /// waiting for an answer any more).
    pub fn clear(&mut self) -> Vec<AskRequest> {
        std::mem::take(&mut self.pending)
    }

    /// The wall clock went back by `secs`: "Ask later" cooldowns keep their remaining time.
    pub fn shift_deadlines(&mut self, secs: i64) {
        self.cooldown.values_mut().for_each(|until| *until -= secs);
    }

    /// Drop expired cooldown entries.
    pub fn tick(&mut self) {
        let now = self.clock.now();
        self.cooldown.retain(|_, until| *until > now);
    }
}

/// A WFP Ask drop, start to finish: the prompt (if any) and its A5 alert. Drops for System,
/// an essential or Kraxwire itself never prompt nor alert (they are always permitted; a drop
/// for them would only come from a filter that could not be installed).
pub fn ask_for_drop(
    ask: &mut AskQueue,
    rules: &RulesEngine,
    alerts: &AlertEngine,
    app: &str,
    direction: Direction,
    remote: &str,
    host: Option<&str>,
) -> (Option<AskRequest>, Option<Alert>) {
    if rules.suppress_ask_for(app, remote) {
        return (None, None);
    }
    let request = ask.on_drop(app, direction, remote, host);
    // A5: one alert per deduplicated prompt (retries fold into the request).
    let alert = request.as_ref().and_then(|r| alerts.ask_request(r));
    (request, alert)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::{Clock, FakeClock};
    use crate::rules::{FirewallMode, FirewallState, RulesEngine};
    use std::sync::Arc;

    const APP: &str = r"C:\Tools\curl_new.exe";

    fn queue() -> (AskQueue, Arc<FakeClock>) {
        let c = FakeClock::at(5_000);
        (AskQueue::new(c.clone()), c)
    }

    #[test]
    fn m3_dedupe_per_app_and_direction() {
        let (mut q, c) = queue();
        let r = q
            .on_drop(
                APP,
                Direction::Out,
                "93.184.216.34:443",
                Some("example.com"),
            )
            .unwrap();
        assert_eq!(r.app, r"c:\tools\curl_new.exe");
        c.advance(1);
        assert!(
            q.on_drop(APP, Direction::Out, "93.184.216.34:443", None)
                .is_none(),
            "retry folded in"
        );
        assert!(
            q.on_drop(&APP.to_uppercase(), Direction::Out, "1.1.1.1:443", None)
                .is_none(),
            "same app, other case"
        );
        assert!(
            q.on_drop(APP, Direction::In, "10.0.0.5:5000", None)
                .is_some(),
            "other direction = new prompt"
        );
        assert!(q
            .on_drop(r"c:\other.exe", Direction::Out, "1.1.1.1:443", None)
            .is_some());
        assert_eq!(q.pending().len(), 3);
        let p = &q.pending()[0];
        assert_eq!(p.attempts, 3);
        assert_eq!(p.more_remotes, vec!["1.1.1.1:443".to_string()]);
        assert_eq!(p.last_seen, 5_001);
        assert_eq!(p.host.as_deref(), Some("example.com"));
    }

    #[test]
    fn m5_ask_later_cooldown_is_ten_minutes() {
        let (mut q, c) = queue();
        let r = q.on_drop(APP, Direction::Out, "1.1.1.1:443", None).unwrap();
        let out = q.answer(r.id, AskDecision::AskLater, false).unwrap();
        assert!(
            out.rule.is_none(),
            "Ask later changes no rule: the app stays blocked"
        );
        c.advance(ASK_LATER_COOLDOWN - 1);
        assert!(
            q.on_drop(APP, Direction::Out, "1.1.1.1:443", None)
                .is_none(),
            "silenced"
        );
        assert!(
            q.on_drop(APP, Direction::In, "1.1.1.1:443", None).is_some(),
            "only that direction is silenced"
        );
        c.advance(1);
        q.tick();
        assert!(
            q.on_drop(APP, Direction::Out, "1.1.1.1:443", None)
                .is_some(),
            "prompt again after 10 min"
        );
    }

    #[test]
    fn ask_later_cooldown_survives_the_clock_going_back() {
        let (mut q, c) = queue();
        let r = q.on_drop(APP, Direction::Out, "1.1.1.1:443", None).unwrap();
        q.answer(r.id, AskDecision::AskLater, false).unwrap();
        c.advance(100);
        c.advance(-28_800);
        q.shift_deadlines(28_800);
        c.advance(ASK_LATER_COOLDOWN - 101);
        q.tick();
        assert!(q
            .on_drop(APP, Direction::Out, "1.1.1.1:443", None)
            .is_none());
        c.advance(1);
        q.tick();
        assert!(
            q.on_drop(APP, Direction::Out, "1.1.1.1:443", None)
                .is_some(),
            "prompt again after 10 min, not 8 h later"
        );
    }

    #[test]
    fn m4_m5_remember_vs_temporary() {
        let (mut q, _) = queue();
        let r = q.on_drop(APP, Direction::Out, "1.1.1.1:443", None).unwrap();
        let o = q.answer(r.id, AskDecision::Allow, true).unwrap();
        assert_eq!(o.rule, Some((RuleAction::Allow, None)));
        let r = q
            .on_drop(r"c:\b.exe", Direction::Out, "1.1.1.1:443", None)
            .unwrap();
        let o = q.answer(r.id, AskDecision::Block, false).unwrap();
        assert_eq!(o.rule, Some((RuleAction::Block, Some(TEMPORARY_TTL))));
    }

    #[test]
    fn m4_temporary_allow_expires_after_an_hour_or_on_exit() {
        let (mut q, c) = queue();
        let mut rules = RulesEngine::new(c.clone(), FirewallState::default(), vec![], vec![]);
        rules.set_mode(FirewallMode::AskToConnect, &[]);
        let r = q.on_drop(APP, Direction::Out, "1.1.1.1:443", None).unwrap();
        let o = q.answer(r.id, AskDecision::Allow, false).unwrap();
        let (action, ttl) = o.rule.unwrap();
        rules
            .set_temporary(&o.request.app, o.request.direction, action, ttl.unwrap())
            .unwrap();
        assert!(rules.rule(APP).unwrap().active(c.now()));
        c.advance(TEMPORARY_TTL - 1);
        assert!(rules.rule(APP).unwrap().active(c.now()));
        c.advance(1);
        assert!(
            !rules.rule(APP).unwrap().active(c.now()),
            "expired after 1 h"
        );
        assert_eq!(rules.expire().len(), 1);
        // exit path
        let r = q.on_drop(APP, Direction::Out, "1.1.1.1:443", None).unwrap();
        let o = q.answer(r.id, AskDecision::Allow, false).unwrap();
        rules
            .set_temporary(
                &o.request.app,
                o.request.direction,
                RuleAction::Allow,
                TEMPORARY_TTL,
            )
            .unwrap();
        assert!(rules.on_app_exit(APP).is_some());
        assert!(rules.rule(APP).is_none());
    }

    #[test]
    fn m3_first_answer_wins_with_several_guis() {
        let (mut q, _) = queue();
        let r = q.on_drop(APP, Direction::Out, "1.1.1.1:443", None).unwrap();
        let first = q.answer(r.id, AskDecision::Block, true);
        let second = q.answer(r.id, AskDecision::Allow, true);
        assert_eq!(first.unwrap().decision, AskDecision::Block);
        assert_eq!(second, Err(AskError::NotPending(r.id)));
        assert!(q.pending().is_empty());
        assert_eq!(
            q.answer(999, AskDecision::Allow, true),
            Err(AskError::NotPending(999))
        );
    }

    #[test]
    fn clear_drops_every_pending_prompt() {
        let (mut q, _) = queue();
        q.on_drop(APP, Direction::Out, "1.1.1.1:443", None).unwrap();
        q.on_drop(r"c:\other.exe", Direction::Out, "1.1.1.1:443", None)
            .unwrap();
        assert_eq!(q.clear().len(), 2);
        assert!(q.pending().is_empty());
    }

    #[test]
    fn resolve_app_clears_pending_prompts() {
        let (mut q, _) = queue();
        q.on_drop(APP, Direction::Out, "1.1.1.1:443", None).unwrap();
        q.on_drop(APP, Direction::In, "1.1.1.1:443", None).unwrap();
        q.on_drop(r"c:\b.exe", Direction::In, "1.1.1.1:443", None)
            .unwrap();
        assert_eq!(q.resolve_app(APP).len(), 2);
        assert_eq!(q.pending().len(), 1);
    }

    #[test]
    fn essentials_system_and_self_never_prompt_or_alert() {
        let (mut q, c) = queue();
        let state = FirewallState {
            enabled: true,
            mode: FirewallMode::AskToConnect,
            essentials: vec![r"C:\Windows\System32\svchost.exe".into()],
        };
        let rules = RulesEngine::new(
            c.clone(),
            state,
            vec![],
            vec![r"C:\Kraxwire\kraxwire-service.exe".into()],
        );
        let alerts = AlertEngine::new(c.clone(), Default::default(), 30);
        for app in [
            "System",
            "system",
            r"c:\windows\system32\svchost.exe",
            r"C:\Kraxwire\kraxwire-service.exe",
        ] {
            for d in [Direction::Out, Direction::In] {
                let (r, a) =
                    ask_for_drop(&mut q, &rules, &alerts, app, d, "192.168.1.10:445", None);
                assert!(r.is_none() && a.is_none(), "{app} prompted");
            }
        }
        assert!(q.pending().is_empty());
        // System prompts never come back, even with an empty essentials list.
        let bare = RulesEngine::new(
            c.clone(),
            FirewallState {
                essentials: vec![],
                ..FirewallState::default()
            },
            vec![],
            vec![],
        );
        let (r, a) = ask_for_drop(&mut q, &bare, &alerts, "System", Direction::In, "x", None);
        assert!(r.is_none() && a.is_none());
        // A normal app still prompts once, with one A5; its retries fold into the request.
        let (r, a) = ask_for_drop(
            &mut q,
            &rules,
            &alerts,
            APP,
            Direction::Out,
            "1.1.1.1:443",
            None,
        );
        assert!(r.is_some() && a.is_some());
        let (r2, a2) = ask_for_drop(
            &mut q,
            &rules,
            &alerts,
            APP,
            Direction::Out,
            "1.1.1.1:443",
            None,
        );
        assert!(r2.is_none() && a2.is_none());
        assert_eq!(q.pending().len(), 1);
        assert_eq!(q.pending()[0].attempts, 2);
    }
}
