//! Notification bookkeeping for the popups: the toast queue (alerts with `notify = true`) and
//! the Ask-to-connect stack. Pure logic, unit-tested; drawing is in `popups.rs`.

use kraxwire_core::alerts::Alert;
use kraxwire_core::ask::AskRequest;

/// At most this many toasts are on screen; more wait in the queue.
pub const MAX_VISIBLE: usize = 3;

#[derive(Debug, Clone)]
pub struct Toast {
    pub alert: Alert,
    /// When it became visible (seconds, monotonic); `None` while queued.
    pub shown_at: Option<f64>,
    /// The pointer is over it: do not expire.
    pub hovered: bool,
}

#[derive(Debug, Default)]
pub struct ToastQueue {
    items: Vec<Toast>,
}

impl ToastQueue {
    /// Queue an alert (the service already decided `notify`, i.e. snooze and per-type
    /// toggles are applied). Duplicates (same alert id) are ignored.
    pub fn push(&mut self, alert: Alert) {
        if self
            .items
            .iter()
            .any(|t| t.alert.id == alert.id && alert.id != 0)
        {
            return;
        }
        self.items.push(Toast {
            alert,
            shown_at: None,
            hovered: false,
        });
    }

    /// Advance time: show queued toasts while there is room, drop expired ones.
    /// `lifetime` 0 means toasts stay until dismissed.
    pub fn tick(&mut self, now: f64, lifetime: f64) {
        if lifetime > 0.0 {
            self.items
                .retain(|t| t.hovered || t.shown_at.is_none_or(|s| now - s < lifetime));
        }
        let mut visible = self.items.iter().filter(|t| t.shown_at.is_some()).count();
        for t in self.items.iter_mut() {
            if visible >= MAX_VISIBLE {
                break;
            }
            if t.shown_at.is_none() {
                t.shown_at = Some(now);
                visible += 1;
            }
        }
    }

    pub fn visible(&self) -> impl Iterator<Item = &Toast> {
        self.items.iter().filter(|t| t.shown_at.is_some())
    }

    pub fn set_hovered(&mut self, id: i64, hovered: bool) {
        if let Some(t) = self.items.iter_mut().find(|t| t.alert.id == id) {
            t.hovered = hovered;
        }
    }

    pub fn dismiss(&mut self, id: i64) {
        self.items.retain(|t| t.alert.id != id);
    }

    #[cfg(test)]
    pub fn queued(&self) -> usize {
        self.items.iter().filter(|t| t.shown_at.is_none()).count()
    }

    #[cfg(test)]
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }
}

/// Which pending Ask request the popup shows ("1 of N"). The current request stays current
/// while others arrive; when it is answered the next one (oldest first) is shown.
#[derive(Debug, Default)]
pub struct AskStack {
    current: Option<u64>,
}

impl AskStack {
    /// Reconcile with the service's pending list; returns the index of the request to show.
    pub fn sync(&mut self, pending: &[AskRequest]) -> Option<usize> {
        if pending.is_empty() {
            self.current = None;
            return None;
        }
        let idx = self
            .current
            .and_then(|id| pending.iter().position(|r| r.id == id))
            .unwrap_or(0);
        self.current = Some(pending[idx].id);
        Some(idx)
    }

    pub fn next(&mut self, pending: &[AskRequest]) {
        if let Some(i) = self.sync(pending) {
            self.current = Some(pending[(i + 1) % pending.len()].id);
        }
    }

    pub fn prev(&mut self, pending: &[AskRequest]) {
        if let Some(i) = self.sync(pending) {
            self.current = Some(pending[(i + pending.len() - 1) % pending.len()].id);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kraxwire_core::alerts::{AlertKind, Severity};
    use kraxwire_core::model::Direction;

    fn alert(id: i64) -> Alert {
        Alert {
            id,
            ts: 0,
            kind: AlertKind::FirstNetworkActivity,
            severity: Severity::Important,
            app: None,
            host: None,
            title: format!("a{id}"),
            body: String::new(),
            data: serde_json::Value::Null,
            read: false,
        }
    }

    fn req(id: u64) -> AskRequest {
        AskRequest {
            id,
            app: format!(r"c:\t\app{id}.exe"),
            direction: Direction::Out,
            remote: "1.1.1.1:443".into(),
            host: None,
            more_remotes: vec![],
            attempts: 1,
            first_seen: 0,
            last_seen: 0,
        }
    }

    #[test]
    fn toasts_show_three_at_a_time_and_expire() {
        let mut q = ToastQueue::default();
        for id in 1..=5 {
            q.push(alert(id));
        }
        q.push(alert(2)); // duplicate event
        q.tick(0.0, 8.0);
        assert_eq!(q.visible().count(), 3);
        assert_eq!(q.queued(), 2);
        q.tick(7.9, 8.0);
        assert_eq!(
            q.visible().map(|t| t.alert.id).collect::<Vec<_>>(),
            vec![1, 2, 3]
        );
        // the first three expire, the next two appear
        q.set_hovered(3, true);
        q.tick(8.0, 8.0);
        let ids: Vec<_> = q.visible().map(|t| t.alert.id).collect();
        assert_eq!(ids, vec![3, 4, 5], "hovered toast stays");
        q.dismiss(3);
        q.tick(20.0, 8.0);
        assert!(q.is_empty());
    }

    #[test]
    fn zero_lifetime_keeps_toasts_until_dismissed() {
        let mut q = ToastQueue::default();
        q.push(alert(1));
        q.tick(0.0, 0.0);
        q.tick(1_000.0, 0.0);
        assert_eq!(q.visible().count(), 1);
        q.dismiss(1);
        assert!(q.is_empty());
    }

    #[test]
    fn ask_stack_keeps_current_while_requests_arrive() {
        let mut s = AskStack::default();
        assert_eq!(s.sync(&[]), None);
        let mut pending = vec![req(1)];
        assert_eq!(s.sync(&pending), Some(0));
        pending.push(req(2));
        pending.push(req(3));
        assert_eq!(s.sync(&pending), Some(0), "still showing #1 (1 of 3)");
        s.next(&pending);
        assert_eq!(s.sync(&pending), Some(1));
        // #2 answered elsewhere: fall back to the oldest
        pending.remove(1);
        assert_eq!(s.sync(&pending), Some(0));
        s.prev(&pending);
        assert_eq!(s.sync(&pending), Some(1), "wraps around");
        assert_eq!(pending[1].id, 3);
    }
}
