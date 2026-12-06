//! Injectable clock. Production uses [`SystemClock`]; tests use [`FakeClock`].

use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;

/// Wall-clock time source (UTC).
pub trait Clock: Send + Sync {
    /// Milliseconds since the Unix epoch.
    fn now_ms(&self) -> i64;
    /// Seconds since the Unix epoch.
    fn now(&self) -> i64 {
        self.now_ms().div_euclid(1000)
    }
}

pub type SharedClock = Arc<dyn Clock>;

/// The real system clock.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_ms(&self) -> i64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0)
    }
}

/// Manually driven clock for tests.
#[derive(Debug, Default)]
pub struct FakeClock {
    ms: AtomicI64,
}

impl FakeClock {
    pub fn at(secs: i64) -> Arc<FakeClock> {
        Arc::new(FakeClock {
            ms: AtomicI64::new(secs * 1000),
        })
    }
    pub fn set(&self, secs: i64) {
        self.ms.store(secs * 1000, Ordering::SeqCst);
    }
    pub fn advance(&self, secs: i64) {
        self.ms.fetch_add(secs * 1000, Ordering::SeqCst);
    }
}

impl Clock for FakeClock {
    fn now_ms(&self) -> i64 {
        self.ms.load(Ordering::SeqCst)
    }
}

/// How far the wall clock may step back (NTP adjustments) before it counts as a jump.
pub const BACK_JUMP_TOLERANCE_S: i64 = 5;

/// Notices the wall clock going backwards (an NTP correction of a wrong RTC, a manual change).
/// Every "last done at" throttle and every deadline computed from the old clock is then off by
/// the jump; the service shifts them back by the returned amount.
#[derive(Debug, Default)]
pub struct ClockWatch {
    last: Option<i64>,
}

impl ClockWatch {
    /// Feed the current time; `Some(seconds)` if the clock went back by more than the
    /// tolerance since the previous call.
    pub fn check(&mut self, now: i64) -> Option<i64> {
        let back = self
            .last
            .map(|l| l - now)
            .filter(|b| *b > BACK_JUMP_TOLERANCE_S);
        self.last = Some(match (self.last, back) {
            (Some(l), None) => l.max(now),
            _ => now,
        });
        back
    }
}

/// Start of the minute/hour/day (UTC) containing `t`.
pub fn floor_to(t: i64, step: i64) -> i64 {
    t.div_euclid(step) * step
}
pub const MINUTE: i64 = 60;
pub const HOUR: i64 = 3600;
pub const DAY: i64 = 86_400;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clock_watch_reports_backward_jumps_only() {
        let mut w = ClockWatch::default();
        assert_eq!(w.check(1_000), None);
        assert_eq!(w.check(1_001), None);
        assert_eq!(w.check(1_100), None, "forward jumps are normal progress");
        assert_eq!(w.check(1_097), None, "small steps back are tolerated");
        assert_eq!(w.check(1_102), None);
        // NTP corrects an RTC that ran 8 hours fast (the Windows test VM, 2026-12-06)
        assert_eq!(w.check(1_102 - 28_800), Some(28_800));
        assert_eq!(
            w.check(1_103 - 28_800),
            None,
            "the new time is the new baseline"
        );
    }

    #[test]
    fn fake_clock_and_floors() {
        let c = FakeClock::at(1_000);
        c.advance(61);
        assert_eq!(c.now(), 1_061);
        assert_eq!(floor_to(1_061, MINUTE), 1_020);
        assert_eq!(floor_to(-1, MINUTE), -60);
        assert_eq!(floor_to(90_000, DAY), 86_400);
    }
}
