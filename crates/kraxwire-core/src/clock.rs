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
    fn fake_clock_and_floors() {
        let c = FakeClock::at(1_000);
        c.advance(61);
        assert_eq!(c.now(), 1_061);
        assert_eq!(floor_to(1_061, MINUTE), 1_020);
        assert_eq!(floor_to(-1, MINUTE), -60);
        assert_eq!(floor_to(90_000, DAY), 86_400);
    }
}
