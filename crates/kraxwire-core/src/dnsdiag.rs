//! Counters for the host-name path: DNS-Client ETW callback → service → DNS cache → hosts table
//! → name lookup when traffic is flushed. Cheap process-wide atomics, reported in
//! `GetStatus` (`kraxctl status`, field `dns`) so a dropped stage shows up without a debugger.
//! `KRAXWIRE_DEBUG_DNS=1` in the service's environment also logs every answer.

use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};

/// How many recent samples (raw answers, lookup misses) are kept.
const RECENT: usize = 8;

macro_rules! counters {
    ($($name:ident),* $(,)?) => {
        /// One counter per stage; see [`DnsDiag`] for their meaning.
        pub mod c {
            use super::AtomicU64;
            $(pub static $name: AtomicU64 = AtomicU64::new(0);)*
        }
    };
}
counters!(
    ETW_EVENTS,
    SCHEMA_FAILURES,
    QUERY_NAME_FAILURES,
    QUERY_RESULTS_MISSING,
    RESULTS_EMPTY,
    ANSWERS_SENT,
    SERVICE_ANSWERS,
    CACHE_INSERTS,
    DB_WRITES,
    DB_WRITE_FAILURES,
    LOOKUP_HITS,
    LOOKUP_MISSES,
);

static BY_EVENT_ID: Mutex<BTreeMap<u16, u64>> = Mutex::new(BTreeMap::new());
static RECENT_ANSWERS: Mutex<VecDeque<String>> = Mutex::new(VecDeque::new());
static RECENT_MISSES: Mutex<VecDeque<String>> = Mutex::new(VecDeque::new());

/// Add one to a stage counter.
pub fn inc(c: &AtomicU64) {
    c.fetch_add(1, Relaxed);
}

/// Count a DNS-Client ETW event by id.
pub fn event(id: u16) {
    inc(&c::ETW_EVENTS);
    let mut m = BY_EVENT_ID.lock().unwrap_or_else(|e| e.into_inner());
    *m.entry(id).or_default() += 1;
}

fn push(q: &Mutex<VecDeque<String>>, s: String) {
    let mut q = q.lock().unwrap_or_else(|e| e.into_inner());
    if q.len() == RECENT {
        q.pop_front();
    }
    q.push_back(s);
}

/// Remember a raw answer ("id name -> results").
pub fn answer_sample(s: String) {
    push(&RECENT_ANSWERS, s);
}

/// Remember a host that had no name when its traffic was flushed.
pub fn miss_sample(ip: &str) {
    push(&RECENT_MISSES, ip.to_string());
}

/// Whether `KRAXWIRE_DEBUG_DNS` asks for per-answer logging.
pub fn debug_enabled() -> bool {
    std::env::var_os("KRAXWIRE_DEBUG_DNS").is_some_and(|v| !v.is_empty() && v != "0")
}

/// Snapshot of all stages.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsDiag {
    /// DNS-Client ETW events seen by the callback, in total and per event id.
    pub etw_events: u64,
    /// Keyed by the event id as text: JSON object keys are strings, and the IPC decoder does
    /// not turn them back into integers.
    pub by_event_id: BTreeMap<String, u64>,
    /// Events of interest whose schema could not be found.
    pub schema_failures: u64,
    /// `QueryName` could not be read.
    pub query_name_failures: u64,
    /// `QueryResults` could not be read on a completed query (3008).
    pub query_results_missing: u64,
    /// A completed query (3008) held no IP address (CNAME-only, failure, other record type).
    pub results_empty: u64,
    /// Answers sent from the callback to the service.
    pub answers_sent: u64,
    /// Answers received by the service.
    pub service_answers: u64,
    /// IP → name entries offered to the in-memory DNS cache.
    pub cache_inserts: u64,
    /// Host-name rows written to the database, and failed writes.
    pub db_writes: u64,
    pub db_write_failures: u64,
    /// When traffic is flushed: hosts whose name was known (hit) or not (miss).
    pub lookup_hits: u64,
    pub lookup_misses: u64,
    /// The last few raw answers and missed hosts.
    pub recent_answers: Vec<String>,
    pub recent_misses: Vec<String>,
}

pub fn snapshot() -> DnsDiag {
    let g = |c: &AtomicU64| c.load(Relaxed);
    let list = |q: &Mutex<VecDeque<String>>| {
        q.lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .cloned()
            .collect()
    };
    DnsDiag {
        etw_events: g(&c::ETW_EVENTS),
        by_event_id: BY_EVENT_ID
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .map(|(k, v)| (k.to_string(), *v))
            .collect(),
        schema_failures: g(&c::SCHEMA_FAILURES),
        query_name_failures: g(&c::QUERY_NAME_FAILURES),
        query_results_missing: g(&c::QUERY_RESULTS_MISSING),
        results_empty: g(&c::RESULTS_EMPTY),
        answers_sent: g(&c::ANSWERS_SENT),
        service_answers: g(&c::SERVICE_ANSWERS),
        cache_inserts: g(&c::CACHE_INSERTS),
        db_writes: g(&c::DB_WRITES),
        db_write_failures: g(&c::DB_WRITE_FAILURES),
        lookup_hits: g(&c::LOOKUP_HITS),
        lookup_misses: g(&c::LOOKUP_MISSES),
        recent_answers: list(&RECENT_ANSWERS),
        recent_misses: list(&RECENT_MISSES),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counters_and_samples_show_up_in_the_snapshot() {
        let before = snapshot();
        event(3008);
        inc(&c::ANSWERS_SENT);
        for i in 0..(RECENT + 2) {
            miss_sample(&format!("10.0.0.{i}"));
        }
        let s = snapshot();
        assert!(s.etw_events > before.etw_events);
        assert!(s.by_event_id.get("3008").copied().unwrap_or(0) >= 1);
        assert!(s.answers_sent > before.answers_sent);
        assert_eq!(s.recent_misses.len(), RECENT, "bounded");
        assert_eq!(
            s.recent_misses.last().unwrap(),
            &format!("10.0.0.{}", RECENT + 1)
        );
    }
}
