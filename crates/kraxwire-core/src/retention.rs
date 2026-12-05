//! Retention policy (U8) and the rollup/prune bookkeeping shared with the DB.
//!
//! Tier validity (all bounds are bucket-aligned):
//! * minute rows are complete for `[minute_floor, ∞)`
//! * hour rows are complete for `[hour_floor, hour_wm)`
//! * day rows are complete for `[day_floor, day_wm)`
//!
//! `hour_wm` / `day_wm` are the rollup watermarks (everything before them has been copied to
//! the coarser tier). Pruning never moves a floor past the watermark of the tier above, so
//! data is never deleted before it has been rolled up.

use serde::{Deserialize, Serialize};

use crate::clock::{floor_to, DAY, HOUR};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Retention {
    /// Keep minute rows this many days (default 7).
    pub minute_days: u32,
    /// Keep hour rows this many days (default 90).
    pub hour_days: u32,
    /// Keep day rows this many days; `None` = forever.
    pub day_days: Option<u32>,
    /// Keep alerts this many days (default 365).
    pub alert_days: u32,
}

impl Default for Retention {
    fn default() -> Self {
        Retention {
            minute_days: 7,
            hour_days: 90,
            day_days: None,
            alert_days: 365,
        }
    }
}

/// Rollup watermarks and tier floors (persisted in the `meta` table).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Marks {
    pub hour_wm: i64,
    pub day_wm: i64,
    pub minute_floor: i64,
    pub hour_floor: i64,
    pub day_floor: i64,
}

/// Minute data younger than this is not rolled up yet (late flushes from the aggregator).
pub const ROLLUP_GRACE: i64 = 120;

/// Where the next rollup should end: (new hour watermark, new day watermark).
pub fn rollup_targets(now: i64, marks: &Marks) -> (i64, i64) {
    let hour_target = floor_to(now - ROLLUP_GRACE, HOUR).max(marks.hour_wm);
    let day_target = floor_to(hour_target, DAY).max(marks.day_wm);
    (hour_target, day_target)
}

/// New floors after pruning at `now`. Each floor is aligned to the coarser tier and capped by
/// that tier's watermark, so un-rolled data is kept.
pub fn prune_floors(now: i64, ret: &Retention, marks: &Marks) -> Marks {
    let mut m = *marks;
    let minute_cut = floor_to(
        (now - ret.minute_days as i64 * DAY).min(marks.hour_wm),
        HOUR,
    );
    m.minute_floor = marks.minute_floor.max(minute_cut);
    let hour_cut = floor_to((now - ret.hour_days as i64 * DAY).min(marks.day_wm), DAY);
    // hour rows below minute_floor are still needed only for ranges the minute tier no longer covers
    m.hour_floor = marks.hour_floor.max(hour_cut);
    if let Some(d) = ret.day_days {
        m.day_floor = marks.day_floor.max(floor_to(now - d as i64 * DAY, DAY));
    }
    m
}

/// A query segment: rows of `tier` with `from <= ts < to`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Segment {
    pub tier: crate::aggregate::Tier,
    pub from: i64,
    pub to: i64,
}

/// Split `[from, to)` into non-overlapping segments, each served by the finest tier that is
/// complete for it. Together they never double-count a second.
pub fn query_segments(from: i64, to: i64, marks: &Marks) -> Vec<Segment> {
    use crate::aggregate::Tier;
    let mut v = Vec::new();
    let a = from.max(marks.minute_floor);
    if a < to {
        v.push(Segment {
            tier: Tier::Minute,
            from: a,
            to,
        });
    }
    let (hs, he) = (from.max(marks.hour_floor), to.min(marks.minute_floor));
    if hs < he {
        v.push(Segment {
            tier: Tier::Hour,
            from: hs,
            to: he,
        });
    }
    let (ds, de) = (from.max(marks.day_floor), to.min(marks.hour_floor));
    if ds < de {
        v.push(Segment {
            tier: Tier::Day,
            from: ds,
            to: de,
        });
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aggregate::Tier;

    const T0: i64 = 1_796_428_800; // midnight UTC

    #[test]
    fn u8_rollup_targets_respect_grace() {
        let m = Marks {
            hour_wm: T0,
            day_wm: T0,
            ..Default::default()
        };
        assert_eq!(
            rollup_targets(T0 + HOUR + 60, &m),
            (T0, T0),
            "within grace: nothing to roll"
        );
        assert_eq!(rollup_targets(T0 + HOUR + 121, &m), (T0 + HOUR, T0));
        assert_eq!(
            rollup_targets(T0 + DAY + 3 * HOUR, &m),
            (T0 + DAY + 2 * HOUR, T0 + DAY)
        );
        // never moves backwards
        let m2 = Marks {
            hour_wm: T0 + 5 * HOUR,
            day_wm: T0,
            ..Default::default()
        };
        assert_eq!(rollup_targets(T0, &m2).0, T0 + 5 * HOUR);
    }

    #[test]
    fn u8_prune_respects_limits_per_tier() {
        let ret = Retention::default();
        let now = T0 + 200 * DAY + 5 * HOUR + 17;
        let marks = Marks {
            hour_wm: floor_to(now - 300, HOUR),
            day_wm: floor_to(now, DAY),
            ..Default::default()
        };
        let m = prune_floors(now, &ret, &marks);
        assert_eq!(m.minute_floor, floor_to(now - 7 * DAY, HOUR));
        assert_eq!(m.hour_floor, floor_to(now - 90 * DAY, DAY));
        assert_eq!(m.day_floor, 0, "day tier kept forever by default");
        let ret2 = Retention {
            day_days: Some(365),
            ..ret
        };
        assert_eq!(
            prune_floors(now + 400 * DAY, &ret2, &marks).day_floor,
            floor_to(now + 35 * DAY, DAY)
        );
    }

    #[test]
    fn u8_prune_never_deletes_unrolled_tiers() {
        let ret = Retention {
            minute_days: 1,
            hour_days: 2,
            day_days: Some(3),
            alert_days: 1,
        };
        let now = T0 + 30 * DAY;
        // rollup stalled 20 days ago
        let marks = Marks {
            hour_wm: T0 + 10 * DAY + 3 * HOUR,
            day_wm: T0 + 9 * DAY,
            ..Default::default()
        };
        let m = prune_floors(now, &ret, &marks);
        assert!(
            m.minute_floor <= marks.hour_wm,
            "minute rows not yet in the hour tier are kept"
        );
        assert_eq!(m.minute_floor, marks.hour_wm);
        assert!(
            m.hour_floor <= marks.day_wm,
            "hour rows not yet in the day tier are kept"
        );
        assert_eq!(m.hour_floor, marks.day_wm);
        // floors never move backwards
        let again = prune_floors(now - 5 * DAY, &ret, &m);
        assert_eq!(again, m);
    }

    #[test]
    fn segments_cover_range_without_overlap() {
        let marks = Marks {
            hour_wm: T0 + 20 * DAY,
            day_wm: T0 + 20 * DAY,
            minute_floor: T0 + 10 * DAY,
            hour_floor: T0 + 5 * DAY,
            day_floor: T0,
        };
        let s = query_segments(T0 - DAY, T0 + 15 * DAY, &marks);
        assert_eq!(
            s,
            vec![
                Segment {
                    tier: Tier::Minute,
                    from: T0 + 10 * DAY,
                    to: T0 + 15 * DAY
                },
                Segment {
                    tier: Tier::Hour,
                    from: T0 + 5 * DAY,
                    to: T0 + 10 * DAY
                },
                Segment {
                    tier: Tier::Day,
                    from: T0,
                    to: T0 + 5 * DAY
                },
            ]
        );
        // a recent range is served by the minute tier only
        assert_eq!(
            query_segments(T0 + 12 * DAY, T0 + 13 * DAY, &marks).len(),
            1
        );
        // empty marks: everything from minutes
        assert_eq!(
            query_segments(5, 10, &Marks::default()),
            vec![Segment {
                tier: Tier::Minute,
                from: 5,
                to: 10
            }]
        );
    }
}
