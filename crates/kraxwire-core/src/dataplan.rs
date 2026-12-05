//! Data plan (GlassWire Settings → Data Plan; alert ID 7 "Bandwidth overage monitor").

use chrono::{Datelike, Days, Months, NaiveDate};
use serde::{Deserialize, Serialize};

use crate::aggregate::DirFilter;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PlanPeriod {
    Day,
    Week,
    Month,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DataPlan {
    pub enabled: bool,
    pub period: PlanPeriod,
    /// Month: day of month 1–31 (clamped to the month's length). Week: 1 = Monday … 7 = Sunday.
    pub start_day: u8,
    pub limit_bytes: u64,
    /// Which traffic counts (In / Out / In & Out).
    pub direction: DirFilter,
    /// "Exclude local network traffic."
    pub exclude_lan: bool,
}

impl Default for DataPlan {
    fn default() -> Self {
        DataPlan {
            enabled: false,
            period: PlanPeriod::Month,
            start_day: 1,
            limit_bytes: 10 * 1024 * 1024 * 1024,
            direction: DirFilter::Both,
            exclude_lan: true,
        }
    }
}

fn days_in_month(y: i32, m: u32) -> u32 {
    let first = NaiveDate::from_ymd_opt(y, m, 1).expect("valid month");
    let next = first + Months::new(1);
    (next - first).num_days() as u32
}

fn month_anchor(y: i32, m: u32, start_day: u8) -> NaiveDate {
    let d = (start_day.max(1) as u32).min(days_in_month(y, m));
    NaiveDate::from_ymd_opt(y, m, d).expect("clamped day")
}

fn shift_month(y: i32, m: u32, delta: i32) -> (i32, u32) {
    let idx = y * 12 + (m as i32 - 1) + delta;
    (idx.div_euclid(12), (idx.rem_euclid(12) + 1) as u32)
}

fn local_midnight_utc(d: NaiveDate, tz_offset_s: i32) -> i64 {
    d.and_hms_opt(0, 0, 0)
        .expect("midnight")
        .and_utc()
        .timestamp()
        - tz_offset_s as i64
}

/// `[start, end)` of the plan period containing `now` (Unix seconds), with local midnight
/// boundaries for a local UTC offset of `tz_offset_s`.
pub fn period_bounds(plan: &DataPlan, now: i64, tz_offset_s: i32) -> (i64, i64) {
    let local = chrono::DateTime::from_timestamp(now + tz_offset_s as i64, 0)
        .expect("timestamp in range")
        .naive_utc();
    let date = local.date();
    let (start, end) = match plan.period {
        PlanPeriod::Day => (date, date + Days::new(1)),
        PlanPeriod::Week => {
            let sd = plan.start_day.clamp(1, 7) as u32;
            let back = (date.weekday().number_from_monday() + 7 - sd) % 7;
            let s = date - Days::new(back as u64);
            (s, s + Days::new(7))
        }
        PlanPeriod::Month => {
            let this = month_anchor(date.year(), date.month(), plan.start_day);
            if date >= this {
                let (ny, nm) = shift_month(date.year(), date.month(), 1);
                (this, month_anchor(ny, nm, plan.start_day))
            } else {
                let (py, pm) = shift_month(date.year(), date.month(), -1);
                (month_anchor(py, pm, plan.start_day), this)
            }
        }
    };
    (
        local_midnight_utc(start, tz_offset_s),
        local_midnight_utc(end, tz_offset_s),
    )
}

/// Percentage of the limit used (saturating).
pub fn percent_used(plan: &DataPlan, used: u64) -> u32 {
    if plan.limit_bytes == 0 {
        return 0;
    }
    ((used as u128 * 100) / plan.limit_bytes as u128).min(u32::MAX as u128) as u32
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ts(y: i32, m: u32, d: u32, h: u32) -> i64 {
        NaiveDate::from_ymd_opt(y, m, d)
            .unwrap()
            .and_hms_opt(h, 0, 0)
            .unwrap()
            .and_utc()
            .timestamp()
    }
    fn plan(period: PlanPeriod, start_day: u8) -> DataPlan {
        DataPlan {
            enabled: true,
            period,
            start_day,
            ..Default::default()
        }
    }

    #[test]
    fn a3_day_period() {
        let p = plan(PlanPeriod::Day, 1);
        assert_eq!(
            period_bounds(&p, ts(2026, 12, 5, 13), 0),
            (ts(2026, 12, 5, 0), ts(2026, 12, 6, 0))
        );
        // UTC+2: 23:30 UTC on the 5th is already the 6th locally
        let now = ts(2026, 12, 5, 23) + 1800;
        assert_eq!(
            period_bounds(&p, now, 7200),
            (ts(2026, 12, 6, 0) - 7200, ts(2026, 12, 7, 0) - 7200)
        );
        // exactly at midnight belongs to the new day
        assert_eq!(
            period_bounds(&p, ts(2026, 12, 6, 0), 0).0,
            ts(2026, 12, 6, 0)
        );
    }

    #[test]
    fn a3_week_period_with_custom_start_day() {
        // 2026-12-05 is a Saturday
        let mon = plan(PlanPeriod::Week, 1);
        assert_eq!(
            period_bounds(&mon, ts(2026, 12, 5, 10), 0),
            (ts(2026, 11, 30, 0), ts(2026, 12, 7, 0))
        );
        let sat = plan(PlanPeriod::Week, 6);
        assert_eq!(
            period_bounds(&sat, ts(2026, 12, 5, 10), 0),
            (ts(2026, 12, 5, 0), ts(2026, 12, 12, 0))
        );
        let sun = plan(PlanPeriod::Week, 7);
        assert_eq!(
            period_bounds(&sun, ts(2026, 12, 5, 10), 0),
            (ts(2026, 11, 29, 0), ts(2026, 12, 6, 0))
        );
    }

    #[test]
    fn a3_month_period_custom_start_and_month_end_edges() {
        let p1 = plan(PlanPeriod::Month, 1);
        assert_eq!(
            period_bounds(&p1, ts(2026, 12, 5, 0), 0),
            (ts(2026, 12, 1, 0), ts(2027, 1, 1, 0)),
            "year wrap"
        );
        let p15 = plan(PlanPeriod::Month, 15);
        assert_eq!(
            period_bounds(&p15, ts(2026, 12, 5, 0), 0),
            (ts(2026, 11, 15, 0), ts(2026, 12, 15, 0))
        );
        assert_eq!(
            period_bounds(&p15, ts(2026, 12, 15, 0), 0),
            (ts(2026, 12, 15, 0), ts(2027, 1, 15, 0))
        );
        // start day 31: clamped to the last day of short months
        let p31 = plan(PlanPeriod::Month, 31);
        assert_eq!(
            period_bounds(&p31, ts(2027, 2, 10, 0), 0),
            (ts(2027, 1, 31, 0), ts(2027, 2, 28, 0))
        );
        assert_eq!(
            period_bounds(&p31, ts(2027, 2, 28, 5), 0),
            (ts(2027, 2, 28, 0), ts(2027, 3, 31, 0))
        );
        assert_eq!(
            period_bounds(&p31, ts(2028, 2, 29, 5), 0),
            (ts(2028, 2, 29, 0), ts(2028, 3, 31, 0)),
            "leap year"
        );
        assert_eq!(
            period_bounds(&p31, ts(2027, 4, 30, 1), 0),
            (ts(2027, 4, 30, 0), ts(2027, 5, 31, 0))
        );
        let p30 = plan(PlanPeriod::Month, 30);
        assert_eq!(
            period_bounds(&p30, ts(2027, 3, 1, 0), 0),
            (ts(2027, 2, 28, 0), ts(2027, 3, 30, 0))
        );
        // January → previous December across the year boundary
        assert_eq!(
            period_bounds(&p15, ts(2027, 1, 3, 0), 0),
            (ts(2026, 12, 15, 0), ts(2027, 1, 15, 0))
        );
    }

    #[test]
    fn percent() {
        let p = DataPlan {
            limit_bytes: 1000,
            ..Default::default()
        };
        assert_eq!(percent_used(&p, 749), 74);
        assert_eq!(percent_used(&p, 750), 75);
        assert_eq!(percent_used(&p, 5000), 500);
        assert_eq!(
            percent_used(
                &DataPlan {
                    limit_bytes: 0,
                    ..Default::default()
                },
                5
            ),
            0
        );
    }
}
