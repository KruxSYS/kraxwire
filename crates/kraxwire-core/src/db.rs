//! SQLite storage (`%ProgramData%\Kraxwire\kraxwire.db`, WAL). Schema: plan.md §6.

use std::collections::HashMap;
use std::path::Path;

use rusqlite::{params, Connection, OptionalExtension, Transaction};

use crate::aggregate::{
    conn_rows_from_rows, graph_points, host_apps_from_rows, peers_from_rows, usage_from_rows,
    AppPeer, GraphFilter, GraphPoint, GraphScale, HostApp, Tier, UsageGroup, UsageQuery,
    UsageResult,
};
use crate::alerts::{Alert, AlertKind, AlertQuery, AlertSel, Severity};
use crate::clock::{floor_to, DAY};
use crate::model::{AppInfo, Proto, Row, RowKey};
use crate::retention::{prune_floors, query_segments, rollup_targets, Marks, Retention};
use crate::rules::{FirewallState, Origin, Rule, RuleAction};
use crate::settings::Settings;

#[derive(Debug, thiserror::Error)]
pub enum DbError {
    #[error("sqlite: {0}")]
    Sql(#[from] rusqlite::Error),
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
}

pub type DbResult<T> = Result<T, DbError>;

/// Versioned migrations; index + 1 = `user_version` after applying.
pub const MIGRATIONS: &[&str] = &[
    r#"
CREATE TABLE apps (
    id INTEGER PRIMARY KEY, path TEXT UNIQUE NOT NULL, name TEXT, publisher TEXT, version TEXT,
    sha256 TEXT, size INTEGER, mtime INTEGER, first_seen INTEGER NOT NULL DEFAULT 0,
    last_seen INTEGER NOT NULL DEFAULT 0, hidden INTEGER NOT NULL DEFAULT 0, incognito INTEGER NOT NULL DEFAULT 0);
CREATE TABLE hosts (
    id INTEGER PRIMARY KEY, ip TEXT UNIQUE NOT NULL, hostname TEXT, name_source TEXT, first_seen INTEGER NOT NULL DEFAULT 0);
CREATE TABLE traffic_minute (
    ts INTEGER NOT NULL, app_id INTEGER NOT NULL, host_id INTEGER NOT NULL, proto INTEGER NOT NULL, rport INTEGER NOT NULL,
    bytes_in INTEGER NOT NULL, bytes_out INTEGER NOT NULL, PRIMARY KEY (ts, app_id, host_id, proto, rport)) WITHOUT ROWID;
CREATE TABLE traffic_hour (
    ts INTEGER NOT NULL, app_id INTEGER NOT NULL, host_id INTEGER NOT NULL, proto INTEGER NOT NULL, rport INTEGER NOT NULL,
    bytes_in INTEGER NOT NULL, bytes_out INTEGER NOT NULL, PRIMARY KEY (ts, app_id, host_id, proto, rport)) WITHOUT ROWID;
CREATE TABLE traffic_day (
    ts INTEGER NOT NULL, app_id INTEGER NOT NULL, host_id INTEGER NOT NULL, proto INTEGER NOT NULL, rport INTEGER NOT NULL,
    bytes_in INTEGER NOT NULL, bytes_out INTEGER NOT NULL, PRIMARY KEY (ts, app_id, host_id, proto, rport)) WITHOUT ROWID;
CREATE TABLE adapter_minute (ts INTEGER PRIMARY KEY, bytes_in INTEGER NOT NULL, bytes_out INTEGER NOT NULL);
CREATE TABLE rules (
    app_id INTEGER PRIMARY KEY REFERENCES apps(id), inbound INTEGER NOT NULL, outbound INTEGER NOT NULL,
    origin TEXT NOT NULL, created INTEGER NOT NULL, expires INTEGER, temporary INTEGER NOT NULL DEFAULT 0);
CREATE TABLE fw_state (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE alerts (
    id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, kind INTEGER NOT NULL, severity INTEGER NOT NULL, app TEXT, host TEXT,
    title TEXT NOT NULL, body TEXT NOT NULL, data TEXT, read INTEGER NOT NULL DEFAULT 0);
CREATE INDEX alerts_ts ON alerts(ts);
CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE meta (key TEXT PRIMARY KEY, value INTEGER NOT NULL);
"#,
    // 0.1.1: catalog signatures are now recognised (sshd.exe, many System32 tools). Forget the
    // hash of apps stored as unsigned so each is analysed once more; a None → Some publisher
    // raises no A2 alert.
    r#"
UPDATE apps SET sha256 = NULL WHERE publisher IS NULL AND sha256 IS NOT NULL;
"#,
    // 0.1.1: DNS answers from the ETW stream carry IPv4 as `::ffff:a.b.c.d`; before the fix
    // their names were stored under that key, which no traffic row uses. Copy each such name to
    // the plain IPv4 host row that has none.
    r#"
UPDATE hosts SET
    hostname = (SELECT m.hostname FROM hosts m WHERE m.ip = '::ffff:' || hosts.ip),
    name_source = 'dns'
WHERE hostname IS NULL AND ip NOT LIKE '%:%' AND EXISTS (
    SELECT 1 FROM hosts m WHERE m.ip = '::ffff:' || hosts.ip AND m.hostname IS NOT NULL);
"#,
    // 0.1.1: apps whose row was created by a rule kept first_seen = 0 even after their traffic
    // was stored; set it from the earliest stored traffic.
    r#"
UPDATE apps SET first_seen = (
    SELECT MIN(ts) FROM (
        SELECT ts FROM traffic_minute WHERE app_id = apps.id
        UNION ALL SELECT ts FROM traffic_hour WHERE app_id = apps.id
        UNION ALL SELECT ts FROM traffic_day WHERE app_id = apps.id))
WHERE first_seen = 0 AND (
    EXISTS (SELECT 1 FROM traffic_minute WHERE app_id = apps.id)
    OR EXISTS (SELECT 1 FROM traffic_hour WHERE app_id = apps.id)
    OR EXISTS (SELECT 1 FROM traffic_day WHERE app_id = apps.id));
"#,
    // 1.2.0: Ask to connect became the default mode. A database from an earlier version that
    // never stored a firewall state ran in Click to block; `migrate` stores that explicitly so
    // the upgrade does not change the mode (fresh databases skip it and start in Ask).
    "SELECT 1;",
    // 1.3.1: remote ports from ETW were stored byte-swapped (443 as 47873); swap them back so
    // stored traffic gets its real traffic type.
    r#"
CREATE TEMP TABLE swap_minute AS SELECT ts, app_id, host_id, proto,
    ((rport & 255) << 8) | (rport >> 8) AS rport, bytes_in, bytes_out FROM traffic_minute;
DELETE FROM traffic_minute;
INSERT INTO traffic_minute (ts, app_id, host_id, proto, rport, bytes_in, bytes_out)
    SELECT ts, app_id, host_id, proto, rport, SUM(bytes_in), SUM(bytes_out) FROM swap_minute
    GROUP BY ts, app_id, host_id, proto, rport;
DROP TABLE swap_minute;
CREATE TEMP TABLE swap_hour AS SELECT ts, app_id, host_id, proto,
    ((rport & 255) << 8) | (rport >> 8) AS rport, bytes_in, bytes_out FROM traffic_hour;
DELETE FROM traffic_hour;
INSERT INTO traffic_hour (ts, app_id, host_id, proto, rport, bytes_in, bytes_out)
    SELECT ts, app_id, host_id, proto, rport, SUM(bytes_in), SUM(bytes_out) FROM swap_hour
    GROUP BY ts, app_id, host_id, proto, rport;
DROP TABLE swap_hour;
CREATE TEMP TABLE swap_day AS SELECT ts, app_id, host_id, proto,
    ((rport & 255) << 8) | (rport >> 8) AS rport, bytes_in, bytes_out FROM traffic_day;
DELETE FROM traffic_day;
INSERT INTO traffic_day (ts, app_id, host_id, proto, rport, bytes_in, bytes_out)
    SELECT ts, app_id, host_id, proto, rport, SUM(bytes_in), SUM(bytes_out) FROM swap_day
    GROUP BY ts, app_id, host_id, proto, rport;
DROP TABLE swap_day;
"#,
];

/// Index in [`MIGRATIONS`] of the 1.2.0 "keep Click to block" step.
const PIN_MODE_MIGRATION: usize = 4;

fn tier_table(t: Tier) -> &'static str {
    match t {
        Tier::Live | Tier::Minute => "traffic_minute",
        Tier::Hour => "traffic_hour",
        Tier::Day => "traffic_day",
    }
}

fn action_to_i(a: RuleAction) -> i64 {
    match a {
        RuleAction::Default => 0,
        RuleAction::Allow => 1,
        RuleAction::Block => 2,
    }
}
fn action_from_i(v: i64) -> RuleAction {
    match v {
        1 => RuleAction::Allow,
        2 => RuleAction::Block,
        _ => RuleAction::Default,
    }
}

pub struct Db {
    conn: Connection,
    app_ids: HashMap<String, i64>,
    host_ids: HashMap<String, i64>,
}

impl Db {
    /// Open (or create) a database file and apply pending migrations.
    pub fn open(path: &Path) -> DbResult<Db> {
        let conn = Connection::open(path)?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        Self::init(conn)
    }

    pub fn open_in_memory() -> DbResult<Db> {
        Self::init(Connection::open_in_memory()?)
    }

    fn init(conn: Connection) -> DbResult<Db> {
        conn.pragma_update(None, "foreign_keys", "ON")?;
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        let mut db = Db {
            conn,
            app_ids: HashMap::new(),
            host_ids: HashMap::new(),
        };
        db.migrate()?;
        Ok(db)
    }

    pub fn schema_version(&self) -> DbResult<i64> {
        Ok(self
            .conn
            .pragma_query_value(None, "user_version", |r| r.get(0))?)
    }

    /// Apply migrations newer than `user_version`; returns how many were applied.
    pub fn migrate(&mut self) -> DbResult<usize> {
        let current = self.schema_version()? as usize;
        let mut applied = 0;
        for (i, sql) in MIGRATIONS.iter().enumerate().skip(current) {
            let tx = self.conn.transaction()?;
            tx.execute_batch(sql)?;
            if i == PIN_MODE_MIGRATION && current > 0 {
                let old_default = FirewallState {
                    mode: crate::rules::FirewallMode::ClickToBlock,
                    ..FirewallState::default()
                };
                tx.execute(
                    "INSERT INTO fw_state (key, value) VALUES ('state', ?1) ON CONFLICT(key) DO NOTHING",
                    [serde_json::to_string(&old_default)?],
                )?;
            }
            tx.pragma_update(None, "user_version", (i + 1) as i64)?;
            tx.commit()?;
            applied += 1;
        }
        Ok(applied)
    }

    // ------------------------------------------------------------------ apps & hosts

    fn app_id_tx(
        tx: &Transaction,
        cache: &mut HashMap<String, i64>,
        path: &str,
        now: i64,
    ) -> DbResult<i64> {
        if let Some(id) = cache.get(path) {
            return Ok(*id);
        }
        tx.execute(
            "INSERT INTO apps (path, name, first_seen, last_seen) VALUES (?1, ?2, ?3, ?3) ON CONFLICT(path) DO NOTHING",
            params![path, crate::model::app_file_name(path), now],
        )?;
        let id: i64 = tx.query_row("SELECT id FROM apps WHERE path = ?1", [path], |r| r.get(0))?;
        cache.insert(path.to_string(), id);
        Ok(id)
    }

    fn host_id_tx(
        tx: &Transaction,
        cache: &mut HashMap<String, i64>,
        ip: &str,
        now: i64,
    ) -> DbResult<i64> {
        if let Some(id) = cache.get(ip) {
            return Ok(*id);
        }
        tx.execute(
            "INSERT INTO hosts (ip, first_seen) VALUES (?1, ?2) ON CONFLICT(ip) DO NOTHING",
            params![ip, now],
        )?;
        let id: i64 = tx.query_row("SELECT id FROM hosts WHERE ip = ?1", [ip], |r| r.get(0))?;
        cache.insert(ip.to_string(), id);
        Ok(id)
    }

    /// Insert or update an app record (non-null fields of `info` win; first_seen is kept).
    pub fn upsert_app(&mut self, info: &AppInfo) -> DbResult<i64> {
        self.conn.execute(
            "INSERT INTO apps (path, name, publisher, version, sha256, size, mtime, first_seen, last_seen)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
             ON CONFLICT(path) DO UPDATE SET
               name = COALESCE(excluded.name, name), publisher = excluded.publisher,
               version = COALESCE(excluded.version, version), sha256 = COALESCE(excluded.sha256, sha256),
               size = COALESCE(excluded.size, size), mtime = COALESCE(excluded.mtime, mtime),
               first_seen = CASE WHEN first_seen = 0 THEN excluded.first_seen ELSE first_seen END,
               last_seen = MAX(last_seen, excluded.last_seen)",
            params![
                info.path,
                info.name,
                info.publisher,
                info.version,
                info.sha256,
                info.size.map(|v| v as i64),
                info.mtime,
                info.first_seen,
                info.last_seen
            ],
        )?;
        let id: i64 =
            self.conn
                .query_row("SELECT id FROM apps WHERE path = ?1", [&info.path], |r| {
                    r.get(0)
                })?;
        self.app_ids.insert(info.path.clone(), id);
        Ok(id)
    }

    fn row_to_app(r: &rusqlite::Row) -> rusqlite::Result<AppInfo> {
        Ok(AppInfo {
            path: r.get(0)?,
            name: r.get::<_, Option<String>>(1)?.unwrap_or_default(),
            publisher: r.get(2)?,
            version: r.get(3)?,
            sha256: r.get(4)?,
            size: r.get::<_, Option<i64>>(5)?.map(|v| v as u64),
            mtime: r.get(6)?,
            first_seen: r.get(7)?,
            last_seen: r.get(8)?,
        })
    }

    const APP_COLS: &'static str =
        "path, name, publisher, version, sha256, size, mtime, first_seen, last_seen";

    pub fn get_app(&self, path: &str) -> DbResult<Option<AppInfo>> {
        Ok(self
            .conn
            .query_row(
                &format!("SELECT {} FROM apps WHERE path = ?1", Self::APP_COLS),
                [path],
                Self::row_to_app,
            )
            .optional()?)
    }

    /// "Delete from the firewall" (1.2.0): the app leaves the app list (`list_apps`) and the
    /// known apps, and forgets its analysed identity, so its next traffic makes it a new app
    /// again (first activity, Ask prompt). Its usage history stays. Returns whether it existed.
    pub fn hide_app(&mut self, path: &str) -> DbResult<bool> {
        let n = self.conn.execute(
            "UPDATE apps SET hidden = 1, sha256 = NULL, size = NULL, mtime = NULL,
               publisher = NULL, version = NULL WHERE path = ?1",
            [path],
        )?;
        Ok(n > 0)
    }

    pub fn list_apps(&self) -> DbResult<Vec<AppInfo>> {
        let mut st = self.conn.prepare(&format!(
            "SELECT {} FROM apps WHERE hidden = 0 ORDER BY last_seen DESC, path",
            Self::APP_COLS
        ))?;
        let v = st
            .query_map([], Self::row_to_app)?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(v)
    }

    /// Paths of every app that has used the network (for auto_known permits): stored traffic
    /// to at least one non-loopback host. (Not `first_seen`: an app that got a rule before its
    /// first traffic was stored had `first_seen = 0` and was wrongly left out.) An app whose real connections were all blocked (an
    /// unanswered Ask to connect prompt) has only loopback rows, e.g. curl's internal
    /// socketpair, and must not be allowed silently the next time Ask to connect is turned on.
    pub fn known_app_paths(&self) -> DbResult<Vec<String>> {
        let mut st = self.conn.prepare(
            "SELECT DISTINCT a.path, h.ip FROM apps a
             JOIN (SELECT app_id, host_id FROM traffic_minute
                   UNION SELECT app_id, host_id FROM traffic_hour
                   UNION SELECT app_id, host_id FROM traffic_day) t ON t.app_id = a.id
             JOIN hosts h ON h.id = t.host_id
             WHERE a.hidden = 0",
        )?;
        let pairs = st
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
            .collect::<Result<Vec<_>, _>>()?;
        let known: std::collections::BTreeSet<String> = pairs
            .into_iter()
            .filter(|(_, ip)| {
                crate::netclass::classify_str(ip) != crate::netclass::NetClass::Loopback
            })
            .map(|(path, _)| path)
            .collect();
        Ok(known.into_iter().collect())
    }

    pub fn set_hostname(
        &mut self,
        ip: &str,
        hostname: &str,
        source: &str,
        now: i64,
    ) -> DbResult<()> {
        self.conn.execute(
            "INSERT INTO hosts (ip, hostname, name_source, first_seen) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(ip) DO UPDATE SET hostname = excluded.hostname, name_source = excluded.name_source",
            params![ip, hostname, source, now],
        )?;
        Ok(())
    }

    /// Store a DNS answer: every returned address gets the queried name (upsert, so a host
    /// row created earlier by traffic is back-filled; labels are read at query time).
    /// Addresses are stored canonical, the same keys the traffic rows use. Returns the number
    /// of names written.
    pub fn store_dns_answer(
        &mut self,
        answer: &crate::model::DnsAnswer,
        now: i64,
    ) -> DbResult<usize> {
        let name = answer.name.trim_end_matches('.').to_ascii_lowercase();
        if name.is_empty() {
            return Ok(0);
        }
        for ip in &answer.ips {
            self.set_hostname(&ip.to_canonical().to_string(), &name, "dns", now)?;
        }
        Ok(answer.ips.len())
    }

    pub fn hostname(&self, ip: &str) -> DbResult<Option<String>> {
        Ok(self
            .conn
            .query_row("SELECT hostname FROM hosts WHERE ip = ?1", [ip], |r| {
                r.get(0)
            })
            .optional()?
            .flatten())
    }

    // ------------------------------------------------------------------ traffic

    /// Upsert-add minute rows (from the aggregator flush).
    pub fn add_traffic(&mut self, rows: &[Row], now: i64) -> DbResult<()> {
        let tx = self.conn.transaction()?;
        {
            let mut st = tx.prepare_cached(
                "INSERT INTO traffic_minute (ts, app_id, host_id, proto, rport, bytes_in, bytes_out) VALUES (?1,?2,?3,?4,?5,?6,?7)
                 ON CONFLICT(ts, app_id, host_id, proto, rport) DO UPDATE SET
                   bytes_in = bytes_in + excluded.bytes_in, bytes_out = bytes_out + excluded.bytes_out",
            )?;
            let mut apps = std::collections::BTreeSet::new();
            for r in rows {
                let a = Self::app_id_tx(&tx, &mut self.app_ids, &r.key.app, now)?;
                let h = Self::host_id_tx(&tx, &mut self.host_ids, &r.key.host, now)?;
                apps.insert(a);
                st.execute(params![
                    r.ts,
                    a,
                    h,
                    r.key.proto.to_i64(),
                    r.key.rport as i64,
                    r.bytes_in as i64,
                    r.bytes_out as i64
                ])?;
            }
            // An app row created by a rule (first_seen = 0, "known only through a rule") becomes
            // seen with its first stored traffic. The id cache skips the INSERT above, so this
            // is a separate, per-app update (found on the VM: a curl blocked within its first
            // minute was never "known" and Ask to connect blocked it).
            // A deleted (hidden) app that sends traffic again comes back as a new app.
            let mut seen = tx.prepare_cached(
                "UPDATE apps SET first_seen = ?2, hidden = 0 WHERE id = ?1 AND (first_seen = 0 OR hidden = 1)",
            )?;
            for a in apps {
                seen.execute(params![a, now])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Adapter counters per minute (GetIfTable2 deltas), for the ±10 % check.
    pub fn add_adapter(&mut self, ts: i64, bytes_in: u64, bytes_out: u64) -> DbResult<()> {
        self.conn.execute(
            "INSERT INTO adapter_minute (ts, bytes_in, bytes_out) VALUES (?1, ?2, ?3)
             ON CONFLICT(ts) DO UPDATE SET bytes_in = bytes_in + excluded.bytes_in, bytes_out = bytes_out + excluded.bytes_out",
            params![floor_to(ts, 60), bytes_in as i64, bytes_out as i64],
        )?;
        Ok(())
    }

    pub fn adapter_total(&self, from: i64, to: i64) -> DbResult<(u64, u64)> {
        let (i, o): (i64, i64) = self.conn.query_row(
            "SELECT COALESCE(SUM(bytes_in),0), COALESCE(SUM(bytes_out),0) FROM adapter_minute WHERE ts >= ?1 AND ts < ?2",
            params![from, to],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        Ok((i as u64, o as u64))
    }

    pub fn marks(&self) -> DbResult<Marks> {
        let get = |k: &str| -> DbResult<i64> {
            Ok(self
                .conn
                .query_row("SELECT value FROM meta WHERE key = ?1", [k], |r| r.get(0))
                .optional()?
                .unwrap_or(0))
        };
        Ok(Marks {
            hour_wm: get("hour_wm")?,
            day_wm: get("day_wm")?,
            minute_floor: get("minute_floor")?,
            hour_floor: get("hour_floor")?,
            day_floor: get("day_floor")?,
        })
    }

    fn set_marks_tx(tx: &Transaction, m: &Marks) -> DbResult<()> {
        for (k, v) in [
            ("hour_wm", m.hour_wm),
            ("day_wm", m.day_wm),
            ("minute_floor", m.minute_floor),
            ("hour_floor", m.hour_floor),
            ("day_floor", m.day_floor),
        ] {
            tx.execute("INSERT INTO meta (key, value) VALUES (?1, ?2) ON CONFLICT(key) DO UPDATE SET value = excluded.value", params![k, v])?;
        }
        Ok(())
    }

    /// Roll completed minutes into hours and completed hours into days.
    /// Returns the number of hour and day rows written.
    pub fn rollup(&mut self, now: i64) -> DbResult<(usize, usize)> {
        let mut m = self.marks()?;
        let (hour_target, _) = rollup_targets(now, &m);
        let tx = self.conn.transaction()?;
        let mut hours = 0;
        if hour_target > m.hour_wm {
            hours = tx.execute(
                "INSERT INTO traffic_hour (ts, app_id, host_id, proto, rport, bytes_in, bytes_out)
                 SELECT (ts / 3600) * 3600, app_id, host_id, proto, rport, SUM(bytes_in), SUM(bytes_out)
                 FROM traffic_minute WHERE ts >= ?1 AND ts < ?2
                 GROUP BY (ts / 3600) * 3600, app_id, host_id, proto, rport
                 ON CONFLICT(ts, app_id, host_id, proto, rport) DO UPDATE SET
                   bytes_in = bytes_in + excluded.bytes_in, bytes_out = bytes_out + excluded.bytes_out",
                params![m.hour_wm, hour_target],
            )?;
            m.hour_wm = hour_target;
        }
        let day_target = floor_to(m.hour_wm, DAY).max(m.day_wm);
        let mut days = 0;
        if day_target > m.day_wm {
            days = tx.execute(
                "INSERT INTO traffic_day (ts, app_id, host_id, proto, rport, bytes_in, bytes_out)
                 SELECT (ts / 86400) * 86400, app_id, host_id, proto, rport, SUM(bytes_in), SUM(bytes_out)
                 FROM traffic_hour WHERE ts >= ?1 AND ts < ?2
                 GROUP BY (ts / 86400) * 86400, app_id, host_id, proto, rport
                 ON CONFLICT(ts, app_id, host_id, proto, rport) DO UPDATE SET
                   bytes_in = bytes_in + excluded.bytes_in, bytes_out = bytes_out + excluded.bytes_out",
                params![m.day_wm, day_target],
            )?;
            m.day_wm = day_target;
        }
        Self::set_marks_tx(&tx, &m)?;
        tx.commit()?;
        Ok((hours, days))
    }

    /// Apply the retention policy. Returns rows deleted per tier (minute, hour, day, alerts).
    pub fn prune(&mut self, now: i64, ret: &Retention) -> DbResult<(usize, usize, usize, usize)> {
        let m = prune_floors(now, ret, &self.marks()?);
        let tx = self.conn.transaction()?;
        let a = tx.execute("DELETE FROM traffic_minute WHERE ts < ?1", [m.minute_floor])?;
        let b = tx.execute("DELETE FROM traffic_hour WHERE ts < ?1", [m.hour_floor])?;
        let c = tx.execute("DELETE FROM traffic_day WHERE ts < ?1", [m.day_floor])?;
        tx.execute("DELETE FROM adapter_minute WHERE ts < ?1", [m.minute_floor])?;
        let d = tx.execute(
            "DELETE FROM alerts WHERE ts < ?1",
            [now - ret.alert_days as i64 * DAY],
        )?;
        Self::set_marks_tx(&tx, &m)?;
        tx.commit()?;
        Ok((a, b, c, d))
    }

    /// "Clear history": delete all traffic before `before` in every tier.
    pub fn clear_history(&mut self, before: i64) -> DbResult<()> {
        let tx = self.conn.transaction()?;
        for t in [
            "traffic_minute",
            "traffic_hour",
            "traffic_day",
            "adapter_minute",
        ] {
            tx.execute(&format!("DELETE FROM {t} WHERE ts < ?1"), [before])?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Raw rows of one tier with `from <= ts < to`.
    pub fn tier_rows(&self, tier: Tier, from: i64, to: i64) -> DbResult<Vec<Row>> {
        let sql = format!(
            "SELECT t.ts, a.path, h.ip, t.proto, t.rport, t.bytes_in, t.bytes_out FROM {} t
             JOIN apps a ON a.id = t.app_id JOIN hosts h ON h.id = t.host_id
             WHERE t.ts >= ?1 AND t.ts < ?2 ORDER BY t.ts, a.path, h.ip, t.proto, t.rport",
            tier_table(tier)
        );
        let mut st = self.conn.prepare_cached(&sql)?;
        let rows = st
            .query_map(params![from, to], |r| {
                Ok(Row {
                    ts: r.get(0)?,
                    key: RowKey {
                        app: r.get(1)?,
                        host: r.get(2)?,
                        proto: Proto::from_i64(r.get(3)?),
                        rport: r.get::<_, i64>(4)? as u16,
                    },
                    bytes_in: r.get::<_, i64>(5)? as u64,
                    bytes_out: r.get::<_, i64>(6)? as u64,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// Rows for `[from, to)`, each part served by the finest complete tier (no double counting).
    pub fn fetch_rows(&self, from: i64, to: i64) -> DbResult<Vec<Row>> {
        let mut v = Vec::new();
        for s in query_segments(from, to, &self.marks()?) {
            v.extend(self.tier_rows(s.tier, s.from, s.to)?);
        }
        Ok(v)
    }

    /// Everything one app talked to in `[from, to)` (Inspector, 1.4.0), with hostnames.
    pub fn app_history(&self, app: &str, from: i64, to: i64) -> DbResult<Vec<AppPeer>> {
        let mut rows = Vec::new();
        for s in query_segments(from, to, &self.marks()?) {
            let step = s.tier.step();
            rows.extend(
                self.tier_rows(s.tier, s.from, s.to)?
                    .into_iter()
                    .filter(|r| r.key.app == app)
                    .map(|r| (r, step)),
            );
        }
        let mut peers = peers_from_rows(rows.iter().map(|(r, s)| (r, *s)), app);
        for p in &mut peers {
            p.label = self.hostname(&p.host)?;
        }
        Ok(peers)
    }

    /// Graph → Hosts (1.4.2): every app that talked to `host` in `[from, to)`, per app,
    /// protocol and remote port, with the app's display name.
    pub fn host_history(&self, host: &str, from: i64, to: i64) -> DbResult<Vec<HostApp>> {
        let mut rows = Vec::new();
        for s in query_segments(from, to, &self.marks()?) {
            let step = s.tier.step();
            rows.extend(
                self.tier_rows(s.tier, s.from, s.to)?
                    .into_iter()
                    .filter(|r| r.key.host == host)
                    .map(|r| (r, step)),
            );
        }
        let mut apps = host_apps_from_rows(rows.iter().map(|(r, s)| (r, *s)), host);
        for a in &mut apps {
            a.label = self
                .conn
                .query_row("SELECT name FROM apps WHERE path = ?1", [&a.app], |r| {
                    r.get(0)
                })
                .optional()?
                .flatten();
        }
        Ok(apps)
    }

    /// FIG.02 (1.4.7): every app / host / port matching `filter` in `[from, to)`, with app
    /// names and hostnames.
    pub fn conn_history(&self, filter: &GraphFilter, from: i64, to: i64) -> DbResult<Vec<HostApp>> {
        let mut rows = Vec::new();
        for s in query_segments(from, to, &self.marks()?) {
            let step = s.tier.step();
            rows.extend(
                self.tier_rows(s.tier, s.from, s.to)?
                    .into_iter()
                    .filter(|r| filter.matches(&r.key))
                    .map(|r| (r, step)),
            );
        }
        let mut out = conn_rows_from_rows(rows.iter().map(|(r, s)| (r, *s)), filter);
        let mut apps: std::collections::HashMap<String, Option<String>> = Default::default();
        let mut hosts: std::collections::HashMap<String, Option<String>> = Default::default();
        for a in &mut out {
            if !apps.contains_key(&a.app) {
                let n: Option<String> = self
                    .conn
                    .query_row("SELECT name FROM apps WHERE path = ?1", [&a.app], |r| {
                        r.get(0)
                    })
                    .optional()?
                    .flatten();
                apps.insert(a.app.clone(), n);
            }
            if !hosts.contains_key(&a.host) {
                hosts.insert(a.host.clone(), self.hostname(&a.host)?);
            }
            a.label = apps[&a.app].clone();
            a.host_label = hosts[&a.host].clone();
        }
        Ok(out)
    }

    /// Usage summary with display labels (U1–U7).
    pub fn usage(&self, q: &UsageQuery) -> DbResult<UsageResult> {
        let mut res = usage_from_rows(&self.fetch_rows(q.from, q.to)?, q);
        for e in &mut res.entries {
            e.label = match q.group {
                UsageGroup::App => self
                    .conn
                    .query_row("SELECT name FROM apps WHERE path = ?1", [&e.key], |r| {
                        r.get(0)
                    })
                    .optional()?
                    .flatten(),
                UsageGroup::Host => self.hostname(&e.key)?,
                UsageGroup::TrafficType => None,
            };
        }
        Ok(res)
    }

    /// Graph points for the stored scales (the 5-minute scale comes from the live ring).
    pub fn graph(
        &self,
        scale: GraphScale,
        end: i64,
        filter: &GraphFilter,
    ) -> DbResult<Vec<GraphPoint>> {
        let spec = scale.spec();
        let last = floor_to(end, spec.bucket);
        let first = last - (spec.buckets() as i64 - 1) * spec.bucket;
        let rows = self.fetch_rows(first, last + spec.bucket)?;
        Ok(graph_points(&rows, end, scale, filter))
    }

    // ------------------------------------------------------------------ rules & firewall state

    pub fn save_rule(&mut self, r: &Rule) -> DbResult<()> {
        let tx = self.conn.transaction()?;
        // first_seen = 0: an app known only through a rule is not "seen" (no auto_known permit)
        let id = Self::app_id_tx(&tx, &mut self.app_ids, &r.app, 0)?;
        tx.execute(
            "INSERT INTO rules (app_id, inbound, outbound, origin, created, expires, temporary) VALUES (?1,?2,?3,?4,?5,?6,?7)
             ON CONFLICT(app_id) DO UPDATE SET inbound = excluded.inbound, outbound = excluded.outbound,
               origin = excluded.origin, created = excluded.created, expires = excluded.expires, temporary = excluded.temporary",
            params![id, action_to_i(r.inbound), action_to_i(r.outbound), r.origin.as_str(), r.created, r.expires, r.temporary as i64],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn delete_rule(&mut self, app: &str) -> DbResult<bool> {
        Ok(self.conn.execute(
            "DELETE FROM rules WHERE app_id = (SELECT id FROM apps WHERE path = ?1)",
            [app],
        )? > 0)
    }

    pub fn delete_all_rules(&mut self) -> DbResult<usize> {
        Ok(self.conn.execute("DELETE FROM rules", [])?)
    }

    pub fn load_rules(&self) -> DbResult<Vec<Rule>> {
        let mut st = self.conn.prepare(
            "SELECT a.path, r.inbound, r.outbound, r.origin, r.created, r.expires, r.temporary
             FROM rules r JOIN apps a ON a.id = r.app_id ORDER BY a.path",
        )?;
        let v = st
            .query_map([], |r| {
                Ok(Rule {
                    app: r.get(0)?,
                    inbound: action_from_i(r.get(1)?),
                    outbound: action_from_i(r.get(2)?),
                    origin: Origin::parse(&r.get::<_, String>(3)?),
                    created: r.get(4)?,
                    expires: r.get(5)?,
                    temporary: r.get::<_, i64>(6)? != 0,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(v)
    }

    pub fn save_fw_state(&mut self, s: &FirewallState) -> DbResult<()> {
        self.conn.execute(
            "INSERT INTO fw_state (key, value) VALUES ('state', ?1) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            [serde_json::to_string(s)?],
        )?;
        Ok(())
    }

    pub fn load_fw_state(&self) -> DbResult<FirewallState> {
        let v: Option<String> = self
            .conn
            .query_row("SELECT value FROM fw_state WHERE key = 'state'", [], |r| {
                r.get(0)
            })
            .optional()?;
        Ok(match v {
            Some(s) => serde_json::from_str(&s)?,
            None => FirewallState::default(),
        })
    }

    // ------------------------------------------------------------------ alerts

    /// Store an alert; sets and returns its id.
    pub fn insert_alert(&mut self, a: &mut Alert) -> DbResult<i64> {
        self.conn.execute(
            "INSERT INTO alerts (ts, kind, severity, app, host, title, body, data, read) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)",
            params![
                a.ts,
                a.kind.id(),
                a.severity.id(),
                a.app,
                a.host,
                a.title,
                a.body,
                serde_json::to_string(&a.data)?,
                a.read as i64
            ],
        )?;
        a.id = self.conn.last_insert_rowid();
        Ok(a.id)
    }

    pub fn list_alerts(&self, q: &AlertQuery) -> DbResult<Vec<Alert>> {
        let mut sql = String::from("SELECT id, ts, kind, severity, app, host, title, body, data, read FROM alerts WHERE 1=1");
        let mut args: Vec<rusqlite::types::Value> = Vec::new();
        if let Some(k) = q.kind {
            sql.push_str(" AND kind = ?");
            args.push(k.id().into());
        }
        if let Some(s) = q.severity {
            sql.push_str(" AND severity = ?");
            args.push(s.id().into());
        }
        if q.unread_only {
            sql.push_str(" AND read = 0");
        }
        sql.push_str(" ORDER BY ts DESC, id DESC LIMIT ? OFFSET ?");
        args.push((q.limit as i64).into());
        args.push((q.offset as i64).into());
        let mut st = self.conn.prepare(&sql)?;
        let v = st
            .query_map(rusqlite::params_from_iter(args), |r| {
                let data: Option<String> = r.get(8)?;
                Ok(Alert {
                    id: r.get(0)?,
                    ts: r.get(1)?,
                    kind: AlertKind::from_id(r.get(2)?).unwrap_or(AlertKind::SecuritySettings),
                    severity: Severity::from_id(r.get(3)?),
                    app: r.get(4)?,
                    host: r.get(5)?,
                    title: r.get(6)?,
                    body: r.get(7)?,
                    data: data
                        .and_then(|d| serde_json::from_str(&d).ok())
                        .unwrap_or_default(),
                    read: r.get::<_, i64>(9)? != 0,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(v)
    }

    fn sel_clause(sel: &AlertSel) -> (String, Vec<i64>) {
        match sel {
            AlertSel::All => ("1=1".into(), vec![]),
            AlertSel::Ids(ids) if ids.is_empty() => ("0=1".into(), vec![]),
            AlertSel::Ids(ids) => (
                format!("id IN ({})", vec!["?"; ids.len()].join(",")),
                ids.clone(),
            ),
        }
    }

    pub fn mark_alerts(&mut self, sel: &AlertSel, read: bool) -> DbResult<usize> {
        let (w, ids) = Self::sel_clause(sel);
        let mut args: Vec<i64> = vec![read as i64];
        args.extend(ids);
        Ok(self.conn.execute(
            &format!("UPDATE alerts SET read = ? WHERE {w}"),
            rusqlite::params_from_iter(args),
        )?)
    }

    pub fn delete_alerts(&mut self, sel: &AlertSel) -> DbResult<usize> {
        let (w, ids) = Self::sel_clause(sel);
        Ok(self.conn.execute(
            &format!("DELETE FROM alerts WHERE {w}"),
            rusqlite::params_from_iter(ids),
        )?)
    }

    pub fn unread_alerts(&self) -> DbResult<u64> {
        Ok(self
            .conn
            .query_row("SELECT COUNT(*) FROM alerts WHERE read = 0", [], |r| {
                r.get::<_, i64>(0)
            })? as u64)
    }

    // ------------------------------------------------------------------ settings

    /// Small JSON state next to the settings (e.g. data-plan marks), keyed by name.
    pub fn set_state<T: serde::Serialize>(&mut self, key: &str, v: &T) -> DbResult<()> {
        self.conn.execute(
            "INSERT INTO settings (key, value) VALUES (?1, ?2) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![format!("state:{key}"), serde_json::to_string(v)?],
        )?;
        Ok(())
    }

    pub fn get_state<T: serde::de::DeserializeOwned>(&self, key: &str) -> DbResult<Option<T>> {
        let v: Option<String> = self
            .conn
            .query_row(
                "SELECT value FROM settings WHERE key = ?1",
                [format!("state:{key}")],
                |r| r.get(0),
            )
            .optional()?;
        Ok(v.and_then(|s| serde_json::from_str(&s).ok()))
    }

    pub fn save_settings(&mut self, s: &Settings) -> DbResult<()> {
        self.conn.execute(
            "INSERT INTO settings (key, value) VALUES ('settings', ?1) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            [serde_json::to_string(s)?],
        )?;
        Ok(())
    }

    pub fn load_settings(&self) -> DbResult<Settings> {
        let v: Option<String> = self
            .conn
            .query_row(
                "SELECT value FROM settings WHERE key = 'settings'",
                [],
                |r| r.get(0),
            )
            .optional()?;
        Ok(match v {
            Some(s) => serde_json::from_str(&s)?,
            None => Settings::default(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aggregate::tests::{key, samples, T0};
    use crate::aggregate::{rollup, DirFilter, MinuteAccumulator};
    use crate::clock::{DAY, HOUR, MINUTE};
    use crate::netclass::NetFilter;
    use crate::rules::FirewallMode;
    use crate::traffic_type::TrafficType;

    fn sum(rows: &[Row]) -> (u64, u64) {
        rows.iter()
            .fold((0, 0), |a, r| (a.0 + r.bytes_in, a.1 + r.bytes_out))
    }

    fn curl() -> AppInfo {
        AppInfo {
            path: r"c:\windows\system32\curl.exe".into(),
            name: "curl".into(),
            publisher: Some("Microsoft Windows".into()),
            version: Some("8.4".into()),
            sha256: Some("ab".into()),
            size: Some(123),
            mtime: Some(99),
            first_seen: T0,
            last_seen: T0,
        }
    }

    fn fill(db: &mut Db) -> Vec<Row> {
        let rows = vec![
            Row {
                ts: T0,
                key: key(
                    r"c:\windows\system32\curl.exe",
                    "93.184.216.34",
                    Proto::Tcp,
                    443,
                ),
                bytes_in: 1000,
                bytes_out: 100,
            },
            Row {
                ts: T0 + 60,
                key: key(r"c:\windows\system32\curl.exe", "8.8.8.8", Proto::Udp, 53),
                bytes_in: 50,
                bytes_out: 40,
            },
            Row {
                ts: T0 + 60,
                key: key(r"c:\edge.exe", "192.168.1.2", Proto::Tcp, 445),
                bytes_in: 7000,
                bytes_out: 3000,
            },
        ];
        db.add_traffic(&rows, T0).unwrap();
        rows
    }

    fn populate_everything(db: &mut Db) {
        db.upsert_app(&curl()).unwrap();
        fill(db);
        db.set_hostname("93.184.216.34", "example.com", "dns", T0)
            .unwrap();
        db.save_rule(&Rule {
            app: r"c:\windows\system32\curl.exe".into(),
            inbound: RuleAction::Default,
            outbound: RuleAction::Block,
            origin: Origin::User,
            created: T0,
            expires: None,
            temporary: false,
        })
        .unwrap();
        db.save_rule(&Rule {
            app: r"c:\new.exe".into(),
            inbound: RuleAction::Allow,
            outbound: RuleAction::Allow,
            origin: Origin::AutoKnown,
            created: T0,
            expires: Some(T0 + 3600),
            temporary: true,
        })
        .unwrap();
        db.save_fw_state(&FirewallState {
            enabled: true,
            mode: FirewallMode::AskToConnect,
            essentials: vec!["system".into()],
        })
        .unwrap();
        let mut s = Settings::default();
        s.alerts.set(AlertKind::InternetAccess, false);
        s.data_plan.enabled = true;
        db.save_settings(&s).unwrap();
        let mut a = Alert {
            id: 0,
            ts: T0,
            kind: AlertKind::FirstNetworkActivity,
            severity: Severity::Important,
            app: Some(r"c:\windows\system32\curl.exe".into()),
            host: Some("example.com".into()),
            title: "First network activity".into(),
            body: "curl …".into(),
            data: serde_json::json!({"remote": "93.184.216.34:443"}),
            read: false,
        };
        db.insert_alert(&mut a).unwrap();
        db.add_adapter(T0 + 5, 9000, 4000).unwrap();
    }

    fn snapshot(db: &Db) -> String {
        format!(
            "{:?}\n{:?}\n{:?}\n{:?}\n{:?}\n{:?}\n{:?}\n{:?}",
            db.list_apps().unwrap(),
            db.tier_rows(Tier::Minute, 0, i64::MAX).unwrap(),
            db.load_rules().unwrap(),
            db.load_fw_state().unwrap(),
            db.load_settings().unwrap(),
            db.list_alerts(&AlertQuery::default()).unwrap(),
            db.hostname("93.184.216.34").unwrap(),
            db.adapter_total(0, i64::MAX).unwrap(),
        )
    }

    /// 1.3.1 migration: byte-swapped ETW ports are swapped back in every tier.
    #[test]
    fn migration_swaps_stored_ports() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v130.db");
        {
            let conn = Connection::open(&path).unwrap();
            for m in &MIGRATIONS[..MIGRATIONS.len() - 1] {
                conn.execute_batch(m).unwrap();
            }
            conn.pragma_update(None, "user_version", (MIGRATIONS.len() - 1) as i64)
                .unwrap();
            conn.execute_batch(
                "INSERT INTO traffic_minute VALUES (60, 1, 1, 0, 47873, 10, 1), (60, 1, 1, 0, 0, 5, 5);
                 INSERT INTO traffic_day VALUES (0, 1, 1, 1, 13568, 7, 7);",
            )
            .unwrap();
        }
        let db = Db::open(&path).unwrap();
        let ports = |t: &str| -> Vec<i64> {
            let mut st = db
                .conn
                .prepare(&format!("SELECT rport FROM traffic_{t} ORDER BY rport"))
                .unwrap();
            st.query_map([], |r| r.get(0))
                .unwrap()
                .map(Result::unwrap)
                .collect()
        };
        assert_eq!(ports("minute"), vec![0, 443]);
        assert_eq!(ports("day"), vec![53]);
    }

    /// Migration 2: apps stored as unsigned by 0.1.0 (no catalog check) lose their hash, so the
    /// service analyses them once more; signed apps keep theirs.
    #[test]
    fn migration_2_rechecks_apps_stored_as_unsigned() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v1.db");
        {
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch(MIGRATIONS[0]).unwrap();
            conn.pragma_update(None, "user_version", 1).unwrap();
            conn.execute_batch(
                "INSERT INTO apps (path, name, publisher, sha256, size, mtime) VALUES
                   ('c:\\windows\\system32\\openssh\\sshd.exe', 'sshd.exe', NULL, 'aa', 1, 2),
                   ('c:\\windows\\system32\\curl.exe', 'curl.exe', 'Microsoft Windows', 'bb', 3, 4);",
            )
            .unwrap();
        }
        let mut db = Db::open(&path).unwrap();
        assert_eq!(db.schema_version().unwrap(), MIGRATIONS.len() as i64);
        let sshd = db
            .get_app(r"c:\windows\system32\openssh\sshd.exe")
            .unwrap()
            .unwrap();
        assert_eq!(
            (sshd.sha256, sshd.size, sshd.mtime),
            (None, Some(1), Some(2))
        );
        assert!(crate::alerts::needs_rehash(
            &db.get_app(r"c:\windows\system32\openssh\sshd.exe")
                .unwrap()
                .unwrap(),
            Some(1),
            Some(2)
        ));
        let curl = db
            .get_app(r"c:\windows\system32\curl.exe")
            .unwrap()
            .unwrap();
        assert_eq!(curl.sha256.as_deref(), Some("bb"));
        assert_eq!(db.migrate().unwrap(), 0, "applied once");
    }

    #[test]
    fn u9_round_trip_in_memory() {
        let mut db = Db::open_in_memory().unwrap();
        assert_eq!(db.schema_version().unwrap(), MIGRATIONS.len() as i64);
        populate_everything(&mut db);
        let app = db
            .get_app(r"c:\windows\system32\curl.exe")
            .unwrap()
            .unwrap();
        assert_eq!(app, curl());
        // upsert keeps first_seen and fills new fields
        let mut newer = curl();
        newer.sha256 = Some("cd".into());
        newer.first_seen = T0 + 500;
        newer.last_seen = T0 + 500;
        db.upsert_app(&newer).unwrap();
        let a = db.get_app(&newer.path).unwrap().unwrap();
        assert_eq!(
            (a.first_seen, a.last_seen, a.sha256.as_deref()),
            (T0, T0 + 500, Some("cd"))
        );
        let rules = db.load_rules().unwrap();
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[1].outbound, RuleAction::Block);
        assert_eq!(
            (rules[0].origin, rules[0].temporary, rules[0].expires),
            (Origin::AutoKnown, true, Some(T0 + 3600))
        );
        assert_eq!(db.load_fw_state().unwrap().mode, FirewallMode::AskToConnect);
        let s = db.load_settings().unwrap();
        assert!(!s.alerts.enabled(AlertKind::InternetAccess) && s.data_plan.enabled);
        assert_eq!(
            db.hostname("93.184.216.34").unwrap().as_deref(),
            Some("example.com")
        );
        assert_eq!(db.adapter_total(T0, T0 + 60).unwrap(), (9000, 4000));
        // upsert-add accumulates
        fill(&mut db);
        let total = sum(&db.tier_rows(Tier::Minute, 0, i64::MAX).unwrap());
        assert_eq!(total, (2 * 8050, 2 * 3140));
        assert!(db.delete_rule(r"c:\new.exe").unwrap());
        assert_eq!(db.load_rules().unwrap().len(), 1);
        assert_eq!(db.delete_all_rules().unwrap(), 1);
        assert_eq!(
            db.known_app_paths().unwrap().len(),
            2,
            "curl + edge were seen; new.exe is known only via a rule"
        );
    }

    /// Found on the Windows VM: curl_c/curl_d were blocked in Ask to connect (never answered,
    /// or "Ask later"); their only stored traffic was curl's loopback socketpair. Turning Ask
    /// to connect off and on again must not hand them auto_known permits.
    #[test]
    fn apps_with_only_loopback_traffic_are_not_known() {
        let mut db = Db::open_in_memory().unwrap();
        let blocked = r"c:\kraxtest\curl_d.exe";
        let used = r"c:\windows\system32\curl.exe";
        let rows = vec![
            Row {
                ts: T0,
                key: key(blocked, "127.0.0.1", Proto::Tcp, 50_000),
                bytes_in: 10,
                bytes_out: 10,
            },
            Row {
                ts: T0,
                key: key(blocked, "::1", Proto::Tcp, 50_001),
                bytes_in: 10,
                bytes_out: 10,
            },
            Row {
                ts: T0,
                key: key(used, "127.0.0.1", Proto::Tcp, 50_002),
                bytes_in: 10,
                bytes_out: 10,
            },
            Row {
                ts: T0 + 60,
                key: key(used, "93.184.216.34", Proto::Tcp, 443),
                bytes_in: 1000,
                bytes_out: 100,
            },
        ];
        db.add_traffic(&rows, T0).unwrap();
        assert_eq!(db.known_app_paths().unwrap(), vec![used.to_string()]);
        // still known once the minute rows have been rolled up and pruned
        db.rollup(T0 + 3 * DAY).unwrap();
        db.conn.execute("DELETE FROM traffic_minute", []).unwrap();
        assert!(db.tier_rows(Tier::Minute, 0, i64::MAX).unwrap().is_empty());
        assert_eq!(db.known_app_paths().unwrap(), vec![used.to_string()]);
    }

    #[test]
    fn u9_persists_across_close_and_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("kraxwire.db");
        let before = {
            let mut db = Db::open(&path).unwrap();
            populate_everything(&mut db);
            db.rollup(T0 + 2 * DAY).unwrap();
            snapshot(&db)
        };
        let db = Db::open(&path).unwrap();
        assert_eq!(snapshot(&db), before);
        assert_eq!(
            db.marks().unwrap().hour_wm,
            floor_to(T0 + 2 * DAY - 120, HOUR)
        );
        let journal: String = db
            .conn
            .pragma_query_value(None, "journal_mode", |r| r.get(0))
            .unwrap();
        assert_eq!(journal.to_lowercase(), "wal");
    }

    #[test]
    fn migrations_are_idempotent() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("m.db");
        let mut db = Db::open(&path).unwrap();
        populate_everything(&mut db);
        let snap = snapshot(&db);
        assert_eq!(db.migrate().unwrap(), 0, "second migrate applies nothing");
        assert_eq!(db.migrate().unwrap(), 0);
        drop(db);
        let mut db = Db::open(&path).unwrap();
        assert_eq!(db.migrate().unwrap(), 0);
        assert_eq!(db.schema_version().unwrap(), MIGRATIONS.len() as i64);
        assert_eq!(snapshot(&db), snap, "re-opening does not touch data");
    }

    #[test]
    fn u8_db_rollup_preserves_totals_per_tier() {
        let mut db = Db::open_in_memory().unwrap();
        let s = samples(T0 - 5 * HOUR, 30 * HOUR);
        let mut acc = MinuteAccumulator::default();
        let (mut ti, mut to) = (0u64, 0u64);
        for (i, (t, k, bi, bo)) in s.iter().enumerate() {
            acc.add(*t, k, *bi, *bo);
            ti += bi;
            to += bo;
            if i % 997 == 0 {
                db.add_traffic(&acc.drain(), *t).unwrap(); // flush partial minutes repeatedly
            }
        }
        db.add_traffic(&acc.drain(), T0).unwrap();
        let minutes = db.tier_rows(Tier::Minute, 0, i64::MAX).unwrap();
        assert_eq!(sum(&minutes), (ti, to));
        let end = T0 - 5 * HOUR + 30 * HOUR;
        let (h, d) = db.rollup(end + 3 * HOUR).unwrap();
        assert!(h > 0 && d > 0);
        let hours = db.tier_rows(Tier::Hour, 0, i64::MAX).unwrap();
        let days = db.tier_rows(Tier::Day, 0, i64::MAX).unwrap();
        assert_eq!(sum(&hours), (ti, to), "every completed hour rolled up");
        assert_eq!(
            hours,
            rollup(&minutes, HOUR),
            "hour rows equal the in-memory rollup"
        );
        let m = db.marks().unwrap();
        let full_days: Vec<Row> = rollup(&minutes, DAY)
            .into_iter()
            .filter(|r| r.ts < m.day_wm)
            .collect();
        assert_eq!(days, full_days, "only completed days are in the day tier");
        // running rollup again changes nothing
        assert_eq!(db.rollup(end + 3 * HOUR).unwrap(), (0, 0));
        assert_eq!(
            sum(&db.tier_rows(Tier::Hour, 0, i64::MAX).unwrap()),
            (ti, to)
        );
    }

    #[test]
    fn u8_db_prune_keeps_unrolled_data_and_queries_stay_exact() {
        let mut db = Db::open_in_memory().unwrap();
        // one row per hour for 20 days
        let rows: Vec<Row> = (0..20 * 24)
            .map(|h| Row {
                ts: T0 + h * HOUR,
                key: key("a", "8.8.8.8", Proto::Tcp, 443),
                bytes_in: 10,
                bytes_out: 1,
            })
            .collect();
        db.add_traffic(&rows, T0).unwrap();
        let ret = Retention {
            minute_days: 2,
            hour_days: 5,
            day_days: None,
            alert_days: 30,
        };
        let now = T0 + 20 * DAY;
        // prune WITHOUT rollup: nothing may be deleted (hour_wm = 0)
        let (a, b, c, _) = db.prune(now, &ret).unwrap();
        assert_eq!((a, b, c), (0, 0, 0));
        assert_eq!(db.tier_rows(Tier::Minute, 0, i64::MAX).unwrap().len(), 480);
        // rollup, then prune: minute rows older than 2 days and hour rows older than 5 days go
        db.rollup(now).unwrap();
        let (a, b, _, _) = db.prune(now, &ret).unwrap();
        assert_eq!(a, 18 * 24);
        assert_eq!(b, 15 * 24);
        let m = db.marks().unwrap();
        assert_eq!(m.minute_floor, now - 2 * DAY);
        assert_eq!(m.hour_floor, now - 5 * DAY);
        // a query across all tiers still returns every byte exactly once
        let all = db.fetch_rows(T0, now + DAY).unwrap();
        assert_eq!(sum(&all), (4800, 480));
        let u = db
            .usage(&UsageQuery {
                from: T0,
                to: now,
                group: UsageGroup::App,
                direction: DirFilter::Both,
                net: NetFilter::Both,
                app: None,
            })
            .unwrap();
        assert_eq!((u.total_in, u.total_out), (4800, 480));
        // a range inside the minute tier only
        let recent = db.fetch_rows(now - DAY, now).unwrap();
        assert_eq!(recent.len(), 24);
    }

    /// Reproduces the fresh-install failure on the VM: the traffic is stored before the DNS
    /// answer is processed, and the answer arrives in the ETW stream's mapped form. The name
    /// must still end up in the hosts table and in the usage grouped by host.
    #[test]
    fn g5_u2_dns_answer_after_the_traffic_names_the_host() {
        use crate::capture::parse_dns_results;
        use crate::model::DnsAnswer;
        let mut db = Db::open_in_memory().unwrap();
        // 1. traffic first (host row created with the IP only)
        let rows = vec![Row {
            ts: T0,
            key: key(
                r"c:\windows\system32\curl.exe",
                "209.51.188.116",
                Proto::Tcp,
                443,
            ),
            bytes_in: 48_000,
            bytes_out: 650,
        }];
        db.add_traffic(&rows, T0).unwrap();
        assert_eq!(db.hostname("209.51.188.116").unwrap(), None);
        // 2. the DNS answer later, as the VM's ETW stream delivers it
        let answer = DnsAnswer {
            name: "www.gnu.org".into(),
            ips: parse_dns_results("type: 5 wildebeest.gnu.org;::ffff:209.51.188.116;"),
        };
        assert_eq!(db.store_dns_answer(&answer, T0 + 5).unwrap(), 1);
        assert_eq!(
            db.hostname("209.51.188.116").unwrap().as_deref(),
            Some("www.gnu.org")
        );
        let r = db
            .usage(&UsageQuery {
                from: T0,
                to: T0 + HOUR,
                group: UsageGroup::Host,
                direction: DirFilter::Both,
                net: NetFilter::Both,
                app: None,
            })
            .unwrap();
        assert_eq!(r.entries[0].key, "209.51.188.116");
        assert_eq!(r.entries[0].label.as_deref(), Some("www.gnu.org"));
    }

    /// Found on the Windows VM (final verification): curl got a Click-to-block rule before its
    /// first minute of traffic was flushed, so its app row was created by the rule with
    /// `first_seen = 0` and stayed so. Entering Ask to connect then blocked it although it had
    /// used the network. With the rule removed again, it must count as known and as seen.
    #[test]
    fn app_with_a_rule_before_its_first_traffic_is_known() {
        use crate::rules::{Origin, Rule, RuleAction};
        let mut db = Db::open_in_memory().unwrap();
        let curl = r"c:\windows\system32\curl.exe";
        db.save_rule(&Rule {
            app: curl.into(),
            inbound: RuleAction::Default,
            outbound: RuleAction::Block,
            origin: Origin::User,
            created: T0,
            expires: None,
            temporary: false,
        })
        .unwrap();
        assert!(
            db.known_app_paths().unwrap().is_empty(),
            "only a rule, no traffic"
        );
        let rows = vec![Row {
            ts: T0,
            key: key(curl, "104.20.23.154", Proto::Tcp, 443),
            bytes_in: 11_621,
            bytes_out: 1_318,
        }];
        db.add_traffic(&rows, T0 + 30).unwrap();
        assert!(db.delete_rule(curl).unwrap());
        assert_eq!(db.known_app_paths().unwrap(), vec![curl.to_string()]);
        assert_eq!(db.get_app(curl).unwrap().unwrap().first_seen, T0 + 30);
        // the metadata worker's upsert must not put it back to 0, nor move a real first_seen
        let mut info = db.get_app(curl).unwrap().unwrap();
        info.first_seen = T0 + 99;
        db.upsert_app(&info).unwrap();
        assert_eq!(db.get_app(curl).unwrap().unwrap().first_seen, T0 + 30);
    }

    /// Migration 4: rule-created app rows with stored traffic get first_seen from that traffic.
    #[test]
    fn migration_4_sets_first_seen_from_stored_traffic() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v3.db");
        {
            let conn = Connection::open(&path).unwrap();
            for m in &MIGRATIONS[..3] {
                conn.execute_batch(m).unwrap();
            }
            conn.pragma_update(None, "user_version", 3).unwrap();
            conn.execute_batch(
                "INSERT INTO apps (id, path, name, first_seen) VALUES
                   (1, 'c:\\windows\\system32\\curl.exe', 'curl.exe', 0),
                   (2, 'c:\\tools\\ruleonly.exe', 'ruleonly.exe', 0);
                 INSERT INTO hosts (id, ip) VALUES (1, '104.20.23.154');
                 INSERT INTO traffic_minute VALUES (1796529360, 1, 1, 6, 443, 11621, 1318);
                 INSERT INTO traffic_hour VALUES (1796526000, 1, 1, 6, 443, 5, 5);",
            )
            .unwrap();
        }
        let db = Db::open(&path).unwrap();
        assert_eq!(db.schema_version().unwrap(), MIGRATIONS.len() as i64);
        let curl = db
            .get_app(r"c:\windows\system32\curl.exe")
            .unwrap()
            .unwrap();
        assert_eq!(curl.first_seen, 1796526000, "earliest across the tiers");
        let rule_only = db.get_app(r"c:\tools\ruleonly.exe").unwrap().unwrap();
        assert_eq!(
            rule_only.first_seen, 0,
            "no traffic: still only known through a rule"
        );
        assert_eq!(
            db.known_app_paths().unwrap(),
            vec![r"c:\windows\system32\curl.exe".to_string()]
        );
    }

    /// 1.2.0: an existing database without a stored firewall state keeps Click to block; a new
    /// database starts in Ask to connect; a stored mode is never touched.
    #[test]
    fn migration_5_keeps_click_to_block_for_existing_databases() {
        use crate::rules::FirewallMode;
        assert_eq!(
            Db::open_in_memory().unwrap().load_fw_state().unwrap().mode,
            FirewallMode::AskToConnect,
            "fresh database"
        );
        let dir = tempfile::tempdir().unwrap();
        for (name, stored) in [
            ("none.db", None),
            ("ask.db", Some(FirewallMode::AskToConnect)),
            ("block.db", Some(FirewallMode::BlockAll)),
        ] {
            let path = dir.path().join(name);
            {
                let conn = Connection::open(&path).unwrap();
                for m in &MIGRATIONS[..PIN_MODE_MIGRATION] {
                    conn.execute_batch(m).unwrap();
                }
                conn.pragma_update(None, "user_version", PIN_MODE_MIGRATION as i64)
                    .unwrap();
                if let Some(mode) = stored {
                    let st = FirewallState {
                        mode,
                        ..FirewallState::default()
                    };
                    conn.execute(
                        "INSERT INTO fw_state (key, value) VALUES ('state', ?1)",
                        [serde_json::to_string(&st).unwrap()],
                    )
                    .unwrap();
                }
            }
            let mut db = Db::open(&path).unwrap();
            assert_eq!(db.schema_version().unwrap(), MIGRATIONS.len() as i64);
            let want = stored.unwrap_or(FirewallMode::ClickToBlock);
            assert_eq!(db.load_fw_state().unwrap().mode, want, "{name}");
            assert_eq!(db.migrate().unwrap(), 0);
        }
    }

    /// 1.2.0 "Delete from the firewall": the app leaves the list and the known apps, keeps its
    /// usage, and comes back as a new app with its next traffic.
    #[test]
    fn deleted_app_is_hidden_until_it_sends_traffic_again() {
        let mut db = Db::open_in_memory().unwrap();
        db.upsert_app(&curl()).unwrap();
        fill(&mut db);
        let curl_path = r"c:\windows\system32\curl.exe";
        let usage_before = db.tier_rows(Tier::Minute, 0, i64::MAX).unwrap();
        assert!(db.known_app_paths().unwrap().iter().any(|p| p == curl_path));
        assert!(db.hide_app(curl_path).unwrap());
        assert!(!db.hide_app(r"c:\nope.exe").unwrap());
        assert!(db.list_apps().unwrap().iter().all(|a| a.path != curl_path));
        assert!(db.known_app_paths().unwrap().iter().all(|p| p != curl_path));
        let a = db.get_app(curl_path).unwrap().unwrap();
        assert_eq!(
            (a.sha256, a.size, a.mtime),
            (None, None, None),
            "identity forgotten"
        );
        assert_eq!(
            db.tier_rows(Tier::Minute, 0, i64::MAX).unwrap(),
            usage_before,
            "usage history stays"
        );
        // New traffic: back in the list, as a new app.
        let row = Row {
            ts: T0 + 600,
            key: key(curl_path, "93.184.216.34", Proto::Tcp, 443),
            bytes_in: 1,
            bytes_out: 1,
        };
        db.add_traffic(&[row], T0 + 600).unwrap();
        let back = db.list_apps().unwrap();
        let a = back
            .iter()
            .find(|a| a.path == curl_path)
            .expect("listed again");
        assert_eq!(a.first_seen, T0 + 600);
    }

    /// Migration 3: names stored under `::ffff:` keys by 0.1.0 move to the IPv4 host rows.
    #[test]
    fn migration_3_moves_mapped_host_names_to_ipv4_rows() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v2.db");
        {
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch(MIGRATIONS[0]).unwrap();
            conn.execute_batch(MIGRATIONS[1]).unwrap();
            conn.pragma_update(None, "user_version", 2).unwrap();
            conn.execute_batch(
                "INSERT INTO hosts (ip, hostname, name_source) VALUES
                   ('209.51.188.116', NULL, NULL),
                   ('::ffff:209.51.188.116', 'www.gnu.org', 'dns'),
                   ('1.1.1.1', 'one.one.one.one', 'dns'),
                   ('::ffff:1.1.1.1', 'other.example', 'dns');",
            )
            .unwrap();
        }
        let db = Db::open(&path).unwrap();
        assert_eq!(db.schema_version().unwrap(), MIGRATIONS.len() as i64);
        assert_eq!(
            db.hostname("209.51.188.116").unwrap().as_deref(),
            Some("www.gnu.org")
        );
        assert_eq!(
            db.hostname("1.1.1.1").unwrap().as_deref(),
            Some("one.one.one.one"),
            "an existing name is kept"
        );
    }

    #[test]
    fn u1_u2_u3_usage_queries_with_labels() {
        let mut db = Db::open_in_memory().unwrap();
        db.upsert_app(&curl()).unwrap();
        fill(&mut db);
        db.set_hostname("93.184.216.34", "example.com", "dns", T0)
            .unwrap();
        let q = |group, direction, net| UsageQuery {
            from: T0,
            to: T0 + HOUR,
            group,
            direction,
            net,
            app: None,
        };
        let r = db
            .usage(&q(UsageGroup::App, DirFilter::Both, NetFilter::Both))
            .unwrap();
        assert_eq!((r.total_in, r.total_out), (8050, 3140));
        assert_eq!(r.entries[0].key, r"c:\edge.exe");
        assert_eq!(r.entries[1].label.as_deref(), Some("curl"));
        let r = db
            .usage(&q(UsageGroup::Host, DirFilter::In, NetFilter::Wan))
            .unwrap();
        assert_eq!((r.total_in, r.total_out), (1050, 0));
        assert_eq!(r.entries[0].label.as_deref(), Some("example.com"));
        let r = db
            .usage(&q(UsageGroup::TrafficType, DirFilter::Both, NetFilter::Lan))
            .unwrap();
        assert_eq!(r.entries.len(), 1);
        assert_eq!(r.entries[0].key, TrafficType::Smb.name());
    }

    #[test]
    fn g2_db_graph_matches_pure_bucketing() {
        let mut db = Db::open_in_memory().unwrap();
        let mut acc = MinuteAccumulator::default();
        for (t, k, i, o) in samples(T0, 4 * HOUR) {
            acc.add(t, &k, i, o);
        }
        let minutes = acc.drain();
        db.add_traffic(&minutes, T0).unwrap();
        db.rollup(T0 + 5 * HOUR).unwrap();
        let end = T0 + 4 * HOUR - 1;
        for scale in [
            GraphScale::Hours3,
            GraphScale::Hours24,
            GraphScale::Week,
            GraphScale::Month,
        ] {
            let f = GraphFilter {
                traffic_type: Some(TrafficType::Https),
                ..Default::default()
            };
            assert_eq!(
                db.graph(scale, end, &f).unwrap(),
                graph_points(&minutes, end, scale, &f),
                "{scale:?}"
            );
        }
        let pts = db
            .graph(GraphScale::Hours3, end, &GraphFilter::default())
            .unwrap();
        assert_eq!(pts.len(), 180);
        assert!(pts.iter().all(|p| p.ts % MINUTE == 0));
    }

    #[test]
    fn a20_alert_list_read_unread_delete() {
        let mut db = Db::open_in_memory().unwrap();
        for i in 0..5 {
            let mut a = Alert {
                id: 0,
                ts: T0 + i,
                kind: if i % 2 == 0 {
                    AlertKind::FirstNetworkActivity
                } else {
                    AlertKind::InternetAccess
                },
                severity: if i % 2 == 0 {
                    Severity::Important
                } else {
                    Severity::Log
                },
                app: None,
                host: None,
                title: format!("t{i}"),
                body: "b".into(),
                data: serde_json::Value::Null,
                read: i % 2 == 1,
            };
            assert_eq!(db.insert_alert(&mut a).unwrap(), i + 1);
        }
        assert_eq!(db.unread_alerts().unwrap(), 3);
        let l = db
            .list_alerts(&AlertQuery {
                limit: 2,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(
            l.iter().map(|a| a.title.as_str()).collect::<Vec<_>>(),
            vec!["t4", "t3"],
            "newest first, paged"
        );
        let l = db
            .list_alerts(&AlertQuery {
                offset: 2,
                limit: 2,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(
            l.iter().map(|a| a.title.as_str()).collect::<Vec<_>>(),
            vec!["t2", "t1"],
            "second page"
        );
        let l = db
            .list_alerts(&AlertQuery {
                kind: Some(AlertKind::InternetAccess),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(l.len(), 2);
        let l = db
            .list_alerts(&AlertQuery {
                severity: Some(Severity::Important),
                unread_only: true,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(l.len(), 3);
        assert_eq!(db.mark_alerts(&AlertSel::Ids(vec![1, 3]), true).unwrap(), 2);
        assert_eq!(db.unread_alerts().unwrap(), 1);
        assert_eq!(db.mark_alerts(&AlertSel::All, false).unwrap(), 5);
        assert_eq!(db.unread_alerts().unwrap(), 5);
        assert_eq!(db.mark_alerts(&AlertSel::Ids(vec![]), true).unwrap(), 0);
        assert_eq!(db.delete_alerts(&AlertSel::Ids(vec![2])).unwrap(), 1);
        assert_eq!(db.list_alerts(&AlertQuery::default()).unwrap().len(), 4);
        assert_eq!(db.delete_alerts(&AlertSel::All).unwrap(), 4);
    }

    #[test]
    fn state_values_round_trip_beside_settings() {
        let mut db = Db::open_in_memory().unwrap();
        assert_eq!(db.get_state::<Vec<(i64, u32)>>("plan").unwrap(), None);
        db.set_state("plan", &vec![(10i64, 75u32), (10, 100)])
            .unwrap();
        db.set_state("plan", &vec![(20i64, 75u32)]).unwrap();
        assert_eq!(
            db.get_state::<Vec<(i64, u32)>>("plan").unwrap(),
            Some(vec![(20, 75)])
        );
        db.save_settings(&Settings::default()).unwrap();
        assert_eq!(db.load_settings().unwrap(), Settings::default());
    }

    #[test]
    fn clear_history_removes_old_traffic() {
        let mut db = Db::open_in_memory().unwrap();
        fill(&mut db);
        db.clear_history(T0 + 30).unwrap();
        assert_eq!(db.tier_rows(Tier::Minute, 0, i64::MAX).unwrap().len(), 2);
    }
}
