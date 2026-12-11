use rusqlite::{params, Connection};
use std::path::PathBuf;

#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct ScanRecord {
    pub id: i64,
    pub started_at: String,
    pub finished_at: String,
    pub target: String,
    pub files_scanned: i64,
    pub threats_found: i64,
    pub cancelled: bool,
}

pub struct History {
    conn: Connection,
}

impl History {
    pub fn open() -> rusqlite::Result<Self> {
        let path = db_path();
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let conn = Connection::open(&path)?;
        conn.execute_batch(
            r#"
            CREATE TABLE IF NOT EXISTS scans (
                id            INTEGER PRIMARY KEY AUTOINCREMENT,
                started_at    TEXT NOT NULL,
                finished_at   TEXT NOT NULL,
                target        TEXT NOT NULL,
                files_scanned INTEGER NOT NULL,
                threats_found INTEGER NOT NULL,
                cancelled     INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_scans_finished
                ON scans(finished_at DESC);
            "#,
        )?;
        Ok(Self { conn })
    }

    pub fn record_scan(
        &self,
        started_at: &str,
        finished_at: &str,
        target: &str,
        files_scanned: usize,
        threats_found: usize,
        cancelled: bool,
    ) -> rusqlite::Result<i64> {
        self.conn.execute(
            "INSERT INTO scans
                (started_at, finished_at, target, files_scanned, threats_found, cancelled)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                started_at,
                finished_at,
                target,
                files_scanned as i64,
                threats_found as i64,
                cancelled as i64,
            ],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    pub fn most_recent(&self) -> rusqlite::Result<Option<ScanRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, started_at, finished_at, target, files_scanned, threats_found, cancelled
             FROM scans ORDER BY finished_at DESC LIMIT 1",
        )?;
        let mut rows = stmt.query([])?;
        if let Some(r) = rows.next()? {
            Ok(Some(ScanRecord {
                id: r.get(0)?,
                started_at: r.get(1)?,
                finished_at: r.get(2)?,
                target: r.get(3)?,
                files_scanned: r.get(4)?,
                threats_found: r.get(5)?,
                cancelled: r.get::<_, i64>(6)? != 0,
            }))
        } else {
            Ok(None)
        }
    }

    #[allow(dead_code)]
    pub fn recent(&self, limit: u32) -> rusqlite::Result<Vec<ScanRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, started_at, finished_at, target, files_scanned, threats_found, cancelled
             FROM scans ORDER BY finished_at DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map([limit], |r| {
            Ok(ScanRecord {
                id: r.get(0)?,
                started_at: r.get(1)?,
                finished_at: r.get(2)?,
                target: r.get(3)?,
                files_scanned: r.get(4)?,
                threats_found: r.get(5)?,
                cancelled: r.get::<_, i64>(6)? != 0,
            })
        })?;
        rows.collect()
    }
}

fn db_path() -> PathBuf {
    let base = dirs::data_local_dir()
        .or_else(dirs::data_dir)
        .unwrap_or_else(|| PathBuf::from("."));
    base.join("rvscan").join("history.sqlite")
}

/// Format a UTC ISO-8601 timestamp into a friendly relative string.
/// e.g. "5 minutes ago", "2 hours ago", "3 days ago".
pub fn relative_time(iso: &str) -> String {
    let Ok(then) = chrono::DateTime::parse_from_rfc3339(iso) else {
        return iso.to_string();
    };
    let now = chrono::Utc::now();
    let secs = (now - then.with_timezone(&chrono::Utc)).num_seconds();

    if secs < 0 {
        return "just now".to_string();
    }
    if secs < 60 {
        return format!("{secs}s ago");
    }
    let mins = secs / 60;
    if mins < 60 {
        return format!("{mins}m ago");
    }
    let hours = mins / 60;
    if hours < 24 {
        return format!("{hours}h ago");
    }
    let days = hours / 24;
    if days < 30 {
        return format!("{days}d ago");
    }
    format!("{} months ago", days / 30)
}