//! SQLite data layer 100% compatible with the existing Python `settings.db` schema.
//!
//! Covers all 8 tables:
//! - `settings`, `audit_logs`, `web_sessions` (from `app.py`)
//! - `users`, `departments`, `user_departments`, `shares`, `share_permissions` (from `nas_modules/database.py`)

#![allow(dead_code, clippy::too_many_arguments)]

use chrono::Local;
use rand::Rng;
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use thiserror::Error;

use crate::auth::{hash_password, verify_password};

#[derive(Debug, Error)]
pub enum DbError {
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("database lock poisoned")]
    LockPoisoned,
    #[error("invalid argument: {0}")]
    InvalidArg(String),
}

pub type DbResult<T> = Result<T, DbError>;

pub fn access_rank(level: &str) -> u8 {
    match level {
        "none" => 0,
        "read" => 1,
        "read_upload" => 2,
        "full" => 3,
        _ => 0,
    }
}

pub fn now_timestamp() -> String {
    Local::now().format("%Y-%m-%d %H:%M:%S").to_string()
}

/// Idle timeout for Web Portal sessions (24 hours).
pub const SESSION_IDLE_HOURS: i64 = 24;
/// Absolute lifetime for Web Portal sessions (7 days).
pub const SESSION_ABSOLUTE_DAYS: i64 = 7;

fn generate_bootstrap_password() -> String {
    const CHARS: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
    let mut rng = rand::thread_rng();
    (0..16)
        .map(|_| CHARS[rng.gen_range(0..CHARS.len())] as char)
        .collect()
}

fn generate_numeric_pin() -> String {
    let mut rng = rand::thread_rng();
    loop {
        let pin: String = (0..8)
            .map(|_| char::from(b'0' + rng.gen_range(0..10)))
            .collect();
        if pin.chars().any(|c| c != pin.chars().next().unwrap_or(c)) {
            return pin;
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DepartmentRef {
    pub id: i64,
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Department {
    pub id: i64,
    pub name: String,
    pub description: String,
    pub created_at: String,
    pub member_count: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct User {
    pub id: i64,
    pub username: String,
    pub display_name: String,
    #[serde(skip_serializing)]
    pub password_hash: String,
    pub role: String,
    pub is_active: bool,
    pub can_download: bool,
    pub can_upload: bool,
    pub can_edit_delete: bool,
    pub can_share_link: bool,
    pub can_upload_link: bool,
    pub max_link_hours: i64,
    pub sync_samba: bool,
    pub created_at: String,
    pub departments: Vec<DepartmentRef>,
    pub department_ids: Vec<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SharePermission {
    pub id: i64,
    pub share_id: i64,
    pub subject_type: String,
    pub subject_id: i64,
    pub access_level: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Share {
    pub id: i64,
    pub name: String,
    pub path: String,
    pub description: String,
    pub enable_samba: bool,
    pub enable_web: bool,
    pub read_only: bool,
    pub browseable: bool,
    pub recycle_bin: bool,
    pub quota_gb: f64,
    pub created_at: String,
    pub permissions: Vec<SharePermission>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EffectiveShare {
    #[serde(flatten)]
    pub share: Share,
    pub access_level: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebSession {
    pub sid: String,
    pub user_id: i64,
    pub username: String,
    pub ip: String,
    pub device: String,
    pub created_at: String,
    pub last_seen: String,
    pub revoked: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditLogEntry {
    pub id: i64,
    pub ts: String,
    pub action: String,
    pub actor: String,
    pub ip: String,
    pub target: String,
    pub details: String,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DbStats {
    pub users: i64,
    pub departments: i64,
    pub shares: i64,
    pub active_sessions: i64,
}

#[derive(Clone)]
pub struct Database {
    conn: Arc<Mutex<Connection>>,
    path: Option<PathBuf>,
}

impl Database {
    pub fn open<P: AsRef<Path>>(path: P) -> DbResult<Self> {
        let path_buf = path.as_ref().to_path_buf();
        let conn = Connection::open(&path_buf)?;
        Self::configure_conn(&conn)?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
            path: Some(path_buf),
        })
    }

    pub fn open_in_memory() -> DbResult<Self> {
        let conn = Connection::open_in_memory()?;
        Self::configure_conn(&conn)?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
            path: None,
        })
    }

    fn configure_conn(conn: &Connection) -> DbResult<()> {
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA busy_timeout=5000;
             PRAGMA foreign_keys=ON;",
        )?;
        Ok(())
    }

    fn lock(&self) -> DbResult<std::sync::MutexGuard<'_, Connection>> {
        self.conn.lock().map_err(|_| DbError::LockPoisoned)
    }

    /// Creates a consistent standalone SQLite snapshot (including WAL contents).
    pub fn snapshot_to(&self, dest: &Path) -> DbResult<()> {
        let conn = self.lock()?;
        let dest_str = dest.to_string_lossy();
        conn.execute("VACUUM INTO ?1", params![dest_str.as_ref()])?;
        Ok(())
    }

    /// Initialize all 8 tables (idempotent) and seed defaults if empty.
    pub fn init_and_migrate(&self, default_shared_dir: &str, default_port: &str) -> DbResult<()> {
        let mut conn = self.lock()?;
        let tx = conn.transaction()?;
        tx.execute_batch(
            "
            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value TEXT
            );

            CREATE TABLE IF NOT EXISTS audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts TEXT NOT NULL,
                action TEXT NOT NULL,
                actor TEXT NOT NULL,
                ip TEXT NOT NULL,
                target TEXT DEFAULT '',
                details TEXT DEFAULT '',
                status TEXT DEFAULT 'success'
            );
            CREATE INDEX IF NOT EXISTS idx_audit_logs_ts ON audit_logs(id DESC);
            CREATE INDEX IF NOT EXISTS idx_audit_logs_action ON audit_logs(action);

            CREATE TABLE IF NOT EXISTS web_sessions (
                sid TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL,
                username TEXT NOT NULL,
                ip TEXT NOT NULL,
                device TEXT DEFAULT '',
                created_at TEXT NOT NULL,
                last_seen TEXT NOT NULL,
                revoked INTEGER DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                display_name TEXT NOT NULL DEFAULT '',
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'user',
                is_active INTEGER NOT NULL DEFAULT 1,
                can_download INTEGER NOT NULL DEFAULT 1,
                can_upload INTEGER NOT NULL DEFAULT 0,
                can_edit_delete INTEGER NOT NULL DEFAULT 0,
                can_share_link INTEGER NOT NULL DEFAULT 0,
                can_upload_link INTEGER NOT NULL DEFAULT 0,
                max_link_hours INTEGER NOT NULL DEFAULT 0,
                sync_samba INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS departments (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT UNIQUE NOT NULL,
                description TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS user_departments (
                user_id INTEGER NOT NULL,
                department_id INTEGER NOT NULL,
                PRIMARY KEY (user_id, department_id),
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
                FOREIGN KEY (department_id) REFERENCES departments(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS shares (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT UNIQUE NOT NULL,
                path TEXT NOT NULL,
                description TEXT NOT NULL DEFAULT '',
                enable_samba INTEGER NOT NULL DEFAULT 0,
                enable_web INTEGER NOT NULL DEFAULT 1,
                read_only INTEGER NOT NULL DEFAULT 0,
                browseable INTEGER NOT NULL DEFAULT 1,
                recycle_bin INTEGER NOT NULL DEFAULT 1,
                quota_gb REAL NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS share_permissions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                share_id INTEGER NOT NULL,
                subject_type TEXT NOT NULL,
                subject_id INTEGER NOT NULL,
                access_level TEXT NOT NULL DEFAULT 'read',
                UNIQUE (share_id, subject_type, subject_id),
                FOREIGN KEY (share_id) REFERENCES shares(id) ON DELETE CASCADE
            );
            ",
        )?;

        // Safe incremental column migration for older Python DBs
        let mut has_quota_col = false;
        {
            let mut stmt = tx.prepare("PRAGMA table_info(shares)")?;
            let cols = stmt.query_map([], |r| r.get::<_, String>(1))?;
            for c in cols.flatten() {
                if c == "quota_gb" {
                    has_quota_col = true;
                    break;
                }
            }
        }
        if !has_quota_col {
            tx.execute(
                "ALTER TABLE shares ADD COLUMN quota_gb REAL NOT NULL DEFAULT 0",
                [],
            )?;
        }

        // Upgrade untouched legacy default allowlist so common text/media files remain visible.
        let legacy_allowed =
            ".txt,.jpg,.png,.pdf,.exe,.dll,.mp4,.7z,.zip,.rar,.xls,.xlsx,.docx";
        let default_allowed = ".txt,.jpg,.jpeg,.png,.gif,.webp,.pdf,.exe,.dll,.mp4,.mov,.mkv,.avi,.webm,.mp3,.wav,.ogg,.flac,.7z,.zip,.rar,.xls,.xlsx,.docx,.md,.csv,.json,.log,.yml,.yaml,.ini,.conf";
        let existing_allowed: Option<String> = tx
            .query_row(
                "SELECT value FROM settings WHERE key = 'allowed_extensions'",
                [],
                |r| r.get(0),
            )
            .optional()?;
        if existing_allowed.as_deref().map(str::trim) == Some(legacy_allowed) {
            tx.execute(
                "UPDATE settings SET value = ?1 WHERE key = 'allowed_extensions'",
                params![default_allowed],
            )?;
        }

        // Seed default settings if empty
        let settings_count: i64 =
            tx.query_row("SELECT COUNT(*) FROM settings", [], |r| r.get(0))?;
        if settings_count == 0 {
            let defaults = [
                ("host", "0.0.0.0"),
                ("port", default_port),
                ("directory", default_shared_dir),
                ("upload_pin", ""),
                ("login_pin", ""),
                ("edit_pin", ""),
                ("allowed_extensions", default_allowed),
                ("tg_bot_token", ""),
                ("tg_chat_id", ""),
                ("tg_enabled", "False"),
                ("public_base_url", ""),
                ("beszel_url", ""),
                ("beszel_email", ""),
                ("beszel_password", ""),
            ];
            for (k, v) in defaults {
                tx.execute("INSERT INTO settings (key, value) VALUES (?1, ?2)", params![k, v])?;
            }
        }

        let configured_login_pin: String = tx
            .query_row(
                "SELECT value FROM settings WHERE key = 'login_pin'",
                [],
                |r| r.get(0),
            )
            .optional()?
            .unwrap_or_default();
        let mut bootstrap_lines: Vec<String> = Vec::new();
        let login_pin: String = if configured_login_pin.trim().is_empty() {
            let env_pw = std::env::var("WFS_INIT_PW").unwrap_or_default();
            let raw_pw = if !env_pw.trim().is_empty() {
                env_pw.trim().to_string()
            } else {
                let generated = generate_bootstrap_password();
                bootstrap_lines.push(format!("admin_password={}", generated));
                generated
            };
            let hashed = hash_password(&raw_pw);
            tx.execute(
                "INSERT INTO settings (key, value) VALUES ('login_pin', ?1)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                params![hashed],
            )?;
            hashed
        } else {
            configured_login_pin
        };
        // Replace empty or legacy default PINs (1234/5678) on fresh/upgraded databases.
        for (key, legacy_default) in [("upload_pin", "1234"), ("edit_pin", "5678")] {
            let current: String = tx
                .query_row(
                    "SELECT value FROM settings WHERE key = ?1",
                    params![key],
                    |r| r.get(0),
                )
                .optional()?
                .unwrap_or_default();
            if current.trim().is_empty() || verify_password(legacy_default, &current) {
                let raw_pin = generate_numeric_pin();
                let hashed = hash_password(&raw_pin);
                tx.execute(
                    "INSERT INTO settings (key, value) VALUES (?1, ?2)
                     ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    params![key, hashed],
                )?;
                bootstrap_lines.push(format!("{}={}", key, raw_pin));
            }
        }

        let configured_dir: String = tx
            .query_row(
                "SELECT value FROM settings WHERE key = 'directory'",
                [],
                |r| r.get(0),
            )
            .optional()?
            .unwrap_or_else(|| default_shared_dir.to_string());

        let now = now_timestamp();

        // Seed default admin account if missing
        let admin_exists: Option<i64> = tx
            .query_row("SELECT id FROM users WHERE username = 'admin'", [], |r| {
                r.get(0)
            })
            .optional()?;
        if admin_exists.is_none() {
            let pw_hash = if login_pin.starts_with("pbkdf2:")
                || login_pin.starts_with("scrypt:")
                || login_pin.starts_with("plain$")
            {
                login_pin.clone()
            } else {
                hash_password(&login_pin)
            };
            tx.execute(
                "INSERT INTO users (
                    username, display_name, password_hash, role, is_active,
                    can_download, can_upload, can_edit_delete, can_share_link,
                    can_upload_link, max_link_hours, sync_samba, created_at
                ) VALUES ('admin', 'Administrator', ?1, 'admin', 1, 1, 1, 1, 1, 1, 0, 0, ?2)",
                params![pw_hash, now],
            )?;
        }
        // Seed default Shared Root if shares table is empty
        let share_count: i64 = tx.query_row("SELECT COUNT(*) FROM shares", [], |r| r.get(0))?;
        if share_count == 0 && !configured_dir.is_empty() {
            tx.execute(
                "INSERT INTO shares (name, path, description, enable_samba, enable_web, read_only, browseable, recycle_bin, quota_gb, created_at)
                 VALUES ('Shared Root', '', 'Default shared storage root', 0, 1, 0, 1, 1, 0, ?1)",
                params![now],
            )?;
        }
        tx.commit()?;
        drop(conn);
        if !bootstrap_lines.is_empty() {
            if let Some(ref db_file) = self.path {
                let parent = db_file
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .map(PathBuf::from)
                    .unwrap_or_else(|| PathBuf::from("."));
                let cred_path = parent.join(".bootstrap_credentials");
                let content = format!(
                    "NoraNAS initial credentials - change them in Settings after first login\n{}\n",
                    bootstrap_lines.join("\n")
                );
                if std::fs::write(&cred_path, content).is_ok() {
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        let _ = std::fs::set_permissions(
                            &cred_path,
                            std::fs::Permissions::from_mode(0o600),
                        );
                    }
                    if !cfg!(test) {
                        eprintln!(
                            "NoraNAS: initial credentials saved to {} (mode 0600)",
                            cred_path.display()
                        );
                    }
                }
            } else if !cfg!(test) {
                for line in &bootstrap_lines {
                    eprintln!("NoraNAS: {}", line);
                }
            }
        }

        Ok(())
    }

    // -------------------------------------------------------------------------
    // Settings & Audit Logs
    // -------------------------------------------------------------------------

    pub fn get_setting(&self, key: &str, fallback: &str) -> DbResult<String> {
        let conn = self.lock()?;
        let val: Option<String> = conn
            .query_row(
                "SELECT value FROM settings WHERE key = ?1",
                params![key],
                |r| r.get(0),
            )
            .optional()?;
        Ok(val.unwrap_or_else(|| fallback.to_string()))
    }

    pub fn set_setting(&self, key: &str, value: &str) -> DbResult<()> {
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO settings (key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![key, value],
        )?;
        Ok(())
    }

    pub fn log_audit_event(
        &self,
        action: &str,
        actor: &str,
        ip: &str,
        target: &str,
        details: &str,
        status: &str,
    ) -> DbResult<()> {
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO audit_logs (ts, action, actor, ip, target, details, status)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![now_timestamp(), action, actor, ip, target, details, status],
        )?;
        Ok(())
    }

    pub fn stats(&self) -> DbResult<DbStats> {
        let conn = self.lock()?;
        let users = conn.query_row("SELECT COUNT(*) FROM users", [], |r| r.get(0))?;
        let departments = conn.query_row("SELECT COUNT(*) FROM departments", [], |r| r.get(0))?;
        let shares = conn.query_row("SELECT COUNT(*) FROM shares", [], |r| r.get(0))?;
        let active_sessions = conn.query_row(
            "SELECT COUNT(*) FROM web_sessions
             WHERE COALESCE(revoked, 0) = 0
               AND datetime(last_seen) >= datetime('now','localtime','-24 hours')
               AND datetime(created_at) >= datetime('now','localtime','-7 days')",
            [],
            |r| r.get(0),
        )?;
        Ok(DbStats {
            users,
            departments,
            shares,
            active_sessions,
        })
    }

    // -------------------------------------------------------------------------
    // Web Sessions
    // -------------------------------------------------------------------------

    pub fn register_web_session(
        &self,
        sid: &str,
        user_id: i64,
        username: &str,
        ip: &str,
        device: &str,
    ) -> DbResult<()> {
        let conn = self.lock()?;
        let now = now_timestamp();
        let short_device: String = device.chars().take(180).collect();
        // Purge revoked and expired sessions on each new login (idle 24h / absolute 7d).
        conn.execute(
            "DELETE FROM web_sessions
             WHERE COALESCE(revoked, 0) != 0
                OR datetime(last_seen) < datetime('now','localtime','-24 hours')
                OR datetime(created_at) < datetime('now','localtime','-7 days')",
            [],
        )?;
        conn.execute(
            "INSERT INTO web_sessions (sid, user_id, username, ip, device, created_at, last_seen, revoked)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6, 0)",
            params![sid, user_id, username, ip, short_device, now],
        )?;
        Ok(())
    }

    pub fn get_active_web_session(&self, sid: &str) -> DbResult<Option<WebSession>> {
        let conn = self.lock()?;
        let row = conn
            .query_row(
                "SELECT sid, user_id, username, ip, COALESCE(device, ''), created_at, last_seen, COALESCE(revoked, 0)
                 FROM web_sessions
                 WHERE sid = ?1
                   AND COALESCE(revoked, 0) = 0
                   AND datetime(last_seen) >= datetime('now','localtime','-24 hours')
                   AND datetime(created_at) >= datetime('now','localtime','-7 days')",
                params![sid],
                |r| {
                    Ok(WebSession {
                        sid: r.get(0)?,
                        user_id: r.get(1)?,
                        username: r.get(2)?,
                        ip: r.get(3)?,
                        device: r.get(4)?,
                        created_at: r.get(5)?,
                        last_seen: r.get(6)?,
                        revoked: r.get::<_, i64>(7)? != 0,
                    })
                },
            )
            .optional()?;
        Ok(row.filter(|s| !s.revoked))
    }

    pub fn touch_web_session(&self, sid: &str) -> DbResult<()> {
        let conn = self.lock()?;
        conn.execute(
            "UPDATE web_sessions SET last_seen = ?1 WHERE sid = ?2",
            params![now_timestamp(), sid],
        )?;
        Ok(())
    }

    pub fn revoke_web_session(&self, sid: &str) -> DbResult<()> {
        let conn = self.lock()?;
        conn.execute(
            "UPDATE web_sessions SET revoked = 1 WHERE sid = ?1",
            params![sid],
        )?;
        Ok(())
    }

    pub fn list_active_sessions(&self, limit: i64) -> DbResult<Vec<WebSession>> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(
            "SELECT sid, user_id, username, ip, COALESCE(device, ''), created_at, last_seen, COALESCE(revoked, 0)
             FROM web_sessions
             WHERE COALESCE(revoked, 0) = 0
               AND datetime(last_seen) >= datetime('now','localtime','-24 hours')
               AND datetime(created_at) >= datetime('now','localtime','-7 days')
             ORDER BY last_seen DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit], |r| {
            Ok(WebSession {
                sid: r.get(0)?,
                user_id: r.get(1)?,
                username: r.get(2)?,
                ip: r.get(3)?,
                device: r.get(4)?,
                created_at: r.get(5)?,
                last_seen: r.get(6)?,
                revoked: r.get::<_, i64>(7)? != 0,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn revoke_other_sessions(&self, current_sid: &str) -> DbResult<usize> {
        let conn = self.lock()?;
        let count = conn.execute(
            "UPDATE web_sessions SET revoked = 1 WHERE revoked = 0 AND sid != ?1",
            params![current_sid],
        )?;
        Ok(count)
    }

    pub fn list_recent_audit_logs(&self, limit: i64) -> DbResult<Vec<AuditLogEntry>> {
        self.query_audit_logs("ALL", "", limit).map(|(rows, _)| rows)
    }

    pub fn query_audit_logs(
        &self,
        action_filter: &str,
        search_q: &str,
        limit: i64,
    ) -> DbResult<(Vec<AuditLogEntry>, i64)> {
        let conn = self.lock()?;
        let act = action_filter.trim().to_uppercase();
        let q = search_q.trim().to_lowercase();
        let max_rows = limit.clamp(1, 2000) as usize;

        let map_row = |r: &rusqlite::Row<'_>| -> rusqlite::Result<AuditLogEntry> {
            Ok(AuditLogEntry {
                id: r.get(0)?,
                ts: r.get(1)?,
                action: r.get(2)?,
                actor: r.get(3)?,
                ip: r.get(4)?,
                target: r.get(5)?,
                details: r.get(6)?,
                status: r.get(7)?,
            })
        };

        let mut matched = Vec::with_capacity(max_rows.min(256));
        let mut total: i64 = 0;

        let (sql, exact_act): (&str, Option<&str>) = if act.is_empty() || act == "ALL" {
            (
                "SELECT id, ts, action, actor, ip, COALESCE(target, ''), COALESCE(details, ''), COALESCE(status, 'success')
                 FROM audit_logs ORDER BY id DESC",
                None,
            )
        } else if act == "LINK" {
            (
                "SELECT id, ts, action, actor, ip, COALESCE(target, ''), COALESCE(details, ''), COALESCE(status, 'success')
                 FROM audit_logs WHERE UPPER(action) LIKE 'LINK%' ORDER BY id DESC",
                None,
            )
        } else {
            (
                "SELECT id, ts, action, actor, ip, COALESCE(target, ''), COALESCE(details, ''), COALESCE(status, 'success')
                 FROM audit_logs WHERE UPPER(action) = ?1 ORDER BY id DESC",
                Some(act.as_str()),
            )
        };

        let mut stmt = conn.prepare(sql)?;
        let rows = match exact_act {
            Some(a) => stmt.query_map(params![a], map_row)?,
            None => stmt.query_map([], map_row)?,
        };

        for r in rows {
            let entry = r?;
            if !q.is_empty() {
                let hit = entry.target.to_lowercase().contains(&q)
                    || entry.details.to_lowercase().contains(&q)
                    || entry.ip.to_lowercase().contains(&q)
                    || entry.actor.to_lowercase().contains(&q)
                    || entry.action.to_lowercase().contains(&q);
                if !hit {
                    continue;
                }
            }
            total += 1;
            if matched.len() < max_rows {
                matched.push(entry);
            }
        }
        Ok((matched, total))
    }

    pub fn clear_audit_logs(&self) -> DbResult<()> {
        let conn = self.lock()?;
        conn.execute("DELETE FROM audit_logs", [])?;
        Ok(())
    }

    pub fn last_audit_event_for_target(&self, raw_path: &str) -> DbResult<Option<AuditLogEntry>> {
        let conn = self.lock()?;
        let with_slash = format!("/{}", raw_path.trim_start_matches('/'));
        let without_slash = raw_path.trim_start_matches('/').to_string();
        let row = conn
            .query_row(
                "SELECT id, ts, action, actor, ip, COALESCE(target, ''), COALESCE(details, ''), COALESCE(status, 'success')
                 FROM audit_logs WHERE target = ?1 OR target = ?2 ORDER BY id DESC LIMIT 1",
                params![with_slash, without_slash],
                |r| {
                    Ok(AuditLogEntry {
                        id: r.get(0)?,
                        ts: r.get(1)?,
                        action: r.get(2)?,
                        actor: r.get(3)?,
                        ip: r.get(4)?,
                        target: r.get(5)?,
                        details: r.get(6)?,
                        status: r.get(7)?,
                    })
                },
            )
            .optional()?;
        Ok(row)
    }

    // -------------------------------------------------------------------------
    // Users
    // -------------------------------------------------------------------------

    pub fn get_user_by_id(&self, user_id: i64) -> DbResult<Option<User>> {
        let conn = self.lock()?;
        Self::fetch_user_by_id(&conn, user_id)
    }

    pub fn get_user_by_username(&self, username: &str) -> DbResult<Option<User>> {
        let trimmed = username.trim();
        if trimmed.is_empty() {
            return Ok(None);
        }
        let conn = self.lock()?;
        let id: Option<i64> = conn
            .query_row(
                "SELECT id FROM users WHERE LOWER(username) = LOWER(?1)",
                params![trimmed],
                |r| r.get(0),
            )
            .optional()?;
        match id {
            Some(uid) => Self::fetch_user_by_id(&conn, uid),
            None => Ok(None),
        }
    }

    fn fetch_user_by_id(conn: &Connection, user_id: i64) -> DbResult<Option<User>> {
        let user_opt = conn
            .query_row(
                "SELECT id, username, display_name, password_hash, role, is_active,
                        can_download, can_upload, can_edit_delete, can_share_link,
                        can_upload_link, max_link_hours, sync_samba, created_at
                 FROM users WHERE id = ?1",
                params![user_id],
                |r| {
                    Ok(User {
                        id: r.get(0)?,
                        username: r.get(1)?,
                        display_name: r.get(2)?,
                        password_hash: r.get(3)?,
                        role: r.get(4)?,
                        is_active: r.get::<_, i64>(5)? != 0,
                        can_download: r.get::<_, i64>(6)? != 0,
                        can_upload: r.get::<_, i64>(7)? != 0,
                        can_edit_delete: r.get::<_, i64>(8)? != 0,
                        can_share_link: r.get::<_, i64>(9)? != 0,
                        can_upload_link: r.get::<_, i64>(10)? != 0,
                        max_link_hours: r.get(11)?,
                        sync_samba: r.get::<_, i64>(12)? != 0,
                        created_at: r.get(13)?,
                        departments: Vec::new(),
                        department_ids: Vec::new(),
                    })
                },
            )
            .optional()?;

        let mut user = match user_opt {
            Some(u) => u,
            None => return Ok(None),
        };

        let mut stmt = conn.prepare(
            "SELECT d.id, d.name FROM departments d
             JOIN user_departments ud ON ud.department_id = d.id
             WHERE ud.user_id = ?1
             ORDER BY LOWER(d.name)",
        )?;
        let rows = stmt.query_map(params![user_id], |r| {
            Ok(DepartmentRef {
                id: r.get(0)?,
                name: r.get(1)?,
            })
        })?;
        for dept in rows {
            let d = dept?;
            user.department_ids.push(d.id);
            user.departments.push(d);
        }

        Ok(Some(user))
    }

    pub fn create_user_full(
        &self,
        username: &str,
        raw_password: &str,
        display_name: &str,
        role: &str,
        is_active: bool,
        can_download: bool,
        can_upload: bool,
        can_edit_delete: bool,
        can_share_link: bool,
        can_upload_link: bool,
        max_link_hours: i64,
        sync_samba: bool,
        department_ids: &[i64],
    ) -> DbResult<User> {
        let clean_username = username.trim().to_lowercase();
        if clean_username.is_empty() {
            return Err(DbError::InvalidArg("username cannot be empty".into()));
        }
        let clean_role = if role == "admin" { "admin" } else { "user" };
        let clean_display = if display_name.trim().is_empty() {
            clean_username.clone()
        } else {
            display_name.trim().to_string()
        };
        let is_admin = clean_role == "admin";
        let pw_hash = hash_password(raw_password);
        let now = now_timestamp();

        let mut conn = self.lock()?;
        let tx = conn.transaction()?;
        tx.execute(
            "INSERT INTO users (
                username, display_name, password_hash, role, is_active,
                can_download, can_upload, can_edit_delete, can_share_link,
                can_upload_link, max_link_hours, sync_samba, created_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
            params![
                clean_username,
                clean_display,
                pw_hash,
                clean_role,
                if is_active { 1 } else { 0 },
                if is_admin || can_download { 1 } else { 0 },
                if is_admin || can_upload { 1 } else { 0 },
                if is_admin || can_edit_delete { 1 } else { 0 },
                if is_admin || can_share_link { 1 } else { 0 },
                if is_admin || can_upload_link { 1 } else { 0 },
                if is_admin { 0 } else { max_link_hours.max(0) },
                if sync_samba { 1 } else { 0 },
                now
            ],
        )?;
        let user_id = tx.last_insert_rowid();
        for &did in department_ids {
            let _ = tx.execute(
                "INSERT OR IGNORE INTO user_departments (user_id, department_id) VALUES (?1, ?2)",
                params![user_id, did],
            );
        }
        let user = Self::fetch_user_by_id(&tx, user_id)?
            .ok_or_else(|| DbError::InvalidArg("newly created user not found".into()))?;
        tx.commit()?;
        Ok(user)
    }

    pub fn list_users(&self) -> DbResult<Vec<User>> {
        let conn = self.lock()?;
        let mut dept_map: HashMap<i64, Vec<DepartmentRef>> = HashMap::new();
        {
            let mut stmt = conn.prepare(
                "SELECT ud.user_id, d.id, d.name FROM user_departments ud
                 JOIN departments d ON d.id = ud.department_id
                 ORDER BY LOWER(d.name)",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    DepartmentRef {
                        id: r.get(1)?,
                        name: r.get(2)?,
                    },
                ))
            })?;
            for row in rows {
                let (uid, dref) = row?;
                dept_map.entry(uid).or_default().push(dref);
            }
        }

        let mut stmt = conn.prepare(
            "SELECT id, username, display_name, password_hash, role, is_active,
                    can_download, can_upload, can_edit_delete, can_share_link,
                    can_upload_link, max_link_hours, sync_samba, created_at
             FROM users ORDER BY role ASC, LOWER(username) ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(User {
                id: r.get(0)?,
                username: r.get(1)?,
                display_name: r.get(2)?,
                password_hash: r.get(3)?,
                role: r.get(4)?,
                is_active: r.get::<_, i64>(5)? != 0,
                can_download: r.get::<_, i64>(6)? != 0,
                can_upload: r.get::<_, i64>(7)? != 0,
                can_edit_delete: r.get::<_, i64>(8)? != 0,
                can_share_link: r.get::<_, i64>(9)? != 0,
                can_upload_link: r.get::<_, i64>(10)? != 0,
                max_link_hours: r.get(11)?,
                sync_samba: r.get::<_, i64>(12)? != 0,
                created_at: r.get(13)?,
                departments: Vec::new(),
                department_ids: Vec::new(),
            })
        })?;

        let mut out = Vec::new();
        for row in rows {
            let mut u = row?;
            if let Some(depts) = dept_map.remove(&u.id) {
                u.department_ids = depts.iter().map(|d| d.id).collect();
                u.departments = depts;
            }
            out.push(u);
        }
        Ok(out)
    }

    pub fn update_user(
        &self,
        user_id: i64,
        display_name: Option<String>,
        new_password: Option<String>,
        role: Option<String>,
        is_active: Option<bool>,
        can_download: Option<bool>,
        can_upload: Option<bool>,
        can_edit_delete: Option<bool>,
        can_share_link: Option<bool>,
        can_upload_link: Option<bool>,
        max_link_hours: Option<i64>,
        sync_samba: Option<bool>,
        department_ids: Option<Vec<i64>>,
    ) -> DbResult<Option<User>> {
        let mut conn = self.lock()?;
        let tx = conn.transaction()?;
        let existing = match Self::fetch_user_by_id(&tx, user_id)? {
            Some(u) => u,
            None => return Ok(None),
        };
        let is_root_admin = existing.username.eq_ignore_ascii_case("admin");
        let final_role = if is_root_admin {
            "admin".to_string()
        } else {
            match role.as_deref() {
                Some("admin") => "admin".to_string(),
                Some("user") => "user".to_string(),
                _ => existing.role.clone(),
            }
        };
        let is_admin = final_role == "admin";
        let final_active = if is_root_admin {
            true
        } else {
            is_active.unwrap_or(existing.is_active)
        };
        let final_display = display_name
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or(existing.display_name);
        let pw_changed = new_password
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty());
        let final_pw = match new_password.map(|s| s.trim().to_string()) {
            Some(p) if !p.is_empty() => hash_password(&p),
            _ => existing.password_hash,
        };

        tx.execute(
            "UPDATE users SET
                display_name=?1, password_hash=?2, role=?3, is_active=?4,
                can_download=?5, can_upload=?6, can_edit_delete=?7, can_share_link=?8,
                can_upload_link=?9, max_link_hours=?10, sync_samba=?11
             WHERE id=?12",
            params![
                final_display,
                final_pw,
                final_role,
                if final_active { 1 } else { 0 },
                if is_admin || can_download.unwrap_or(existing.can_download) { 1 } else { 0 },
                if is_admin || can_upload.unwrap_or(existing.can_upload) { 1 } else { 0 },
                if is_admin || can_edit_delete.unwrap_or(existing.can_edit_delete) { 1 } else { 0 },
                if is_admin || can_share_link.unwrap_or(existing.can_share_link) { 1 } else { 0 },
                if is_admin || can_upload_link.unwrap_or(existing.can_upload_link) { 1 } else { 0 },
                if is_admin { 0 } else { max_link_hours.unwrap_or(existing.max_link_hours).max(0) },
                if sync_samba.unwrap_or(existing.sync_samba) { 1 } else { 0 },
                user_id
            ],
        )?;

        if is_root_admin && pw_changed {
            tx.execute(
                "INSERT INTO settings (key, value) VALUES ('login_pin', ?1)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                params![final_pw],
            )?;
        }

        if !final_active {
            tx.execute(
                "UPDATE web_sessions SET revoked = 1 WHERE user_id = ?1",
                params![user_id],
            )?;
        }

        if let Some(dids) = department_ids {
            tx.execute("DELETE FROM user_departments WHERE user_id = ?1", params![user_id])?;
            let mut assigned = 0usize;
            for did in dids {
                if let Ok(n) = tx.execute(
                    "INSERT OR IGNORE INTO user_departments (user_id, department_id) VALUES (?1, ?2)",
                    params![user_id, did],
                ) {
                    assigned += n;
                }
            }
            if assigned > 0 {
                tx.execute(
                    "DELETE FROM share_permissions WHERE subject_type = 'user' AND subject_id = ?1",
                    params![user_id],
                )?;
            }
        }

        let updated = Self::fetch_user_by_id(&tx, user_id)?;
        tx.commit()?;
        Ok(updated)
    }

    pub fn update_admin_password_sync(&self, raw_or_hashed: &str) -> DbResult<()> {
        let pw_hash = hash_password(raw_or_hashed);
        if pw_hash.is_empty() {
            return Ok(());
        }
        let conn = self.lock()?;
        conn.execute(
            "UPDATE users SET password_hash = ?1 WHERE username = 'admin'",
            params![pw_hash],
        )?;
        Ok(())
    }

    pub fn delete_user(&self, user_id: i64) -> DbResult<bool> {
        let mut conn = self.lock()?;
        let tx = conn.transaction()?;
        let uname: Option<String> = tx
            .query_row("SELECT username FROM users WHERE id = ?1", params![user_id], |r| {
                r.get(0)
            })
            .optional()?;
        match uname {
            Some(u) if !u.eq_ignore_ascii_case("admin") => {
                tx.execute(
                    "DELETE FROM share_permissions WHERE subject_type = 'user' AND subject_id = ?1",
                    params![user_id],
                )?;
                tx.execute(
                    "DELETE FROM web_sessions WHERE user_id = ?1",
                    params![user_id],
                )?;
                tx.execute("DELETE FROM users WHERE id = ?1", params![user_id])?;
                tx.commit()?;
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    pub fn list_departments(&self) -> DbResult<Vec<Department>> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(
            "SELECT d.id, d.name, d.description, d.created_at,
                    (SELECT COUNT(*) FROM user_departments ud WHERE ud.department_id = d.id) AS member_count
             FROM departments d ORDER BY LOWER(d.name) ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(Department {
                id: r.get(0)?,
                name: r.get(1)?,
                description: r.get(2)?,
                created_at: r.get(3)?,
                member_count: r.get(4)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn update_department(
        &self,
        dept_id: i64,
        name: &str,
        description: &str,
    ) -> DbResult<Option<Department>> {
        let conn = self.lock()?;
        let updated = conn.execute(
            "UPDATE departments SET name = ?1, description = ?2 WHERE id = ?3",
            params![name.trim(), description.trim(), dept_id],
        )?;
        if updated == 0 {
            return Ok(None);
        }
        let row = conn
            .query_row(
                "SELECT d.id, d.name, d.description, d.created_at,
                        (SELECT COUNT(*) FROM user_departments ud WHERE ud.department_id = d.id)
                 FROM departments d WHERE d.id = ?1",
                params![dept_id],
                |r| {
                    Ok(Department {
                        id: r.get(0)?,
                        name: r.get(1)?,
                        description: r.get(2)?,
                        created_at: r.get(3)?,
                        member_count: r.get(4)?,
                    })
                },
            )
            .optional()?;
        Ok(row)
    }

    pub fn delete_department(&self, dept_id: i64) -> DbResult<bool> {
        let conn = self.lock()?;
        conn.execute(
            "DELETE FROM share_permissions WHERE subject_type = 'department' AND subject_id = ?1",
            params![dept_id],
        )?;
        let n = conn.execute("DELETE FROM departments WHERE id = ?1", params![dept_id])?;
        Ok(n > 0)
    }

    pub fn update_share(
        &self,
        share_id: i64,
        name: Option<String>,
        path: Option<String>,
        description: Option<String>,
        enable_samba: Option<bool>,
        enable_web: Option<bool>,
        read_only: Option<bool>,
        browseable: Option<bool>,
        recycle_bin: Option<bool>,
        quota_gb: Option<f64>,
    ) -> DbResult<Option<Share>> {
        let mut conn = self.lock()?;
        let tx = conn.transaction()?;
        let all = Self::list_shares_conn(&tx)?;
        let Some(existing) = all.into_iter().find(|s| s.id == share_id) else {
            return Ok(None);
        };
        let final_name = name
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or(existing.name);
        let final_path = path
            .map(|p| p.replace('\\', "/").trim_matches('/').to_string())
            .unwrap_or(existing.path);
        let final_desc = description
            .map(|d| d.trim().to_string())
            .unwrap_or(existing.description);
        let final_quota = quota_gb
            .filter(|q| q.is_finite())
            .unwrap_or(existing.quota_gb)
            .max(0.0);

        tx.execute(
            "UPDATE shares SET name=?1, path=?2, description=?3, enable_samba=?4, enable_web=?5,
                               read_only=?6, browseable=?7, recycle_bin=?8, quota_gb=?9
             WHERE id=?10",
            params![
                final_name,
                final_path,
                final_desc,
                if enable_samba.unwrap_or(existing.enable_samba) { 1 } else { 0 },
                if enable_web.unwrap_or(existing.enable_web) { 1 } else { 0 },
                if read_only.unwrap_or(existing.read_only) { 1 } else { 0 },
                if browseable.unwrap_or(existing.browseable) { 1 } else { 0 },
                if recycle_bin.unwrap_or(existing.recycle_bin) { 1 } else { 0 },
                final_quota,
                share_id
            ],
        )?;
        let updated = Self::list_shares_conn(&tx)?
            .into_iter()
            .find(|s| s.id == share_id);
        tx.commit()?;
        Ok(updated)
    }

    pub fn delete_share(&self, share_id: i64) -> DbResult<bool> {
        let mut conn = self.lock()?;
        let tx = conn.transaction()?;
        tx.execute(
            "DELETE FROM share_permissions WHERE share_id = ?1",
            params![share_id],
        )?;
        let n = tx.execute("DELETE FROM shares WHERE id = ?1", params![share_id])?;
        tx.commit()?;
        Ok(n > 0)
    }

    /// Remove share records whose folder was deleted at or below `rel_path`.
    /// Returns the number of removed shares.
    pub fn purge_shares_under_path(&self, rel_path: &str) -> DbResult<usize> {
        let rel = rel_path
            .replace('\\', "/")
            .trim_matches('/')
            .to_string();
        if rel.is_empty() {
            return Ok(0);
        }
        let mut conn = self.lock()?;
        let tx = conn.transaction()?;
        let targets: Vec<i64> = Self::list_shares_conn(&tx)?
            .into_iter()
            .filter(|sh| {
                let p = sh.path.replace('\\', "/").trim_matches('/').to_string();
                !p.is_empty() && (p == rel || p.starts_with(&format!("{}/", rel)))
            })
            .map(|sh| sh.id)
            .collect();
        let mut removed = 0usize;
        for id in targets {
            tx.execute(
                "DELETE FROM share_permissions WHERE share_id = ?1",
                params![id],
            )?;
            let n = tx.execute("DELETE FROM shares WHERE id = ?1", params![id])?;
            if n > 0 {
                removed += 1;
            }
        }
        tx.commit()?;
        Ok(removed)
    }

    pub fn create_user(
        &self,
        username: &str,
        raw_password: &str,
        display_name: &str,
        role: &str,
        department_ids: &[i64],
    ) -> DbResult<User> {
        let is_admin = role == "admin";
        self.create_user_full(
            username,
            raw_password,
            display_name,
            role,
            true,
            true,
            is_admin,
            is_admin,
            is_admin,
            is_admin,
            0,
            false,
            department_ids,
        )
    }

    // -------------------------------------------------------------------------
    // Departments, Shares & ACL Permissions
    // -------------------------------------------------------------------------

    pub fn create_department(&self, name: &str, description: &str) -> DbResult<Department> {
        let clean_name = name.trim();
        if clean_name.is_empty() {
            return Err(DbError::InvalidArg("department name cannot be empty".into()));
        }
        let now = now_timestamp();
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO departments (name, description, created_at) VALUES (?1, ?2, ?3)",
            params![clean_name, description.trim(), now],
        )?;
        let id = conn.last_insert_rowid();
        Ok(Department {
            id,
            name: clean_name.to_string(),
            description: description.trim().to_string(),
            created_at: now,
            member_count: 0,
        })
    }

    pub fn create_share(
        &self,
        name: &str,
        rel_path: &str,
        description: &str,
        enable_web: bool,
        read_only: bool,
    ) -> DbResult<Share> {
        let clean_name = name.trim();
        if clean_name.is_empty() {
            return Err(DbError::InvalidArg("share name cannot be empty".into()));
        }
        let clean_path = rel_path.replace('\\', "/").trim_matches('/').to_string();
        let now = now_timestamp();
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO shares (name, path, description, enable_samba, enable_web, read_only, browseable, recycle_bin, quota_gb, created_at)
             VALUES (?1, ?2, ?3, 0, ?4, ?5, 1, 1, 0, ?6)",
            params![
                clean_name,
                clean_path,
                description.trim(),
                if enable_web { 1 } else { 0 },
                if read_only { 1 } else { 0 },
                now
            ],
        )?;
        let id = conn.last_insert_rowid();
        Ok(Share {
            id,
            name: clean_name.to_string(),
            path: clean_path,
            description: description.trim().to_string(),
            enable_samba: false,
            enable_web,
            read_only,
            browseable: true,
            recycle_bin: true,
            quota_gb: 0.0,
            created_at: now,
            permissions: Vec::new(),
        })
    }

    pub fn set_share_permission(
        &self,
        share_id: i64,
        subject_type: &str,
        subject_id: i64,
        access_level: &str,
    ) -> DbResult<()> {
        if subject_type != "department" && subject_type != "user" {
            return Err(DbError::InvalidArg("Invalid subject_type".into()));
        }
        if !matches!(access_level, "none" | "read" | "read_upload" | "full") {
            return Err(DbError::InvalidArg("Invalid access_level".into()));
        }
        let conn = self.lock()?;
        if access_level == "none" {
            conn.execute(
                "DELETE FROM share_permissions WHERE share_id=?1 AND subject_type=?2 AND subject_id=?3",
                params![share_id, subject_type, subject_id],
            )?;
        } else {
            conn.execute(
                "INSERT INTO share_permissions (share_id, subject_type, subject_id, access_level)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(share_id, subject_type, subject_id) DO UPDATE SET access_level = excluded.access_level",
                params![share_id, subject_type, subject_id, access_level],
            )?;
        }
        Ok(())
    }

    pub fn list_shares(&self) -> DbResult<Vec<Share>> {
        let conn = self.lock()?;
        Self::list_shares_conn(&conn)
    }

    fn list_shares_conn(conn: &Connection) -> DbResult<Vec<Share>> {
        let mut perm_map: HashMap<i64, Vec<SharePermission>> = HashMap::new();
        {
            let mut stmt = conn.prepare(
                "SELECT id, share_id, subject_type, subject_id, access_level FROM share_permissions",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok(SharePermission {
                    id: r.get(0)?,
                    share_id: r.get(1)?,
                    subject_type: r.get(2)?,
                    subject_id: r.get(3)?,
                    access_level: r.get(4)?,
                })
            })?;
            for p in rows {
                let perm = p?;
                perm_map.entry(perm.share_id).or_default().push(perm);
            }
        }

        let mut stmt = conn.prepare(
            "SELECT id, name, path, description, enable_samba, enable_web, read_only, browseable, recycle_bin, COALESCE(quota_gb, 0), created_at
             FROM shares ORDER BY LOWER(name) ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            let id: i64 = r.get(0)?;
            Ok(Share {
                id,
                name: r.get(1)?,
                path: r.get(2)?,
                description: r.get(3)?,
                enable_samba: r.get::<_, i64>(4)? != 0,
                enable_web: r.get::<_, i64>(5)? != 0,
                read_only: r.get::<_, i64>(6)? != 0,
                browseable: r.get::<_, i64>(7)? != 0,
                recycle_bin: r.get::<_, i64>(8)? != 0,
                quota_gb: r.get(9)?,
                created_at: r.get(10)?,
                permissions: Vec::new(),
            })
        })?;

        let mut out = Vec::new();
        for row in rows {
            let mut share = row?;
            if let Some(perms) = perm_map.remove(&share.id) {
                share.permissions = perms;
            }
            out.push(share);
        }
        Ok(out)
    }

    /// Mirrors `get_effective_shares_for_user` in `nas_modules/database.py`:
    /// - Admins get `full` (or `read` if `read_only`) on all `enable_web` shares.
    /// - Users in >=1 department follow Department ACL strictly (no direct user bypass).
    /// - Users without a department follow direct `user` ACL entries.
    pub fn get_effective_shares_for_user(&self, user: &User) -> DbResult<Vec<EffectiveShare>> {
        let shares = self.list_shares()?;
        if !user.is_active {
            return Ok(Vec::new());
        }
        if user.role == "admin" {
            return Ok(shares
                .into_iter()
                .filter(|s| s.enable_web)
                .map(|s| {
                    let level = if s.read_only { "read" } else { "full" }.to_string();
                    EffectiveShare {
                        share: s,
                        access_level: level,
                    }
                })
                .collect());
        }

        let dept_ids: HashSet<i64> = user.department_ids.iter().copied().collect();
        let has_depts = !dept_ids.is_empty();
        let mut out = Vec::new();

        for s in shares {
            if !s.enable_web {
                continue;
            }
            let mut best = "none";
            for p in &s.permissions {
                let matched = if has_depts {
                    p.subject_type == "department" && dept_ids.contains(&p.subject_id)
                } else {
                    p.subject_type == "user" && p.subject_id == user.id
                };
                if matched && access_rank(&p.access_level) > access_rank(best) {
                    best = p.access_level.as_str();
                }
            }
            if best != "none" {
                let effective = if s.read_only && access_rank(best) > access_rank("read") {
                    "read".to_string()
                } else {
                    best.to_string()
                };
                out.push(EffectiveShare {
                    share: s,
                    access_level: effective,
                });
            }
        }

        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::verify_password;

    #[test]
    fn init_seeds_admin_and_root_share() {
        let db = Database::open_in_memory().unwrap();
        db.init_and_migrate("shared_files", "5001").unwrap();

        let admin = db.get_user_by_username("admin").unwrap().expect("admin seeded");
        assert_eq!(admin.role, "admin");
        assert!(!verify_password("4321", &admin.password_hash));
        db.update_admin_password_sync(&hash_password("TestAdminPass1"))
            .unwrap();
        let admin = db.get_user_by_username("admin").unwrap().expect("admin seeded");
        assert!(verify_password("TestAdminPass1", &admin.password_hash));

        let shares = db.list_shares().unwrap();
        assert_eq!(shares.len(), 1);
        assert_eq!(shares[0].name, "Shared Root");
    }

    #[test]
    fn purge_shares_under_deleted_folder() {
        let db = Database::open_in_memory().unwrap();
        db.init_and_migrate("shared_files", "5001").unwrap();
        let finance = db
            .create_share("Finance", "Finance", "", true, false)
            .unwrap();
        let nested = db
            .create_share("FinanceDocs", "Finance/Docs", "", true, false)
            .unwrap();
        let other = db
            .create_share("Others", "Finance2", "", true, false)
            .unwrap();
        let removed = db.purge_shares_under_path("/Finance/").unwrap();
        assert_eq!(removed, 2);
        let left = db.list_shares().unwrap();
        assert!(left.iter().all(|s| s.id != finance.id && s.id != nested.id));
        assert!(left.iter().any(|s| s.id == other.id));
    }

    #[test]
    fn strict_department_acl_blocks_direct_user_bypass() {
        let db = Database::open_in_memory().unwrap();
        db.init_and_migrate("shared_files", "5001").unwrap();

        let finance = db.create_department("Finance", "").unwrap();
        let alice = db
            .create_user("alice", "secret123", "Alice", "user", &[finance.id])
            .unwrap();

        let hr_share = db.create_share("HR", "HR", "", true, false).unwrap();
        let fin_share = db
            .create_share("Finance", "Finance", "", true, false)
            .unwrap();

        // Direct user grant on HR must be ignored because Alice belongs to a department
        db.set_share_permission(hr_share.id, "user", alice.id, "full")
            .unwrap();
        // Department grant on Finance must apply
        db.set_share_permission(fin_share.id, "department", finance.id, "read_upload")
            .unwrap();

        let eff = db.get_effective_shares_for_user(&alice).unwrap();
        assert_eq!(eff.len(), 1);
        assert_eq!(eff[0].share.name, "Finance");
        assert_eq!(eff[0].access_level, "read_upload");
    }

    #[test]
    fn web_session_register_and_revoke() {
        let db = Database::open_in_memory().unwrap();
        db.init_and_migrate("shared_files", "5001").unwrap();
        let admin = db.get_user_by_username("admin").unwrap().unwrap();

        db.register_web_session("sid-123", admin.id, &admin.username, "127.0.0.1", "TestUA")
            .unwrap();
        assert!(db.get_active_web_session("sid-123").unwrap().is_some());

        db.revoke_web_session("sid-123").unwrap();
        assert!(db.get_active_web_session("sid-123").unwrap().is_none());

        // Idle timeout: session inactive for more than 24 hours is rejected.
        db.register_web_session("sid-idle", admin.id, &admin.username, "127.0.0.1", "TestUA")
            .unwrap();
        db.lock()
            .unwrap()
            .execute(
                "UPDATE web_sessions SET last_seen = datetime('now','localtime','-25 hours') WHERE sid = 'sid-idle'",
                [],
            )
            .unwrap();
        assert!(db.get_active_web_session("sid-idle").unwrap().is_none());

        // Absolute expiry: session older than 7 days is rejected even if recently seen.
        db.register_web_session("sid-abs", admin.id, &admin.username, "127.0.0.1", "TestUA")
            .unwrap();
        db.lock()
            .unwrap()
            .execute(
                "UPDATE web_sessions SET created_at = datetime('now','localtime','-8 days') WHERE sid = 'sid-abs'",
                [],
            )
            .unwrap();
        assert!(db.get_active_web_session("sid-abs").unwrap().is_none());
    }

    #[test]
    fn query_audit_logs_searches_beyond_2000_rows() {
        let db = Database::open_in_memory().unwrap();
        db.init_and_migrate("shared_files", "5001").unwrap();
        db.log_audit_event("UPLOAD", "alice", "127.0.0.1", "needle_target.txt", "", "success")
            .unwrap();
        for i in 0..2050 {
            db.log_audit_event("LOGIN", "bob", "127.0.0.1", &format!("item_{}", i), "", "success")
                .unwrap();
        }
        let (rows, total) = db.query_audit_logs("UPLOAD", "needle_target", 50).unwrap();
        assert_eq!(total, 1);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].actor, "alice");
    }

    #[test]
    fn update_user_ignores_missing_fk_dept_without_wiping_user_acls() {
        let db = Database::open_in_memory().unwrap();
        db.init_and_migrate("shared_files", "5001").unwrap();
        let bob = db
            .create_user("bob", "StrongPass99", "Bob", "user", &[])
            .unwrap();
        let share = db.create_share("Docs", "Docs", "", true, false).unwrap();
        db.set_share_permission(share.id, "user", bob.id, "read").unwrap();

        let updated = db
            .update_user(
                bob.id,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                Some(vec![999_999]),
            )
            .unwrap()
            .unwrap();
        assert!(updated.department_ids.is_empty());
        let eff = db.get_effective_shares_for_user(&updated).unwrap();
        assert_eq!(eff.len(), 1);
    }
}
