"""SQLite data layer for Users, Departments, Shares, and Folder/Feature Permissions."""

import os
import sqlite3
from datetime import datetime
from werkzeug.security import generate_password_hash, check_password_hash

_DB_PATH_GETTER = None

ACCESS_RANK = {
    "none": 0,
    "read": 1,
    "read_upload": 2,
    "full": 3,
}


def configure_db_getter(fn):
    """Register a callable returning the active SQLite DB file path (supports test overrides)."""
    global _DB_PATH_GETTER
    _DB_PATH_GETTER = fn


def get_conn():
    db_path = _DB_PATH_GETTER() if _DB_PATH_GETTER else "settings.db"
    conn = sqlite3.connect(db_path, timeout=15)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA busy_timeout=5000")
    conn.execute("PRAGMA foreign_keys=ON")
    conn.row_factory = sqlite3.Row
    return conn


def hash_password(raw_password):
    s = str(raw_password or "").strip()
    if not s:
        return ""
    if s.startswith(("pbkdf2:", "scrypt:")):
        return s
    return generate_password_hash(s, method="pbkdf2:sha256", salt_length=16)


def verify_password(provided, stored_hash):
    if not provided or not stored_hash:
        return False
    stored_s = str(stored_hash)
    prov_s = str(provided)
    if stored_s.startswith(("pbkdf2:", "scrypt:")):
        try:
            return check_password_hash(stored_s, prov_s)
        except Exception:
            return False
    import secrets
    return secrets.compare_digest(prov_s, stored_s)


def init_nas_tables(default_admin_password_or_hash, default_shared_dir):
    """Create multi-user, department, share, and ACL tables and seed default admin & root share."""
    conn = get_conn()
    conn.executescript(
        """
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
        """
    )

    # Safe incremental column migration for existing databases
    cols = {r["name"] for r in conn.execute("PRAGMA table_info(shares)").fetchall()}
    if "quota_gb" not in cols:
        conn.execute("ALTER TABLE shares ADD COLUMN quota_gb REAL NOT NULL DEFAULT 0")

    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    # Seed default admin account inheriting existing login_pin / password hash
    admin_row = conn.execute("SELECT id FROM users WHERE username = 'admin'").fetchone()
    if not admin_row:
        pw_hash = hash_password(default_admin_password_or_hash or "4321")
        conn.execute(
            """
            INSERT INTO users (
                username, display_name, password_hash, role, is_active,
                can_download, can_upload, can_edit_delete, can_share_link,
                can_upload_link, max_link_hours, sync_samba, created_at
            ) VALUES (?, ?, ?, 'admin', 1, 1, 1, 1, 1, 1, 0, 0, ?)
            """,
            ("admin", "Administrator", pw_hash, now),
        )

    # Seed default Shared Root if shares table is empty
    share_count = conn.execute("SELECT COUNT(*) FROM shares").fetchone()[0]
    if share_count == 0 and default_shared_dir:
        conn.execute(
            """
            INSERT INTO shares (name, path, description, enable_samba, enable_web, read_only, browseable, recycle_bin, created_at)
            VALUES (?, ?, ?, 0, 1, 0, 1, 1, ?)
            """,
            ("Shared Root", "", "Default shared storage root", now),
        )

    conn.commit()
    conn.close()


# ==============================================================================
# USER CRUD
# ==============================================================================
def get_user_by_id(user_id):
    conn = get_conn()
    row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    if not row:
        conn.close()
        return None
    user = dict(row)
    depts = conn.execute(
        """
        SELECT d.id, d.name FROM departments d
        JOIN user_departments ud ON ud.department_id = d.id
        WHERE ud.user_id = ?
        ORDER BY LOWER(d.name)
        """,
        (user_id,),
    ).fetchall()
    conn.close()
    user["departments"] = [dict(d) for d in depts]
    user["department_ids"] = [d["id"] for d in depts]
    return user


def get_user_by_username(username):
    if not username:
        return None
    conn = get_conn()
    row = conn.execute("SELECT id FROM users WHERE LOWER(username) = LOWER(?)", (username.strip(),)).fetchone()
    conn.close()
    if not row:
        return None
    return get_user_by_id(row["id"])


def list_users():
    conn = get_conn()
    rows = conn.execute(
        "SELECT id, username, display_name, role, is_active, can_download, can_upload, can_edit_delete, can_share_link, can_upload_link, max_link_hours, sync_samba, created_at FROM users ORDER BY role ASC, LOWER(username) ASC"
    ).fetchall()
    dept_map = {}
    for rel in conn.execute(
        """
        SELECT ud.user_id, d.id, d.name FROM user_departments ud
        JOIN departments d ON d.id = ud.department_id
        ORDER BY LOWER(d.name)
        """
    ).fetchall():
        dept_map.setdefault(rel["user_id"], []).append({"id": rel["id"], "name": rel["name"]})
    conn.close()
    result = []
    for r in rows:
        item = dict(r)
        depts = dept_map.get(item["id"], [])
        item["departments"] = depts
        item["department_ids"] = [d["id"] for d in depts]
        result.append(item)
    return result


def create_user(
    username,
    password,
    display_name="",
    role="user",
    is_active=1,
    can_download=1,
    can_upload=0,
    can_edit_delete=0,
    can_share_link=0,
    can_upload_link=0,
    max_link_hours=0,
    sync_samba=0,
    department_ids=None,
):
    clean_username = str(username or "").strip().lower()
    if role not in ("admin", "user"):
        role = "user"
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    pw_hash = hash_password(password)
    conn = get_conn()
    cur = conn.execute(
        """
        INSERT INTO users (
            username, display_name, password_hash, role, is_active,
            can_download, can_upload, can_edit_delete, can_share_link,
            can_upload_link, max_link_hours, sync_samba, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            clean_username,
            str(display_name or clean_username).strip(),
            pw_hash,
            role,
            1 if is_active else 0,
            1 if (role == "admin" or can_download) else 0,
            1 if (role == "admin" or can_upload) else 0,
            1 if (role == "admin" or can_edit_delete) else 0,
            1 if (role == "admin" or can_share_link) else 0,
            1 if (role == "admin" or can_upload_link) else 0,
            0 if role == "admin" else max(0, int(max_link_hours or 0)),
            1 if sync_samba else 0,
            now,
        ),
    )
    user_id = cur.lastrowid
    if department_ids:
        for did in department_ids:
            try:
                conn.execute(
                    "INSERT OR IGNORE INTO user_departments (user_id, department_id) VALUES (?, ?)",
                    (user_id, int(did)),
                )
            except (ValueError, TypeError, sqlite3.IntegrityError):
                pass
    conn.commit()
    conn.close()
    return get_user_by_id(user_id)


def update_user(user_id, **fields):
    conn = get_conn()
    existing = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    if not existing:
        conn.close()
        return None
    is_root_admin = existing["username"].lower() == "admin"

    role = "admin" if is_root_admin else fields.get("role", existing["role"])
    if role not in ("admin", "user"):
        role = "user"
    is_active = 1 if is_root_admin else (1 if fields.get("is_active", existing["is_active"]) else 0)
    display_name = str(fields.get("display_name", existing["display_name"]) or existing["username"]).strip()

    new_pw = str(fields.get("password") or "").strip()
    pw_hash = hash_password(new_pw) if new_pw else existing["password_hash"]

    can_download = 1 if role == "admin" else (1 if fields.get("can_download", existing["can_download"]) else 0)
    can_upload = 1 if role == "admin" else (1 if fields.get("can_upload", existing["can_upload"]) else 0)
    can_edit_delete = 1 if role == "admin" else (1 if fields.get("can_edit_delete", existing["can_edit_delete"]) else 0)
    can_share_link = 1 if role == "admin" else (1 if fields.get("can_share_link", existing["can_share_link"]) else 0)
    can_upload_link = 1 if role == "admin" else (1 if fields.get("can_upload_link", existing["can_upload_link"]) else 0)
    max_link_hours = 0 if role == "admin" else max(0, int(fields.get("max_link_hours", existing["max_link_hours"]) or 0))
    sync_samba = 1 if fields.get("sync_samba", existing["sync_samba"]) else 0

    conn.execute(
        """
        UPDATE users SET
            display_name=?, password_hash=?, role=?, is_active=?,
            can_download=?, can_upload=?, can_edit_delete=?, can_share_link=?,
            can_upload_link=?, max_link_hours=?, sync_samba=?
        WHERE id=?
        """,
        (
            display_name, pw_hash, role, is_active,
            can_download, can_upload, can_edit_delete, can_share_link,
            can_upload_link, max_link_hours, sync_samba, user_id,
        ),
    )

    if "department_ids" in fields and fields["department_ids"] is not None:
        conn.execute("DELETE FROM user_departments WHERE user_id = ?", (user_id,))
        assigned_count = 0
        for did in fields["department_ids"]:
            try:
                conn.execute(
                    "INSERT OR IGNORE INTO user_departments (user_id, department_id) VALUES (?, ?)",
                    (user_id, int(did)),
                )
                assigned_count += 1
            except (ValueError, TypeError, sqlite3.IntegrityError):
                pass
        if assigned_count > 0:
            conn.execute(
                "DELETE FROM share_permissions WHERE subject_type = 'user' AND subject_id = ?",
                (user_id,),
            )

    conn.commit()
    conn.close()
    return get_user_by_id(user_id)


def update_admin_password_sync(raw_or_hashed_password):
    """Keep the admin user's password in sync when Login PIN is changed in /settings."""
    pw_hash = hash_password(raw_or_hashed_password)
    if not pw_hash:
        return
    conn = get_conn()
    conn.execute("UPDATE users SET password_hash = ? WHERE username = 'admin'", (pw_hash,))
    conn.commit()
    conn.close()


def delete_user(user_id):
    conn = get_conn()
    row = conn.execute("SELECT username FROM users WHERE id = ?", (user_id,)).fetchone()
    if not row or row["username"].lower() == "admin":
        conn.close()
        return False
    conn.execute("DELETE FROM share_permissions WHERE subject_type = 'user' AND subject_id = ?", (user_id,))
    conn.execute("DELETE FROM users WHERE id = ?", (user_id,))
    conn.commit()
    conn.close()
    return True


# ==============================================================================
# DEPARTMENT CRUD
# ==============================================================================
def list_departments():
    conn = get_conn()
    rows = conn.execute(
        """
        SELECT d.id, d.name, d.description, d.created_at,
               (SELECT COUNT(*) FROM user_departments ud WHERE ud.department_id = d.id) AS member_count
        FROM departments d
        ORDER BY LOWER(d.name) ASC
        """
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def create_department(name, description=""):
    clean_name = str(name or "").strip()
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    conn = get_conn()
    cur = conn.execute(
        "INSERT INTO departments (name, description, created_at) VALUES (?, ?, ?)",
        (clean_name, str(description or "").strip(), now),
    )
    did = cur.lastrowid
    conn.commit()
    row = conn.execute("SELECT * FROM departments WHERE id = ?", (did,)).fetchone()
    conn.close()
    return dict(row) if row else None


def update_department(dept_id, name, description=""):
    conn = get_conn()
    conn.execute(
        "UPDATE departments SET name = ?, description = ? WHERE id = ?",
        (str(name or "").strip(), str(description or "").strip(), dept_id),
    )
    conn.commit()
    row = conn.execute("SELECT * FROM departments WHERE id = ?", (dept_id,)).fetchone()
    conn.close()
    return dict(row) if row else None


def delete_department(dept_id):
    conn = get_conn()
    conn.execute("DELETE FROM share_permissions WHERE subject_type = 'department' AND subject_id = ?", (dept_id,))
    cur = conn.execute("DELETE FROM departments WHERE id = ?", (dept_id,))
    conn.commit()
    conn.close()
    return cur.rowcount > 0


# ==============================================================================
# SHARES & ACL PERMISSIONS CRUD
# ==============================================================================
def list_shares():
    conn = get_conn()
    rows = conn.execute("SELECT * FROM shares ORDER BY LOWER(name) ASC").fetchall()
    perms = conn.execute("SELECT * FROM share_permissions").fetchall()
    conn.close()
    perm_map = {}
    for p in perms:
        perm_map.setdefault(p["share_id"], []).append(dict(p))
    out = []
    for r in rows:
        item = dict(r)
        item["permissions"] = perm_map.get(item["id"], [])
        out.append(item)
    return out


def create_share(name, rel_path, description="", enable_samba=0, enable_web=1, read_only=0, browseable=1, recycle_bin=1, quota_gb=0):
    clean_name = str(name or "").strip()
    clean_path = str(rel_path or "").replace("\\", "/").strip("/")
    try:
        q_gb = max(0.0, float(quota_gb or 0))
    except (ValueError, TypeError):
        q_gb = 0.0
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    conn = get_conn()
    cur = conn.execute(
        """
        INSERT INTO shares (name, path, description, enable_samba, enable_web, read_only, browseable, recycle_bin, quota_gb, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            clean_name, clean_path, str(description or "").strip(),
            1 if enable_samba else 0,
            1 if enable_web else 0,
            1 if read_only else 0,
            1 if browseable else 0,
            1 if recycle_bin else 0,
            q_gb,
            now,
        ),
    )
    sid = cur.lastrowid
    conn.commit()
    row = conn.execute("SELECT * FROM shares WHERE id = ?", (sid,)).fetchone()
    conn.close()
    return dict(row) if row else None


def update_share(share_id, **fields):
    conn = get_conn()
    existing = conn.execute("SELECT * FROM shares WHERE id = ?", (share_id,)).fetchone()
    if not existing:
        conn.close()
        return None
    clean_path = str(fields.get("path", existing["path"])).replace("\\", "/").strip("/")
    existing_quota = existing["quota_gb"] if "quota_gb" in existing.keys() else 0.0
    try:
        q_gb = max(0.0, float(fields.get("quota_gb", existing_quota) or 0))
    except (ValueError, TypeError):
        q_gb = float(existing_quota or 0)
    conn.execute(
        """
        UPDATE shares SET name=?, path=?, description=?, enable_samba=?, enable_web=?, read_only=?, browseable=?, recycle_bin=?, quota_gb=?
        WHERE id=?
        """,
        (
            str(fields.get("name", existing["name"])).strip(),
            clean_path,
            str(fields.get("description", existing["description"])).strip(),
            1 if fields.get("enable_samba", existing["enable_samba"]) else 0,
            1 if fields.get("enable_web", existing["enable_web"]) else 0,
            1 if fields.get("read_only", existing["read_only"]) else 0,
            1 if fields.get("browseable", existing["browseable"]) else 0,
            1 if fields.get("recycle_bin", existing["recycle_bin"]) else 0,
            q_gb,
            share_id,
        ),
    )
    conn.commit()
    row = conn.execute("SELECT * FROM shares WHERE id = ?", (share_id,)).fetchone()
    conn.close()
    return dict(row) if row else None


def find_quota_share_for_rel_path(rel_path):
    """Return the most specific share with quota_gb > 0 covering rel_path, or None."""
    clean_rel = os.path.normcase(str(rel_path or "")).replace("\\", "/").strip("/")
    best_share = None
    best_len = -1
    for sh in list_shares():
        q = float(sh.get("quota_gb") or 0)
        if q <= 0:
            continue
        sp = os.path.normcase(str(sh.get("path") or "")).replace("\\", "/").strip("/")
        matched = (sp == "") or (clean_rel == sp) or clean_rel.startswith(sp + "/")
        if matched and len(sp) > best_len:
            best_len = len(sp)
            best_share = sh
    return best_share


def delete_share(share_id):
    conn = get_conn()
    conn.execute("DELETE FROM share_permissions WHERE share_id = ?", (share_id,))
    cur = conn.execute("DELETE FROM shares WHERE id = ?", (share_id,))
    conn.commit()
    conn.close()
    return cur.rowcount > 0


def set_share_permission(share_id, subject_type, subject_id, access_level):
    if subject_type not in ("department", "user"):
        raise ValueError("Invalid subject_type")
    if access_level not in ACCESS_RANK:
        raise ValueError("Invalid access_level")
    conn = get_conn()
    if access_level == "none":
        conn.execute(
            "DELETE FROM share_permissions WHERE share_id=? AND subject_type=? AND subject_id=?",
            (int(share_id), subject_type, int(subject_id)),
        )
    else:
        conn.execute(
            """
            INSERT INTO share_permissions (share_id, subject_type, subject_id, access_level)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(share_id, subject_type, subject_id) DO UPDATE SET access_level=excluded.access_level
            """,
            (int(share_id), subject_type, int(subject_id), access_level),
        )
    conn.commit()
    conn.close()


def get_effective_shares_for_user(user):
    """Return list of web-enabled shares accessible by user with effective access_level."""
    shares = list_shares()
    if not user:
        return []
    if user.get("role") == "admin":
        out = []
        for s in shares:
            if s.get("enable_web"):
                item = dict(s)
                item["access_level"] = "read" if s.get("read_only") else "full"
                out.append(item)
        return out

    uid = user.get("id")
    dept_ids = set(user.get("department_ids") or [])
    has_depts = len(dept_ids) > 0
    out = []
    for s in shares:
        if not s.get("enable_web"):
            continue
        best = "none"
        for p in s.get("permissions", []):
            if has_depts:
                # Users belonging to a department follow Department ACL strictly (no direct user bypass)
                if p["subject_type"] == "department" and p["subject_id"] in dept_ids:
                    if ACCESS_RANK.get(p["access_level"], 0) > ACCESS_RANK.get(best, 0):
                        best = p["access_level"]
            else:
                if p["subject_type"] == "user" and p["subject_id"] == uid:
                    if ACCESS_RANK.get(p["access_level"], 0) > ACCESS_RANK.get(best, 0):
                        best = p["access_level"]
        if best != "none":
            if s.get("read_only") and ACCESS_RANK[best] > ACCESS_RANK["read"]:
                best = "read"
            item = dict(s)
            item["access_level"] = best
            out.append(item)
    return out
