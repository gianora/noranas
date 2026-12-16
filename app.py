import configparser
import sqlite3
import os
import sys
import threading
import logging
import time
import shutil
import platform
import psutil
import re
from flask import Flask, send_from_directory, render_template, render_template_string, request, redirect, url_for, abort, session, flash, jsonify, Response, has_request_context
from werkzeug.utils import secure_filename
from werkzeug.security import generate_password_hash, check_password_hash
from waitress import serve
from functools import wraps
import zipfile
import stat
import hashlib
import json
import secrets
import urllib.parse
import urllib.request
import html
import socket 
import struct
import ipaddress 
import subprocess 
from datetime import datetime, timedelta
if platform.system() == "Windows":
    import winreg 

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))

def get_app_dir():
    """Return writable application directory (settings.db, logs, links)."""
    env_dir = os.environ.get("NORANAS_DATA_DIR", "").strip()
    if env_dir:
        return os.path.abspath(env_dir)
    if getattr(sys, "frozen", False):
        return os.path.dirname(sys.executable)
    if os.path.basename(SCRIPT_DIR).lower() == "app" and os.path.basename(os.path.dirname(SCRIPT_DIR)).lower() == "_runtime":
        return os.path.dirname(os.path.dirname(SCRIPT_DIR))
    return SCRIPT_DIR

APP_DIR = get_app_dir()
DB_FILE = os.path.join(APP_DIR, "settings.db")
_IS_INIT_SETUP = "--init-setup" in sys.argv

# Setup logging (safe under pythonw.exe where stdout/stderr can be None)
from logging.handlers import RotatingFileHandler
_LOG_HANDLERS = []
if sys.stderr is not None:
    _LOG_HANDLERS.append(logging.StreamHandler(sys.stderr))
else:
    try:
        _LOG_HANDLERS.append(RotatingFileHandler(os.path.join(APP_DIR, "noranas.log"), maxBytes=1024 * 1024, backupCount=2, encoding="utf-8"))
        if sys.stdout is None:
            sys.stdout = open(os.devnull, "w", encoding="utf-8")
        sys.stderr = open(os.devnull, "w", encoding="utf-8")
    except Exception:
        pass
logging.basicConfig(format="%(asctime)s - %(levelname)s - %(message)s", level=logging.INFO, handlers=_LOG_HANDLERS or None)

MAX_FILE_SIZE_MB = 10000
ENABLE_PUBLIC_SHARE = True

from nas_modules.database import (
    configure_db_getter as _nas_configure_db_getter,
    init_nas_tables as _nas_init_tables,
    get_user_by_username as _nas_get_user_by_username,
    verify_password as _nas_verify_password,
    update_admin_password_sync as _nas_sync_admin_pw,
    find_quota_share_for_rel_path as _nas_find_quota_share,
)
from nas_modules.auth import (
    get_current_user as _nas_get_current_user,
    is_admin_user as _nas_is_admin,
    user_has_feature as _nas_user_has_feature,
    format_actor_label as _nas_actor_label,
    get_user_access_for_rel_path as _nas_access_for_rel,
    get_user_visible_root_shares as _nas_visible_root_shares,
)
from nas_modules.users_bp import (
    nas_portal_bp,
    configure_runtime_hooks as _nas_configure_hooks,
)

def get_resource_path(relative_path):
    """Locate bundled resources: APP_DIR override, SCRIPT_DIR (_runtime/app), or PyInstaller _MEIPASS."""
    local_path = os.path.join(APP_DIR, relative_path)
    if os.path.exists(local_path):
        return local_path
    script_path = os.path.join(SCRIPT_DIR, relative_path)
    if os.path.exists(script_path):
        return script_path
    if hasattr(sys, '_MEIPASS'):
        bundle_path = os.path.join(sys._MEIPASS, relative_path)
        if os.path.exists(bundle_path):
            return bundle_path
    return script_path

def is_safe_path(base_dir, path, follow_symlinks=True):
    """Memeriksa apakah path berada di dalam base_dir untuk mencegah Directory Traversal."""
    try:
        if follow_symlinks:
            matchpath = os.path.realpath(path)
            base = os.path.realpath(base_dir)
        else:
            matchpath = os.path.abspath(path)
            base = os.path.abspath(base_dir)
        norm_match = os.path.normcase(matchpath)
        norm_base = os.path.normcase(base)
        return norm_base == norm_match or norm_match.startswith(norm_base + os.sep)
    except Exception:
        return False

def get_secure_filename(filename):
    """Sanitasi nama file dari Path Traversal (CWE-22) dengan fallback karakter UTF-8."""
    if not filename:
        return ""
    clean = filename.replace("\x00", "").replace("\\", "/")
    base = os.path.basename(clean).strip()
    sec = secure_filename(base)
    _, orig_ext = os.path.splitext(base)
    if sec and (not orig_ext or sec.endswith(orig_ext.lower())):
        return sec
    safe_chars = re.sub(r'[\/\\:\*\?\"<>\|\x00-\x1f]', '_', base)
    while '..' in safe_chars:
        safe_chars = safe_chars.replace('..', '')
    return safe_chars.strip(' ._')

def _sanitize_relative_subpath(raw_rel):
    """Sanitize a client-provided relative folder subpath for Full Directory Upload (CWE-22 safe)."""
    if not raw_rel:
        return ""
    cleaned = str(raw_rel).replace("\x00", "").replace("\\", "/").strip("/")
    if not cleaned:
        return ""
    safe_parts = []
    for seg in cleaned.split("/"):
        seg = seg.strip()
        if not seg or seg in (".", "..") or ":" in seg or seg.startswith("."):
            continue
        safe_seg = get_secure_filename(seg)
        if not safe_seg or safe_seg in (".", ".."):
            continue
        safe_parts.append(safe_seg)
    return os.path.join(*safe_parts) if safe_parts else ""

def get_db_connection():
    conn = sqlite3.connect(DB_FILE, timeout=15)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA busy_timeout=5000")
    conn.row_factory = sqlite3.Row
    return conn

def init_db_and_migrate():
    _nas_configure_db_getter(lambda: DB_FILE)
    conn = get_db_connection()
    conn.execute('''
        CREATE TABLE IF NOT EXISTS settings (
            key TEXT PRIMARY KEY,
            value TEXT
        )
    ''')
    conn.execute('''
        CREATE TABLE IF NOT EXISTS audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts TEXT NOT NULL,
            action TEXT NOT NULL,
            actor TEXT NOT NULL,
            ip TEXT NOT NULL,
            target TEXT DEFAULT '',
            details TEXT DEFAULT '',
            status TEXT DEFAULT 'success'
        )
    ''')
    conn.execute('CREATE INDEX IF NOT EXISTS idx_audit_logs_ts ON audit_logs(id DESC)')
    conn.execute('CREATE INDEX IF NOT EXISTS idx_audit_logs_action ON audit_logs(action)')
    conn.execute('''
        CREATE TABLE IF NOT EXISTS web_sessions (
            sid TEXT PRIMARY KEY,
            user_id INTEGER NOT NULL,
            username TEXT NOT NULL,
            ip TEXT NOT NULL,
            device TEXT DEFAULT '',
            created_at TEXT NOT NULL,
            last_seen TEXT NOT NULL,
            revoked INTEGER DEFAULT 0
        )
    ''')
    conn.commit()
    
    cursor = conn.execute("SELECT COUNT(*) FROM settings")
    count = cursor.fetchone()[0]
    
    if count == 0 and os.path.exists("config.ini"):
        logging.info("Migrating from config.ini to SQLite...")
        config = configparser.ConfigParser()
        config.read("config.ini")
        
        default_settings = {
            "host": config.get("server", "host", fallback="0.0.0.0"),
            "port": str(config.getint("server", "port", fallback=5000)),
            "directory": config.get("server", "directory", fallback="shared_files"),
            "upload_pin": config.get("server", "upload_pin", fallback="1234"),
            "login_pin": config.get("server", "login_pin", fallback="4321"),
            "edit_pin": config.get("server", "edit_pin", fallback="5678"),
            "allowed_extensions": config.get("server", "allowed_extensions", fallback=".txt,.jpg,.png"),
            "tg_bot_token": config.get("telegram", "bot_token", fallback="").strip().strip('"').strip("'"),
            "tg_chat_id": config.get("telegram", "chat_id", fallback="").strip().strip('"').strip("'"),
            "tg_enabled": str(config.getboolean("telegram", "enable_notification", fallback=False))
        }
        for k, v in default_settings.items():
            conn.execute("INSERT INTO settings (key, value) VALUES (?, ?)", (k, v))
        conn.commit()
        try:
            os.rename("config.ini", "config.ini.bak")
        except Exception as e:
            logging.error(f"Failed to rename config.ini: {e}")
            
    elif count == 0:
        logging.info("Initializing fresh SQLite DB...")
        init_dir = os.environ.get("WFS_INIT_DIR", "").strip() or os.path.join(APP_DIR, "NAS_Data")
        init_port = os.environ.get("WFS_INIT_PORT", "").strip() or "5000"
        default_settings = {
            "host": "0.0.0.0",
            "port": init_port,
            "directory": init_dir,
            "upload_pin": "1234",
            "login_pin": "4321",
            "edit_pin": "5678",
            "allowed_extensions": ".txt,.jpg,.png,.pdf,.exe,.dll,.mp4,.7z,.zip,.rar,.xls,.xlsx,.docx",
            "tg_bot_token": "",
            "tg_chat_id": "",
            "tg_enabled": "False",
            "public_base_url": "",
            "beszel_url": "",
            "beszel_email": "",
            "beszel_password": ""
        }
        for k, v in default_settings.items():
            conn.execute("INSERT INTO settings (key, value) VALUES (?, ?)", (k, v))
        conn.commit()
    conn.close()
    try:
        _nas_init_tables(get_setting("login_pin", "4321"), get_setting("directory", "shared_files"))
    except Exception as e:
        logging.debug(f"Deferred NAS table init: {e}")

def get_setting(key, fallback=""):
    try:
        conn = get_db_connection()
        cur = conn.execute("SELECT value FROM settings WHERE key = ?", (key,))
        row = cur.fetchone()
        conn.close()
        if row:
            return row['value']
    except Exception as e:
        logging.error(f"DB Error get_setting: {e}")
    return fallback

def set_setting(key, value):
    try:
        conn = get_db_connection()
        conn.execute("INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)", (key, str(value)))
        conn.commit()
        conn.close()
    except Exception as e:
        logging.error(f"DB Error set_setting: {e}")

def log_audit_event(action, target="", details="", status="success", actor=None, ip=None):
    """Record an administrative or public activity event to SQLite audit_logs."""
    try:
        if ip is None:
            if has_request_context():
                ip = get_real_client_ip()
            else:
                ip = "system"
        if actor is None:
            if has_request_context() and session.get("logged_in"):
                actor = _nas_actor_label()
            elif has_request_context():
                actor = "guest"
            else:
                actor = "system"
        ts_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        conn = get_db_connection()
        conn.execute(
            "INSERT INTO audit_logs (ts, action, actor, ip, target, details, status) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (ts_str, str(action).upper()[:32], str(actor)[:32], str(ip)[:64], str(target or "")[:260], str(details or "")[:300], str(status or "success")[:16])
        )
        conn.execute("DELETE FROM audit_logs WHERE id NOT IN (SELECT id FROM audit_logs ORDER BY id DESC LIMIT 2000)")
        conn.commit()
        conn.close()
    except Exception as e:
        logging.debug(f"Audit log write skipped: {e}")

init_db_and_migrate()

host = get_setting("host", "0.0.0.0")
try:
    port = int(get_setting("port", "5000"))
    if not (1 <= port <= 65535):
        port = 5000
except (ValueError, TypeError):
    port = 5000
raw_dir = get_setting("directory", "shared_files").strip()
directory = raw_dir if raw_dir else "shared_files"
upload_pin = get_setting("upload_pin", "1234")
login_pin = get_setting("login_pin", "4321")
edit_pin = get_setting("edit_pin", "5678")
raw_extensions = get_setting("allowed_extensions", ".txt,.jpg,.png")
ALLOWED_EXTENSIONS = set(
    (ext.strip().lower() if ext.strip().startswith(".") else "." + ext.strip().lower())
    for ext in raw_extensions.split(",")
    if ext.strip()
)

tg_bot_token = get_setting("tg_bot_token", "")
tg_chat_id = get_setting("tg_chat_id", "")
tg_enabled = get_setting("tg_enabled", "False").lower() in ["true", "1", "yes"]
public_base_url = get_setting("public_base_url", "").strip().rstrip("/")
beszel_url = get_setting("beszel_url", "").strip().rstrip("/")
beszel_email = get_setting("beszel_email", "").strip()
beszel_password = get_setting("beszel_password", "").strip()

directory = os.path.abspath(directory)
try:
    os.makedirs(directory, exist_ok=True)
except Exception as e:
    logging.error(f"Failed to create directory {directory}: {e}")

def reload_global_settings():
    global host, port, directory, upload_pin, login_pin, edit_pin, raw_extensions, ALLOWED_EXTENSIONS
    global tg_bot_token, tg_chat_id, tg_enabled, public_base_url
    global beszel_url, beszel_email, beszel_password
    
    host = get_setting("host", "0.0.0.0")
    try:
        raw_port = int(get_setting("port", "5000"))
        if 1 <= raw_port <= 65535:
            port = raw_port
        else:
            port = 5000
    except (ValueError, TypeError):
        port = 5000
    raw_dir = get_setting("directory", "shared_files").strip()
    directory = raw_dir if raw_dir else "shared_files"
    upload_pin = get_setting("upload_pin", "1234")
    login_pin = get_setting("login_pin", "4321")
    edit_pin = get_setting("edit_pin", "5678")
    raw_extensions = get_setting("allowed_extensions", ".txt,.jpg,.png")
    ALLOWED_EXTENSIONS = set(
        (ext.strip().lower() if ext.strip().startswith(".") else "." + ext.strip().lower())
        for ext in raw_extensions.split(",")
        if ext.strip()
    )
    
    tg_bot_token = get_setting("tg_bot_token", "")
    tg_chat_id = get_setting("tg_chat_id", "")
    tg_enabled = get_setting("tg_enabled", "False").lower() in ["true", "1", "yes"]
    public_base_url = get_setting("public_base_url", "").strip().rstrip("/")
    beszel_url = get_setting("beszel_url", "").strip().rstrip("/")
    beszel_email = get_setting("beszel_email", "").strip()
    beszel_password = get_setting("beszel_password", "").strip()
    
    directory = os.path.abspath(directory)
    try:
        os.makedirs(directory, exist_ok=True)
    except Exception as e:
        logging.error(f"Failed to create directory {directory}: {e}")

def is_allowed_extension(ext, allow_zip=False):
    ext = ext.lower()
    if allow_zip and ext == '.zip':
        return True
    if not ALLOWED_EXTENSIONS:
        return True
    return ext in ALLOWED_EXTENSIONS

def cleanup_temp_uploads(max_age_hours=12):
    """Cleans up orphaned chunked upload folders older than max_age_hours."""
    temp_dir = os.path.join(directory, ".upload_temp")
    if not os.path.exists(temp_dir):
        return

    now = time.time()
    cutoff = now - (max_age_hours * 3600)
    cleaned_count = 0

    try:
        for item in os.listdir(temp_dir):
            item_path = os.path.join(temp_dir, item)
            if os.path.isdir(item_path):
                mtime = os.path.getmtime(item_path)
                if mtime < cutoff:
                    shutil.rmtree(item_path, ignore_errors=True)
                    cleaned_count += 1
        if cleaned_count > 0:
            logging.info(f"Cleaned up {cleaned_count} orphaned temporary upload folder(s).")
        return cleaned_count
    except Exception as e:
        logging.error(f"Error during temporary upload cleanup: {e}")
        return 0

def start_temp_cleanup_scheduler(interval_seconds=3600, max_age_hours=12):
    def _loop():
        while True:
            cleanup_temp_uploads(max_age_hours=max_age_hours)
            try:
                _purge_expired_trash(max_age_days=30)
            except Exception as e:
                logging.debug(f"Trash purge skipped: {e}")
            time.sleep(interval_seconds)
    t = threading.Thread(target=_loop, daemon=True)
    t.start()

if not _IS_INIT_SETUP:
    start_temp_cleanup_scheduler()

app = Flask(
    __name__,
    template_folder=get_resource_path("templates"),
    static_folder=get_resource_path("static"),
)

def get_or_create_secret_key():
    key = get_setting("flask_secret_key", "")
    if not key:
        key = secrets.token_hex(32)
        set_setting("flask_secret_key", key)
    return key

app.secret_key = get_or_create_secret_key()
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE='Lax'
)

# ==============================================================================
# SECURITY HARDENING: PIN HASHING, BRUTE-FORCE RATE LIMITER, CSRF & HEADERS
# ==============================================================================
_PIN_HASH_PREFIXES = ("pbkdf2:", "scrypt:")

def verify_pin(provided, stored):
    """Verify a PIN against either a PBKDF2/scrypt hash or legacy plaintext (constant-time)."""
    if not provided or not stored:
        return False
    stored_s = str(stored)
    prov_s = str(provided)
    if stored_s.startswith(_PIN_HASH_PREFIXES):
        try:
            return check_password_hash(stored_s, prov_s)
        except Exception:
            return False
    return secrets.compare_digest(prov_s, stored_s)

def hash_pin_value(raw_pin):
    """Hash a PIN with PBKDF2-SHA256 before persisting to SQLite."""
    s = str(raw_pin or "").strip()
    if not s:
        return ""
    if s.startswith(_PIN_HASH_PREFIXES):
        return s
    return generate_password_hash(s, method="pbkdf2:sha256", salt_length=16)

def _migrate_plaintext_pins_to_hashes():
    """Upgrade any legacy plaintext PINs in settings.db to PBKDF2 hashes on startup."""
    global login_pin, upload_pin, edit_pin
    for key in ("login_pin", "upload_pin", "edit_pin"):
        val = get_setting(key, "")
        if val and not str(val).startswith(_PIN_HASH_PREFIXES):
            hashed = hash_pin_value(val)
            set_setting(key, hashed)
            if key == "login_pin":
                login_pin = hashed
            elif key == "upload_pin":
                upload_pin = hashed
            elif key == "edit_pin":
                edit_pin = hashed

_migrate_plaintext_pins_to_hashes()
_nas_configure_db_getter(lambda: DB_FILE)
_nas_init_tables(login_pin, directory)

def _nas_count_active_links():
    try:
        u_links = load_shared_upload_links()
        s_links = load_shared_links()
        cnt = sum(1 for v in u_links.values() if _compute_link_status(v, is_upload=True) == "active")
        cnt += sum(1 for v in s_links.values() if _compute_link_status(v, is_upload=False) == "active")
        return cnt
    except Exception:
        return 0

def _nas_count_trash_items():
    try:
        return len(_load_trash_index())
    except Exception:
        return 0

def _send_admin_tg_alert(title, message_html):
    if not (tg_enabled and tg_bot_token and tg_chat_id):
        return
    try:
        text = f"🛡️ <b>NAS Alert: {html.escape(str(title))}</b>\n{message_html}"
        threading.Thread(
            target=lambda: tg_api_call("sendMessage", {"chat_id": _get_primary_tg_chat_id(), "text": text, "parse_mode": "HTML"}),
            daemon=True,
        ).start()
    except Exception:
        pass

def _check_share_quota(rel_target, incoming_bytes=0):
    """Enforce per-share quota_gb if configured on the matching share."""
    try:
        q_share = _nas_find_quota_share(rel_target)
        if not q_share:
            return True, ""
        quota_gb = float(q_share.get("quota_gb") or 0)
        if quota_gb <= 0:
            return True, ""
        quota_bytes = int(quota_gb * (1024 ** 3))
        sp = str(q_share.get("path") or "").replace("\\", "/").strip("/")
        share_abs = os.path.abspath(os.path.join(directory, sp)) if sp else os.path.abspath(directory)
        used_bytes = _calc_path_bytes(share_abs)
        if used_bytes + int(incoming_bytes or 0) > quota_bytes:
            return False, f"Storage quota exceeded for share '{q_share['name']}' (limit: {quota_gb} GB)."
    except Exception as e:
        logging.debug(f"Quota check skipped: {e}")
    return True, ""

_nas_configure_hooks(
    get_directory=lambda: directory,
    is_safe_path=is_safe_path,
    log_audit=log_audit_event,
    get_active_links_count=_nas_count_active_links,
    get_trash_count=_nas_count_trash_items,
    get_cpu_temp=lambda: _get_local_cpu_temp(),
    get_tg_enabled=lambda: bool(tg_enabled and tg_bot_token and tg_chat_id),
    get_server_port=lambda: port,
    get_link_files=lambda: (SHARED_LINKS_FILE, SHARED_UPLOAD_LINKS_FILE),
    cleanup_temp=lambda: cleanup_temp_uploads(max_age_hours=0),
    purge_expired_trash=lambda days=30: _purge_expired_trash(max_age_days=days),
    notify_admin_tg=_send_admin_tg_alert,
    invalidate_search=lambda: _invalidate_search_index(),
)
app.register_blueprint(nas_portal_bp)

_auth_rate_lock = threading.Lock()
_auth_failures = {}  # (scope, key) -> {"fails": [timestamps], "locked_until": float}
_AUTH_MAX_ATTEMPTS = 5
_AUTH_WINDOW_SECONDS = 300
_AUTH_LOCKOUT_SECONDS = 300

def _check_auth_rate_limit(scope, key):
    """Return (allowed: bool, retry_after_seconds: int)."""
    now = time.time()
    bucket_key = (str(scope), str(key))
    with _auth_rate_lock:
        if len(_auth_failures) > 2000:
            stale = [k for k, v in _auth_failures.items() if v.get("locked_until", 0) < now and not [t for t in v.get("fails", []) if now - t < _AUTH_WINDOW_SECONDS]]
            for k in stale:
                _auth_failures.pop(k, None)
        rec = _auth_failures.get(bucket_key)
        if not rec:
            return True, 0
        locked_until = rec.get("locked_until", 0)
        if locked_until > now:
            return False, max(1, int(locked_until - now))
        return True, 0

def _record_auth_failure(scope, key):
    """Record a failed auth attempt; lock out after _AUTH_MAX_ATTEMPTS within window."""
    now = time.time()
    bucket_key = (str(scope), str(key))
    with _auth_rate_lock:
        rec = _auth_failures.setdefault(bucket_key, {"fails": [], "locked_until": 0.0})
        rec["fails"] = [t for t in rec["fails"] if (now - t) < _AUTH_WINDOW_SECONDS]
        rec["fails"].append(now)
        if len(rec["fails"]) >= _AUTH_MAX_ATTEMPTS:
            rec["locked_until"] = now + _AUTH_LOCKOUT_SECONDS
            rec["fails"] = []
            return True
    return False

def _clear_auth_failures(scope, key):
    with _auth_rate_lock:
        _auth_failures.pop((str(scope), str(key)), None)

def _reset_all_auth_rate_limits():
    with _auth_rate_lock:
        _auth_failures.clear()

def _verify_edit_pin_rate_limited(pin):
    """Verify Edit PIN with brute-force rate limiting. Returns (ok, error_message, http_status)."""
    client_ip = get_real_client_ip()
    allowed, retry_after = _check_auth_rate_limit("edit_pin", client_ip)
    if not allowed:
        return False, f"Too many failed PIN attempts. Please wait {retry_after} seconds.", 429
    if not pin:
        return False, "PIN is required.", 403
    if verify_pin(pin, edit_pin):
        _clear_auth_failures("edit_pin", client_ip)
        return True, "", 200
    _record_auth_failure("edit_pin", client_ip)
    return False, "Incorrect PIN! Access denied.", 403

def _is_trusted_proxy_ip(remote_addr):
    if not remote_addr:
        return False
    try:
        ip_obj = ipaddress.ip_address(str(remote_addr).strip())
        return ip_obj.is_loopback or ip_obj.is_private
    except ValueError:
        return False

def get_real_client_ip():
    """Return real client IP; only trust forwarded headers when connection comes from a local/private reverse proxy."""
    remote = request.remote_addr or "127.0.0.1"
    try:
        if _is_trusted_proxy_ip(remote):
            if request.headers.get('CF-Connecting-IP'):
                return request.headers.get('CF-Connecting-IP').strip()
            if request.headers.get('X-Real-IP'):
                return request.headers.get('X-Real-IP').strip()
            if request.headers.get('X-Forwarded-For'):
                return request.headers.get('X-Forwarded-For').split(',')[0].strip()
        return remote
    except Exception:
        return remote

def _is_dangerous_root_dir(path_str):
    """Block setting Shared Directory to sensitive OS root/system directories."""
    if not path_str:
        return True
    raw_clean = str(path_str).strip().replace("\\", "/")
    raw_norm = raw_clean.rstrip("/").lower()
    if raw_norm in ("", "c:", "d:", "e:"):
        return True
    blocked_unix = {"/etc", "/root", "/proc", "/sys", "/dev", "/boot", "/bin", "/sbin", "/usr", "/lib", "/lib64", "/var/run"}
    blocked_win = {"c:\\windows", "c:\\program files", "c:\\program files (x86)", "c:\\system volume information"}
    for b in blocked_unix:
        if raw_norm == b or raw_norm.startswith(b + "/"):
            return True
    try:
        resolved = os.path.realpath(os.path.abspath(path_str))
    except Exception:
        return True
    norm = os.path.normcase(resolved).rstrip("\\/")
    if norm in ("", "c:", "d:", "e:", "/"):
        return True
    for b in blocked_unix:
        if norm == b or norm.startswith(b + "/"):
            return True
    for b in blocked_win:
        if norm == b or norm.startswith(b + "\\"):
            return True
    return False

def _normalize_host_header(raw_host):
    """Lowercase host and strip default HTTP/HTTPS ports (:80, :443) for accurate comparison."""
    h = str(raw_host or "").strip().lower()
    if h.endswith(":443"):
        h = h[:-4]
    elif h.endswith(":80"):
        h = h[:-3]
    return h


@app.before_request
def _enforce_same_origin_csrf():
    """Reject cross-site state-changing requests via Fetch Metadata + Origin/Referer checks."""
    if request.method not in ("POST", "PUT", "DELETE", "PATCH"):
        return None

    # 1. Fetch Metadata (unforgeable in browsers; works reliably behind Cloudflare Tunnel / Nginx)
    sec_fetch_site = (request.headers.get("Sec-Fetch-Site") or "").strip().lower()
    if sec_fetch_site == "cross-site":
        logging.warning(f"Blocked cross-site {request.method} (Sec-Fetch-Site=cross-site): origin={request.headers.get('Origin')}, host={request.host}")
        return jsonify({"success": False, "message": "Cross-site request blocked."}), 403
    if sec_fetch_site == "same-origin":
        return None

    # 2. Fallback Origin / Referer host check (for non-Fetch-Metadata clients & legacy browsers)
    expected_hosts = {_normalize_host_header(request.host)}
    if _is_trusted_proxy_ip(request.remote_addr):
        for hdr in ("X-Forwarded-Host", "X-Original-Host"):
            fwd_host = (request.headers.get(hdr) or "").split(",")[0].strip()
            if fwd_host:
                expected_hosts.add(_normalize_host_header(fwd_host))
    if public_base_url:
        pub_netloc = urllib.parse.urlparse(public_base_url).netloc
        if pub_netloc:
            expected_hosts.add(_normalize_host_header(pub_netloc))

    origin = request.headers.get("Origin")
    if origin and origin.lower() != "null":
        parsed = urllib.parse.urlparse(origin)
        origin_host = _normalize_host_header(parsed.netloc)
        if not origin_host or origin_host not in expected_hosts:
            logging.warning(f"Blocked cross-site POST (Origin mismatch): origin={origin}, host={request.host}")
            return jsonify({"success": False, "message": "Cross-site request blocked."}), 403
        return None

    referer = request.headers.get("Referer")
    if referer:
        parsed = urllib.parse.urlparse(referer)
        ref_host = _normalize_host_header(parsed.netloc)
        if ref_host and ref_host not in expected_hosts:
            logging.warning(f"Blocked cross-site POST (Referer mismatch): referer={referer}, host={request.host}")
            return jsonify({"success": False, "message": "Cross-site request blocked."}), 403
    return None

@app.after_request
def _apply_security_headers(response):
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    is_https = request.is_secure or (
        _is_trusted_proxy_ip(request.remote_addr)
        and (request.headers.get("X-Forwarded-Proto", "").split(",")[0].strip().lower() == "https")
    )
    if is_https:
        cookies = response.headers.getlist("Set-Cookie")
        if cookies:
            response.headers.poplist("Set-Cookie")
            for c in cookies:
                if "secure" not in c.lower():
                    c += "; Secure"
                response.headers.add("Set-Cookie", c)
    return response

def send_telegram_notification(filename, remote_ip):
    if not tg_enabled or not tg_bot_token or not tg_chat_id:
        return        

    def _send():
        try:
            timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            
            # Sanitasi input
            safe_filename = html.escape(filename)
            safe_ip = html.escape(remote_ip)

            message = (
                f"🚨 <b>File Download Alert!</b>\n\n"
                f"📂 <b>File:</b> {safe_filename}\n"
                f"🌍 <b>IP:</b> {safe_ip}\n"
                f"⏰ <b>Time:</b> {timestamp}\n"
                f"⚠️ <i>Activity monitored.</i>"
            )
            
            url = f"https://api.telegram.org/bot{tg_bot_token}/sendMessage"
            data = urllib.parse.urlencode({
                "chat_id": tg_chat_id,
                "text": message,
                "parse_mode": "HTML"
            }).encode("utf-8")
            
            req = urllib.request.Request(url, data=data) 
            
            with urllib.request.urlopen(req, timeout=10) as response:
                if response.getcode() == 200:
                    logging.info(f"Telegram notification sent for {filename}")
        
        except urllib.error.HTTPError as e:
            err_msg = e.read().decode('utf-8')
            logging.error(f"Telegram API Failed (HTTP {e.code}): {err_msg}")
        except Exception as e:
            logging.error(f"Failed to send Telegram notification: {e}")

    threading.Thread(target=_send, daemon=True).start()


def send_guest_upload_notification(filename, file_size_bytes, target_folder, remote_ip):
    """Sends a Telegram notification when a guest uploads a file via an Upload Request Link."""
    if not tg_enabled or not tg_bot_token or not tg_chat_id:
        return

    def _send():
        try:
            timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            safe_filename = html.escape(str(filename))
            safe_folder = html.escape("/" + target_folder.strip("/") if target_folder else "/ (Root)")
            safe_ip = html.escape(str(remote_ip))
            size_str = format_bytes(file_size_bytes)

            message = (
                f"📥 <b>File Masuk via Upload Link!</b>\n\n"
                f"📄 <b>File:</b> <code>{safe_filename}</code>\n"
                f"📦 <b>Ukuran:</b> {size_str}\n"
                f"📁 <b>Folder:</b> <code>{safe_folder}</code>\n"
                f"🌍 <b>IP Pengirim:</b> {safe_ip}\n"
                f"⏰ <b>Waktu:</b> {timestamp}"
            )
            tg_api_call("sendMessage", {
                "chat_id": _get_primary_tg_chat_id(),
                "text": message,
                "parse_mode": "HTML"
            })
        except Exception as e:
            logging.error(f"Failed to send guest upload Telegram notification: {e}")

    threading.Thread(target=_send, daemon=True).start()


def _classify_ip_label(remote_ip):
    """Return a friendly network label for an IP address."""
    import ipaddress
    raw = (remote_ip or "").strip()
    if not raw:
        return "Unknown"
    try:
        ip_obj = ipaddress.ip_address(raw)
        if ip_obj.is_loopback:
            return "Localhost"
        if ip_obj.version == 4 and ip_obj in ipaddress.ip_network("100.64.0.0/10"):
            return "Tailscale"
        if ip_obj.is_private:
            return "Local LAN"
        return "Public IPv6" if ip_obj.version == 6 else "Public IPv4"
    except ValueError:
        return "External"


def _parse_short_ua(ua_str):
    """Convert raw User-Agent string into a concise 'Browser · OS' label."""
    ua = (ua_str or "").strip()
    if not ua or ua == "N/A":
        return "N/A"
    # OS detection
    os_name = "Unknown OS"
    if "Windows NT 10.0" in ua:
        os_name = "Windows 10/11"
    elif "Windows" in ua:
        os_name = "Windows"
    elif "Android" in ua:
        m = re.search(r"Android\s+([\d.]+)", ua)
        os_name = f"Android {m.group(1)}" if m else "Android"
    elif "iPhone" in ua or "iPad" in ua:
        os_name = "iOS"
    elif "Mac OS X" in ua or "Macintosh" in ua:
        os_name = "macOS"
    elif "Linux" in ua:
        os_name = "Linux"
    # Browser detection
    browser = "Browser"
    for pat, label in (
        (r"Edg/(\d+)", "Edge"),
        (r"OPR/(\d+)", "Opera"),
        (r"Firefox/(\d+)", "Firefox"),
        (r"Chrome/(\d+)", "Chrome"),
        (r"Version/(\d+).*Safari", "Safari"),
    ):
        m = re.search(pat, ua)
        if m:
            browser = f"{label} {m.group(1)}"
            break
    if browser == "Browser" and os_name == "Unknown OS":
        return ua[:80]
    return f"{browser} · {os_name}"


def _register_web_session(user_id, username, remote_ip, user_agent):
    """Create and persist a trackable web session ID in SQLite for Active Sessions & remote revoke."""
    sid = secrets.token_urlsafe(18)
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    device = _parse_short_ua(user_agent)
    try:
        with sqlite3.connect(DB_FILE) as conn:
            conn.execute(
                "INSERT OR REPLACE INTO web_sessions (sid, user_id, username, ip, device, created_at, last_seen, revoked) VALUES (?, ?, ?, ?, ?, ?, ?, 0)",
                (sid, int(user_id or 0), str(username or "admin"), str(remote_ip or ""), device, now_str, now_str),
            )
            conn.commit()
    except Exception as e:
        logging.debug(f"Failed to register web session: {e}")
    return sid


def _revoke_web_session(sid):
    if not sid:
        return
    try:
        with sqlite3.connect(DB_FILE) as conn:
            conn.execute("UPDATE web_sessions SET revoked = 1 WHERE sid = ?", (str(sid),))
            conn.commit()
    except Exception:
        pass


def send_login_notification(status, remote_ip, browser_info="N/A"):
    """Sends a Telegram notification regarding login access details"""
    if not tg_enabled or not tg_bot_token or not tg_chat_id:
        return

    def _send():
        try:
            timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            
            safe_ip = html.escape(str(remote_ip or "N/A"))
            ip_label = html.escape(_classify_ip_label(remote_ip))
            safe_device = html.escape(_parse_short_ua(browser_info))
            icon = "✅" if "SUCCESS" in status else "❌"
            
            message = (
                f"{icon} <b>Login Activity Alert!</b>\n\n"
                f"👤 <b>Status:</b> {status}\n"
                f"🌐 <b>Jaringan:</b> {ip_label}\n"
                f"📍 <b>Access IP:</b> <code>{safe_ip}</code>\n"
                f"📱 <b>Perangkat:</b> {safe_device}\n"
                f"⏰ <b>Waktu:</b> {timestamp}\n"
                f"⚠️ <i>Security Monitoring Active</i>"
            )
            
            res = tg_api_call("sendMessage", {
                "chat_id": tg_chat_id,
                "text": message,
                "parse_mode": "HTML"
            }, timeout=10)
            if res and res.get("ok"):
                logging.info(f"Login notification ({status}) sent.")
        except Exception as e:
            logging.error(f"Failed to send Login notification: {e}")

    threading.Thread(target=_send, daemon=True).start()

def send_telegram_otp(otp, remote_ip, browser_info="N/A"):
    """Sends an OTP code via Telegram bot"""
    if not tg_enabled or not tg_bot_token or not tg_chat_id:
        return False

    def _send():
        try:
            timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            safe_ip = html.escape(remote_ip)
            
            message = (
                f"🔑 <b>Login OTP Request</b>\n\n"
                f"Your security code is: <code>{otp}</code>\n"
                f"Valid for 5 minutes.\n\n"
                f"🌍 <b>IP:</b> {safe_ip}\n"
                f"⏰ <b>Time:</b> {timestamp}\n"
                f"<i>If you did not request this, please secure your account.</i>"
            )
            
            url = f"https://api.telegram.org/bot{tg_bot_token}/sendMessage"
            data = urllib.parse.urlencode({
                "chat_id": tg_chat_id,
                "text": message,
                "parse_mode": "HTML"
            }).encode("utf-8")
            
            req = urllib.request.Request(url, data=data)
            with urllib.request.urlopen(req, timeout=10) as response:
                if response.getcode() == 200:
                    logging.info(f"OTP sent to Telegram.")
        except Exception as e:
            logging.error(f"Failed to send OTP: {e}")

    threading.Thread(target=_send, daemon=True).start()
    return True

_otp_ip_cooldown = {}
_otp_ip_lock = threading.Lock()

@app.route("/request_telegram_otp", methods=["POST"])
def request_telegram_otp():
    if not tg_enabled or not tg_bot_token or not tg_chat_id:
        return jsonify({"success": False, "message": "Telegram login is not configured on the server."})
    
    now_ts = time.time()
    client_ip = get_real_client_ip()
    allowed_otp, retry_otp = _check_auth_rate_limit("tg_otp", client_ip)
    if not allowed_otp:
        return jsonify({"success": False, "message": f"Too many OTP requests. Please wait {retry_otp} seconds."}), 429
    with _otp_ip_lock:
        if len(_otp_ip_cooldown) > 1000:
            expired_ips = [ip for ip, t in _otp_ip_cooldown.items() if now_ts - t > 60]
            for ip in expired_ips:
                _otp_ip_cooldown.pop(ip, None)
        last_ip_time = _otp_ip_cooldown.get(client_ip, 0)
        if (now_ts - last_ip_time) < 30:
            remaining = int(30 - (now_ts - last_ip_time))
            return jsonify({"success": False, "message": f"Please wait {remaining} seconds before requesting a new code."}), 429
        _otp_ip_cooldown[client_ip] = now_ts

    last_req = session.get("last_otp_request_time")
    if last_req and (now_ts - last_req) < 30:
        remaining = int(30 - (now_ts - last_req))
        return jsonify({"success": False, "message": f"Please wait {remaining} seconds before requesting a new code."}), 429
    session["last_otp_request_time"] = now_ts
    _record_auth_failure("tg_otp", client_ip)
    
    # Generate 6-digit OTP
    otp = "".join([str(secrets.randbelow(10)) for _ in range(6)])
    expiry = datetime.now() + timedelta(minutes=5)
    
    session["login_otp"] = otp
    session["login_otp_expiry"] = expiry.strftime("%Y-%m-%d %H:%M:%S")
    
    user_agent = request.headers.get('User-Agent', 'Unknown Browser')
    
    if send_telegram_otp(otp, client_ip, user_agent):
        return jsonify({"success": True, "message": "OTP has been sent to your Telegram bot."})
    else:
        return jsonify({"success": False, "message": "Failed to send OTP. Please contact admin."})
    

def zip_folder_or_file(source_path, ziph, base_dir_for_zip=None):
    source_path = os.path.abspath(source_path)
    base_dir_to_use = base_dir_for_zip if base_dir_for_zip else os.path.dirname(source_path)
    if os.path.islink(source_path):
        return
    if os.path.isfile(source_path):
        if is_safe_path(directory, source_path, follow_symlinks=True):
            ziph.write(source_path, os.path.basename(source_path))
    elif os.path.isdir(source_path):
        for root, dirs, files in os.walk(source_path, followlinks=False):
            dirs[:] = [d for d in dirs if not d.startswith('.') and not os.path.islink(os.path.join(root, d))]
            for file in files:
                if file.startswith('.'):
                    continue
                file_path = os.path.join(root, file)
                if os.path.islink(file_path):
                    continue
                if not is_safe_path(source_path, file_path, follow_symlinks=True) or not is_safe_path(directory, file_path, follow_symlinks=True):
                    continue
                if hasattr(ziph, 'filename') and ziph.filename and os.path.abspath(file_path) == os.path.abspath(ziph.filename):
                    continue
                rel_path_in_zip = os.path.relpath(file_path, base_dir_to_use)
                ziph.write(file_path, rel_path_in_zip)
            for dir_name in dirs:
                dir_path = os.path.join(root, dir_name)
                rel_path_in_zip = os.path.relpath(dir_path, base_dir_to_use)
                try:
                    if not os.listdir(dir_path):
                        zipInfo = zipfile.ZipInfo(rel_path_in_zip.replace('\\', '/') + '/')
                        ziph.writestr(zipInfo, '')
                except OSError:
                    pass

def format_bytes(size_bytes):
    """Format byte size into human readable string."""
    try:
        size_bytes = int(size_bytes)
    except (ValueError, TypeError):
        return "0 B"
    if size_bytes < 1024:
        return f"{size_bytes} B"
    elif size_bytes < 1024 * 1024:
        return f"{size_bytes / 1024:.2f} KB"
    elif size_bytes < 1024 * 1024 * 1024:
        return f"{size_bytes / (1024 * 1024):.2f} MB"
    else:
        return f"{size_bytes / (1024 * 1024 * 1024):.2f} GB"


def get_file_info(file_path):
    try:
        raw_size = os.path.getsize(file_path)
        formatted_size = format_bytes(raw_size)
        version = "-"
        created_time = os.path.getctime(file_path)
        created_date = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(created_time))
        if platform.system() == "Windows" and file_path.lower().endswith((".exe", ".dll")):
            try:
                import win32api
                info = win32api.GetFileVersionInfo(file_path, "\\")
                ms, ls = info['FileVersionMS'], info['FileVersionLS']
                version = f"{ms >> 16}.{ms & 0xFFFF}.{ls >> 16}.{ls & 0xFFFF}"
            except KeyError:
                version = "Not available"
            except Exception as e:
                logging.warning(f"Error reading file version {file_path}: {e}")
        return formatted_size, version, created_date, raw_size
    except Exception as e:
        logging.warning(f"Error reading file info {file_path}: {e}")
        return "- MB", "-", "-", 0


def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        user = _nas_get_current_user()
        if not user:
            session.pop("logged_in", None)
            if request.path.startswith("/api/"):
                return jsonify({"success": False, "message": "Authentication required."}), 401
            if request.path in ("", "/"):
                return redirect(url_for("login"))
            return redirect(url_for("login", next=request.path))
        return f(*args, **kwargs)
    return decorated_function

# ==============================================================================
# RECYCLE BIN (SOFT DELETE, RESTORE, AUTO-PURGE 30 DAYS)
# ==============================================================================
_trash_lock = threading.Lock()

def _get_trash_dir():
    return os.path.join(directory, ".trash")

def _get_trash_index_file():
    return os.path.join(_get_trash_dir(), "index.json")

def _load_trash_index():
    with _trash_lock:
        idx_file = _get_trash_index_file()
        if os.path.exists(idx_file):
            try:
                with open(idx_file, "r", encoding="utf-8") as f:
                    data = json.load(f)
                    if isinstance(data, list):
                        return data
            except Exception:
                pass
        return []

def _save_trash_index(items):
    with _trash_lock:
        tdir = _get_trash_dir()
        os.makedirs(tdir, exist_ok=True)
        idx_file = _get_trash_index_file()
        tmp = idx_file + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(items, f, indent=2)
        os.replace(tmp, idx_file)

def _calc_path_bytes(abs_path):
    if os.path.isfile(abs_path):
        try:
            return os.path.getsize(abs_path)
        except OSError:
            return 0
    total = 0
    for r, _, files in os.walk(abs_path, followlinks=False):
        for fn in files:
            fp = os.path.join(r, fn)
            if not os.path.islink(fp):
                try:
                    total += os.path.getsize(fp)
                except OSError:
                    pass
    return total

def _move_to_trash(abs_path, orig_rel_path, deleted_by="admin"):
    tdir = _get_trash_dir()
    os.makedirs(tdir, exist_ok=True)
    item_id = secrets.token_hex(6)
    base_name = os.path.basename(abs_path.rstrip("/\\"))
    safe_base = get_secure_filename(base_name) or "item"
    stored_name = f"{item_id}_{safe_base}"
    dest_path = os.path.abspath(os.path.join(tdir, stored_name))
    if not is_safe_path(tdir, dest_path):
        raise ValueError("Invalid trash path")
    is_dir = os.path.isdir(abs_path)
    size_bytes = _calc_path_bytes(abs_path)
    shutil.move(abs_path, dest_path)
    entry = {
        "id": item_id,
        "name": base_name,
        "original_rel_path": orig_rel_path.replace("\\", "/").strip("/"),
        "stored_name": stored_name,
        "is_dir": is_dir,
        "size_bytes": size_bytes,
        "deleted_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "deleted_by": str(deleted_by or "admin"),
    }
    items = _load_trash_index()
    items.insert(0, entry)
    _save_trash_index(items)
    return entry

def _purge_expired_trash(max_age_days=30):
    items = _load_trash_index()
    if not items:
        return 0
    cutoff = datetime.now() - timedelta(days=max_age_days)
    kept = []
    removed = 0
    tdir = _get_trash_dir()
    for it in items:
        try:
            dt = datetime.strptime(it.get("deleted_at", ""), "%Y-%m-%d %H:%M:%S")
        except Exception:
            dt = datetime.now()
        stored_abs = os.path.abspath(os.path.join(tdir, it.get("stored_name", "")))
        if dt < cutoff or not os.path.exists(stored_abs):
            if os.path.exists(stored_abs) and is_safe_path(tdir, stored_abs):
                if os.path.isdir(stored_abs):
                    shutil.rmtree(stored_abs, ignore_errors=True)
                else:
                    try:
                        os.remove(stored_abs)
                    except OSError:
                        pass
            removed += 1
        else:
            kept.append(it)
    if removed > 0:
        _save_trash_index(kept)
    return removed

# Shared links
SHARED_LINKS_FILE = os.path.join(APP_DIR, "shared_links.json")
shared_links_lock = threading.Lock()

def load_shared_links():
    with shared_links_lock:
        if os.path.exists(SHARED_LINKS_FILE):
            try:
                with open(SHARED_LINKS_FILE, "r") as f:
                    return json.load(f)
            except Exception as e:
                logging.error(f"Error loading {SHARED_LINKS_FILE}: {e}")
                return {}
        return {}

def save_shared_links(links):
    with shared_links_lock:
        try:
            with open(SHARED_LINKS_FILE, "w") as f:
                json.dump(links, f)
        except Exception as e:
            logging.error(f"Error saving {SHARED_LINKS_FILE}: {e}")

# Shared upload links
SHARED_UPLOAD_LINKS_FILE = os.path.join(APP_DIR, "shared_upload_links.json")
shared_upload_links_lock = threading.Lock()

def load_shared_upload_links():
    with shared_upload_links_lock:
        if os.path.exists(SHARED_UPLOAD_LINKS_FILE):
            try:
                with open(SHARED_UPLOAD_LINKS_FILE, "r") as f:
                    return json.load(f)
            except Exception as e:
                logging.error(f"Error loading {SHARED_UPLOAD_LINKS_FILE}: {e}")
                return {}
        return {}

def save_shared_upload_links(links):
    with shared_upload_links_lock:
        try:
            with open(SHARED_UPLOAD_LINKS_FILE, "w") as f:
                json.dump(links, f)
        except Exception as e:
            logging.error(f"Error saving {SHARED_UPLOAD_LINKS_FILE}: {e}")

UPLOAD_REQUEST_TEMPLATE = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>Upload Request - NoraNAS</title>
    <link rel="icon" type="image/svg+xml" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 16 16' fill='%23818cf8'%3E%3Cpath fill-rule='evenodd' d='M15.528 2.973a.75.75 0 0 1 .472.696v8.662a.75.75 0 0 1-.472.696l-7.25 2.9a.75.75 0 0 1-.557 0l-7.25-2.9A.75.75 0 0 1 0 12.331V3.669a.75.75 0 0 1 .471-.696L7.443.184l.01-.003.268-.108a.75.75 0 0 1 .558 0l.269.108.01.003zM10.404 2 4.25 4.461 1.846 3.5 1 3.839v.4l6.5 2.6v7.922l.5.2.5-.2V6.84l6.5-2.6v-.4l-.846-.339L8 5.961 5.596 5l6.154-2.461z'/%3E%3C/svg%3E">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <link rel="stylesheet" href="/static/vendor/tailwind.min.css">
    <link rel="stylesheet" href="/static/vendor/bootstrap-icons/bootstrap-icons.min.css">
    <link href="https://fonts.googleapis.com/css2?family=Plus+Jakarta+Sans:wght@400;500;600;700&display=swap" rel="stylesheet">
    <style>
        body {
            background: #0d1117 url('/image.jpg?v={{ wallpaper_version }}') center/cover no-repeat fixed;
            min-height: 100vh;
            display: flex;
            flex-direction: column;
            align-items: center;
            overflow-x: hidden;
            overflow-y: auto;
        }
        .custom-scroll::-webkit-scrollbar {
            width: 5px;
        }
        .custom-scroll::-webkit-scrollbar-track {
            background: rgba(255, 255, 255, 0.03);
            border-radius: 9999px;
        }
        .custom-scroll::-webkit-scrollbar-thumb {
            background: rgba(255, 255, 255, 0.18);
            border-radius: 9999px;
        }
        .custom-scroll::-webkit-scrollbar-thumb:hover {
            background: rgba(255, 255, 255, 0.3);
        }
        body::before {
            content: '';
            position: fixed;
            inset: 0;
            background: rgba(13, 17, 23, 0.6);
            pointer-events: none;
            z-index: 0;
        }
        .glass-card {
            background: rgba(15, 23, 42, 0.85);
            backdrop-filter: blur(12px);
            -webkit-backdrop-filter: blur(12px);
            border: 1px solid rgba(255, 255, 255, 0.12);
            box-shadow: 0 16px 40px rgba(0,0,0,0.4);
        }
        .dropzone {
            border: 2px dashed rgba(255, 255, 255, 0.2);
            background: rgba(255, 255, 255, 0.03);
            transition: all 0.2s ease;
        }
        .dropzone.dragover {
            border-color: #3b82f6;
            background: rgba(59, 130, 246, 0.08);
        }
        .btn-gradient {
            background: #2563eb;
            color: #ffffff;
            transition: all 0.2s ease;
        }
        .btn-gradient:hover {
            background: #1d4ed8;
            transform: translateY(-1px);
        }
        .btn-gradient:active {
            transform: translateY(1px);
        }
        @keyframes fadeIn {
            from { opacity: 0; transform: translateY(6px); }
            to { opacity: 1; transform: translateY(0); }
        }
        .animate-fade-in {
            animation: fadeIn 0.3s ease forwards;
        }
    </style>
</head>
<body class="p-4 antialiased font-sans relative">
    <div class="w-full max-w-[500px] my-auto py-4 relative z-10 animate-fade-in">
        <div class="glass-card rounded-2xl overflow-hidden p-6 sm:p-8">
            <!-- Header Section -->
            <div class="text-center mb-6">
                <div class="inline-flex items-center justify-center w-14 h-14 rounded-xl bg-blue-600 text-white mb-4">
                    <i class="bi bi-cloud-arrow-up text-2xl"></i>
                </div>
                <h1 class="text-2xl font-bold text-white tracking-tight">Upload Request</h1>
                <p class="text-slate-400 text-sm mt-2">You have been requested to upload a file to:</p>
                <div class="inline-flex items-center gap-2 mt-3 px-3 py-1.5 rounded-xl bg-slate-950/40 border border-white/5 text-blue-400 text-xs font-semibold">
                    <i class="bi bi-folder-fill"></i>
                    <span>/{{ folder_name }}</span>
                </div>
                {% if expiry_date %}
                <div class="block mt-3 text-amber-400 text-xs font-medium">
                    <i class="bi bi-calendar-event me-1"></i>
                    <span>Valid until: <span class="font-bold">{{ expiry_date }}</span></span>
                </div>
                {% endif %}
            </div>

            <!-- Main Upload Section -->
            <div id="uploadSection" class="space-y-5">
                <!-- Dropzone Area -->
                <div id="dropzone" class="dropzone rounded-xl p-6 text-center cursor-pointer flex flex-col items-center justify-center">
                    <input type="file" id="fileInput" class="hidden" multiple>
                    <i class="bi bi-cloud-upload text-4xl text-slate-400 mb-2" id="uploadIcon"></i>
                    <p class="text-sm font-semibold text-white mb-1">Drag & drop files here</p>
                    <p class="text-xs text-slate-400">or click to browse from device</p>
                </div>

                <!-- Selected File List -->
                <div id="filesListContainer" class="hidden space-y-2.5">
                    <div class="flex items-center justify-between px-1">
                        <p class="text-xs font-bold text-slate-400 uppercase tracking-wider">Selected File(s)</p>
                        <span id="selectedFilesCountBadge" class="text-[11px] px-2 py-0.5 rounded-full bg-white/10 text-slate-200 font-semibold">0 files</span>
                    </div>
                    <div id="filesList" class="space-y-2 max-h-56 overflow-y-auto pr-1 custom-scroll"></div>
                </div>

                <!-- Progress Section -->
                <div id="progressContainer" class="hidden space-y-2 bg-slate-950/40 p-4 rounded-xl border border-white/5">
                    <div class="flex justify-between text-xs font-bold text-slate-300">
                        <span id="currentFileName" class="truncate max-w-[70%]">Uploading...</span>
                        <span id="progressPercent">0%</span>
                    </div>
                    <div class="w-full bg-slate-800 rounded-full h-2.5 overflow-hidden">
                        <div id="progressBar" class="bg-blue-600 h-2.5 rounded-full transition-all duration-150" style="width: 0%"></div>
                    </div>
                    <p id="progressDetail" class="text-[10px] text-slate-400 text-right mt-1">0 / 0 MB</p>
                </div>

                <!-- Action Button -->
                <button id="btnStartUpload" disabled
                        class="w-full bg-slate-800 text-slate-500 cursor-not-allowed font-bold py-3.5 px-5 rounded-xl flex items-center justify-center gap-2 transition-all duration-200">
                    <i class="bi bi-upload text-sm"></i>
                    <span>Start Upload</span>
                </button>
            </div>

            <!-- Success Section -->
            <div id="successCard" class="hidden text-center space-y-6 py-4 animate-fade-in">
                <div class="inline-flex items-center justify-center w-16 h-16 rounded-2xl bg-emerald-500/10 border border-emerald-500/25 text-emerald-400">
                    <i class="bi bi-check2-all text-3xl"></i>
                </div>
                <div>
                    <h2 class="text-xl font-bold text-white mb-2">Upload Successful!</h2>
                    <p class="text-slate-400 text-sm leading-relaxed">Your file has been uploaded and stored securely.</p>
                </div>
                <div class="p-4 bg-slate-950/40 border border-white/5 rounded-2xl text-left">
                    <p class="text-[10px] text-slate-500 uppercase tracking-widest font-bold mb-1">Uploaded File</p>
                    <p id="uploadedFileName" class="text-sm font-semibold text-white truncate">filename.ext</p>
                </div>
                <div class="flex items-start gap-2.5 p-4 bg-amber-500/5 border border-amber-500/10 rounded-2xl text-left">
                    <i class="bi bi-info-circle text-amber-400 mt-0.5 text-base"></i>
                    <p class="text-xs text-slate-400 leading-relaxed font-medium">This upload link has now been invalidated. You cannot upload any more files using this link.</p>
                </div>
            </div>

            <!-- Footer -->
            <div class="mt-8 pt-6 border-t border-white/5 flex justify-between items-center text-[9px] text-slate-500 font-bold uppercase tracking-wider">
                <span>Secure Channel</span>
                <span>File Station</span>
            </div>
        </div>
        <div class="mt-8 flex justify-center">
            <p class="text-slate-650 text-[10px] font-bold uppercase tracking-[0.2em]">&copy; File Station Security</p>
        </div>
    </div>

    <script>
        const dropzone = document.getElementById('dropzone');
        const fileInput = document.getElementById('fileInput');
        const filesListContainer = document.getElementById('filesListContainer');
        const filesList = document.getElementById('filesList');
        const btnStartUpload = document.getElementById('btnStartUpload');
        
        const progressContainer = document.getElementById('progressContainer');
        const currentFileName = document.getElementById('currentFileName');
        const progressPercent = document.getElementById('progressPercent');
        const progressBar = document.getElementById('progressBar');
        const progressDetail = document.getElementById('progressDetail');

        let selectedFiles = [];
        const CHUNK_SIZE = 10 * 1024 * 1024;

        // Trigger file browse on click
        dropzone.addEventListener('click', () => fileInput.click());

        fileInput.addEventListener('change', handleFilesSelect);

        // Drag and Drop Events
        dropzone.addEventListener('dragover', (e) => {
            e.preventDefault();
            dropzone.classList.add('dragover');
        });

        dropzone.addEventListener('dragleave', () => {
            dropzone.classList.remove('dragover');
        });

        dropzone.addEventListener('drop', (e) => {
            e.preventDefault();
            dropzone.classList.remove('dragover');
            if (e.dataTransfer.files.length) {
                fileInput.files = e.dataTransfer.files;
                handleFilesSelect();
            }
        });

        function handleFilesSelect() {
            if (fileInput.files.length > 0) {
                selectedFiles = Array.from(fileInput.files);
                renderFilesList();
                btnStartUpload.disabled = false;
                btnStartUpload.className = "btn-gradient w-full text-white font-bold py-3.5 px-5 rounded-xl flex items-center justify-center gap-2";
            } else {
                selectedFiles = [];
                renderFilesList();
                btnStartUpload.disabled = true;
                btnStartUpload.className = "w-full bg-slate-800 text-slate-500 cursor-not-allowed font-bold py-3.5 px-5 rounded-xl flex items-center justify-center gap-2";
            }
        }

        function escapeHtmlText(str) {
            return String(str)
                .replace(/&/g, '&amp;')
                .replace(/</g, '&lt;')
                .replace(/>/g, '&gt;')
                .replace(/"/g, '&quot;')
                .replace(/'/g, '&#39;');
        }

        function formatGuestBytes(bytes) {
            if (!bytes || bytes <= 0) return '0 B';
            if (bytes < 1024) return bytes + ' B';
            if (bytes < 1024 * 1024) return (bytes / 1024).toFixed(2) + ' KB';
            if (bytes < 1024 * 1024 * 1024) return (bytes / (1024 * 1024)).toFixed(2) + ' MB';
            return (bytes / (1024 * 1024 * 1024)).toFixed(2) + ' GB';
        }

        function renderFilesList() {
            filesList.innerHTML = '';
            const countBadge = document.getElementById('selectedFilesCountBadge');
            if (!selectedFiles || selectedFiles.length === 0) {
                filesListContainer.classList.add('hidden');
                if (countBadge) countBadge.textContent = '0 files';
                return;
            }
            filesListContainer.classList.remove('hidden');
            if (countBadge) {
                countBadge.textContent = selectedFiles.length === 1 ? '1 file' : `${selectedFiles.length} files`;
            }
            selectedFiles.forEach((file, idx) => {
                const sizeLabel = formatGuestBytes(file.size);
                const fileRow = document.createElement('div');
                fileRow.className = "flex justify-between items-center gap-2 bg-white/[0.02] border border-white/5 p-3 rounded-xl text-xs";
                fileRow.innerHTML = `
                    <div class="flex items-center gap-2 truncate min-w-0 flex-1">
                        <i class="bi bi-file-earmark-arrow-up text-blue-400 shrink-0"></i>
                        <span class="text-slate-200 truncate font-medium" title="${escapeHtmlText(file.name)}">${escapeHtmlText(file.name)}</span>
                    </div>
                    <div class="flex items-center gap-2 shrink-0">
                        <span class="text-slate-400 font-semibold">${sizeLabel}</span>
                        <span id="guest-file-status-${idx}" class="text-[10px] px-2 py-0.5 rounded-full bg-slate-800 text-slate-400 font-medium">Ready</span>
                    </div>
                `;
                filesList.appendChild(fileRow);
            });
        }

        btnStartUpload.addEventListener('click', async () => {
            if (!selectedFiles || selectedFiles.length === 0) return;

            btnStartUpload.disabled = true;
            btnStartUpload.classList.add('opacity-50', 'cursor-not-allowed');
            progressContainer.classList.remove('hidden');

            try {
                for (let i = 0; i < selectedFiles.length; i++) {
                    const isLastFile = (i === selectedFiles.length - 1);
                    const statusBadge = document.getElementById(`guest-file-status-${i}`);
                    if (statusBadge) {
                        statusBadge.className = "text-[10px] px-2 py-0.5 rounded-full bg-indigo-500/20 text-indigo-300 font-medium flex items-center gap-1";
                        statusBadge.innerHTML = '<i class="bi bi-arrow-repeat animate-spin text-[9px]"></i> Uploading...';
                    }
                    await uploadFileInChunks(selectedFiles[i], isLastFile, i, selectedFiles.length);
                    if (statusBadge) {
                        statusBadge.className = "text-[10px] px-2 py-0.5 rounded-full bg-emerald-500/20 text-emerald-400 font-medium flex items-center gap-1";
                        statusBadge.innerHTML = '<i class="bi bi-check2"></i> Done';
                    }
                }
                document.getElementById('uploadSection').classList.add('hidden');
                document.getElementById('successCard').classList.remove('hidden');
                document.getElementById('uploadedFileName').innerText = selectedFiles.length === 1 
                    ? selectedFiles[0].name 
                    : `${selectedFiles.length} files uploaded successfully`;
            } catch(err) {
                alert("Upload error: " + err);
                btnStartUpload.disabled = false;
                btnStartUpload.classList.remove('opacity-50', 'cursor-not-allowed');
                progressContainer.classList.add('hidden');
            }
        });

        function uploadFileInChunks(file, isLastFile, fileIdx, totalFilesCount) {
            return new Promise((resolve, reject) => {
                const totalChunks = Math.max(1, Math.ceil(file.size / CHUNK_SIZE));
                const uploadId = Date.now().toString() + '_' + fileIdx + '_' + Math.random().toString(36).substr(2, 9);
                let currentChunk = 0;

                currentFileName.innerText = `(${fileIdx + 1}/${totalFilesCount}) ${file.name}`;
                updateProgress(0, file.size);

                function sendNextChunk() {
                    const start = currentChunk * CHUNK_SIZE;
                    const end = Math.min(start + CHUNK_SIZE, file.size);
                    const chunk = file.slice(start, end);

                    const formData = new FormData();
                    formData.append('file', chunk, file.name);
                    formData.append('filename', file.name);
                    formData.append('chunk_index', currentChunk);
                    formData.append('total_chunks', totalChunks);
                    formData.append('upload_id', uploadId);
                    formData.append('is_last_file', isLastFile ? '1' : '0');

                    const xhr = new XMLHttpRequest();
                    xhr.open('POST', `/upload_request/{{ token }}/chunk`, true);

                    xhr.onload = function() {
                        if (xhr.status === 200) {
                            currentChunk++;
                            const uploadedSize = Math.min(currentChunk * CHUNK_SIZE, file.size);
                            updateProgress(uploadedSize, file.size);

                            if (currentChunk < totalChunks) {
                                sendNextChunk();
                            } else {
                                resolve();
                            }
                        } else {
                            try {
                                const resp = JSON.parse(xhr.responseText);
                                reject(resp.message || 'Upload failed');
                            } catch(e) {
                                reject(`HTTP ${xhr.status}: Upload failed`);
                            }
                        }
                    };

                    xhr.onerror = function() {
                        reject('Network connection error during upload');
                    };

                    xhr.send(formData);
                }

                sendNextChunk();
            });
        }

        function updateProgress(uploaded, total) {
            const percent = total > 0 ? Math.min(100, Math.round((uploaded / total) * 100)) : 100;
            progressBar.style.width = percent + '%';
            progressPercent.innerText = percent + '%';
            progressDetail.innerText = `${formatGuestBytes(uploaded)} / ${formatGuestBytes(total)}`;
        }
    </script>
</body>
</html>
"""

def _hash_link_password(token, raw_password):
    pw = str(raw_password or "").strip()
    if not pw:
        return None
    return hashlib.sha256(f"{token}:{pw}".encode("utf-8")).hexdigest()


def _normalize_expiry_input(raw_expiry):
    if not raw_expiry:
        return None
    s = str(raw_expiry).strip()
    if not s:
        return None
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%dT%H:%M", "%Y-%m-%d %H:%M", "%Y-%m-%d"):
        try:
            dt = datetime.strptime(s, fmt)
            if fmt == "%Y-%m-%d":
                dt = dt.replace(hour=23, minute=59, second=59)
            return dt.strftime("%Y-%m-%d %H:%M:%S")
        except ValueError:
            continue
    return s


def _is_link_password_unlocked(token, link_info):
    if not link_info.get("password_hash"):
        return True
    unlocked = session.get("unlocked_links") or []
    return token in unlocked


def _is_share_limit_reached(link_info):
    max_dl = link_info.get("max_downloads")
    if max_dl is None:
        return False
    try:
        max_dl_int = int(max_dl)
        if max_dl_int <= 0:
            return False
        return int(link_info.get("download_count") or 0) >= max_dl_int
    except (ValueError, TypeError):
        return False


def _increment_share_download_count(token):
    links = load_shared_links()
    if token in links:
        links[token]["download_count"] = int(links[token].get("download_count") or 0) + 1
        save_shared_links(links)


LINK_PASSWORD_TEMPLATE = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>Password Required - NoraNAS</title>
    <link rel="icon" type="image/svg+xml" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 16 16' fill='%23818cf8'%3E%3Cpath fill-rule='evenodd' d='M15.528 2.973a.75.75 0 0 1 .472.696v8.662a.75.75 0 0 1-.472.696l-7.25 2.9a.75.75 0 0 1-.557 0l-7.25-2.9A.75.75 0 0 1 0 12.331V3.669a.75.75 0 0 1 .471-.696L7.443.184l.01-.003.268-.108a.75.75 0 0 1 .558 0l.269.108.01.003zM10.404 2 4.25 4.461 1.846 3.5 1 3.839v.4l6.5 2.6v7.922l.5.2.5-.2V6.84l6.5-2.6v-.4l-.846-.339L8 5.961 5.596 5l6.154-2.461z'/%3E%3C/svg%3E">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <link rel="stylesheet" href="/static/vendor/tailwind.min.css">
    <link rel="stylesheet" href="/static/vendor/bootstrap-icons/bootstrap-icons.min.css">
    <style>
        body {
            background: #0d1117 url('/image.jpg?v={{ wallpaper_version }}') center/cover no-repeat fixed;
            min-height: 100vh;
            display: flex;
            flex-direction: column;
            align-items: center;
            overflow-x: hidden;
            overflow-y: auto;
        }
        body::before {
            content: '';
            position: fixed;
            inset: 0;
            background: rgba(13, 17, 23, 0.65);
            pointer-events: none;
            z-index: 0;
        }
        .glass-card {
            background: rgba(15, 23, 42, 0.78);
            backdrop-filter: blur(20px);
            -webkit-backdrop-filter: blur(20px);
            border: 1px solid rgba(255, 255, 255, 0.12);
            box-shadow: 0 24px 60px rgba(0,0,0,0.55);
        }
    </style>
</head>
<body class="p-4 antialiased font-sans relative">
    <div class="w-full max-w-[400px] my-auto relative z-10">
        <div class="glass-card rounded-2xl p-6 sm:p-8 text-center">
            <div class="inline-flex items-center justify-center w-14 h-14 rounded-2xl bg-indigo-500/20 border border-indigo-400/30 text-indigo-300 mb-4">
                <i class="bi bi-shield-lock-fill text-2xl"></i>
            </div>
            <h1 class="text-xl font-bold text-white mb-1">Password Protected</h1>
            <p class="text-xs sm:text-sm text-slate-400 mb-5">Enter the password to access <span class="text-slate-200 font-semibold break-all">{{ target_label }}</span>.</p>
            {% if error_message %}
            <div class="mb-4 px-3 py-2 rounded-xl bg-rose-500/15 border border-rose-500/30 text-rose-300 text-xs font-medium">
                <i class="bi bi-exclamation-circle mr-1"></i>{{ error_message }}
            </div>
            {% endif %}
            <form method="POST" class="space-y-4">
                <input type="password" name="link_password" placeholder="Enter link password" required autofocus
                       class="w-full px-4 py-3 rounded-xl bg-black/30 border border-white/15 text-white text-sm text-center focus:outline-none focus:border-indigo-400">
                <button type="submit" class="w-full py-3 rounded-xl bg-indigo-600 hover:bg-indigo-500 text-white font-semibold text-sm transition-colors flex items-center justify-center gap-2">
                    <i class="bi bi-unlock-fill"></i>
                    <span>Unlock Link</span>
                </button>
            </form>
            <p class="mt-6 text-[10px] uppercase tracking-widest text-slate-500 font-semibold">Powered by NoraNAS</p>
        </div>
    </div>
</body>
</html>
"""


@app.route("/generate_upload_link", methods=["POST"])
@login_required
def generate_upload_link():
    user = _nas_get_current_user()
    if _nas_is_admin(user):
        if not session.get("edit_mode_active"):
            return jsonify({"success": False, "message": "Edit Mode must be active to create upload links."}), 403
    else:
        if not _nas_user_has_feature(user, "can_upload_link"):
            return jsonify({"success": False, "message": "Your account does not have permission to create upload links."}), 403
    data = request.get_json(silent=True) or {}
    if data.get("folder_path") is None:
        return jsonify({"success": False, "message": "Folder path not provided."}), 400
    rel_path = data.get("folder_path", "")
    expiry_date = _normalize_expiry_input(data.get("expiry_date"))
    raw_password = data.get("password")
    update_token = (data.get("update_token") or "").strip()
    force_new = bool(data.get("force_new"))
    
    rel_path = rel_path.replace("\\", "/").strip("/")
    if not _nas_is_admin(user):
        acl = _nas_access_for_rel(user, rel_path)
        if acl not in ("read_upload", "full"):
            return jsonify({"success": False, "message": "You do not have upload access to this folder."}), 403
    
    target_abs_path = os.path.abspath(os.path.join(directory, rel_path))
    if not is_safe_path(directory, target_abs_path) or not os.path.isdir(target_abs_path):
        return jsonify({"success": False, "message": "Invalid or unauthorized folder path."}), 400
    
    links = load_shared_upload_links()

    if update_token and not force_new and update_token in links and links[update_token].get("rel_path") == rel_path:
        if not _nas_is_admin(user) and links[update_token].get("created_by") != user["username"]:
            return jsonify({"success": False, "message": "Cannot modify another user's link."}), 403
        links[update_token]["expiry"] = expiry_date
        if raw_password is not None:
            pw_hash = _hash_link_password(update_token, raw_password)
            if pw_hash:
                links[update_token]["password_hash"] = pw_hash
            else:
                links[update_token].pop("password_hash", None)
        save_shared_upload_links(links)
        return jsonify({"success": True, "token": update_token, "expiry": expiry_date})
    
    new_token = secrets.token_hex(8)
    entry = {
        "rel_path": rel_path,
        "ts": datetime.now().strftime("%Y-%m-%d %H:%M:%S.%f"),
        "expiry": expiry_date,
        "created_by": user["username"] if user else "admin"
    }
    if raw_password:
        pw_hash = _hash_link_password(new_token, raw_password)
        if pw_hash:
            entry["password_hash"] = pw_hash
    links[new_token] = entry
    save_shared_upload_links(links)
    log_audit_event("LINK_CREATE", target="/" + rel_path if rel_path else "/", details=f"Upload link ({new_token[:8]})")
    return jsonify({"success": True, "token": new_token, "expiry": expiry_date})

@app.route("/upload_request/<token>/chunk", methods=["POST"])
def upload_request_chunk(token):
    links = load_shared_upload_links()
    if token not in links:
        return jsonify({"success": False, "message": "Invalid or non-existent upload link."}), 404
    
    link_info = links[token]
    if link_info.get("disabled"):
        return jsonify({"success": False, "message": "This upload link has been disabled by the administrator."}), 403
    if not _is_link_password_unlocked(token, link_info):
        return jsonify({"success": False, "message": "Password verification required for this upload link."}), 403
    if link_info.get("used"):
        return jsonify({"success": False, "message": "This upload link has already been used."}), 410
    if is_link_expired(link_info):
        return jsonify({"success": False, "message": "This upload link has expired."}), 410
    
    target_rel_path = link_info.get("rel_path")
    
    file_chunk = request.files.get("file")
    raw_filename = request.form.get("filename")
    raw_upload_id = request.form.get("upload_id")

    if not file_chunk or not raw_filename or not raw_upload_id:
        return jsonify({"success": False, "message": "Missing required upload parameters."}), 400

    try:
        chunk_index = int(request.form.get("chunk_index", 0))
        total_chunks = int(request.form.get("total_chunks", 1))
        max_allowed_chunks = max(20, (MAX_FILE_SIZE_MB // 5) + 5)
        if chunk_index < 0 or total_chunks < 1 or chunk_index >= total_chunks or total_chunks > max_allowed_chunks:
            return jsonify({"success": False, "message": "Invalid chunk parameters."}), 400
    except (ValueError, TypeError):
        return jsonify({"success": False, "message": "Invalid chunk parameters."}), 400

    # Enforce per-token file count & total byte quota (prevents single-use bypass & disk exhaustion)
    max_guest_files = 50
    max_guest_bytes = MAX_FILE_SIZE_MB * 1024 * 1024
    if int(link_info.get("files_uploaded") or 0) >= max_guest_files:
        links[token]["used"] = True
        save_shared_upload_links(links)
        return jsonify({"success": False, "message": "Maximum file count reached for this upload link."}), 410
    if int(link_info.get("bytes_uploaded") or 0) >= max_guest_bytes:
        links[token]["used"] = True
        save_shared_upload_links(links)
        return jsonify({"success": False, "message": "Maximum upload quota reached for this upload link."}), 413

    filename = get_secure_filename(raw_filename)
    if not filename:
        return jsonify({"success": False, "message": "Invalid filename."}), 400

    upload_id = re.sub(r'[^a-zA-Z0-9_\-]', '', raw_upload_id)
    if not upload_id:
        return jsonify({"success": False, "message": "Invalid upload ID."}), 400

    ext = os.path.splitext(filename)[1].lower()
    if not is_allowed_extension(ext):
        return jsonify({"success": False, "message": "File type is not allowed."}), 400

    target_abs_path = os.path.abspath(os.path.join(directory, target_rel_path))
    if not is_safe_path(directory, target_abs_path):
        return jsonify({"success": False, "message": "Unauthorized upload path."}), 403
    if os.path.exists(target_abs_path) and not os.path.isdir(target_abs_path):
        return jsonify({"success": False, "message": "Target path is not a directory."}), 400

    sub_rel = _sanitize_relative_subpath(request.form.get("relative_path", ""))
    dest_abs_path = os.path.abspath(os.path.join(target_abs_path, sub_rel)) if sub_rel else target_abs_path
    if not is_safe_path(target_abs_path, dest_abs_path) or not is_safe_path(directory, dest_abs_path):
        return jsonify({"success": False, "message": "Unauthorized subdirectory path."}), 403
    if os.path.exists(dest_abs_path) and not os.path.isdir(dest_abs_path):
        return jsonify({"success": False, "message": "Destination path is not a directory."}), 400

    file_path = os.path.abspath(os.path.join(dest_abs_path, filename))
    if not is_safe_path(dest_abs_path, file_path) or not is_safe_path(directory, file_path):
        return jsonify({"success": False, "message": "Unauthorized file path."}), 403

    os.makedirs(dest_abs_path, exist_ok=True)
    
    temp_dir = os.path.join(directory, ".upload_temp")
    os.makedirs(temp_dir, exist_ok=True)
    
    upload_temp_dir = os.path.abspath(os.path.join(temp_dir, upload_id))
    if not is_safe_path(temp_dir, upload_temp_dir):
        return jsonify({"success": False, "message": "Unauthorized temporary path."}), 403
    os.makedirs(upload_temp_dir, exist_ok=True)
    
    chunk_filename = f"{chunk_index}.part"
    chunk_path = os.path.abspath(os.path.join(upload_temp_dir, chunk_filename))
    if not is_safe_path(upload_temp_dir, chunk_path):
        return jsonify({"success": False, "message": "Unauthorized chunk path."}), 403
    file_chunk.save(chunk_path)
    # Guard temp directory cumulative size against disk exhaustion
    try:
        temp_size = sum(
            os.path.getsize(os.path.join(upload_temp_dir, fn))
            for fn in os.listdir(upload_temp_dir)
            if fn.endswith(".part")
        )
        if temp_size > max_guest_bytes:
            shutil.rmtree(upload_temp_dir, ignore_errors=True)
            return jsonify({"success": False, "message": f"File exceeds maximum allowed size ({MAX_FILE_SIZE_MB} MB)."}), 413
    except OSError:
        pass
    
    if chunk_index == total_chunks - 1:
        for i in range(total_chunks):
            if not os.path.exists(os.path.join(upload_temp_dir, f"{i}.part")):
                return jsonify({"success": False, "message": f"Incomplete upload: missing chunk {i}."}), 400

        incoming_total = sum(
            os.path.getsize(os.path.join(upload_temp_dir, f"{i}.part"))
            for i in range(total_chunks)
        )
        dest_rel_for_quota = os.path.relpath(dest_abs_path, directory).replace("\\", "/").strip("/")
        if dest_rel_for_quota == ".":
            dest_rel_for_quota = ""
        quota_ok, quota_msg = _check_share_quota(dest_rel_for_quota, incoming_total)
        if not quota_ok:
            shutil.rmtree(upload_temp_dir, ignore_errors=True)
            return jsonify({"success": False, "message": quota_msg}), 413

        if os.path.exists(file_path):
            try:
                timestamp = time.strftime("%Y%m%d_%H%M%S")
                base, ext = os.path.splitext(filename)
                backup_filename = f"{base}.BAK_{timestamp}{ext}"
                backup_path = os.path.abspath(os.path.join(dest_abs_path, backup_filename))
                if is_safe_path(dest_abs_path, backup_path):
                    shutil.move(file_path, backup_path)
                    logging.info(f"Existing file backed up to: {backup_filename}")
            except Exception as e:
                logging.error(f"Failed to backup existing file {filename}: {e}")
                shutil.rmtree(upload_temp_dir, ignore_errors=True)
                return jsonify({"success": False, "message": "Failed to backup existing file."}), 500
        
        try:
            with open(file_path, "wb") as final_file:
                for i in range(total_chunks):
                    part_path = os.path.join(upload_temp_dir, f"{i}.part")
                    with open(part_path, "rb") as part_file:
                        shutil.copyfileobj(part_file, final_file)
            
            shutil.rmtree(upload_temp_dir, ignore_errors=True)
            uploaded_size = os.path.getsize(file_path) if os.path.exists(file_path) else 0
            is_last_file = request.form.get("is_last_file") != "0"
            current_links = load_shared_upload_links()
            if token in current_links:
                current_links[token]["files_uploaded"] = int(current_links[token].get("files_uploaded") or 0) + 1
                current_links[token]["bytes_uploaded"] = int(current_links[token].get("bytes_uploaded") or 0) + uploaded_size
                if (
                    is_last_file
                    or current_links[token]["files_uploaded"] >= max_guest_files
                    or current_links[token]["bytes_uploaded"] >= max_guest_bytes
                ):
                    current_links[token]["used"] = True
                save_shared_upload_links(current_links)
            logging.info(f"Chunked file uploaded via link: {filename} to {dest_abs_path}")
            try:
                rel_saved = os.path.relpath(file_path, directory).replace("\\", "/")
                log_audit_event("UPLOAD", target="/" + rel_saved, details=f"Guest upload link ({format_bytes(uploaded_size)})", actor="guest")
                _invalidate_search_index()
                send_guest_upload_notification(filename, uploaded_size, target_rel_path or "", get_real_client_ip())
            except Exception as notif_err:
                logging.warning(f"Guest upload notification error: {notif_err}")
            return jsonify({"success": True, "message": f"File '{filename}' uploaded successfully."})
        except Exception as e:
            logging.error(f"Failed to assemble chunked file {filename}: {e}")
            if os.path.exists(file_path):
                os.remove(file_path)
            shutil.rmtree(upload_temp_dir, ignore_errors=True)
            return jsonify({"success": False, "message": f"Assembly failed: {e}"}), 500

    return jsonify({"success": True, "message": f"Chunk {chunk_index + 1}/{total_chunks} received."})


@app.route("/upload_chunk", methods=["POST"])
@login_required
def upload_chunk():
    user = _nas_get_current_user()
    client_ip = get_real_client_ip()
    target_path = request.form.get("target_path", "").strip().replace("/", os.sep)
    target_rel_norm = target_path.replace("\\", "/").strip("/")

    if _nas_is_admin(user):
        allowed, retry_after = _check_auth_rate_limit("upload_pin", client_ip)
        if not allowed:
            return jsonify({"success": False, "message": f"Too many failed PIN attempts. Retry in {retry_after}s."}), 429
        pin = request.form.get("pin", "")
        if not verify_pin(pin, upload_pin):
            _record_auth_failure("upload_pin", client_ip)
            logging.warning(f"Incorrect PIN for chunked upload from {client_ip}")
            return jsonify({"success": False, "message": "Incorrect PIN! Access denied."}), 403
        _clear_auth_failures("upload_pin", client_ip)
    else:
        if not _nas_user_has_feature(user, "can_upload") or _nas_access_for_rel(user, target_rel_norm) not in ("read_upload", "full"):
            return jsonify({"success": False, "message": "You do not have upload permission for this folder."}), 403

    file_chunk = request.files.get("file")
    raw_filename = request.form.get("filename")
    raw_upload_id = request.form.get("upload_id")

    if not file_chunk or not raw_filename or not raw_upload_id:
        return jsonify({"success": False, "message": "Missing required upload parameters."}), 400

    try:
        chunk_index = int(request.form.get("chunk_index", 0))
        total_chunks = int(request.form.get("total_chunks", 1))
        max_allowed_chunks = max(20, (MAX_FILE_SIZE_MB // 5) + 5)
        if chunk_index < 0 or total_chunks < 1 or chunk_index >= total_chunks or total_chunks > max_allowed_chunks:
            return jsonify({"success": False, "message": "Invalid chunk parameters."}), 400
    except (ValueError, TypeError):
        return jsonify({"success": False, "message": "Invalid chunk parameters."}), 400

    # Enforce max file size limit on admin chunked uploads
    max_guest_bytes = MAX_FILE_SIZE_MB * 1024 * 1024

    filename = get_secure_filename(raw_filename)
    if not filename:
        return jsonify({"success": False, "message": "Invalid filename."}), 400

    upload_id = re.sub(r'[^a-zA-Z0-9_\-]', '', raw_upload_id)
    if not upload_id:
        return jsonify({"success": False, "message": "Invalid upload ID."}), 400

    ext = os.path.splitext(filename)[1].lower()
    if not is_allowed_extension(ext):
        return jsonify({"success": False, "message": "File type is not allowed."}), 400

    target_abs_path = os.path.abspath(os.path.join(directory, target_path))
    if not is_safe_path(directory, target_abs_path):
        return jsonify({"success": False, "message": "Unauthorized upload path."}), 403
    if os.path.exists(target_abs_path) and not os.path.isdir(target_abs_path):
        return jsonify({"success": False, "message": "Target path is not a directory."}), 400

    sub_rel = _sanitize_relative_subpath(request.form.get("relative_path", ""))
    dest_abs_path = os.path.abspath(os.path.join(target_abs_path, sub_rel)) if sub_rel else target_abs_path
    if not is_safe_path(target_abs_path, dest_abs_path) or not is_safe_path(directory, dest_abs_path):
        return jsonify({"success": False, "message": "Unauthorized subdirectory path."}), 403
    if os.path.exists(dest_abs_path) and not os.path.isdir(dest_abs_path):
        return jsonify({"success": False, "message": "Destination path is not a directory."}), 400

    file_path = os.path.abspath(os.path.join(dest_abs_path, filename))
    if not is_safe_path(dest_abs_path, file_path) or not is_safe_path(directory, file_path):
        return jsonify({"success": False, "message": "Unauthorized file path."}), 403

    os.makedirs(dest_abs_path, exist_ok=True)
    
    temp_dir = os.path.join(directory, ".upload_temp")
    os.makedirs(temp_dir, exist_ok=True)
    
    upload_temp_dir = os.path.abspath(os.path.join(temp_dir, upload_id))
    if not is_safe_path(temp_dir, upload_temp_dir):
        return jsonify({"success": False, "message": "Unauthorized temporary path."}), 403
    os.makedirs(upload_temp_dir, exist_ok=True)
    
    chunk_filename = f"{chunk_index}.part"
    chunk_path = os.path.abspath(os.path.join(upload_temp_dir, chunk_filename))
    if not is_safe_path(upload_temp_dir, chunk_path):
        return jsonify({"success": False, "message": "Unauthorized chunk path."}), 403
    file_chunk.save(chunk_path)
    # Guard temp directory cumulative size against disk exhaustion
    try:
        temp_size = sum(
            os.path.getsize(os.path.join(upload_temp_dir, fn))
            for fn in os.listdir(upload_temp_dir)
            if fn.endswith(".part")
        )
        if temp_size > max_guest_bytes:
            shutil.rmtree(upload_temp_dir, ignore_errors=True)
            return jsonify({"success": False, "message": f"File exceeds maximum allowed size ({MAX_FILE_SIZE_MB} MB)."}), 413
    except OSError:
        pass
    
    if chunk_index == total_chunks - 1:
        for i in range(total_chunks):
            if not os.path.exists(os.path.join(upload_temp_dir, f"{i}.part")):
                return jsonify({"success": False, "message": f"Incomplete upload: missing chunk {i}."}), 400

        incoming_total = sum(
            os.path.getsize(os.path.join(upload_temp_dir, f"{i}.part"))
            for i in range(total_chunks)
        )
        dest_rel_for_quota = os.path.relpath(dest_abs_path, directory).replace("\\", "/").strip("/")
        if dest_rel_for_quota == ".":
            dest_rel_for_quota = ""
        quota_ok, quota_msg = _check_share_quota(dest_rel_for_quota, incoming_total)
        if not quota_ok:
            shutil.rmtree(upload_temp_dir, ignore_errors=True)
            return jsonify({"success": False, "message": quota_msg}), 413

        if os.path.exists(file_path):
            try:
                timestamp = time.strftime("%Y%m%d_%H%M%S")
                base, ext = os.path.splitext(filename)
                backup_filename = f"{base}.BAK_{timestamp}{ext}"
                backup_path = os.path.abspath(os.path.join(dest_abs_path, backup_filename))
                if is_safe_path(dest_abs_path, backup_path):
                    shutil.move(file_path, backup_path)
                    logging.info(f"Existing file backed up to: {backup_filename}")
            except Exception as e:
                logging.error(f"Failed to backup existing file {filename}: {e}")
                shutil.rmtree(upload_temp_dir, ignore_errors=True)
                return jsonify({"success": False, "message": "Failed to backup existing file."}), 500

        
        try:
            with open(file_path, "wb") as final_file:
                for i in range(total_chunks):
                    part_path = os.path.join(upload_temp_dir, f"{i}.part")
                    with open(part_path, "rb") as part_file:
                        shutil.copyfileobj(part_file, final_file)
            
            shutil.rmtree(upload_temp_dir, ignore_errors=True)
            uploaded_size = os.path.getsize(file_path) if os.path.exists(file_path) else 0
            rel_saved = os.path.relpath(file_path, directory).replace("\\", "/")
            log_audit_event("UPLOAD", target="/" + rel_saved, details=f"Uploaded ({format_bytes(uploaded_size)})", actor=_nas_actor_label(user))
            _invalidate_search_index()
            logging.info(f"Chunked file uploaded: {filename} to {dest_abs_path}")
            return jsonify({"success": True, "message": f"File '{filename}' uploaded successfully."})
        except Exception as e:
            logging.error(f"Failed to assemble chunked file {filename}: {e}")
            if os.path.exists(file_path):
                os.remove(file_path)
            shutil.rmtree(upload_temp_dir, ignore_errors=True)
            return jsonify({"success": False, "message": f"Assembly failed: {e}"}), 500

    return jsonify({"success": True, "message": f"Chunk {chunk_index + 1}/{total_chunks} received."})

UPLOAD_LINK_EXPIRED_TEMPLATE = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>Link Invalid - NoraNAS</title>
    <link rel="icon" type="image/svg+xml" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 16 16' fill='%23818cf8'%3E%3Cpath fill-rule='evenodd' d='M15.528 2.973a.75.75 0 0 1 .472.696v8.662a.75.75 0 0 1-.472.696l-7.25 2.9a.75.75 0 0 1-.557 0l-7.25-2.9A.75.75 0 0 1 0 12.331V3.669a.75.75 0 0 1 .471-.696L7.443.184l.01-.003.268-.108a.75.75 0 0 1 .558 0l.269.108.01.003zM10.404 2 4.25 4.461 1.846 3.5 1 3.839v.4l6.5 2.6v7.922l.5.2.5-.2V6.84l6.5-2.6v-.4l-.846-.339L8 5.961 5.596 5l6.154-2.461z'/%3E%3C/svg%3E">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <link rel="stylesheet" href="/static/vendor/tailwind.min.css">
    <link rel="stylesheet" href="/static/vendor/bootstrap-icons/bootstrap-icons.min.css">
    <link href="https://fonts.googleapis.com/css2?family=Plus+Jakarta+Sans:wght@400;500;600;700&display=swap" rel="stylesheet">
    <style>
        body {
            background-color: #0b0f19;
            min-height: 100vh;
            display: flex;
            align-items: center;
            justify-content: center;
            overflow-x: hidden;
        }
        .glass-card {
            background: rgba(17, 24, 39, 0.7);
            backdrop-filter: blur(16px);
            -webkit-backdrop-filter: blur(16px);
            border: 1px solid rgba(255, 255, 255, 0.08);
            box-shadow: 0 25px 50px -12px rgba(0, 0, 0, 0.5);
        }
    </style>
</head>
<body class="p-4 antialiased font-sans relative">
    <div class="absolute top-[-10%] left-[-10%] w-[60vw] h-[60vw] rounded-full bg-blue-500/5 blur-[120px] pointer-events-none"></div>
    <div class="absolute bottom-[-10%] right-[-10%] w-[60vw] h-[60vw] rounded-full bg-indigo-600/5 blur-[120px] pointer-events-none"></div>

    <div class="w-full max-w-[450px] relative z-10 text-center">
        <div class="glass-card rounded-3xl p-8 sm:p-10 animate-fade-in">
            <div class="inline-flex items-center justify-center w-16 h-16 rounded-2xl bg-amber-500/10 border border-amber-500/25 text-amber-500 mb-6">
                <i class="bi bi-exclamation-triangle text-3xl"></i>
            </div>
            <h1 class="text-xl font-bold text-white mb-3">Upload Link Invalid</h1>
            <p class="text-slate-400 text-sm leading-relaxed mb-4">
                {{ error_message }}
            </p>
            <p class="text-xs text-slate-500 leading-relaxed border-t border-white/5 pt-4 font-medium">
                For security reasons, each request link allows only a single upload transaction. If you need to upload again, please request a new link from the owner.
            </p>
        </div>
    </div>
</body>
</html>
"""

@app.route("/upload_request/<token>", methods=["GET", "POST"])
def public_upload_request(token):
    links = load_shared_upload_links()
    if token not in links:
        abort(404)
    
    link_info = links[token]
    if link_info.get("disabled"):
        return render_template_string(UPLOAD_LINK_EXPIRED_TEMPLATE, error_message="This upload link has been disabled by the administrator."), 403
    if link_info.get("used"):
        return render_template_string(UPLOAD_LINK_EXPIRED_TEMPLATE, error_message="This upload link has already been used."), 410
        
    if is_link_expired(link_info):
        return render_template_string(UPLOAD_LINK_EXPIRED_TEMPLATE, error_message="This upload link has expired."), 410
    
    rel_path = link_info.get("rel_path")
    folder_name = os.path.basename(rel_path) if rel_path else "Root"

    if not _is_link_password_unlocked(token, link_info):
        err_msg = None
        if request.method == "POST":
            client_ip = get_real_client_ip()
            rate_key = f"{client_ip}:{token}"
            allowed, retry_after = _check_auth_rate_limit("link_pw", rate_key)
            if not allowed:
                err_msg = f"Too many failed password attempts. Please wait {retry_after} seconds."
                return render_template_string(LINK_PASSWORD_TEMPLATE, target_label=f"/{folder_name}", error_message=err_msg), 429
            entered = request.form.get("link_password", "")
            cand_hash = _hash_link_password(token, entered) or ""
            if secrets.compare_digest(cand_hash, str(link_info.get("password_hash") or "")):
                _clear_auth_failures("link_pw", rate_key)
                unlocked = list(session.get("unlocked_links") or [])
                if token not in unlocked:
                    unlocked.append(token)
                session["unlocked_links"] = unlocked
                return redirect(url_for("public_upload_request", token=token))
            _record_auth_failure("link_pw", rate_key)
            err_msg = "Incorrect password. Please try again."
        return render_template_string(LINK_PASSWORD_TEMPLATE, target_label=f"/{folder_name}", error_message=err_msg)

    expiry_date = link_info.get("expiry")
    
    return render_template_string(
        UPLOAD_REQUEST_TEMPLATE,
        token=token,
        folder_name=folder_name,
        expiry_date=expiry_date,
        current_year=datetime.now().year
    )

@app.route("/generate_share_link", methods=["POST"])
@login_required
def generate_share_link():
    user = _nas_get_current_user()
    if not _nas_user_has_feature(user, "can_share_link"):
        return jsonify({"success": False, "message": "Your account does not have permission to create share links."}), 403

    data = request.get_json(silent=True) or {}
    rel_path = data.get("file_path")
    expiry_date = _normalize_expiry_input(data.get("expiry_date"))
    raw_password = data.get("password")
    raw_max_dl = data.get("max_downloads")
    update_token = (data.get("update_token") or "").strip()
    force_new = bool(data.get("force_new"))

    if not rel_path:
        return jsonify({"success": False, "message": "File path not provided."}), 400
    
    max_downloads = None
    if raw_max_dl is not None and str(raw_max_dl).strip() != "":
        try:
            val_max = int(raw_max_dl)
            if val_max > 0:
                max_downloads = val_max
        except (ValueError, TypeError):
            return jsonify({"success": False, "message": "Invalid max downloads value."}), 400

    # Clean rel_path
    rel_path = rel_path.replace("\\", "/").strip("/")
    if not _nas_is_admin(user):
        if _nas_access_for_rel(user, rel_path) == "none":
            return jsonify({"success": False, "message": "You do not have access to share this item."}), 403
        max_hrs = int(user.get("max_link_hours") or 0)
        if max_hrs > 0:
            max_dt = datetime.now() + timedelta(hours=max_hrs)
            if not expiry_date:
                return jsonify({"success": False, "message": f"Your account requires an expiry (max {max_hrs} hours)."}), 403
            parsed_exp = _parse_expiry_dt(expiry_date)
            if not parsed_exp or parsed_exp > max_dt + timedelta(minutes=2):
                return jsonify({"success": False, "message": f"Maximum allowed link duration for your account is {max_hrs} hours."}), 403

    target_abs_path = os.path.abspath(os.path.join(directory, rel_path))
    if not is_safe_path(directory, target_abs_path) or not os.path.exists(target_abs_path):
        return jsonify({"success": False, "message": "Invalid or unauthorized file path."}), 400
    
    links = load_shared_links()

    if update_token and not force_new and update_token in links and links[update_token].get("rel_path") == rel_path:
        if not _nas_is_admin(user) and links[update_token].get("created_by") != user["username"]:
            return jsonify({"success": False, "message": "Cannot modify another user's link."}), 403
        links[update_token]["expiry"] = expiry_date
        links[update_token]["max_downloads"] = max_downloads
        if raw_password is not None:
            pw_hash = _hash_link_password(update_token, raw_password)
            if pw_hash:
                links[update_token]["password_hash"] = pw_hash
            else:
                links[update_token].pop("password_hash", None)
        save_shared_links(links)
        return jsonify({"success": True, "token": update_token, "expiry": expiry_date})

    # Generate new token
    new_token = secrets.token_hex(8)
    entry = {
        "rel_path": rel_path,
        "ts": datetime.now().strftime("%Y-%m-%d %H:%M:%S.%f"),
        "expiry": expiry_date,
        "max_downloads": max_downloads,
        "download_count": 0,
        "created_by": user["username"] if user else "admin"
    }
    if raw_password:
        pw_hash = _hash_link_password(new_token, raw_password)
        if pw_hash:
            entry["password_hash"] = pw_hash
    links[new_token] = entry
    save_shared_links(links)
    log_audit_event("LINK_CREATE", target="/" + rel_path, details=f"Share link ({new_token[:8]})")
    return jsonify({"success": True, "token": new_token, "expiry": expiry_date})

def is_link_expired(token_info):
    expiry = token_info.get("expiry")
    if not expiry:
        return False
    try:
        if " " in str(expiry):
            expiry_dt = datetime.strptime(str(expiry), "%Y-%m-%d %H:%M:%S")
        else:
            expiry_dt = datetime.strptime(str(expiry), "%Y-%m-%d").replace(hour=23, minute=59, second=59)
        return datetime.now() > expiry_dt
    except Exception:
        return False


# Public share route
@app.route("/share/<token>", defaults={"subpath": ""}, methods=["GET", "POST"])
@app.route("/share/<token>/<path:subpath>", methods=["GET", "POST"])
def public_share(token, subpath=""):
    if not ENABLE_PUBLIC_SHARE:
        abort(404)
    
    links = load_shared_links()
    if token not in links:
        abort(404)
    
    if links[token].get("disabled"):
        return render_template_string(UPLOAD_LINK_EXPIRED_TEMPLATE, error_message="This shared link has been temporarily disabled by the administrator."), 403

    if _is_share_limit_reached(links[token]):
        return render_template_string(UPLOAD_LINK_EXPIRED_TEMPLATE, error_message="This shared link has reached its maximum download limit."), 410

    if is_link_expired(links[token]):
        return render_template_string("""
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>Link Expired</title>
    <link rel="icon" type="image/svg+xml" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 16 16' fill='%23818cf8'%3E%3Cpath fill-rule='evenodd' d='M15.528 2.973a.75.75 0 0 1 .472.696v8.662a.75.75 0 0 1-.472.696l-7.25 2.9a.75.75 0 0 1-.557 0l-7.25-2.9A.75.75 0 0 1 0 12.331V3.669a.75.75 0 0 1 .471-.696L7.443.184l.01-.003.268-.108a.75.75 0 0 1 .558 0l.269.108.01.003zM10.404 2 4.25 4.461 1.846 3.5 1 3.839v.4l6.5 2.6v7.922l.5.2.5-.2V6.84l6.5-2.6v-.4l-.846-.339L8 5.961 5.596 5l6.154-2.461z'/%3E%3C/svg%3E">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <link rel="stylesheet" href="/static/vendor/tailwind.min.css">
    <link rel="stylesheet" href="/static/vendor/bootstrap-icons/bootstrap-icons.min.css">
</head>
<body class="bg-slate-50 min-h-screen flex items-center justify-center p-6">
    <div class="max-w-md w-full bg-white rounded-3xl shadow-2xl p-8 text-center border border-slate-100">
        <div class="w-20 h-20 bg-red-50 text-red-500 rounded-full flex items-center justify-center mx-auto mb-6">
            <i class="bi bi-clock-history text-4xl"></i>
        </div>
        <h1 class="text-2xl font-bold text-slate-800 mb-2">Link Expired</h1>
        <p class="text-slate-500 mb-8">This shared link has reached its expiration date and is no longer accessible.</p>
        <div class="text-[10px] text-slate-400 uppercase tracking-[0.2em] font-medium border-t pt-8">
            Powered by NoraNAS
        </div>
    </div>
</body>
</html>
""")

    base_rel_path = links[token].get("rel_path")
    base_abs_path = os.path.abspath(os.path.join(directory, base_rel_path))
    
    if not is_safe_path(directory, base_abs_path) or not os.path.exists(base_abs_path):
        abort(404)

    if not _is_link_password_unlocked(token, links[token]):
        err_msg = None
        if request.method == "POST":
            client_ip = get_real_client_ip()
            rate_key = f"{client_ip}:{token}"
            allowed, retry_after = _check_auth_rate_limit("link_pw", rate_key)
            if not allowed:
                err_msg = f"Too many failed password attempts. Please wait {retry_after} seconds."
                return render_template_string(LINK_PASSWORD_TEMPLATE, target_label=os.path.basename(base_abs_path) or "Shared Item", error_message=err_msg), 429
            entered = request.form.get("link_password", "")
            cand_hash = _hash_link_password(token, entered) or ""
            if secrets.compare_digest(cand_hash, str(links[token].get("password_hash") or "")):
                _clear_auth_failures("link_pw", rate_key)
                unlocked = list(session.get("unlocked_links") or [])
                if token not in unlocked:
                    unlocked.append(token)
                session["unlocked_links"] = unlocked
                return redirect(url_for("public_share", token=token, subpath=subpath))
            _record_auth_failure("link_pw", rate_key)
            err_msg = "Incorrect password. Please try again."
        return render_template_string(LINK_PASSWORD_TEMPLATE, target_label=os.path.basename(base_abs_path) or "Shared Item", error_message=err_msg)
    
    # Target path inside the shared folder
    clean_subpath = subpath.strip("/").replace("\\", "/")
    if clean_subpath:
        target_abs_path = os.path.abspath(os.path.join(base_abs_path, clean_subpath))
    else:
        target_abs_path = base_abs_path

    if not is_safe_path(base_abs_path, target_abs_path) or not os.path.exists(target_abs_path):
        abort(403)
        
    expiry_date = links[token].get("expiry", "Unlimited") or "Unlimited"
    
    # Directory sharing
    if os.path.isdir(target_abs_path):
        items = []
        for item in os.listdir(target_abs_path):
            if item.startswith('.'):
                continue
            item_path = os.path.join(target_abs_path, item)
            is_dir = os.path.isdir(item_path)
            size = "-"
            if not is_dir:
                ext = os.path.splitext(item)[1].lower()
                if not is_allowed_extension(ext, allow_zip=True):
                    logging.warning(f"Public share: Hidden disallowed file: {item}")
                    continue
                try:
                    size_bytes = os.path.getsize(item_path)
                    if size_bytes < 1024: size = f"{size_bytes} B"
                    elif size_bytes < 1024*1024: size = f"{size_bytes/1024:.2f} KB"
                    else: size = f"{size_bytes/(1024*1024):.2f} MB"
                except OSError:
                    size = "-"
            
            item_rel = clean_subpath + "/" + item if clean_subpath else item
            items.append({
                "name": item,
                "is_dir": is_dir,
                "size": size,
                "rel_path": item_rel
            })
        
        items.sort(key=lambda x: (not x['is_dir'], x['name'].lower()))
        
        parent_subpath = ""
        if clean_subpath:
            parts = clean_subpath.split("/")
            if len(parts) > 1:
                parent_subpath = "/".join(parts[:-1])
        
        is_root = (clean_subpath == "")
        folder_display_name = os.path.basename(target_abs_path) if not is_root else os.path.basename(base_abs_path)
        if not folder_display_name:
            folder_display_name = "Shared Folder"
            
        return render_template_string(
            SHARED_FOLDER_TEMPLATE, 
            folder_name=folder_display_name, 
            items=items, 
            token=token, 
            expiry_date=expiry_date,
            is_root=is_root,
            parent_subpath=parent_subpath,
            current_subpath=clean_subpath
        )

    # Single file sharing
    ext = os.path.splitext(target_abs_path)[1].lower()
    if not is_allowed_extension(ext, allow_zip=True):
        logging.warning(f"Public share: Blocked disallowed file: {clean_subpath}")
        abort(403)

    
    filename = os.path.basename(target_abs_path)
    file_size_bytes = os.path.getsize(target_abs_path)
    if file_size_bytes < 1024:
        file_size = f"{file_size_bytes} B"
    elif file_size_bytes < 1024 * 1024:
        file_size = f"{file_size_bytes / 1024:.2f} KB"
    else:
        file_size = f"{file_size_bytes / (1024 * 1024):.2f} MB"
    
    file_type = ext.upper().replace(".", "")
    download_url = url_for('direct_download', token=token)
    
    return render_template_string(DOWNLOAD_TEMPLATE, filename=filename, file_size=file_size, file_type=file_type, download_url=download_url, expiry_date=expiry_date)

@app.route("/download/<token>")
def direct_download(token):
    if not ENABLE_PUBLIC_SHARE:
        abort(404)
    
    links = load_shared_links()
    if token not in links:
        abort(404)
    
    if links[token].get("disabled") or is_link_expired(links[token]) or not _is_link_password_unlocked(token, links[token]):
        abort(403)
    if _is_share_limit_reached(links[token]):
        abort(410)
    
    rel_path = links[token].get("rel_path")
    abs_path = os.path.abspath(os.path.join(directory, rel_path))
    
    if not is_safe_path(directory, abs_path) or not os.path.isfile(abs_path):
        abort(404)

    if os.path.basename(abs_path).startswith('.'):
        abort(403)
    
    ext = os.path.splitext(abs_path)[1].lower()
    if not is_allowed_extension(ext, allow_zip=True):
        abort(403)
        
    client_ip = get_real_client_ip()
    send_telegram_notification(os.path.basename(abs_path), client_ip)
    _increment_share_download_count(token)
    log_audit_event("DOWNLOAD", target="/" + (rel_path or "").lstrip("/"), details=f"Public share link ({token[:8]})", actor="guest", ip=client_ip)

    return send_from_directory(os.path.dirname(abs_path), os.path.basename(abs_path), as_attachment=True)

@app.route("/download/<token>/<path:filename>")
def download_from_folder(token, filename):
    if not ENABLE_PUBLIC_SHARE:
        abort(404)
    
    links = load_shared_links()
    if token not in links:
        abort(404)
    
    if links[token].get("disabled") or is_link_expired(links[token]) or not _is_link_password_unlocked(token, links[token]):
        abort(403)
    if _is_share_limit_reached(links[token]):
        abort(410)

    clean_filename = filename.replace("\\", "/").strip("/")
    if any(p.startswith(".") for p in clean_filename.split("/")):
        abort(403)
    
    # Jalur folder utama yang di-share
    base_rel_path = links[token].get("rel_path")
    base_abs_path = os.path.abspath(os.path.join(directory, base_rel_path))
    
    if not is_safe_path(directory, base_abs_path) or not os.path.isdir(base_abs_path):
        abort(404)
    
    # Jalur file spesifik di dalam folder tersebut
    file_abs_path = os.path.abspath(os.path.join(base_abs_path, filename))
    
    # Keamanan: Pastikan file masih berada di dalam folder yang di-share
    if not is_safe_path(base_abs_path, file_abs_path) or not os.path.isfile(file_abs_path):
        abort(403)
        
    ext = os.path.splitext(file_abs_path)[1].lower()
    if not is_allowed_extension(ext, allow_zip=True):
        logging.warning(f"Public download: Blocked disallowed file extension ({ext}): {filename}")
        abort(403)

    client_ip = get_real_client_ip()
    send_telegram_notification(os.path.basename(file_abs_path), client_ip)
    _increment_share_download_count(token)
    log_audit_event("DOWNLOAD", target="/" + clean_filename, details=f"Shared folder download ({token[:8]})", actor="guest", ip=client_ip)

    return send_from_directory(os.path.dirname(file_abs_path), os.path.basename(file_abs_path), as_attachment=True)

@app.route("/zip_folder/<token>", defaults={"subpath": ""})
@app.route("/zip_folder/<token>/<path:subpath>")
def zip_folder(token, subpath=""):
    if not ENABLE_PUBLIC_SHARE:
        abort(404)
        
    links = load_shared_links()
    if token not in links:
        abort(404)
        
    if links[token].get("disabled") or is_link_expired(links[token]) or not _is_link_password_unlocked(token, links[token]):
        abort(403)
    if _is_share_limit_reached(links[token]):
        abort(410)
        
    base_rel_path = links[token].get("rel_path")
    base_abs_path = os.path.abspath(os.path.join(directory, base_rel_path))
    
    if not is_safe_path(directory, base_abs_path) or not os.path.isdir(base_abs_path):
        abort(404)
        
    clean_subpath = subpath.strip("/").replace("\\", "/")
    if clean_subpath:
        target_abs_path = os.path.abspath(os.path.join(base_abs_path, clean_subpath))
    else:
        target_abs_path = base_abs_path
        
    if not is_safe_path(base_abs_path, target_abs_path) or not os.path.isdir(target_abs_path):
        abort(403)
        
    folder_name = os.path.basename(target_abs_path)
    if not folder_name:
        folder_name = "shared_folder"
        
    zip_filename = f"{folder_name}.zip"
    
    import tempfile

    temp_zip = tempfile.NamedTemporaryFile(delete=False, suffix=".zip")
    temp_zip_path = temp_zip.name
    temp_zip.close()

    try:
        with zipfile.ZipFile(temp_zip_path, 'w', zipfile.ZIP_DEFLATED) as zip_file:
            for root, dirs, files_in_dir in os.walk(target_abs_path, followlinks=False):
                dirs[:] = [d for d in dirs if not d.startswith('.') and not os.path.islink(os.path.join(root, d))]
                for file in files_in_dir:
                    if file.startswith('.'):
                        continue
                    ext = os.path.splitext(file)[1].lower()
                    if not is_allowed_extension(ext, allow_zip=True):
                        continue
                    file_path = os.path.join(root, file)
                    if os.path.islink(file_path):
                        continue
                    if not is_safe_path(target_abs_path, file_path, follow_symlinks=True) or not is_safe_path(directory, file_path, follow_symlinks=True):
                        continue
                    arcname = os.path.relpath(file_path, target_abs_path)
                    zip_file.write(file_path, arcname)

        client_ip = get_real_client_ip()
        send_telegram_notification(f"{zip_filename} (ZIP)", client_ip)
        _increment_share_download_count(token)

        def stream_and_cleanup():
            try:
                with open(temp_zip_path, 'rb') as f_zip:
                    while True:
                        chunk = f_zip.read(65536)
                        if not chunk:
                            break
                        yield chunk
            finally:
                if os.path.exists(temp_zip_path):
                    try:
                        os.remove(temp_zip_path)
                    except Exception as ex:
                        logging.warning(f"Failed to delete temp zip {temp_zip_path}: {ex}")

        file_size = os.path.getsize(temp_zip_path)
        resp = Response(stream_and_cleanup(), mimetype='application/zip')
        safe_header_filename = os.path.basename(zip_filename).replace('"', '')
        resp.headers['Content-Disposition'] = f'attachment; filename="{safe_header_filename}"'
        resp.headers['Content-Length'] = str(file_size)
        return resp
    except Exception as e:
        if os.path.exists(temp_zip_path):
            try:
                os.remove(temp_zip_path)
            except Exception:
                pass
        logging.error(f"Failed to generate zip for shared folder: {e}")
        abort(500)


HTML_TEMPLATE = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>File Station - NoraNAS</title>
    <link rel="icon" type="image/svg+xml" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 16 16' fill='%23818cf8'%3E%3Cpath fill-rule='evenodd' d='M15.528 2.973a.75.75 0 0 1 .472.696v8.662a.75.75 0 0 1-.472.696l-7.25 2.9a.75.75 0 0 1-.557 0l-7.25-2.9A.75.75 0 0 1 0 12.331V3.669a.75.75 0 0 1 .471-.696L7.443.184l.01-.003.268-.108a.75.75 0 0 1 .558 0l.269.108.01.003zM10.404 2 4.25 4.461 1.846 3.5 1 3.839v.4l6.5 2.6v7.922l.5.2.5-.2V6.84l6.5-2.6v-.4l-.846-.339L8 5.961 5.596 5l6.154-2.461z'/%3E%3C/svg%3E">
    <meta name="viewport" content="width=device-width, initial-scale=1.0, viewport-fit=cover">
    <link rel="stylesheet" href="/static/vendor/tailwind.min.css">
    <script src="https://cdn.jsdelivr.net/npm/chart.js"></script>
    <script src="https://cdnjs.cloudflare.com/ajax/libs/pdf.js/3.11.174/pdf.min.js"></script>
    <script src="https://cdnjs.cloudflare.com/ajax/libs/qrcodejs/1.0.0/qrcode.min.js"></script>
    <link rel="stylesheet" href="/static/vendor/bootstrap-icons/bootstrap-icons.min.css">
    <link href="https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700&display=swap" rel="stylesheet">
    <script>
        // Always dark theme for macOS glass look + instant view mode before first paint (zero List->Grid flash)
        document.documentElement.classList.add('dark');
        try {
            if (localStorage.getItem('wfs_view_mode') === 'grid') {
                document.documentElement.classList.add('wfs-grid-mode');
            }
        } catch (e) {}
    </script>
    <style>
        :root {
            --glass-bg: rgba(22, 27, 34, 0.75);
            --glass-border: rgba(255, 255, 255, 0.08);
            --glass-shadow: 0 8px 32px rgba(0,0,0,0.5);
            --accent: #5865f2;
            --accent-glow: rgba(88,101,242,0.3);
        }

        * { box-sizing: border-box; }

        body {
            font-family: 'Inter', -apple-system, BlinkMacSystemFont, sans-serif;
            background: #0d1117 url('/image.jpg?v={{ wallpaper_version }}') center/cover no-repeat fixed;
            color: #e6edf3;
            overflow: hidden;
        }

        /* Overlay for contrast */
        body::before {
            content: '';
            position: fixed;
            inset: 0;
            background: rgba(13, 17, 23, 0.45); /* Semi-transparent dark overlay */
            pointer-events: none;
            z-index: 0;
        }

        /* Glass panels */
        .glass {
            background: var(--glass-bg);
            backdrop-filter: blur(20px) saturate(180%);
            -webkit-backdrop-filter: blur(20px) saturate(180%);
            border: 1px solid var(--glass-border);
        }

        .glass-header {
            background: rgba(30, 36, 48, 0.5);
            border-bottom: 1px solid rgba(255,255,255,0.06);
        }

        .glass-sidebar {
            background: rgba(16, 20, 28, 0.75);
            border-right: 1px solid rgba(255,255,255,0.08);
        }

        .glass-toolbar {
            background: rgba(20, 24, 34, 0.35);
            border-bottom: 1px solid rgba(255,255,255,0.05);
        }

        .glass-row:hover {
            background: rgba(88,101,242,0.1);
        }

        /* macOS-style title bar */
        .macos-titlebar {
            background: rgba(32, 38, 52, 0.4);
            border-bottom: 1px solid rgba(255,255,255,0.07);
        }

        /* macOS Custom Scrollbar */
        ::-webkit-scrollbar {
            width: 8px;
            height: 8px;
        }
        ::-webkit-scrollbar-track {
            background: transparent;
        }
        ::-webkit-scrollbar-thumb {
            background: rgba(255, 255, 255, 0.15);
            border-radius: 4px;
        }
        ::-webkit-scrollbar-thumb:hover {
            background: rgba(255, 255, 255, 0.3);
        }

        /* Traffic lights */
        .traffic-light {
            width: 12px;
            height: 12px;
            border-radius: 50%;
            display: inline-flex;
            align-items: center;
            justify-content: center;
            font-size: 8px;
            transition: all 0.15s;
        }
        .traffic-light:hover { filter: brightness(1.2); }

        /* Buttons */
        .btn-glass {
            background: rgba(255,255,255,0.06);
            border: 1px solid rgba(255,255,255,0.12);
            color: #e2e8f0;
            transition: all 0.15s ease;
        }
        .btn-glass:hover {
            background: rgba(255,255,255,0.12);
            border-color: rgba(255,255,255,0.22);
            transform: translateY(-1px);
        }
        .btn-glass:active { transform: translateY(0); }
        .btn-glass:focus-visible {
            outline: 2px solid #5865f2;
            outline-offset: 2px;
        }

        .btn-accent {
            background: #5865f2;
            border: 1px solid rgba(255,255,255,0.15);
            color: white;
            transition: all 0.15s ease;
            box-shadow: 0 2px 6px rgba(0,0,0,0.25);
        }
        .btn-accent:hover {
            background: #4752c4;
            box-shadow: 0 4px 10px rgba(0,0,0,0.3);
            transform: translateY(-1px);
        }
        .btn-accent:active { transform: translateY(0); }
        .btn-accent:focus-visible {
            outline: 2px solid #ffffff;
            outline-offset: 2px;
        }

        /* File item */
        .file-item {
            border-bottom: 1px solid rgba(255,255,255,0.03);
            transition: background 0.15s;
        }
        .file-item:hover { background: rgba(255,255,255,0.04); }

        /* Sidebar items */
        .sidebar-item {
            border-radius: 8px;
            margin: 2px 8px;
            padding: 8px 12px;
            transition: all 0.15s;
            cursor: pointer;
            font-size: 13px;
        }
        .sidebar-item:hover {
            background: rgba(255,255,255,0.06);
        }
        .sidebar-item.active {
            background: rgba(88,101,242,0.2);
            border-left: 3px solid #5865f2;
        }

        /* Scrollbar */
        ::-webkit-scrollbar { width: 6px; height: 6px; }
        ::-webkit-scrollbar-track { background: transparent; }
        ::-webkit-scrollbar-thumb { background: rgba(255,255,255,0.12); border-radius: 3px; }
        ::-webkit-scrollbar-thumb:hover { background: rgba(255,255,255,0.2); }

        /* Column header */
        .col-header {
            background: rgba(16,20,28,0.95);
            border-bottom: 1px solid rgba(255,255,255,0.08);
            font-size: 11px;
            font-weight: 600;
            letter-spacing: 0.05em;
            text-transform: uppercase;
            color: #94a3b8;
        }

        /* Path bar */
        .path-bar {
            background: rgba(13,17,23,0.85);
            border-bottom: 1px solid rgba(255,255,255,0.05);
        }

        /* Input glass */
        .input-glass {
            background: rgba(255,255,255,0.05);
            border: 1px solid rgba(255,255,255,0.12);
            color: #e2e8f0;
            transition: all 0.2s;
        }
        .input-glass:focus {
            border-color: #5865f2;
            box-shadow: 0 0 0 2px rgba(88,101,242,0.25);
            background: rgba(255,255,255,0.08);
        }
        .input-glass:focus-visible {
            outline: 2px solid #5865f2;
            outline-offset: 1px;
        }
        .input-glass::placeholder { color: #8b949e; }

        button:focus-visible, a:focus-visible {
            outline: 2px solid #5865f2;
            outline-offset: 2px;
        }

        /* Flash alerts */
        .flash-success { background: rgba(16,185,129,0.1); border: 1px solid rgba(16,185,129,0.25); color: #6ee7b7; }
        .flash-error   { background: rgba(239,68,68,0.1);  border: 1px solid rgba(239,68,68,0.25);  color: #fca5a5; }

        /* Separator */
        .separator { width: 1px; background: rgba(255,255,255,0.08); height: 20px; }

        /* Action buttons in file rows */
        .row-action {
            padding: 5px 8px;
            border-radius: 6px;
            font-size: 12px;
            font-weight: 600;
            border: 1px solid transparent;
            transition: all 0.15s;
            color: white;
            min-width: 30px;
            text-align: center;
        }

        /* ===== RESPONSIVE ===== */

        /* Mobile Radial Menu */
        @media (max-width: 767px) {
            .mobile-action-toggle {
                display: inline-flex !important;
                align-items: center;
                justify-content: center;
                width: 32px;
                height: 32px;
                border-radius: 50%;
                background: rgba(255,255,255,0.08);
                color: #e2e8f0;
                z-index: 20;
                border: 1px solid rgba(255,255,255,0.1);
                transition: all 0.3s cubic-bezier(0.4, 0, 0.2, 1);
            }
            .mobile-action-toggle.active {
                background: rgba(88,101,242,0.4);
                border-color: rgba(88,101,242,0.6);
                transform: rotate(90deg);
            }
            
            .file-actions-wrap { 
                position: relative; 
                justify-content: flex-end;
                padding-right: 4px;
            }
            
            .action-buttons-container {
                position: fixed;
                width: 0;
                height: 0;
                pointer-events: none;
                z-index: 9999;
            }
            .action-buttons-container.active {
                pointer-events: auto;
            }
            
            .action-buttons-container > * {
                position: absolute;
                top: -18px;
                left: -18px;
                width: 36px !important;
                height: 36px !important;
                border-radius: 50% !important;
                opacity: 0;
                transform: scale(0.3);
                transition: all 0.4s cubic-bezier(0.175, 0.885, 0.32, 1.275);
                display: flex;
                align-items: center;
                justify-content: center;
                padding: 0 !important;
                min-width: 0 !important;
                box-shadow: 0 4px 12px rgba(0,0,0,0.5);
            }
            
            .action-buttons-container form .row-action {
                width: 100% !important;
                height: 100% !important;
                border-radius: 50% !important;
                margin: 0;
                padding: 0 !important;
                display: flex;
                align-items: center;
                justify-content: center;
                min-width: 0 !important;
            }
            
            /* Default Arc (Centered Left) */
            .action-buttons-container.active:not(.arc-up):not(.arc-down) > :nth-child(1) { transform: rotate(70deg) translateX(-80px) rotate(-70deg) scale(1); opacity: 1; transition-delay: 0.05s; }
            .action-buttons-container.active:not(.arc-up):not(.arc-down) > :nth-child(2) { transform: rotate(35deg) translateX(-80px) rotate(-35deg) scale(1); opacity: 1; transition-delay: 0.10s; }
            .action-buttons-container.active:not(.arc-up):not(.arc-down) > :nth-child(3) { transform: rotate(0deg) translateX(-80px) rotate(0deg) scale(1); opacity: 1; transition-delay: 0.15s; }
            .action-buttons-container.active:not(.arc-up):not(.arc-down) > :nth-child(4) { transform: rotate(-35deg) translateX(-80px) rotate(35deg) scale(1); opacity: 1; transition-delay: 0.20s; }
            .action-buttons-container.active:not(.arc-up):not(.arc-down) > :nth-child(5) { transform: rotate(-70deg) translateX(-80px) rotate(70deg) scale(1); opacity: 1; transition-delay: 0.25s; }

            /* Arc Up (Quarter circle Left to Up: 0deg to 90deg) */
            .action-buttons-container.arc-up.active > :nth-child(1) { transform: rotate(90deg) translateX(-80px) rotate(-90deg) scale(1); opacity: 1; transition-delay: 0.05s; }
            .action-buttons-container.arc-up.active > :nth-child(2) { transform: rotate(67.5deg) translateX(-80px) rotate(-67.5deg) scale(1); opacity: 1; transition-delay: 0.10s; }
            .action-buttons-container.arc-up.active > :nth-child(3) { transform: rotate(45deg) translateX(-80px) rotate(-45deg) scale(1); opacity: 1; transition-delay: 0.15s; }
            .action-buttons-container.arc-up.active > :nth-child(4) { transform: rotate(22.5deg) translateX(-80px) rotate(-22.5deg) scale(1); opacity: 1; transition-delay: 0.20s; }
            .action-buttons-container.arc-up.active > :nth-child(5) { transform: rotate(0deg) translateX(-80px) rotate(0deg) scale(1); opacity: 1; transition-delay: 0.25s; }

            /* Arc Down (Quarter circle Left to Down: 0deg to -90deg) */
            .action-buttons-container.arc-down.active > :nth-child(1) { transform: rotate(0deg) translateX(-80px) rotate(0deg) scale(1); opacity: 1; transition-delay: 0.05s; }
            .action-buttons-container.arc-down.active > :nth-child(2) { transform: rotate(-22.5deg) translateX(-80px) rotate(22.5deg) scale(1); opacity: 1; transition-delay: 0.10s; }
            .action-buttons-container.arc-down.active > :nth-child(3) { transform: rotate(-45deg) translateX(-80px) rotate(45deg) scale(1); opacity: 1; transition-delay: 0.15s; }
            .action-buttons-container.arc-down.active > :nth-child(4) { transform: rotate(-67.5deg) translateX(-80px) rotate(67.5deg) scale(1); opacity: 1; transition-delay: 0.20s; }
            .action-buttons-container.arc-down.active > :nth-child(5) { transform: rotate(-90deg) translateX(-80px) rotate(90deg) scale(1); opacity: 1; transition-delay: 0.25s; }
        }

        @media (min-width: 768px) {
            .mobile-action-toggle { display: none !important; }
        }

        /* Mobile toolbar: compact icon-only buttons */
        @media (max-width: 640px) {
            .window-chrome {
                border-radius: 10px;
            }
            .toolbar-label { display: none; }
            .glass-toolbar { padding: 8px 10px; gap: 6px; }
            .toolbar-btn { padding: 8px 10px !important; }
            .separator { display: none; }
            #fileFilter { width: 100% !important; margin-left: 0 !important; }
            #pathInput { width: 80px !important; }
            /* File rows: give more space to name on mobile */
            .file-col-name  { width: 70% !important; }
            .file-col-actions { width: 30% !important; }
            /* Action buttons always visible on mobile (no hover) */
            .file-actions-wrap { opacity: 1 !important; }
            /* Smaller row padding on mobile */
            .file-item { padding-top: 10px !important; padding-bottom: 10px !important; }
        }

        @media (min-width: 641px) and (max-width: 767px) {
            .toolbar-label { display: none; }
            .glass-toolbar { padding: 8px 12px; gap: 6px; }
            .toolbar-btn { padding: 8px 12px !important; }
            #fileFilter { width: 140px !important; }
            .file-col-name  { width: 60% !important; }
            .file-col-actions { width: 40% !important; }
            .file-actions-wrap { opacity: 1 !important; }
        }

        /* Desktop: restore wider name column */
        @media (min-width: 768px) {
            .file-col-name    { width: 42% !important; }
            .file-col-actions { width: 20% !important; }
        }

        /* Edit Mode */
        body:not(.edit-mode-active) .edit-mode-section { display: none !important; }

        /* Animate spin */
        @keyframes spin { 0% { transform: rotate(0deg); } 100% { transform: rotate(360deg); } }
        .fa-spin, .animate-spin { animation: spin 1.5s linear infinite; }

        /* macOS window chrome */
        .window-chrome {
            background: rgba(22, 27, 34, 0.45);
            backdrop-filter: blur(35px) saturate(200%);
            -webkit-backdrop-filter: blur(35px) saturate(200%);
            border-radius: 12px;
            border: 1px solid rgba(255,255,255,0.1);
            box-shadow: 0 32px 80px rgba(0,0,0,0.6), 0 0 0 0.5px rgba(255,255,255,0.05);
            overflow: hidden;
        }

        @keyframes fadeUp {
            from { opacity: 0; transform: translateY(8px); }
            to   { opacity: 1; transform: translateY(0); }
        }
        .animate-fade-up { animation: fadeUp 0.35s ease forwards; }

        /* Grid View Mode for File Station (driven by html.wfs-grid-mode for zero-flash first paint) */
        html.wfs-grid-mode #fileColHeader {
            display: none !important;
        }
        html.wfs-grid-mode #fileListContainer {
            display: grid;
            grid-template-columns: repeat(2, minmax(0, 1fr));
            gap: 0.75rem;
            padding: 0.75rem 1rem 1.25rem 1rem;
            align-content: start;
        }
        @media (min-width: 640px) {
            html.wfs-grid-mode #fileListContainer { grid-template-columns: repeat(3, minmax(0, 1fr)); }
        }
        @media (min-width: 1024px) {
            html.wfs-grid-mode #fileListContainer { grid-template-columns: repeat(4, minmax(0, 1fr)); }
        }
        @media (min-width: 1280px) {
            html.wfs-grid-mode #fileListContainer { grid-template-columns: repeat(5, minmax(0, 1fr)); }
        }
        html.wfs-grid-mode #fileListContainer .file-item {
            flex-direction: column;
            align-items: stretch;
            padding: 0.55rem;
            border-radius: 12px;
            background: rgba(255, 255, 255, 0.04);
            border: 1px solid rgba(255, 255, 255, 0.09);
            position: relative;
            gap: 0.45rem;
        }
        html.wfs-grid-mode #fileListContainer .file-item:hover {
            background: rgba(88, 101, 242, 0.12);
            border-color: rgba(129, 140, 248, 0.45);
        }
        html.wfs-grid-mode #fileListContainer .file-item .grid-only { display: flex; }
        html:not(.wfs-grid-mode) #fileListContainer .grid-only { display: none; }
        html.wfs-grid-mode #fileListContainer .list-only-meta { display: none !important; }
        html.wfs-grid-mode #fileListContainer .file-col-name { width: 100% !important; padding: 0 0.15rem 0.1rem; }
        html.wfs-grid-mode #fileListContainer .file-col-name .list-icon-box { display: none; }
        html.wfs-grid-mode #fileListContainer .file-item > .edit-mode-section {
            position: absolute;
            top: 0.7rem;
            left: 0.7rem;
            z-index: 5;
            width: auto !important;
        }
        /* Hide bottom action bar in Grid View (use right-click context menu on desktop, touch menu on mobile) */
        html.wfs-grid-mode #fileListContainer .file-col-actions {
            display: none !important;
        }
        html.wfs-grid-mode #fileListContainer .back-parent-row {
            grid-column: 1 / -1;
            flex-direction: row;
            align-items: center;
        }
        .grid-thumb-box {
            height: 118px;
            border-radius: 9px;
            background: rgba(9, 13, 22, 0.55);
            border: 1px solid rgba(255, 255, 255, 0.06);
            overflow: hidden;
            align-items: center;
            justify-content: center;
            position: relative;
        }
        .grid-thumb-box img {
            width: 100%;
            height: 100%;
            object-fit: cover;
        }

        /* Breadcrumb Drag-and-Drop Target */
        .breadcrumb-drop-target {
            padding: 2px 6px;
            border-radius: 6px;
            border: 1px solid transparent;
            transition: background 0.15s ease, border-color 0.15s ease, color 0.15s ease;
        }
        .breadcrumb-drop-target.drop-active {
            background: rgba(99, 102, 241, 0.28);
            border-color: rgba(129, 140, 248, 0.85);
            color: #ffffff !important;
        }

        /* Right-Click Context Menu */
        #fileContextMenu {
            background: rgba(15, 20, 32, 0.94);
            backdrop-filter: blur(22px) saturate(165%);
            -webkit-backdrop-filter: blur(22px) saturate(165%);
            border: 1px solid rgba(255, 255, 255, 0.14);
            box-shadow: 0 20px 50px rgba(0, 0, 0, 0.65);
        }
        .ctx-menu-btn {
            width: 100%;
            text-align: left;
            padding: 7px 12px;
            border-radius: 8px;
            font-size: 12px;
            color: #e2e8f0;
            display: flex;
            align-items: center;
            gap: 9px;
            transition: background 0.12s ease, color 0.12s ease;
        }
        .ctx-menu-btn:hover, .ctx-menu-btn:focus-visible {
            background: rgba(99, 102, 241, 0.24);
            color: #ffffff;
            outline: none;
        }
        .ctx-menu-btn.danger:hover, .ctx-menu-btn.danger:focus-visible {
            background: rgba(244, 63, 94, 0.22);
            color: #fecdd3;
        }

        /* File Details Slide-Over Drawer */
        #fileDetailsDrawer {
            background: rgba(13, 18, 30, 0.92);
            backdrop-filter: blur(24px) saturate(165%);
            -webkit-backdrop-filter: blur(24px) saturate(165%);
            border-left: 1px solid rgba(255, 255, 255, 0.13);
            box-shadow: -20px 0 60px rgba(0, 0, 0, 0.6);
        }
    </style>
</head>
<body class="{{ 'edit-mode-active' if (session.get('edit_mode_active') or (not is_admin and can_edit_here)) else '' }} h-screen overflow-hidden">
<div class="flex flex-col h-screen" style="position:relative;z-index:1;padding-bottom:env(safe-area-inset-bottom);">
    <div class="flex-1 mx-2 my-2 sm:mx-4 sm:my-3 md:mx-5 md:my-4 window-chrome flex flex-col animate-fade-up" style="min-height:0;">
        <!-- macOS Title Bar -->
        <div class="macos-titlebar px-3 sm:px-4 py-2.5 sm:py-3 flex items-center justify-between gap-2 shrink-0 select-none">
            <div class="flex items-center gap-2 min-w-0">
                <a href="/portal" class="btn-glass px-2.5 py-1 rounded-lg text-xs font-medium flex items-center gap-1.5 text-slate-300 hover:text-white border border-white/10 no-underline shrink-0" title="Back to NAS Portal" aria-label="NAS Portal">
                    <i class="bi bi-grid-fill text-indigo-400"></i>
                    <span class="hidden sm:inline">Portal</span>
                </a>
                <i class="bi bi-box-seam-fill text-base shrink-0 ml-0.5" style="color:#5865f2;"></i>
                <span class="font-semibold text-sm text-slate-200 tracking-wide truncate">File Station</span>
            </div>
            <div class="flex items-center gap-1.5 sm:gap-2 shrink-0">
                <span class="hidden lg:inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg text-[11px] font-medium bg-white/5 border border-white/10 text-slate-300" title="Signed in user">
                    <i class="bi bi-person-circle text-indigo-400"></i>
                    <span>{{ current_user.username if current_user else 'admin' }}</span>
                </span>
                <!-- Mobile quick navigation (sidebar is hidden below md) -->
                <button id="activeLinksBtnMobile" type="button" class="md:hidden btn-glass px-2 py-1.5 rounded-lg text-xs flex items-center gap-1 text-slate-300 hover:text-white border border-white/5" onclick="openModal('activeLinksModal')" title="Active Links" aria-label="Active Links">
                    <i class="bi bi-link-45deg text-sm" style="color:#14b8a6;"></i>
                    <span id="mobileActiveLinksBadge" class="hidden text-[10px] font-bold px-1 rounded-full bg-teal-500/25 text-teal-300">0</span>
                </button>
                <button id="recycleBinBtnMobile" type="button" class="md:hidden btn-glass px-2 py-1.5 rounded-lg text-xs flex items-center gap-1 text-slate-300 hover:text-white border border-white/5" onclick="openModal('recycleBinModal')" title="Recycle Bin" aria-label="Recycle Bin">
                    <i class="bi bi-trash3-fill text-xs" style="color:#f43f5e;"></i>
                    <span id="mobileTrashBadge" class="hidden text-[10px] font-bold px-1 rounded-full bg-rose-500/25 text-rose-300">0</span>
                </button>
                {% if is_admin %}
                <button id="checkSystemStatsBtnMobile" type="button" class="md:hidden btn-glass px-2 py-1.5 rounded-lg text-xs flex items-center text-slate-300 hover:text-white border border-white/5" onclick="openModal('systemStatsModal')" title="System Resources" aria-label="System Resources">
                    <i class="bi bi-hdd-rack-fill text-xs" style="color:#10b981;"></i>
                </button>
                <button type="button" class="md:hidden btn-glass px-2 py-1.5 rounded-lg text-xs flex items-center text-slate-300 hover:text-white border border-white/5" onclick="openModal('networkConfigModal')" title="Network" aria-label="Network">
                    <i class="bi bi-ethernet text-xs" style="color:#8b5cf6;"></i>
                </button>
                {% if session.get('edit_mode_active') %}
                <a href="/settings" class="btn-glass px-2.5 py-1.5 rounded-lg text-xs flex items-center gap-1.5 text-slate-300 hover:text-white border border-white/5 no-underline" title="Settings" aria-label="Settings">
                    <i class="bi bi-gear-fill"></i>
                    <span class="hidden sm:inline">Settings</span>
                </a>
                {% endif %}
                {% endif %}
                <button id="themeToggle" class="btn-glass px-2.5 py-1.5 rounded-lg text-xs flex items-center gap-1.5" title="Toggle Theme" style="display:none;">
                    <i class="bi bi-sun-fill"></i>
                </button>
                <div class="w-px h-4 bg-white/10 mx-0.5"></div>
                <a id="headerLogoutBtn" href="{{ url_for('logout') }}" class="px-2.5 py-1.5 rounded-lg text-xs font-medium flex items-center gap-1.5 text-rose-400 hover:text-rose-300 bg-rose-500/10 hover:bg-rose-500/20 border border-rose-500/20 transition-colors no-underline" title="Logout" aria-label="Logout">
                    <i class="bi bi-box-arrow-right"></i>
                    <span class="hidden sm:inline">Logout</span>
                </a>
            </div>
        </div>
        <div class="flex flex-1 overflow-hidden" style="min-height:0;">
            <!-- Glass Sidebar -->
            <div class="w-56 shrink-0 glass-sidebar py-3 overflow-y-auto hidden md:flex md:flex-col">
                <div class="px-4 pb-2 pt-1">
                    <p class="text-xs font-bold uppercase tracking-widest" style="color:#8b949e;letter-spacing:0.1em;">Navigation</p>
                </div>
                <a href="{{ url_for('list_files', req_path='') }}" class="no-underline">
                    <div class="sidebar-item active flex items-center gap-3 text-slate-200">
                        <i class="bi bi-folder-fill text-base" style="color:#f59e0b;"></i>
                        <span>All Files</span>
                    </div>
                </a>
                <div class="sidebar-item flex items-center justify-between text-slate-400" onclick="openModal('activeLinksModal')">
                    <div class="flex items-center gap-3 min-w-0">
                        <i class="bi bi-link-45deg text-lg" style="color:#14b8a6;"></i>
                        <span class="truncate">Active Links</span>
                    </div>
                    <span id="sidebarActiveLinksBadge" class="hidden text-[10px] font-bold px-1.5 py-0.5 rounded-full bg-teal-500/20 text-teal-300 border border-teal-500/30">0</span>
                </div>
                <div class="sidebar-item flex items-center justify-between text-slate-400" onclick="openModal('recycleBinModal')">
                    <div class="flex items-center gap-3 min-w-0">
                        <i class="bi bi-trash3-fill text-base" style="color:#f43f5e;"></i>
                        <span class="truncate">Recycle Bin</span>
                    </div>
                    <span id="sidebarTrashBadge" class="hidden text-[10px] font-bold px-1.5 py-0.5 rounded-full bg-rose-500/20 text-rose-300 border border-rose-500/30">0</span>
                </div>
                {% if is_admin %}
                <div class="sidebar-item flex items-center gap-3 text-slate-400" onclick="openModal('systemStatsModal')">
                    <i class="bi bi-hdd-rack-fill text-base" style="color:#10b981;"></i>
                    <span>System Resources</span>
                </div>
                <div class="sidebar-item flex items-center gap-3 text-slate-400" onclick="openModal('networkConfigModal')">
                    <i class="bi bi-ethernet text-base" style="color:#8b5cf6;"></i>
                    <span>Network</span>
                </div>
                <div class="my-2 mx-4 border-t border-white/10"></div>
                <div class="px-4 pb-1 pt-1">
                    <p class="text-[10px] font-bold uppercase tracking-widest" style="color:#8b949e;letter-spacing:0.1em;">NAS Portal</p>
                </div>
                <a href="/users" class="no-underline">
                    <div class="sidebar-item flex items-center gap-3 text-slate-400">
                        <i class="bi bi-people-fill text-base" style="color:#10b981;"></i>
                        <span>Users &amp; Roles</span>
                    </div>
                </a>
                <a href="/samba" class="no-underline">
                    <div class="sidebar-item flex items-center gap-3 text-slate-400">
                        <i class="bi bi-hdd-network-fill text-base" style="color:#38bdf8;"></i>
                        <span>Samba Shares</span>
                    </div>
                </a>
                {% endif %}
            </div>
            <!-- Main Content Area -->
            <div class="flex-1 flex flex-col overflow-hidden" style="min-height:0;background:rgba(13,17,23,0.1);">
                <!-- Glass Toolbar -->
                <div class="glass-toolbar px-3 sm:px-4 py-2.5 flex items-center gap-1.5 sm:gap-2 flex-wrap shrink-0 z-10">
                    <!-- Row 1: Primary actions -->
                    <div class="flex items-center gap-1.5 sm:gap-2 flex-wrap w-full sm:w-auto">
                        {% if can_upload_here %}
                        <button id="uploadBtn" class="toolbar-btn btn-accent px-3 sm:px-4 py-2 rounded-lg text-xs sm:text-sm font-medium flex items-center gap-1.5" onclick="openModal('uploadModal')">
                            <i class="bi bi-cloud-arrow-up-fill"></i>
                            <span class="toolbar-label">Upload</span>
                        </button>
                        {% endif %}
                        {% if is_admin %}
                        <button id="shareUploadLinkBtn" class="toolbar-btn btn-accent px-3 sm:px-4 py-2 rounded-lg text-xs sm:text-sm font-medium flex items-center gap-1.5 edit-mode-section" onclick="openShareUploadModal()">
                            <i class="bi bi-share-fill"></i>
                            <span class="toolbar-label">Share Upload</span>
                        </button>
                        {% elif can_upload_link_here %}
                        <button id="shareUploadLinkBtn" class="toolbar-btn btn-accent px-3 sm:px-4 py-2 rounded-lg text-xs sm:text-sm font-medium flex items-center gap-1.5" onclick="openShareUploadModal()">
                            <i class="bi bi-share-fill"></i>
                            <span class="toolbar-label">Share Upload</span>
                        </button>
                        {% endif %}
                        {% if can_edit_here %}
                        <button id="createFolderBtn" class="toolbar-btn btn-glass px-3 sm:px-4 py-2 rounded-lg text-xs sm:text-sm font-medium flex items-center gap-1.5 edit-mode-section" onclick="openModal('createFolderModal')">
                            <i class="bi bi-folder-plus" style="color:#f59e0b;"></i>
                            <span class="toolbar-label">New Folder</span>
                        </button>
                        {% endif %}
                        <button id="folderStatsBtn" class="toolbar-btn btn-glass px-3 sm:px-4 py-2 rounded-lg text-xs sm:text-sm font-medium flex items-center gap-1.5" onclick="openFolderStatsModal()">
                            <i class="bi bi-pie-chart-fill" style="color:#8b5cf6;"></i>
                            <span class="toolbar-label">Stats</span>
                        </button>
                        {% if is_admin %}
                        <div class="separator hidden sm:block"></div>
                        <button id="editModeBtn"
                            class="toolbar-btn px-3 sm:px-4 py-2 rounded-lg text-xs sm:text-sm font-medium flex items-center gap-1.5 transition-all duration-200 {{ 'btn-accent' if session.get('edit_mode_active') else 'btn-glass' }}">
                            {% if session.get('edit_mode_active') %}
                                <i class="bi bi-unlock-fill"></i>
                                <span class="toolbar-label">Deactivate Edit</span>
                            {% else %}
                                <i class="bi bi-lock-fill" style="color:#5865f2;"></i>
                                <span class="toolbar-label">Edit Mode</span>
                            {% endif %}
                        </button>
                        {% endif %}
                    </div>
                    <!-- Row 2: Path + Filter + Global Search (always full width on mobile) -->
                    <div class="flex items-center gap-1.5 w-full sm:w-auto sm:ml-auto mt-1.5 sm:mt-0">
                        <div class="flex items-center rounded-lg overflow-hidden flex-1 sm:flex-none" style="border:1px solid rgba(255,255,255,0.08);">
                            <input type="text" id="pathInput" class="input-glass px-2.5 py-1.5 text-xs border-0 rounded-none min-w-0 flex-1 sm:w-28" style="border:none;" placeholder="Go to path..." onkeydown="if(event.key === 'Enter') navigateToPath()">
                            <button onclick="navigateToPath()" class="px-2.5 py-1.5 text-slate-300 hover:text-white transition-colors shrink-0" style="background:rgba(255,255,255,0.05);border-left:1px solid rgba(255,255,255,0.08);" title="Go"><i class="bi bi-arrow-right text-xs"></i></button>
                        </div>
                        <input type="text" id="fileFilter" class="input-glass px-3 py-1.5 rounded-lg text-xs flex-1 sm:w-40 min-w-0" placeholder="Filter folder...">
                        <div class="inline-flex items-center rounded-lg p-0.5 bg-black/25 border border-white/10 shrink-0" role="group" aria-label="View Mode">
                            <button id="btnViewList" type="button" onclick="setFileViewMode('list')" class="px-2 py-1 rounded-md text-xs text-white bg-indigo-500/35 transition-colors" title="List View" aria-label="List View" aria-pressed="true">
                                <i class="bi bi-list-ul"></i>
                            </button>
                            <button id="btnViewGrid" type="button" onclick="setFileViewMode('grid')" class="px-2 py-1 rounded-md text-xs text-slate-300 hover:text-white transition-colors" title="Grid View with Thumbnails" aria-label="Grid View" aria-pressed="false">
                                <i class="bi bi-grid-fill"></i>
                            </button>
                        </div>
                        <button id="globalSearchBtn" type="button" onclick="openGlobalSearchModal()" class="btn-glass px-2.5 py-1.5 rounded-lg text-xs font-medium flex items-center gap-1.5 text-slate-200 hover:text-white border border-white/10 shrink-0" title="Search across all folders (Ctrl+K)" aria-label="Global Search">
                            <i class="bi bi-search text-sky-400"></i>
                            <span class="hidden lg:inline">Search All</span>
                            <kbd class="hidden xl:inline text-[10px] px-1.5 py-0.5 rounded bg-white/5 border border-white/10 text-slate-400 font-mono">Ctrl+K</kbd>
                        </button>
                    </div>
                </div>
                <!-- Path Bar (supports Drag & Drop onto ancestor segments) -->
                <div class="path-bar px-4 py-2 flex items-center justify-between gap-2">
                    <div class="text-xs font-medium truncate flex items-center gap-1" style="color:#c9d1d9;">
                        <i class="bi bi-geo-alt-fill mr-0.5" style="color:#5865f2;"></i>
                        {% set path_parts = req_path.split('/') if req_path else [] %}
                        <a href="{{ url_for('list_files', req_path='') }}" class="hover:text-white transition-colors {% if path_parts %}breadcrumb-drop-target{% endif %}" data-drop-dest="" style="color:#94a3b8;">Shared Root</a>
                        {% set current_build = [] %}
                        {% for part in path_parts %}
                            {% if part %}
                                {% set _ = current_build.append(part) %}
                                <i class="bi bi-chevron-right" style="color:#6e7681; font-size:10px;"></i>
                                <a href="{{ url_for('list_files', req_path='/'.join(current_build)) }}" class="hover:text-white transition-colors {% if loop.last %}text-slate-200 font-semibold{% else %}text-slate-400 breadcrumb-drop-target{% endif %}" {% if not loop.last %}data-drop-dest="{{ '/'.join(current_build) }}"{% endif %}>
                                    {{ part }}
                                </a>
                            {% endif %}
                        {% endfor %}
                    </div>
                    <div id="wfsClipboardBar" class="hidden items-center gap-1.5 px-2.5 py-1 rounded-lg bg-indigo-500/20 border border-indigo-400/35 text-[11px] text-indigo-100 shrink-0">
                        <i id="wfsClipIcon" class="bi bi-clipboard-check text-indigo-300"></i>
                        <span id="wfsClipLabel" class="font-medium truncate max-w-[180px]">0 copied</span>
                        <button type="button" id="wfsClipPasteBtn" onclick="wfsPasteClipboard()" class="px-2 py-0.5 rounded bg-indigo-500 hover:bg-indigo-400 text-white font-semibold transition-colors cursor-pointer">Paste Here</button>
                        <button type="button" onclick="wfsClearClipboard()" title="Clear clipboard" class="w-5 h-5 rounded hover:bg-white/15 flex items-center justify-center text-slate-300 hover:text-white cursor-pointer"><i class="bi bi-x-lg text-[10px]"></i></button>
                    </div>
                    {% if can_edit_here and path_parts %}
                    <span class="hidden lg:inline text-[10px] text-slate-400 shrink-0">Tip: Drag items onto parent breadcrumb to move, or right-click for menu</span>
                    {% else %}
                    <span class="hidden lg:inline text-[10px] text-slate-400 shrink-0">Tip: Right-click any item for quick actions</span>
                    {% endif %}
                </div>
                {% with messages = get_flashed_messages(with_categories=true) %}
                    {% if messages %}
                        <!-- Glassmorphism Toast Container -->
                        <div class="fixed top-6 left-1/2 -translate-x-1/2 z-[100] flex flex-col gap-3 pointer-events-none w-[90%] sm:w-auto min-w-[320px] max-w-lg" id="toastContainer">
                        {% for category, message in messages %}
                            <div class="toast-message pointer-events-auto p-3.5 sm:p-4 rounded-2xl text-sm flex items-center justify-between bg-slate-800/85 backdrop-blur-xl shadow-2xl border transition-all duration-500
                                {{ 'border-emerald-500/30' if category == 'success' else 'border-red-500/30' }}" role="alert"
                                style="box-shadow: 0 10px 40px -10px rgba(0,0,0,0.5); animation: toastSlideDown 0.4s cubic-bezier(0.175, 0.885, 0.32, 1.275) forwards;">
                                <div class="flex items-center gap-3">
                                    <div class="flex-shrink-0 w-8 h-8 rounded-full flex items-center justify-center 
                                        {{ 'bg-emerald-500/20 text-emerald-400' if category == 'success' else 'bg-red-500/20 text-red-400' }}">
                                        <i class="bi {{ 'bi-check-lg' if category == 'success' else 'bi-exclamation-triangle-fill' }} text-lg"></i>
                                    </div>
                                    <span class="text-slate-200 font-medium">{{ message }}</span>
                                </div>
                                <button type="button" class="ml-4 opacity-60 hover:opacity-100 transition-opacity bg-white/5 hover:bg-white/10 rounded-full w-7 h-7 flex items-center justify-center shrink-0" onclick="closeToast(this.closest('.toast-message'))">
                                    <i class="bi bi-x-lg text-xs text-white"></i>
                                </button>
                            </div>
                        {% endfor %}
                        </div>
                        <style>
                            @keyframes toastSlideDown {
                                0% { opacity: 0; transform: translateY(-20px) scale(0.95); }
                                100% { opacity: 1; transform: translateY(0) scale(1); }
                            }
                            .toast-hide {
                                opacity: 0 !important;
                                transform: translateY(-20px) scale(0.95) !important;
                                margin-top: -80px !important; /* collapse height */
                            }
                        </style>
                        <script>
                            function closeToast(el) {
                                el.classList.add('toast-hide');
                                setTimeout(() => el.remove(), 500);
                            }
                            // Auto dismiss after 4 seconds
                            setTimeout(() => {
                                document.querySelectorAll('.toast-message').forEach(toast => closeToast(toast));
                            }, 4000);
                        </script>
                    {% endif %}
                {% endwith %}
                <!-- Column Headers -->
                <div id="fileColHeader" class="col-header px-3 sm:px-4 py-2 flex shrink-0 select-none">
                    <div class="flex items-center edit-mode-section" style="width:40px;">
                        <input type="checkbox" id="selectAllCheckbox" class="rounded border-white/20 bg-black/20 text-indigo-500 focus:ring-indigo-500 cursor-pointer w-3.5 h-3.5" onclick="toggleAllFiles(this)">
                    </div>
                    <div class="file-col-name cursor-pointer hover:text-white transition-colors flex items-center" data-sort-col="name" style="width:calc(70% - 40px);" onclick="sortFiles('name')">Name <i id="sort-icon-name" class="bi bi-arrow-down-up ml-1.5 text-[9px] opacity-40"></i></div>
                    <div class="text-center hidden md:flex items-center justify-center cursor-pointer hover:text-white transition-colors" data-sort-col="size" style="width:10%;" onclick="sortFiles('size')">Size <i id="sort-icon-size" class="bi bi-arrow-down-up ml-1.5 text-[9px] opacity-40"></i></div>
                    <div class="text-center hidden md:flex items-center justify-center cursor-pointer hover:text-white transition-colors" data-sort-col="type" style="width:10%;" onclick="sortFiles('type')">Type <i id="sort-icon-type" class="bi bi-arrow-down-up ml-1.5 text-[9px] opacity-40"></i></div>
                    <div class="text-center hidden md:flex items-center justify-center cursor-pointer hover:text-white transition-colors" data-sort-col="date" style="width:8%;" onclick="sortFiles('date')">Date <i id="sort-icon-date" class="bi bi-arrow-down-up ml-1.5 text-[9px] opacity-40"></i></div>
                    <div class="text-right file-col-actions" style="width:30%;">Actions</div>
                </div>
                <!-- File List / Grid -->
                <div id="fileListContainer" class="overflow-y-auto flex-1">
                    {% if directory != base_directory %}
                        <div class="file-item back-parent-row flex items-center px-3 sm:px-4 py-2.5 cursor-pointer text-sm">
                            <a href="{{ url_for('list_files', req_path=parent_path) }}" class="flex items-center w-full no-underline" style="color:#94a3b8;">
                                <div class="w-7 text-center text-base mr-2.5 shrink-0" style="color:#818cf8;">
                                    <i class="bi bi-arrow-up-circle-fill"></i>
                                </div>
                                <div class="font-medium text-xs">.. Back</div>
                            </a>
                        </div>
                    {% endif %}
                    {% for file, size, version, created, raw_size in files %}
                        {% set is_dir = file.endswith('/') %}
                        {% set filename_only = os.path.basename(file.rstrip('/')) %}
                        {% set file_ext = os.path.splitext(filename_only)[1].lstrip('.').upper() if not is_dir else '' %}
                        {% set file_type = 'Folder' if is_dir else (file_ext if file_ext else 'File') %}
                        {% set is_img = (not is_dir) and file.lower().endswith(('.png', '.jpg', '.jpeg', '.gif', '.webp')) %}
                        {% set is_previewable = (not is_dir) and file.lower().endswith(('.png', '.jpg', '.jpeg', '.gif', '.webp', '.pdf', '.mp4', '.mov', '.avi', '.mkv', '.webm', '.mp3', '.wav', '.ogg', '.flac', '.txt', '.py', '.js', '.html', '.css', '.json', '.md', '.ini', '.yml', '.sh', '.conf', '.sql', '.sp', '.trigger')) %}
                        <div class="file-item flex items-center px-3 sm:px-4 py-2.5 text-sm group"
                             draggable="{{ 'true' if can_edit_here else 'false' }}"
                             data-filepath="{{ file }}"
                             data-file-url="{{ url_for('list_files', req_path=file) }}"
                             data-filename="{{ filename_only }}"
                             data-isdir="{{ '1' if is_dir else '0' }}"
                             data-is-img="{{ '1' if is_img else '0' }}"
                             data-is-previewable="{{ '1' if is_previewable else '0' }}"
                             data-size="{{ size }}"
                             data-size-bytes="{{ raw_size }}"
                             data-type="{{ file_type }}"
                             data-date="{{ created }}">
                            <div class="flex items-center edit-mode-section" style="width:40px;">
                                <input type="checkbox" class="file-checkbox rounded border-white/20 bg-black/20 text-indigo-500 focus:ring-indigo-500 cursor-pointer w-3.5 h-3.5" value="{{ file }}" onclick="handleCheckboxClick(event, this)">
                            </div>
                            <!-- Grid-Only Thumbnail / Icon Preview -->
                            <div class="grid-only relative w-full">
                                <a href="{{ url_for('list_files', req_path=file) }}"
                                   {% if is_previewable %}onclick="var item = this.closest('.file-item'); openLightbox(item.dataset.fileUrl, item.dataset.filename, event)"{% endif %}
                                   class="grid-thumb-box flex no-underline w-full">
                                    {% if is_img %}
                                        <img loading="lazy" decoding="async" alt="{{ filename_only }}" data-thumb-src="/api/thumbnail?path={{ file|urlencode }}" class="grid-lazy-thumb">
                                    {% else %}
                                        <div class="flex flex-col items-center justify-center gap-1.5">
                                            <i class="text-4xl
                                                {% if is_dir %} bi bi-folder-fill text-amber-400
                                                {% elif file.lower().endswith('.pdf') %} bi bi-file-earmark-pdf-fill text-rose-400
                                                {% elif file.lower().endswith(('.mp4', '.mov', '.avi', '.mkv', '.webm')) %} bi bi-file-earmark-play-fill text-emerald-400
                                                {% elif file.lower().endswith(('.zip', '.rar', '.7z')) %} bi bi-file-earmark-zip-fill text-orange-400
                                                {% elif file.lower().endswith(('.mp3', '.wav', '.ogg', '.flac')) %} bi bi-file-earmark-music-fill text-sky-400
                                                {% else %} bi bi-file-earmark-text-fill text-indigo-300
                                                {% endif %}"></i>
                                            <span class="text-[10px] font-mono uppercase px-1.5 py-0.5 rounded bg-white/10 text-slate-200">{{ file_type }}</span>
                                        </div>
                                    {% endif %}
                                    {% if not is_dir %}
                                    <span class="absolute bottom-1.5 right-1.5 text-[10px] font-mono px-1.5 py-0.5 rounded bg-black/75 text-slate-200">{{ size }}</span>
                                    {% endif %}
                                </a>
                                <button type="button" onclick="openContextMenuForCard(event, this.closest('.file-item'))" class="md:hidden absolute top-1.5 right-1.5 w-7 h-7 rounded-lg bg-black/65 hover:bg-black/85 text-slate-200 border border-white/15 flex items-center justify-center" aria-label="Item actions">
                                    <i class="bi bi-three-dots-vertical text-xs"></i>
                                </button>
                            </div>
                            <!-- Name column: 70% on mobile, 42% on desktop -->
                            <div class="file-col-name flex items-center overflow-hidden" style="width:calc(70% - 40px);">
                                {% if is_previewable %}
                                <a href="{{ url_for('list_files', req_path=file) }}" onclick="var item = this.closest('.file-item'); openLightbox(item.dataset.fileUrl, item.dataset.filename, event)" class="flex items-center w-full no-underline truncate" style="color:#e2e8f0;">
                                {% else %}
                                <a href="{{ url_for('list_files', req_path=file) }}" class="flex items-center w-full no-underline truncate" style="color:#e2e8f0;">
                                {% endif %}
                                    <div class="list-icon-box w-6 sm:w-7 text-center text-sm sm:text-base mr-2 sm:mr-3 shrink-0
                                        {% if is_dir %} text-yellow-400
                                        {% elif is_img %} text-cyan-400
                                        {% elif file.lower().endswith('.pdf') %} text-red-400
                                        {% elif file.lower().endswith(('.mp4', '.mov', '.avi', '.mkv', '.webm')) %} text-green-400
                                        {% elif file.lower().endswith(('.zip', '.rar', '.7z')) %} text-orange-400
                                        {% elif file.lower().endswith(('.exe', '.dll')) %} text-purple-400
                                        {% else %} text-blue-400
                                        {% endif %}">
                                        {% if is_dir %}<i class="bi bi-folder-fill"></i>
                                        {% elif is_img %}<i class="bi bi-file-earmark-image-fill"></i>
                                        {% elif file.lower().endswith(('.zip', '.rar', '.7z')) %}<i class="bi bi-file-earmark-zip-fill"></i>
                                        {% elif file.lower().endswith('.pdf') %}<i class="bi bi-file-earmark-pdf-fill"></i>
                                        {% elif file.lower().endswith(('.mp4', '.mov', '.avi', '.mkv', '.webm')) %}<i class="bi bi-file-earmark-play-fill"></i>
                                        {% elif file.lower().endswith(('.exe', '.dll')) %}<i class="bi bi-filetype-exe"></i>
                                        {% else %}<i class="bi bi-file-earmark-text-fill"></i>
                                        {% endif %}
                                    </div>
                                    <span class="truncate text-xs sm:text-sm editable-name">{{ filename_only }}</span>
                                </a>
                            </div>
                            <!-- Desktop-only metadata columns -->
                            <div class="list-only-meta text-center hidden md:block text-xs" style="width:10%; color:#94a3b8;">{{ size }}</div>
                            <div class="list-only-meta text-center hidden md:block text-xs truncate px-1" style="width:10%; color:#94a3b8;" title="{{ file_type }}">{{ file_type }}</div>
                            <div class="list-only-meta text-center hidden md:block text-xs" style="width:8%; color:#94a3b8;">{{ created.split(' ')[0] }}</div>
                            <!-- Actions column -->
                            <div class="file-actions-wrap file-col-actions flex justify-end items-center md:opacity-0 md:group-hover:opacity-100 focus-within:opacity-100 transition-all duration-150" style="width:30%;">
                                <!-- Mobile toggle -->
                                <button type="button" class="mobile-action-toggle hidden" onclick="toggleRadialMenu(event, this)" aria-label="More actions">
                                    <i class="bi bi-three-dots-vertical"></i>
                                </button>
                                
                                <div class="action-buttons-container flex justify-end items-center gap-1">
                                    <button type="button" class="row-action" title="Details" aria-label="File details"
                                            style="background:rgba(99,102,241,0.22);border-color:rgba(129,140,248,0.4);"
                                            data-filepath="{{ file }}"
                                            onclick="event.preventDefault(); event.stopPropagation(); openFileDetailsDrawer(this.dataset.filepath)">
                                        <i class="bi bi-info-circle-fill"></i>
                                    </button>
                                    {% if file.endswith(('.zip')) %}
                                    <button type="button" class="row-action edit-mode-section" title="Extract"
                                            style="background:rgba(88,101,242,0.25);border-color:rgba(88,101,242,0.4);"
                                            onclick="var item = this.closest('.file-item'); openModal('extractModal'); setModalData('extractModal', {targetPath: item.dataset.filepath, fileName: item.dataset.filename})">
                                        <i class="bi bi-box-seam"></i>
                                    </button>
                                {% endif %}
                                {% if not file.endswith(('.zip')) %}
                                    <button type="button" class="row-action edit-mode-section" title="Compress"
                                            style="background:rgba(88,101,242,0.25);border-color:rgba(88,101,242,0.4);"
                                            onclick="var item = this.closest('.file-item'); openModal('compressModal'); setModalData('compressModal', {targetPath: item.dataset.filepath, fileName: item.dataset.filename})">
                                        <i class="bi bi-file-zip-fill"></i>
                                    </button>
                                {% endif %}
                                <button type="button" class="row-action edit-mode-section" title="Rename"
                                        style="background:rgba(234,179,8,0.2);border-color:rgba(234,179,8,0.35);"
                                        onclick="triggerRename(this.closest('.file-item').dataset.filename)">
                                    <i class="bi bi-pencil-square"></i>
                                </button>
                                <button type="button" class="row-action edit-mode-section" title="Move"
                                        style="background:rgba(20,184,166,0.2);border-color:rgba(20,184,166,0.35);"
                                        onclick="var item = this.closest('.file-item'); openModal('moveModal'); setModalData('moveModal', {sourcePath: item.dataset.filepath, fileName: item.dataset.filename})">
                                    <i class="bi bi-arrows-move"></i>
                                </button>
                                {% if can_share_here %}
                                <button type="button" class="row-action" title="Share Link"
                                        style="background:rgba(20,184,166,0.2);border-color:rgba(20,184,166,0.35);"
                                        data-filepath="{{ file }}"
                                        onclick="event.preventDefault(); event.stopPropagation(); openModal('shareLinkModal'); setModalData('shareLinkModal', {filePath: this.dataset.filepath})">
                                    <i class="bi bi-share-fill"></i>
                                </button>
                                {% endif %}
                                    <form action="{{ url_for('delete_file') }}" method="post" class="inline-flex items-center edit-mode-section">
                                        <input type="hidden" name="file_path" value="{{ file }}">
                                        <button type="submit" class="row-action" title="Delete"
                                                style="background:rgba(239,68,68,0.2);border-color:rgba(239,68,68,0.35);"
                                                onclick="event.preventDefault(); var item = this.closest('.file-item'); showCustomConfirm('Are you sure you want to delete ' + item.dataset.filename + '?', this.closest('form'));"><i class="bi bi-trash-fill"></i></button>
                                    </form>
                                </div>
                            </div>
                        </div>
                    {% else %}
                        <div class="flex flex-col items-center justify-center py-20 text-slate-500">
                            <i class="bi bi-box2 text-6xl mb-4" style="color:rgba(255,255,255,0.15); drop-shadow: 0 4px 6px rgba(0,0,0,0.3);"></i>
                            <p class="text-base font-semibold tracking-wide text-slate-300">This folder is empty</p>
                            <p class="text-xs mt-1 text-slate-500">No files found in this directory.</p>
                        </div>
                    {% endfor %}
                </div>
            </div>
        </div>
    </div>
</div>
<!-- Global Fullscreen Drag & Drop Overlay -->
<div id="globalDropOverlay" class="fixed inset-0 z-[1050] hidden items-center justify-center bg-slate-950/80 backdrop-blur-md p-6 pointer-events-none">
    <div class="w-full max-w-lg rounded-2xl border-2 border-dashed border-indigo-400/70 bg-indigo-500/10 p-10 text-center shadow-2xl">
        <div class="inline-flex items-center justify-center w-16 h-16 rounded-2xl bg-indigo-500/20 border border-indigo-400/30 text-indigo-300 mb-4">
            <i class="bi bi-cloud-arrow-up-fill text-3xl"></i>
        </div>
        <h3 class="text-lg font-bold text-white mb-1">Drop Files or Folders to Upload</h3>
        <p class="text-xs sm:text-sm text-slate-300">Files and complete folder trees will be uploaded into <span class="font-mono text-indigo-300">{{ '/' + req_path if req_path else '/ (Root)' }}</span></p>
    </div>
</div>

<!-- Right-Click Context Menu -->
<div id="fileContextMenu" class="fixed z-[1100] hidden w-52 rounded-xl p-1.5 select-none" role="menu" aria-label="File Actions"></div>

<!-- File Details Slide-Over Drawer -->
<div id="fileDetailsBackdrop" class="fixed inset-0 z-[1080] hidden bg-black/50 backdrop-blur-xs transition-opacity" onclick="closeFileDetailsDrawer()"></div>
<aside id="fileDetailsDrawer" class="fixed top-0 right-0 bottom-0 z-[1085] w-full max-w-sm translate-x-full transition-transform duration-200 flex flex-col" aria-label="File Details" aria-hidden="true">
    <div class="px-4 py-3.5 border-b border-white/10 flex items-center justify-between gap-2 shrink-0">
        <div class="flex items-center gap-2 min-w-0">
            <i class="bi bi-info-circle-fill text-indigo-400"></i>
            <h3 id="drawerFileName" class="text-sm font-bold text-white truncate">File Details</h3>
        </div>
        <button type="button" onclick="closeFileDetailsDrawer()" class="w-8 h-8 rounded-lg bg-white/5 hover:bg-white/15 text-slate-300 hover:text-white flex items-center justify-center transition-colors" aria-label="Close Details">
            <i class="bi bi-x-lg text-xs"></i>
        </button>
    </div>
    <div id="fileDetailsBody" class="flex-1 overflow-y-auto p-4 space-y-4">
        <div class="text-xs text-slate-300 text-center py-8">Select a file or folder to view details.</div>
    </div>
</aside>

<!-- Floating Upload Progress Dock -->
<div id="uploadFloatingDock" class="fixed bottom-4 right-4 z-[1070] hidden w-[min(92vw,340px)] rounded-2xl border border-white/15 bg-slate-900/95 backdrop-blur-xl shadow-2xl overflow-hidden">
    <div class="px-3.5 py-2.5 bg-white/[0.04] border-b border-white/10 flex items-center justify-between gap-2">
        <div class="flex items-center gap-2 min-w-0">
            <i class="bi bi-cloud-arrow-up-fill text-indigo-400 shrink-0"></i>
            <span id="dockUploadTitle" class="text-xs font-semibold text-white truncate">Uploading...</span>
        </div>
        <div class="flex items-center gap-1 shrink-0">
            <span id="dockUploadCounter" class="text-[10px] font-mono text-indigo-300 px-1.5 py-0.5 rounded bg-indigo-500/15">1/1</span>
            <button type="button" id="dockToggleBtn" onclick="toggleUploadDockBody()" class="w-6 h-6 rounded-md bg-white/5 hover:bg-white/15 text-slate-300 flex items-center justify-center" title="Minimize / Expand" aria-label="Minimize upload dock">
                <i class="bi bi-dash text-xs"></i>
            </button>
            <button type="button" onclick="cancelActiveUpload()" class="w-6 h-6 rounded-md bg-rose-500/15 hover:bg-rose-500/30 text-rose-300 flex items-center justify-center" title="Cancel Upload" aria-label="Cancel upload">
                <i class="bi bi-x-lg text-[10px]"></i>
            </button>
        </div>
    </div>
    <div id="dockUploadBody" class="p-3.5 space-y-2">
        <div class="flex items-center justify-between gap-2 text-[11px]">
            <span id="dockUploadFile" class="text-slate-200 truncate">Preparing...</span>
            <span id="dockUploadPct" class="font-mono font-bold text-indigo-300 shrink-0">0%</span>
        </div>
        <div class="w-full h-1.5 rounded-full bg-white/10 overflow-hidden">
            <div id="dockUploadBar" class="h-full rounded-full bg-indigo-400 transition-all duration-200" style="width:0%;"></div>
        </div>
        <div class="flex items-center justify-between text-[10px] text-slate-400">
            <span id="dockUploadStatus">Running in background</span>
            <button type="button" onclick="openModal('uploadModal')" class="text-indigo-300 hover:text-indigo-200 font-semibold">Show Queue</button>
        </div>
    </div>
</div>

<!-- Inline Action Toast -->
<div id="wfsInlineToast" class="fixed bottom-5 left-1/2 -translate-x-1/2 z-[1110] hidden px-4 py-2.5 rounded-xl text-xs font-semibold shadow-2xl border"></div>
<!-- Lightbox Modal -->
<div id="lightboxOverlay" class="fixed inset-0 z-[100] hidden flex-col items-center justify-center bg-black/80 backdrop-blur-md opacity-0 transition-opacity duration-300">
    <div class="absolute top-4 right-4 flex gap-3 z-10">
        <button onclick="closeLightbox()" class="w-10 h-10 rounded-full bg-white/10 hover:bg-white/20 text-white flex items-center justify-center transition-colors border border-white/10" aria-label="Close Preview" title="Close (Esc)">
            <i class="bi bi-x-lg text-lg"></i>
        </button>
    </div>
    <div class="absolute top-4 left-4 z-10 max-w-[calc(100vw-5rem)] sm:max-w-[75vw]">
        <p id="lightboxTitle" class="text-white/90 font-medium text-xs sm:text-sm px-3 sm:px-4 py-2 bg-black/50 rounded-lg border border-white/10 backdrop-blur-md truncate" title=""></p>
    </div>
    <img id="lightboxImg" class="hidden max-w-[90%] max-h-[85vh] object-contain rounded-lg shadow-2xl transition-transform duration-300 scale-95 relative z-0" src="" alt="Preview">
    
    <!-- PDF Viewer Container -->
    <div id="lightboxPdfContainer" class="hidden w-[94%] max-w-5xl flex flex-col bg-[#161b22] border border-white/10 rounded-xl overflow-hidden shadow-2xl transition-transform duration-300 scale-95 relative z-0">
        <div class="flex items-center justify-between px-3 sm:px-4 py-2.5 bg-[#0d1117] border-b border-white/10 gap-2 flex-wrap sm:flex-nowrap">
            <div class="flex items-center gap-2 truncate pr-1 min-w-0">
                <i class="bi bi-file-earmark-pdf-fill text-red-400 shrink-0"></i>
                <span id="lightboxPdfTitle" class="text-xs sm:text-sm font-semibold text-slate-200 truncate"></span>
            </div>
            <!-- Toolbar for page navigation and zoom -->
            <!-- Toolbar for page navigation and zoom (R-03: Accessible Tap Targets) -->
            <div id="pdfToolbar" class="flex items-center gap-1.5 shrink-0 bg-white/5 px-2.5 py-1 rounded-lg border border-white/10 text-xs mx-auto sm:mx-0">
                <button type="button" id="pdfPrevBtn" onclick="scrollPdfToPage(pdfCurrentPageNum - 1)" class="w-7 h-7 sm:w-8 sm:h-8 rounded-md flex items-center justify-center text-slate-300 hover:text-white hover:bg-white/10 transition-colors disabled:opacity-30 disabled:pointer-events-none focus:outline-none focus:ring-1 focus:ring-indigo-500" title="Previous Page (ArrowUp / ArrowLeft)">
                    <i class="bi bi-chevron-up text-xs"></i>
                </button>
                <div class="flex items-center gap-1 px-1.5 text-slate-200 text-xs font-mono select-none">
                    <input type="number" id="pdfPageInput" min="1" value="1" onchange="jumpPdfToPage(this.value)" class="w-9 sm:w-11 text-center bg-black/40 border border-white/10 rounded px-1 py-0.5 text-xs text-white focus:outline-none focus:border-indigo-500 font-mono" title="Current sheet number">
                    <span class="text-slate-400">/</span>
                    <span id="pdfTotalPages" class="text-slate-300">1</span>
                </div>
                <button type="button" id="pdfNextBtn" onclick="scrollPdfToPage(pdfCurrentPageNum + 1)" class="w-7 h-7 sm:w-8 sm:h-8 rounded-md flex items-center justify-center text-slate-300 hover:text-white hover:bg-white/10 transition-colors disabled:opacity-30 disabled:pointer-events-none focus:outline-none focus:ring-1 focus:ring-indigo-500" title="Next Page (ArrowDown / ArrowRight)">
                    <i class="bi bi-chevron-down text-xs"></i>
                </button>
                <div class="w-px h-4 bg-white/10 mx-1"></div>
                <button type="button" onclick="zoomPdf(-0.2)" class="w-7 h-7 sm:w-8 sm:h-8 rounded-md flex items-center justify-center text-slate-300 hover:text-white hover:bg-white/10 transition-colors focus:outline-none focus:ring-1 focus:ring-indigo-500" title="Zoom Out">
                    <i class="bi bi-dash text-sm"></i>
                </button>
                <span id="pdfZoomLabel" class="text-[11px] font-mono font-medium text-slate-300 px-1 select-none min-w-[38px] text-center">100%</span>
                <button type="button" onclick="zoomPdf(0.2)" class="w-7 h-7 sm:w-8 sm:h-8 rounded-md flex items-center justify-center text-slate-300 hover:text-white hover:bg-white/10 transition-colors focus:outline-none focus:ring-1 focus:ring-indigo-500" title="Zoom In">
                    <i class="bi bi-plus text-sm"></i>
                </button>
                <button type="button" onclick="resetPdfZoom()" class="px-2 py-1 rounded text-[11px] font-mono font-medium text-slate-300 hover:text-white hover:bg-white/10 border border-white/5 transition-colors focus:outline-none focus:ring-1 focus:ring-indigo-500" title="Fit to Width">
                    Fit
                </button>
            </div>
            <div class="flex items-center gap-2 shrink-0">
                <span id="lightboxPdfFormat" class="px-2 py-0.5 text-[10px] font-mono font-medium rounded bg-red-500/20 text-red-300 border border-red-500/30">PDF</span>
                <a id="lightboxPdfNewTab" href="#" target="_blank" rel="noopener noreferrer" class="px-2.5 py-1 text-xs font-medium rounded-lg bg-white/10 hover:bg-white/20 text-slate-200 hover:text-white transition-colors flex items-center gap-1.5 border border-white/10" title="Open PDF in new tab">
                    <i class="bi bi-box-arrow-up-right text-[11px]"></i>
                    <span class="hidden sm:inline">Open in Tab</span>
                </a>
            </div>
        </div>
        <div id="pdfViewerArea" class="relative bg-[#0b0f17] flex-1 w-full h-[70vh] sm:h-[78vh] overflow-y-auto overflow-x-auto flex flex-col items-center p-3 sm:p-6 select-none scroll-smooth">
            <div id="pdfLoadingIndicator" class="flex flex-col items-center justify-center m-auto text-slate-300 py-16">
                <i class="bi bi-arrow-repeat animate-spin text-3xl text-indigo-400 mb-2"></i>
                <span class="text-xs font-medium text-slate-300">Rendering PDF document...</span>
            </div>
            <!-- Multi-Sheet Container: Real Paper Sheet Aesthetics -->
            <div id="pdfPagesContainer" class="flex flex-col items-center w-full max-w-full space-y-6"></div>
            <div id="pdfFallbackNotice" class="hidden flex flex-col items-center justify-center m-auto text-center p-6 max-w-md">
                <i class="bi bi-file-earmark-pdf text-red-400 text-4xl mb-3"></i>
                <p class="text-sm font-semibold text-slate-100 mb-1">Cannot render PDF preview</p>
                <p class="text-xs text-slate-400 mb-4">Your browser was unable to render this document. You can open it in a new tab or download the file.</p>
                <div class="flex items-center gap-3">
                    <a id="pdfFallbackNewTabBtn" href="#" target="_blank" rel="noopener noreferrer" class="px-4 py-2 text-xs font-medium rounded-lg bg-indigo-600 hover:bg-indigo-500 text-white transition-colors flex items-center gap-2"><i class="bi bi-box-arrow-up-right"></i> Open in New Tab</a>
                    <a id="pdfFallbackDownloadBtn" href="#" class="px-4 py-2 text-xs font-medium rounded-lg bg-white/10 hover:bg-white/20 text-slate-200 border border-white/10 transition-colors flex items-center gap-2"><i class="bi bi-download"></i> Download</a>
                </div>
            </div>
        </div>
    </div>
    
    <!-- Video Player Container (Anti-Slop Craftsmanship) -->
    <div id="lightboxVideoContainer" class="hidden w-[94%] max-w-4xl flex flex-col bg-[#161b22] border border-white/10 rounded-xl overflow-hidden shadow-2xl transition-transform duration-300 scale-95 relative z-0">
        <div class="flex items-center justify-between px-4 py-2.5 bg-[#0d1117] border-b border-white/10">
            <div class="flex items-center gap-2 truncate pr-2">
                <i class="bi bi-play-circle-fill text-blue-400"></i>
                <span id="lightboxVideoTitle" class="text-xs sm:text-sm font-semibold text-slate-200 truncate"></span>
            </div>
            <span id="lightboxVideoFormat" class="px-2 py-0.5 text-[10px] font-mono font-medium rounded bg-white/10 text-slate-300 shrink-0">MP4</span>
        </div>
        <div class="relative bg-black flex items-center justify-center min-h-[200px] max-h-[75vh]">
            <video id="lightboxVideo" class="w-full max-h-[75vh] object-contain" controls preload="metadata" playsinline></video>
            <div id="videoErrorMessage" class="hidden p-6 text-center text-slate-300 text-xs sm:text-sm">
                <i class="bi bi-exclamation-triangle text-amber-400 text-2xl mb-2 block"></i>
                Browser cannot play this video codec directly. You can download the file to play it locally.
            </div>
        </div>
    </div>

    <!-- Audio Player Container (Anti-Slop Craftsmanship) -->
    <div id="lightboxAudioContainer" class="hidden w-[92%] max-w-md bg-[#161b22] border border-white/10 rounded-xl p-5 sm:p-6 shadow-2xl transition-transform duration-300 scale-95 relative z-0">
        <div class="flex items-center gap-3.5 mb-4">
            <div class="w-12 h-12 rounded-lg bg-blue-600/20 border border-blue-500/30 text-blue-400 flex items-center justify-center shrink-0">
                <i class="bi bi-music-note-beamed text-2xl"></i>
            </div>
            <div class="overflow-hidden min-w-0 flex-1">
                <div class="flex items-center gap-2 mb-0.5">
                    <span id="lightboxAudioFormat" class="px-1.5 py-0.5 text-[9px] font-mono font-semibold uppercase rounded bg-white/10 text-slate-300">AUDIO</span>
                </div>
                <h3 id="lightboxAudioTitle" class="text-sm font-semibold text-slate-100 truncate"></h3>
                <p class="text-xs text-slate-400 mt-0.5">Audio Player</p>
            </div>
        </div>
        <div class="bg-[#0d1117] rounded-lg p-2 border border-white/5">
            <audio id="lightboxAudio" class="w-full" controls preload="metadata"></audio>
        </div>
        <div id="audioErrorMessage" class="hidden text-center text-slate-300 text-xs mt-3">
            <i class="bi bi-exclamation-circle text-amber-400 mr-1"></i>
            Audio stream error or format not supported by browser.
        </div>
    </div>

    <div id="lightboxEditor" class="hidden w-[90%] max-w-5xl h-[85vh] rounded-lg shadow-2xl relative z-0 border border-white/10 overflow-hidden bg-[#1e1e1e] text-left"></div>
    <div class="mt-5 z-10 flex gap-3">
        <button id="lightboxSaveBtn" class="hidden px-5 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-white text-xs sm:text-sm font-medium transition-colors flex items-center gap-2" onclick="saveEditorContent()">
            <i class="bi bi-save2"></i> <span class="hidden sm:inline">Save Changes</span><span class="sm:hidden">Save</span>
        </button>
        <a id="lightboxDownloadBtn" href="#" class="px-5 py-2 rounded-lg bg-white/10 hover:bg-white/20 text-white text-xs sm:text-sm font-medium transition-colors border border-white/10 backdrop-blur-md flex items-center gap-2" title="Download file" {% if not can_download_here %}style="display:none;"{% endif %}>
            <i class="bi bi-download"></i> <span id="lightboxDownloadText">Download</span>
        </a>
    </div>
</div>

<!-- Floating Bulk Action Bar -->
<div id="bulkActionBar" class="fixed bottom-4 sm:bottom-12 left-1/2 -translate-x-1/2 z-[90] hidden flex-col sm:flex-row items-center gap-3 sm:gap-3 px-4 sm:px-5 py-3 rounded-2xl sm:rounded-full bg-slate-800/95 backdrop-blur-md border border-white/10 shadow-2xl transition-all duration-300 translate-y-10 opacity-0 text-xs sm:text-sm w-[92%] sm:w-auto max-w-max">
    <!-- Top row (Mobile only: selection count + close) -->
    <div class="flex items-center justify-between w-full sm:w-auto shrink-0">
        <span class="text-slate-200 font-semibold whitespace-nowrap ml-1"><span id="bulkSelectedCount">0</span> selected</span>
        <button onclick="clearBulkSelection()" class="w-7 h-7 rounded-full bg-white/10 hover:bg-white/20 flex items-center justify-center transition-colors shrink-0 sm:hidden">
            <i class="bi bi-x-lg text-xs text-slate-300"></i>
        </button>
    </div>
    
    <!-- Divider (Mobile only) -->
    <div class="w-full h-px bg-white/10 sm:hidden"></div>
    
    <!-- Actions row -->
    <div class="flex flex-row items-center gap-2 sm:gap-3 w-full sm:w-auto justify-between sm:justify-start">
        <button type="button" onclick="wfsCopySelected('copy')" class="px-3 py-1.5 rounded-full bg-sky-500/20 text-sky-300 hover:bg-sky-500/30 border border-sky-500/30 transition-colors flex items-center gap-1.5 whitespace-nowrap shrink-0 cursor-pointer" title="Copy selected (Ctrl+C)">
            <i class="bi bi-files"></i> <span class="hidden min-[380px]:inline">Copy</span>
        </button>
        <button type="button" onclick="wfsCopySelected('cut')" class="px-3 py-1.5 rounded-full bg-amber-500/20 text-amber-300 hover:bg-amber-500/30 border border-amber-500/30 transition-colors flex items-center gap-1.5 whitespace-nowrap shrink-0 cursor-pointer" title="Cut selected (Ctrl+X)">
            <i class="bi bi-scissors"></i> <span class="hidden min-[380px]:inline">Cut</span>
        </button>
        <form id="bulkDeleteForm" action="{{ url_for('bulk_delete') }}" method="POST" class="m-0 shrink-0">
            <input type="hidden" name="files" id="bulkDeleteFiles">
            <input type="hidden" name="current_path" value="{{ req_path }}">
            <button type="submit" class="px-3 py-1.5 rounded-full bg-red-500/20 text-red-400 hover:bg-red-500/30 border border-red-500/30 transition-colors flex items-center gap-1.5 whitespace-nowrap" onclick="event.preventDefault(); showCustomConfirm('Are you sure you want to delete the selected items?', this.closest('form'));">
                <i class="bi bi-trash-fill"></i> <span class="hidden min-[380px]:inline">Delete</span>
            </button>
        </form>
        
        <div class="w-px h-5 bg-white/10 shrink-0 hidden sm:block"></div>
        
        <form id="bulkCompressForm" action="{{ url_for('bulk_compress') }}" method="POST" class="m-0 flex items-center gap-2 shrink-0 flex-1 sm:flex-initial justify-end">
            <input type="hidden" name="files" id="bulkCompressFiles">
            <input type="hidden" name="current_path" value="{{ req_path }}">
            <input type="text" name="output_name" placeholder="archive.zip" class="bg-black/20 border border-white/10 rounded-full px-3 py-1.5 text-xs text-white placeholder-slate-400 focus:outline-none focus:border-indigo-500 w-24 sm:w-32 min-w-0" required>
            <button type="submit" class="px-3 py-1.5 rounded-full bg-indigo-500/20 text-indigo-400 hover:bg-indigo-500/30 border border-indigo-500/30 transition-colors flex items-center gap-1.5 whitespace-nowrap shrink-0">
                <i class="bi bi-file-earmark-zip-fill"></i> <span class="hidden min-[380px]:inline">Compress</span>
            </button>
        </form>
        
        <!-- Close button (Desktop only) -->
        <button onclick="clearBulkSelection()" class="hidden sm:flex w-7 h-7 rounded-full bg-white/10 hover:bg-white/20 items-center justify-center transition-colors shrink-0">
            <i class="bi bi-x-lg text-xs text-slate-300"></i>
        </button>
    </div>
</div>

{% include 'modals.html' %}
<script>
    // Local in-browser QR renderer (never leaks secret share/upload URLs to external QR APIs)
    function renderLocalQRCode(containerId, text) {
        const el = document.getElementById(containerId);
        if (!el) return;
        el.innerHTML = '';
        if (!text) {
            el.style.display = 'none';
            return;
        }
        el.style.display = 'flex';
        if (typeof QRCode !== 'undefined') {
            new QRCode(el, {
                text: text,
                width: 136,
                height: 136,
                colorDark: "#0f172a",
                colorLight: "#ffffff",
                correctLevel: QRCode.CorrectLevel.M
            });
        } else {
            el.innerHTML = '<span class="text-[11px] text-slate-400 p-3">QR unavailable offline</span>';
        }
    }

    // --- Theme Toggle Logic ---
    const themeToggle = document.getElementById('themeToggle');
    if (themeToggle) {
        themeToggle.addEventListener('click', () => {
            if (document.documentElement.classList.contains('dark')) {
                document.documentElement.classList.remove('dark');
                localStorage.setItem('theme', 'light');
            } else {
                document.documentElement.classList.add('dark');
                localStorage.setItem('theme', 'dark');
            }
        });
    }

    function navigateToPath() {
        const path = document.getElementById('pathInput').value;
        if (path) {
            window.location.href = "{{ url_for('list_files') }}" + (path.startsWith('/') ? path.substring(1) : path);
        }
    }

    // Global state for current editing file
    let currentEditingFileUrl = "";
    let currentEditingFilePath = "";

    // PDF.js State & Multi-Sheet Helpers (Anti-Slop Craftsmanship)
    if (window.pdfjsLib) {
        pdfjsLib.GlobalWorkerOptions.workerSrc = 'https://cdnjs.cloudflare.com/ajax/libs/pdf.js/3.11.174/pdf.worker.min.js';
    }
    let pdfDocInstance = null;
    let pdfCurrentPageNum = 1;
    let pdfCurrentZoom = 1.0;
    let pdfObserver = null;
    let pdfRenderGeneration = 0;

    async function renderPdfDocument() {
        if (!pdfDocInstance) return;
        const currentGen = ++pdfRenderGeneration;
        const container = document.getElementById('pdfPagesContainer');
        const loading = document.getElementById('pdfLoadingIndicator');
        const fallback = document.getElementById('pdfFallbackNotice');
        
        if (!container) return;
        container.innerHTML = '';
        if (loading) loading.classList.remove('hidden');
        if (fallback) fallback.classList.add('hidden');
        
        const totalPages = pdfDocInstance.numPages;
        const totalEl = document.getElementById('pdfTotalPages');
        if (totalEl) totalEl.textContent = totalPages;
        
        const pageInput = document.getElementById('pdfPageInput');
        if (pageInput) {
            pageInput.max = totalPages;
            pageInput.value = pdfCurrentPageNum;
        }

        const zoomLabel = document.getElementById('pdfZoomLabel');
        if (zoomLabel) {
            zoomLabel.textContent = Math.round(pdfCurrentZoom * 100) + '%';
        }

        const viewerArea = document.getElementById('pdfViewerArea');
        const availableWidth = viewerArea ? Math.max(300, viewerArea.clientWidth - 56) : 800;
        
        if (pdfObserver) {
            pdfObserver.disconnect();
            pdfObserver = null;
        }

        try {
            // Pre-create sheet shells for natural continuous scroll height
            for (let num = 1; num <= totalPages; num++) {
                const sheetWrapper = document.createElement('div');
                sheetWrapper.id = `pdfSheet_${num}`;
                sheetWrapper.dataset.pageNum = num;
                sheetWrapper.className = 'pdf-sheet-wrapper relative flex flex-col items-center transition-all duration-150';
                
                // Floating Sheet Badge
                const pill = document.createElement('div');
                pill.className = 'pdf-sheet-pill mb-2 self-start px-2.5 py-0.5 rounded text-[11px] font-mono font-medium bg-[#161b22]/90 text-slate-300 border border-white/10 shadow-sm flex items-center gap-1.5 select-none';
                pill.innerHTML = `<i class="bi bi-file-earmark-text text-red-400"></i> Sheet ${num} of ${totalPages}`;
                
                // Real Paper Card Appearance
                const card = document.createElement('div');
                card.className = 'pdf-sheet-card bg-white rounded-sm shadow-2xl overflow-hidden border border-black/15';
                card.style.boxShadow = '0 8px 30px rgba(0,0,0,0.5), 0 1px 3px rgba(0,0,0,0.3)';
                
                const canvas = document.createElement('canvas');
                canvas.className = 'pdf-sheet-canvas block';
                canvas.id = `pdfCanvas_${num}`;
                
                card.appendChild(canvas);
                sheetWrapper.appendChild(pill);
                sheetWrapper.appendChild(card);
                container.appendChild(sheetWrapper);
            }

            // Sequentially render canvases
            for (let num = 1; num <= totalPages; num++) {
                if (currentGen !== pdfRenderGeneration) return;
                
                const page = await pdfDocInstance.getPage(num);
                const unscaled = page.getViewport({ scale: 1.0 });
                
                let baseScale = availableWidth / unscaled.width;
                if (baseScale > 1.35) baseScale = 1.35;
                if (baseScale < 0.35) baseScale = 0.35;
                let scale = baseScale * pdfCurrentZoom;
                
                const dpr = window.devicePixelRatio || 1;
                const viewport = page.getViewport({ scale: scale });
                
                const canvas = document.getElementById(`pdfCanvas_${num}`);
                if (!canvas) continue;
                
                canvas.width = Math.floor(viewport.width * dpr);
                canvas.height = Math.floor(viewport.height * dpr);
                canvas.style.width = Math.floor(viewport.width) + 'px';
                canvas.style.height = Math.floor(viewport.height) + 'px';
                
                const ctx = canvas.getContext('2d');
                ctx.scale(dpr, dpr);
                
                await page.render({
                    canvasContext: ctx,
                    viewport: viewport
                }).promise;
            }

            if (loading) loading.classList.add('hidden');
            setupPdfScrollSpy();
            updatePdfNavButtons();

        } catch (err) {
            console.error('PDF multi-sheet render error', err);
            if (loading) loading.classList.add('hidden');
            if (fallback) fallback.classList.remove('hidden');
        }
    }

    function setupPdfScrollSpy() {
        const viewerArea = document.getElementById('pdfViewerArea');
        if (!viewerArea) return;
        
        pdfObserver = new IntersectionObserver((entries) => {
            entries.forEach(entry => {
                if (entry.isIntersecting && entry.intersectionRatio >= 0.35) {
                    const num = parseInt(entry.target.dataset.pageNum, 10);
                    if (num && num !== pdfCurrentPageNum) {
                        pdfCurrentPageNum = num;
                        const pageInput = document.getElementById('pdfPageInput');
                        if (pageInput) pageInput.value = num;
                        updatePdfNavButtons();
                    }
                }
            });
        }, {
            root: viewerArea,
            threshold: [0.35, 0.7]
        });

        document.querySelectorAll('.pdf-sheet-wrapper').forEach(sheet => {
            pdfObserver.observe(sheet);
        });
    }

    function scrollPdfToPage(num) {
        if (!pdfDocInstance) return;
        if (num < 1) num = 1;
        if (num > pdfDocInstance.numPages) num = pdfDocInstance.numPages;
        pdfCurrentPageNum = num;
        
        const targetSheet = document.getElementById(`pdfSheet_${num}`);
        if (targetSheet) {
            targetSheet.scrollIntoView({ behavior: 'smooth', block: 'start' });
        }
        const pageInput = document.getElementById('pdfPageInput');
        if (pageInput) pageInput.value = num;
        updatePdfNavButtons();
    }

    function jumpPdfToPage(val) {
        let num = parseInt(val, 10);
        if (isNaN(num)) num = 1;
        scrollPdfToPage(num);
    }

    function updatePdfNavButtons() {
        if (!pdfDocInstance) return;
        const prev = document.getElementById('pdfPrevBtn');
        const next = document.getElementById('pdfNextBtn');
        if (prev) prev.disabled = (pdfCurrentPageNum <= 1);
        if (next) next.disabled = (pdfCurrentPageNum >= pdfDocInstance.numPages);
    }

    function zoomPdf(delta) {
        pdfCurrentZoom += delta;
        if (pdfCurrentZoom < 0.4) pdfCurrentZoom = 0.4;
        if (pdfCurrentZoom > 2.5) pdfCurrentZoom = 2.5;
        renderPdfDocument();
    }

    function resetPdfZoom() {
        pdfCurrentZoom = 1.0;
        renderPdfDocument();
    }

    // Lightbox modal logic
    function openLightbox(url, filename, event) {
        if(event) { event.preventDefault(); event.stopPropagation(); }
        const overlay = document.getElementById('lightboxOverlay');
        const img = document.getElementById('lightboxImg');
        const pdfContainer = document.getElementById('lightboxPdfContainer');
        const pdfTitle = document.getElementById('lightboxPdfTitle');
        const pdfNewTab = document.getElementById('lightboxPdfNewTab');
        const pdfFallbackNotice = document.getElementById('pdfFallbackNotice');
        const pdfFallbackNewTabBtn = document.getElementById('pdfFallbackNewTabBtn');
        const pdfFallbackDownloadBtn = document.getElementById('pdfFallbackDownloadBtn');
        const video = document.getElementById('lightboxVideo');
        const videoContainer = document.getElementById('lightboxVideoContainer');
        const videoTitle = document.getElementById('lightboxVideoTitle');
        const videoFormat = document.getElementById('lightboxVideoFormat');
        const videoErr = document.getElementById('videoErrorMessage');
        const audio = document.getElementById('lightboxAudio');
        const audioContainer = document.getElementById('lightboxAudioContainer');
        const audioTitle = document.getElementById('lightboxAudioTitle');
        const audioFormat = document.getElementById('lightboxAudioFormat');
        const audioErr = document.getElementById('audioErrorMessage');
        const editor = document.getElementById('lightboxEditor');
        const title = document.getElementById('lightboxTitle');
        const downloadBtn = document.getElementById('lightboxDownloadBtn');
        const downloadText = document.getElementById('lightboxDownloadText');
        const saveBtn = document.getElementById('lightboxSaveBtn');
        
        title.textContent = filename;
        title.title = filename;
        downloadBtn.href = url; // Always direct download
        
        const previewUrl = url + (url.includes('?') ? '&' : '?') + 'preview=1';
        
        // Hide all first
        img.classList.add('hidden'); img.src = '';
        if(pdfContainer) pdfContainer.classList.add('hidden');
        if(pdfFallbackNotice) pdfFallbackNotice.classList.add('hidden');
        if(videoContainer) videoContainer.classList.add('hidden');
        if(audioContainer) audioContainer.classList.add('hidden');
        if(videoErr) videoErr.classList.add('hidden');
        if(audioErr) audioErr.classList.add('hidden');
        if(video) { video.pause(); video.src = ''; }
        if(audio) { audio.pause(); audio.src = ''; }
        if(editor) editor.classList.add('hidden');
        if(saveBtn) saveBtn.classList.add('hidden');
        
        const ext = filename.toLowerCase();
        let targetEl = null;
        const textExts = ['.txt', '.py', '.js', '.html', '.css', '.json', '.md', '.ini', '.yml', '.sh', '.conf', '.sql', '.sp', '.trigger'];
        const isText = textExts.some(e => ext.endsWith(e));
        
        if (isText && editor) {
            targetEl = editor;
            if(downloadText) downloadText.textContent = "Download Text";
            // Check if edit mode is active, if so show save button
            if (document.body.classList.contains('edit-mode-active') && saveBtn) {
                saveBtn.classList.remove('hidden');
            }
            
            // Extract the relative path from the url parameter req_path
            const urlObj = new URL(url, window.location.origin);
            currentEditingFilePath = urlObj.searchParams.get('req_path') || filename;
            
            // Set Monaco language based on extension
            let lang = "plaintext";
            if(ext.endsWith('.py')) lang = "python";
            else if(ext.endsWith('.js')) lang = "javascript";
            else if(ext.endsWith('.html')) lang = "html";
            else if(ext.endsWith('.css')) lang = "css";
            else if(ext.endsWith('.json')) lang = "json";
            else if(ext.endsWith('.md')) lang = "markdown";
            else if(ext.endsWith('.sql') || ext.endsWith('.sp') || ext.endsWith('.trigger')) lang = "sql";
            else if(ext.endsWith('.sh')) lang = "shell";
            else if(ext.endsWith('.ini') || ext.endsWith('.conf')) lang = "ini";
            else if(ext.endsWith('.yml')) lang = "yaml";
            
            // Fetch content
            if (window.monacoEditorInstance) {
                window.monacoEditorInstance.setValue("Loading...");
                monaco.editor.setModelLanguage(window.monacoEditorInstance.getModel(), lang);
                
                fetch(previewUrl)
                    .then(r => r.text())
                    .then(text => {
                        window.monacoEditorInstance.setValue(text);
                    }).catch(e => {
                        window.monacoEditorInstance.setValue("Error loading file: " + e);
                    });
            }
        } else if (ext.endsWith('.pdf')) {
            targetEl = pdfContainer;
            if(pdfTitle) pdfTitle.textContent = filename;
            if(pdfNewTab) pdfNewTab.href = previewUrl;
            if(pdfFallbackNewTabBtn) pdfFallbackNewTabBtn.href = previewUrl;
            if(pdfFallbackDownloadBtn) pdfFallbackDownloadBtn.href = url;
            
            const loading = document.getElementById('pdfLoadingIndicator');
            const fallback = document.getElementById('pdfFallbackNotice');
            const container = document.getElementById('pdfPagesContainer');
            if(container) container.innerHTML = '';
            if(loading) loading.classList.remove('hidden');
            if(fallback) fallback.classList.add('hidden');
            
            pdfDocInstance = null;
            pdfCurrentPageNum = 1;
            pdfCurrentZoom = 1.0;
            
            if (window.pdfjsLib) {
                pdfjsLib.getDocument(previewUrl).promise.then(function(doc) {
                    pdfDocInstance = doc;
                    renderPdfDocument();
                }).catch(function(err) {
                    console.error('Failed to load PDF via PDF.js', err);
                    if(loading) loading.classList.add('hidden');
                    if(fallback) fallback.classList.remove('hidden');
                });
            } else {
                if(loading) loading.classList.add('hidden');
                if(fallback) fallback.classList.remove('hidden');
            }
            if(downloadText) downloadText.textContent = "Download PDF";
        } else if (ext.endsWith('.mp4') || ext.endsWith('.mov') || ext.endsWith('.avi') || ext.endsWith('.mkv') || ext.endsWith('.webm')) {
            targetEl = videoContainer;
            if(videoTitle) videoTitle.textContent = filename;
            if(videoFormat) videoFormat.textContent = ext.split('.').pop().toUpperCase();
            if(video) {
                video.onerror = () => { if(videoErr) videoErr.classList.remove('hidden'); };
                video.src = previewUrl;
                video.play().catch(e => console.log('Auto-play prevented', e));
            }
            if(downloadText) downloadText.textContent = "Download Video";
        } else if (ext.endsWith('.mp3') || ext.endsWith('.wav') || ext.endsWith('.ogg') || ext.endsWith('.flac') || ext.endsWith('.m4a') || ext.endsWith('.aac')) {
            targetEl = audioContainer;
            if(audioTitle) audioTitle.textContent = filename;
            if(audioFormat) audioFormat.textContent = ext.split('.').pop().toUpperCase();
            if(audio) {
                audio.onerror = () => { if(audioErr) audioErr.classList.remove('hidden'); };
                audio.src = previewUrl;
                audio.play().catch(e => console.log('Auto-play prevented', e));
            }
            if(downloadText) downloadText.textContent = "Download Audio";
        } else {
            targetEl = img;
            targetEl.src = previewUrl;
            if(downloadText) downloadText.textContent = "Download Image";
        }
        
        if(targetEl) targetEl.classList.remove('hidden');
        
        overlay.classList.remove('hidden');
        overlay.classList.add('flex');
        
        setTimeout(() => {
            overlay.classList.remove('opacity-0');
            if(targetEl) {
                targetEl.classList.remove('scale-95');
                targetEl.classList.add('scale-100');
            }
        }, 10);
    }

    function saveEditorContent() {
        if(!window.monacoEditorInstance) return;
        const btn = document.getElementById('lightboxSaveBtn');
        const originalHtml = btn.innerHTML;
        btn.innerHTML = '<i class="bi bi-arrow-repeat animate-spin"></i> <span class="hidden sm:inline">Saving...</span><span class="sm:hidden">Saving</span>';
        btn.disabled = true;
        
        const content = window.monacoEditorInstance.getValue();
        fetch('/api/save_text', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ file_path: currentEditingFilePath, content: content })
        })
        .then(r => r.json())
        .then(data => {
            if(data.success) {
                const toastContainer = document.getElementById('toastContainer');
                if (toastContainer) {
                    const toast = document.createElement('div');
                    toast.className = `toast-message pointer-events-auto p-3.5 sm:p-4 rounded-xl text-sm flex items-center justify-between bg-slate-800/90 shadow-2xl border transition-all duration-300 border-emerald-500/30`;
                    toast.innerHTML = `
                        <div class="flex items-center gap-3">
                            <div class="flex-shrink-0 w-8 h-8 rounded-full flex items-center justify-center bg-emerald-500/20 text-emerald-400">
                                <i class="bi bi-check-lg text-lg"></i>
                            </div>
                            <span class="text-slate-200 font-medium">File saved successfully!</span>
                        </div>
                        <button type="button" class="ml-4 opacity-60 hover:opacity-100 transition-opacity bg-white/5 hover:bg-white/10 rounded-full w-7 h-7 flex items-center justify-center shrink-0" onclick="closeToast(this.closest('.toast-message'))">
                            <i class="bi bi-x-lg text-xs text-white"></i>
                        </button>
                    `;
                    toastContainer.appendChild(toast);
                    setTimeout(() => closeToast(toast), 4000);
                } else {
                    alert("File saved successfully!");
                }
            } else {
                alert("Failed to save: " + (data.message || data.error || "Unknown error"));
            }
        })
        .catch(err => {
            alert("Error saving file: " + err);
        })
        .finally(() => {
            btn.innerHTML = originalHtml;
            btn.disabled = false;
        });
    }

    function closeLightbox() {
        const overlay = document.getElementById('lightboxOverlay');
        const img = document.getElementById('lightboxImg');
        const pdfContainer = document.getElementById('lightboxPdfContainer');
        const video = document.getElementById('lightboxVideo');
        const videoContainer = document.getElementById('lightboxVideoContainer');
        const audio = document.getElementById('lightboxAudio');
        const audioContainer = document.getElementById('lightboxAudioContainer');
        const editor = document.getElementById('lightboxEditor');
        
        pdfDocInstance = null;
        pdfRenderGeneration++;
        if (pdfObserver) {
            pdfObserver.disconnect();
            pdfObserver = null;
        }
        const pagesContainer = document.getElementById('pdfPagesContainer');
        if(pagesContainer) pagesContainer.innerHTML = '';
        
        overlay.classList.add('opacity-0');
        if(img) { img.classList.remove('scale-100'); img.classList.add('scale-95'); }
        if(pdfContainer) { pdfContainer.classList.remove('scale-100'); pdfContainer.classList.add('scale-95'); }
        if(videoContainer) { videoContainer.classList.remove('scale-100'); videoContainer.classList.add('scale-95'); }
        if(audioContainer) { audioContainer.classList.remove('scale-100'); audioContainer.classList.add('scale-95'); }
        
        if(video) { video.pause(); }
        if(audio) { audio.pause(); }
        
        setTimeout(() => {
            overlay.classList.add('hidden');
            overlay.classList.remove('flex');
            if(window.monacoEditorInstance) window.monacoEditorInstance.setValue("");
            if(img) img.src = '';
            if(video) { video.src = ''; video.load(); }
            if(audio) { audio.src = ''; audio.load(); }
        }, 300);
    }

    // Keyboard Accessibility (R-32): Close lightbox with Escape, PDF page navigation with arrows
    document.addEventListener('keydown', (e) => {
        if (e.key === 'Escape') {
            const overlay = document.getElementById('lightboxOverlay');
            if (overlay && !overlay.classList.contains('hidden')) {
                closeLightbox();
            }
        } else if ((e.key === 'ArrowUp' || e.key === 'ArrowLeft') && pdfDocInstance) {
            scrollPdfToPage(pdfCurrentPageNum - 1);
        } else if ((e.key === 'ArrowDown' || e.key === 'ArrowRight') && pdfDocInstance) {
            scrollPdfToPage(pdfCurrentPageNum + 1);
        }
    });

    // --- SORTABLE COLUMNS (Windows File Explorer Persistent Style) ---
    const SORT_STORAGE_KEY = 'fs_explorer_sort';
    let currentSort = { col: 'name', dir: 1 };

    function loadSavedSort() {
        try {
            const raw = localStorage.getItem(SORT_STORAGE_KEY);
            if (raw) {
                const parsed = JSON.parse(raw);
                if (parsed && ['name', 'size', 'type', 'date'].includes(parsed.col) && (parsed.dir === 1 || parsed.dir === -1)) {
                    currentSort = parsed;
                }
            }
        } catch (e) {}
    }

    function saveSortPref() {
        try {
            localStorage.setItem(SORT_STORAGE_KEY, JSON.stringify(currentSort));
        } catch (e) {}
    }

    function updateSortHeaderIcons() {
        ['name', 'size', 'type', 'date'].forEach(col => {
            const icon = document.getElementById('sort-icon-' + col);
            const header = document.querySelector(`[data-sort-col="${col}"]`);
            if (!icon) return;
            if (col === currentSort.col) {
                icon.className = currentSort.dir === 1
                    ? 'bi bi-caret-up-fill ml-1.5 text-[10px] text-indigo-400 opacity-100'
                    : 'bi bi-caret-down-fill ml-1.5 text-[10px] text-indigo-400 opacity-100';
                if (header) header.classList.add('text-white');
            } else {
                icon.className = 'bi bi-arrow-down-up ml-1.5 text-[9px] opacity-40';
                if (header) header.classList.remove('text-white');
            }
        });
    }

    function applyFileSort(col, dir) {
        const container = document.querySelector('.overflow-y-auto.flex-1');
        if (!container) return;
        const items = Array.from(container.querySelectorAll('.file-item[data-filename]'));
        const backBtn = container.querySelector('.file-item:not([data-filename])');
        const emptyState = container.querySelector('.bi-box2');

        updateSortHeaderIcons();
        if (emptyState || items.length === 0) return;

        const naturalCompare = (aStr, bStr) =>
            String(aStr || '').localeCompare(String(bStr || ''), undefined, { numeric: true, sensitivity: 'base' });

        const parseSize = (str) => {
            if (!str || str === '-') return 0;
            const val = parseFloat(str) || 0;
            if (str.includes('KB')) return val * 1024;
            if (str.includes('MB')) return val * 1024 * 1024;
            if (str.includes('GB')) return val * 1024 * 1024 * 1024;
            return val;
        };

        items.sort((a, b) => {
            const isDirA = a.dataset.isdir === '1';
            const isDirB = b.dataset.isdir === '1';

            // Keep folders grouped at top like Windows File Explorer
            if (isDirA !== isDirB) return isDirA ? -1 : 1;

            let cmp = 0;
            if (col === 'name') {
                cmp = naturalCompare(a.dataset.filename, b.dataset.filename);
            } else if (col === 'size') {
                const szA = a.dataset.sizeBytes !== undefined ? parseFloat(a.dataset.sizeBytes) : parseSize(a.dataset.size || '0');
                const szB = b.dataset.sizeBytes !== undefined ? parseFloat(b.dataset.sizeBytes) : parseSize(b.dataset.size || '0');
                cmp = szA - szB;
                if (cmp === 0) cmp = naturalCompare(a.dataset.filename, b.dataset.filename);
            } else if (col === 'type') {
                cmp = naturalCompare(a.dataset.type || '', b.dataset.type || '');
                if (cmp === 0) cmp = naturalCompare(a.dataset.filename, b.dataset.filename);
            } else if (col === 'date') {
                cmp = String(a.dataset.date || '').localeCompare(String(b.dataset.date || ''));
                if (cmp === 0) cmp = naturalCompare(a.dataset.filename, b.dataset.filename);
            }

            return cmp * dir;
        });

        container.innerHTML = '';
        if (backBtn) container.appendChild(backBtn);
        items.forEach(item => container.appendChild(item));
    }

    function sortFiles(col) {
        if (currentSort.col === col) {
            currentSort.dir *= -1;
        } else {
            currentSort.col = col;
            currentSort.dir = 1;
        }
        saveSortPref();
        applyFileSort(currentSort.col, currentSort.dir);
    }

    document.addEventListener('DOMContentLoaded', () => {
        loadSavedSort();
        applyFileSort(currentSort.col, currentSort.dir);
    });

    // --- BULK ACTIONS ---
    let lastCheckedCheckbox = null;

    function handleCheckboxClick(event, checkbox) {
        if (!lastCheckedCheckbox) {
            lastCheckedCheckbox = checkbox;
            updateBulkActionBar();
            return;
        }

        if (event.shiftKey) {
            const checkboxes = Array.from(document.querySelectorAll('.file-checkbox'));
            const start = checkboxes.indexOf(checkbox);
            const end = checkboxes.indexOf(lastCheckedCheckbox);
            const min = Math.min(start, end);
            const max = Math.max(start, end);

            for (let i = min; i <= max; i++) {
                checkboxes[i].checked = checkbox.checked;
            }
        }

        lastCheckedCheckbox = checkbox;
        updateBulkActionBar();
    }

    function toggleAllFiles(source) {
        const checkboxes = document.querySelectorAll('.file-checkbox');
        checkboxes.forEach(cb => cb.checked = source.checked);
        updateBulkActionBar();
    }
    
    function updateBulkActionBar() {
        const checkboxes = document.querySelectorAll('.file-checkbox:checked');
        const count = checkboxes.length;
        const bar = document.getElementById('bulkActionBar');
        
        if (count > 0) {
            document.getElementById('bulkSelectedCount').textContent = count;
            const selectedFiles = Array.from(checkboxes).map(cb => cb.value);
            document.getElementById('bulkDeleteFiles').value = JSON.stringify(selectedFiles);
            document.getElementById('bulkCompressFiles').value = JSON.stringify(selectedFiles);
            
            bar.classList.remove('hidden');
            bar.classList.add('flex');
            setTimeout(() => {
                bar.classList.remove('translate-y-10', 'opacity-0');
                bar.classList.add('translate-y-0', 'opacity-100');
            }, 10);
        } else {
            bar.classList.remove('translate-y-0', 'opacity-100');
            bar.classList.add('translate-y-10', 'opacity-0');
            setTimeout(() => {
                bar.classList.add('hidden');
                bar.classList.remove('flex');
            }, 300);
        }
    }
    
    function clearBulkSelection() {
        document.getElementById('selectAllCheckbox').checked = false;
        const checkboxes = document.querySelectorAll('.file-checkbox');
        checkboxes.forEach(cb => cb.checked = false);
        updateBulkActionBar();
    }

    // --- Modal Functions (Vanilla JS) ---
    function openModal(modalId) {
        const modal = document.getElementById(modalId);
        if (!modal) return;
        
        // Populate data if specific modals are opened
        if (modalId === 'systemStatsModal') {
            switchTab('overview'); // Reset to overview tab
            fetchSystemStats(false);
            if (window.systemStatsPollTimer) clearInterval(window.systemStatsPollTimer);
            window.systemStatsPollTimer = setInterval(() => {
                const m = document.getElementById('systemStatsModal');
                if (m && !m.classList.contains('hidden')) {
                    fetchSystemStats(true);
                } else if (window.systemStatsPollTimer) {
                    clearInterval(window.systemStatsPollTimer);
                    window.systemStatsPollTimer = null;
                }
            }, 3000);
        }
        if (modalId === 'networkConfigModal') {
            fetchNetworkConfig();
        }
        if (modalId === 'activeLinksModal') {
            if (typeof fetchActiveLinks === 'function') fetchActiveLinks();
        }
        if (modalId === 'recycleBinModal') {
            if (typeof fetchTrashItems === 'function') fetchTrashItems(false);
        }

        modal.classList.remove('hidden');
        modal.classList.add('flex');
        // Small delay to allow display:flex to apply before changing opacity for transition
        setTimeout(() => {
            modal.classList.remove('opacity-0');
            modal.querySelector('div[class*="transform"]').classList.remove('scale-95');
            modal.querySelector('div[class*="transform"]').classList.add('scale-100');
        }, 10);
    }

    function closeModal(modalId) {
        const modal = document.getElementById(modalId);
        if (!modal) return;

        if (modalId === 'systemStatsModal' && window.systemStatsPollTimer) {
            clearInterval(window.systemStatsPollTimer);
            window.systemStatsPollTimer = null;
        }

        modal.classList.add('opacity-0');
        modal.querySelector('div[class*="transform"]').classList.remove('scale-100');
        modal.querySelector('div[class*="transform"]').classList.add('scale-95');
        
        setTimeout(() => {
            modal.classList.remove('flex');
            modal.classList.add('hidden');
        }, 300); // Match transition duration
    }

    function setModalData(modalId, data) {
        const modal = document.getElementById(modalId);
        if (!modal) return;

        if (modalId === 'moveModal') {
            modal.querySelector('#moveTargetName').textContent = data.fileName;
            modal.querySelector('#moveSourcePath').value = data.sourcePath;
            const destInput = modal.querySelector('#moveDestinationInput');
            const initialPath = (destInput.value || '').replace(/^\\/+|\\/+$/g, '');
            fetchFolderList(initialPath);
        } else if (modalId === 'compressModal') {
            modal.querySelector('#compressTargetPath').value = data.targetPath;
            modal.querySelector('#compressOutputName').value = data.fileName.replace(/\\.[^/.]+$/, "") + '.zip';
        } else if (modalId === 'extractModal') {
            modal.querySelector('#extractTargetPath').value = data.targetPath;
            const destInput = modal.querySelector('#extractDestinationInput');
            // Construct default destination: current path + filename without extension
            const currentPath = "{{ req_path }}";
            const newFolder = data.fileName.replace(/\\.[^/.]+$/, "");
            destInput.value = currentPath ? (currentPath + '/' + newFolder) : newFolder;
        } else if (modalId === 'shareLinkModal') {
            const expiryInput = modal.querySelector('#linkExpiryDate');
            const pwInput = modal.querySelector('#linkPasswordInput');
            const maxDlInput = modal.querySelector('#linkMaxDownloadsInput');
            const targetDisp = modal.querySelector('#shareTargetDisplay');
            const resultBox = modal.querySelector('#shareLinkResultBox');
            const feedbackBanner = modal.querySelector('#shareLinkFeedbackBanner');
            const genBtn = modal.querySelector('#generateShareLinkBtn');
            const shareLinkInput = modal.querySelector('#shareLinkInput');
            const qrImg = modal.querySelector('#shareQRCode');
            if (expiryInput) expiryInput.value = '';
            if (pwInput) {
                pwInput.value = '';
                pwInput.type = 'password';
            }
            if (maxDlInput) maxDlInput.value = '';
            if (shareLinkInput) shareLinkInput.value = '';
            if (qrImg) { qrImg.innerHTML = ''; qrImg.style.display = 'none'; }
            if (resultBox) resultBox.classList.add('hidden');
            if (feedbackBanner) feedbackBanner.classList.add('hidden');
            if (genBtn) genBtn.innerHTML = '<i class="bi bi-link-45deg text-base"></i><span>Generate Share Link</span>';

            modal.dataset.filePath = data.filePath || '';
            modal.dataset.currentToken = '';
            if (targetDisp) {
                const cleanPath = String(data.filePath || '').replace(/^\\/+/, '');
                targetDisp.textContent = '/' + cleanPath;
                targetDisp.title = '/' + cleanPath;
            }
            highlightSharePreset('share', 'unlimited');

            const markShareDirty = () => {
                if (modal.dataset.currentToken && genBtn) {
                    genBtn.innerHTML = '<i class="bi bi-check2-circle text-sm"></i><span>Save & Update Link</span>';
                    showShareModalFeedback('share', 'warning', 'Ada perubahan opsi. Klik "Save & Update Link" untuk menerapkan.');
                }
            };
            if (expiryInput && !expiryInput.dataset.hasListener) {
                expiryInput.addEventListener('change', () => {
                    highlightSharePreset('share', expiryInput.value ? '' : 'unlimited');
                    markShareDirty();
                });
                expiryInput.dataset.hasListener = 'true';
            }
            if (pwInput && !pwInput.dataset.hasListener) {
                pwInput.addEventListener('input', markShareDirty);
                pwInput.dataset.hasListener = 'true';
            }
            if (maxDlInput && !maxDlInput.dataset.hasListener) {
                maxDlInput.addEventListener('input', markShareDirty);
                maxDlInput.dataset.hasListener = 'true';
            }
        }
    }

    function formatLocalDateTimeForInput(dt) {
        const pad = n => String(n).padStart(2, '0');
        return `${dt.getFullYear()}-${pad(dt.getMonth() + 1)}-${pad(dt.getDate())}T${pad(dt.getHours())}:${pad(dt.getMinutes())}`;
    }

    function highlightSharePreset(kind, presetCode) {
        const containerId = kind === 'upload' ? 'uploadExpiryPresets' : 'shareExpiryPresets';
        const container = document.getElementById(containerId);
        if (!container) return;
        const activeColor = kind === 'upload'
            ? ['bg-emerald-500/20', 'text-emerald-300', 'border-emerald-500/40']
            : ['bg-teal-500/20', 'text-teal-300', 'border-teal-500/40'];
        container.querySelectorAll('button[data-preset]').forEach(btn => {
            btn.classList.remove('bg-emerald-500/20', 'text-emerald-300', 'border-emerald-500/40', 'bg-teal-500/20', 'text-teal-300', 'border-teal-500/40');
            btn.classList.add('bg-white/5', 'text-slate-400', 'border-white/10');
            if (presetCode && btn.dataset.preset === presetCode) {
                btn.classList.remove('bg-white/5', 'text-slate-400', 'border-white/10');
                btn.classList.add(...activeColor);
            }
        });
    }

    function showShareModalFeedback(kind, level, message) {
        const bannerId = kind === 'upload' ? 'shareUploadLinkFeedbackBanner' : 'shareLinkFeedbackBanner';
        const banner = document.getElementById(bannerId);
        if (!banner) return;
        const styles = {
            success: 'bg-emerald-500/15 border-emerald-500/30 text-emerald-300',
            warning: 'bg-amber-500/15 border-amber-500/30 text-amber-300',
            error: 'bg-rose-500/15 border-rose-500/30 text-rose-300',
            info: 'bg-sky-500/15 border-sky-500/30 text-sky-300'
        };
        const icons = {
            success: 'bi-check-circle-fill',
            warning: 'bi-exclamation-triangle-fill',
            error: 'bi-x-circle-fill',
            info: 'bi-info-circle-fill'
        };
        banner.className = `flex items-start gap-2 px-3 py-2 rounded-xl border text-xs font-medium ${styles[level] || styles.info}`;
        banner.innerHTML = `<i class="bi ${icons[level] || icons.info} mt-0.5 shrink-0"></i><span>${message}</span>`;
        banner.classList.remove('hidden');
    }

    window.setShareExpiryPreset = function(kind, presetCode) {
        const inputId = kind === 'upload' ? 'uploadLinkExpiryDate' : 'linkExpiryDate';
        const modalId = kind === 'upload' ? 'shareUploadLinkModal' : 'shareLinkModal';
        const genBtnId = kind === 'upload' ? 'generateUploadLinkBtn' : 'generateShareLinkBtn';
        const input = document.getElementById(inputId);
        if (!input) return;

        const offsetsMs = {
            '1h': 1 * 3600 * 1000,
            '6h': 6 * 3600 * 1000,
            '24h': 24 * 3600 * 1000,
            '3d': 3 * 24 * 3600 * 1000,
            '7d': 7 * 24 * 3600 * 1000
        };

        if (presetCode === 'unlimited' || !offsetsMs[presetCode]) {
            input.value = '';
            highlightSharePreset(kind, 'unlimited');
        } else {
            const targetDt = new Date(Date.now() + offsetsMs[presetCode]);
            input.value = formatLocalDateTimeForInput(targetDt);
            highlightSharePreset(kind, presetCode);
        }

        const modal = document.getElementById(modalId);
        const genBtn = document.getElementById(genBtnId);
        if (modal && modal.dataset.currentToken) {
            if (genBtn) genBtn.innerHTML = '<i class="bi bi-check2-circle text-sm"></i><span>Save & Update Link</span>';
            showShareModalFeedback(kind, 'warning', 'Durasi diubah. Klik "Save & Update Link" untuk menerapkan.');
        }
    };

    window.toggleLinkPasswordVis = function(inputId, btn) {
        const input = document.getElementById(inputId);
        if (!input) return;
        const icon = btn ? btn.querySelector('i') : null;
        if (input.type === 'password') {
            input.type = 'text';
            if (icon) { icon.classList.remove('bi-eye'); icon.classList.add('bi-eye-slash'); }
        } else {
            input.type = 'password';
            if (icon) { icon.classList.remove('bi-eye-slash'); icon.classList.add('bi-eye'); }
        }
    };

    function generateSharedLinkFromModal(forceNew = false) {
        const modal = document.getElementById('shareLinkModal');
        if (!modal) return;

        const filePath = modal.dataset.filePath;
        const expiryDate = modal.querySelector('#linkExpiryDate').value;
        const passwordVal = modal.querySelector('#linkPasswordInput') ? modal.querySelector('#linkPasswordInput').value : '';
        const maxDlVal = modal.querySelector('#linkMaxDownloadsInput') ? modal.querySelector('#linkMaxDownloadsInput').value : '';
        const shareLinkInput = modal.querySelector('#shareLinkInput');
        const qrImg = modal.querySelector('#shareQRCode');
        const resultBox = modal.querySelector('#shareLinkResultBox');
        const genBtn = modal.querySelector('#generateShareLinkBtn');
        const regenIcon = modal.querySelector('#regenShareLinkIcon');
        const existingToken = modal.dataset.currentToken || '';
        const isUpdating = !forceNew && !!existingToken;

        if (!filePath) {
            showShareModalFeedback('share', 'error', 'Path file tidak ditemukan. Tutup popup lalu coba klik Share lagi.');
            return;
        }

        if (genBtn) {
            genBtn.disabled = true;
            genBtn.classList.add('opacity-70');
            genBtn.innerHTML = '<i class="bi bi-arrow-repeat animate-spin text-sm"></i><span>' + (isUpdating ? 'Updating...' : 'Generating...') + '</span>';
        }
        if (forceNew && regenIcon) regenIcon.classList.add('animate-spin');

        fetch('/generate_share_link', {
            method: 'POST',
            credentials: 'same-origin',
            headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({
                file_path: filePath,
                expiry_date: expiryDate || null,
                password: passwordVal,
                max_downloads: maxDlVal ? parseInt(maxDlVal, 10) : null,
                update_token: forceNew ? '' : existingToken,
                force_new: !!forceNew
            })
        })
        .then(async r => {
            const raw = await r.text();
            let res = null;
            try { res = JSON.parse(raw); } catch (_) { res = null; }
            if (!res) {
                if (r.redirected || raw.includes('<!DOCTYPE') || r.status === 401 || r.status === 403) {
                    throw new Error('Sesi login habis atau akses ditolak. Silakan refresh halaman dan login ulang.');
                }
                throw new Error(`Respon server tidak valid (HTTP ${r.status}).`);
            }
            return res;
        })
        .then(res => {
            if (res.success) {
                modal.dataset.currentToken = res.token;
                const fullUrl = `${window.location.origin}/share/${res.token}`;
                shareLinkInput.value = fullUrl;
                if (resultBox) resultBox.classList.remove('hidden');

                if (qrImg) {
                    renderLocalQRCode('shareQRCode', fullUrl);
                }

                const badges = [];
                if (res.expiry) badges.push(`Exp: ${res.expiry.slice(0, 16)}`);
                else badges.push('Unlimited');
                if (passwordVal.trim()) badges.push('Password ON');
                if (maxDlVal && parseInt(maxDlVal, 10) > 0) badges.push(`Max ${parseInt(maxDlVal, 10)} DL`);
                const metaText = badges.join(' | ');

                if (forceNew && existingToken) {
                    showShareModalFeedback('share', 'success', `Link baru berhasil di-generate! (${metaText})`);
                } else if (isUpdating) {
                    showShareModalFeedback('share', 'success', `Pengaturan link berhasil diperbarui! (${metaText})`);
                } else {
                    showShareModalFeedback('share', 'success', `Share link berhasil dibuat! (${metaText})`);
                }

                if (genBtn) genBtn.innerHTML = '<i class="bi bi-check2-circle text-sm"></i><span>Update Settings</span>';
                if (typeof fetchActiveLinks === 'function') fetchActiveLinks(true);
            } else {
                showShareModalFeedback('share', 'error', res.message || 'Gagal membuat share link.');
                if (genBtn) genBtn.innerHTML = '<i class="bi bi-link-45deg text-base"></i><span>Generate Share Link</span>';
            }
        })
        .catch(e => {
            console.error(e);
            showShareModalFeedback('share', 'error', (e && e.message) ? e.message : 'Gagal terhubung ke server.');
            if (genBtn) genBtn.innerHTML = '<i class="bi bi-link-45deg text-base"></i><span>Generate Share Link</span>';
        })
        .finally(() => {
            if (genBtn) {
                genBtn.disabled = false;
                genBtn.classList.remove('opacity-70');
            }
            if (regenIcon) regenIcon.classList.remove('animate-spin');
        });
    }
    window.generateSharedLinkFromModal = generateSharedLinkFromModal;
    window.setModalData = setModalData;

    function switchTab(tabId) {
        // Tabs buttons
        ['overview', 'connections', 'eventlog'].forEach(id => {
            const btn = document.getElementById('tab-' + id);
            const content = document.getElementById('tab-content-' + id);
            
            if (id === tabId) {
                btn.classList.remove('text-gray-600', 'dark:text-slate-400', 'hover:bg-gray-200', 'dark:hover:bg-slate-800');
                btn.classList.add('bg-white', 'dark:bg-slate-800', 'text-cyan-600', 'dark:text-cyan-400', 'shadow-sm', 'border', 'border-cyan-100', 'dark:border-cyan-800', 'ring-1', 'ring-cyan-200', 'dark:ring-cyan-900');
                content.classList.remove('hidden');
            } else {
                btn.classList.add('text-gray-600', 'dark:text-slate-400', 'hover:bg-gray-200', 'dark:hover:bg-slate-800');
                btn.classList.remove('bg-white', 'dark:bg-slate-800', 'text-cyan-600', 'dark:text-cyan-400', 'shadow-sm', 'border', 'border-cyan-100', 'dark:border-cyan-800', 'ring-1', 'ring-cyan-200', 'dark:ring-cyan-900');
                content.classList.add('hidden');
            }
        });

        // Trigger fetches if needed
         if (tabId === 'connections') {
            // Check if processed connections are already there, or re-fetch?
            // Re-fetching logic handled by connectionFilter logic mostly, but let's refresh stats if needed.
            // System Stats fetch gets all data including connections.
         } else if (tabId === 'eventlog') {
             fetchEventLog();
         }
    }

    function handleRename(event, filePath, fileName) {
        if (!document.body.classList.contains('edit-mode-active')) return;
        
        event.preventDefault();
        event.stopPropagation();
        
        if (filePath && typeof filePath === 'string') {
            filePath = filePath.replace(/^\\/+/, '');
        }

        const span = event.target;
        // Check if already editing
        if (span.querySelector('input')) return;

        // Split extension
        const lastDotIndex = fileName.lastIndexOf('.');
        let baseName = fileName;
        let ext = "";
        if (lastDotIndex > 0) {
            baseName = fileName.substring(0, lastDotIndex);
            ext = fileName.substring(lastDotIndex);
        }

        const originalContent = span.innerHTML;
        
        // Render Input only (no buttons)
        span.innerHTML = `
            <div class="inline-flex items-center gap-1" onclick="event.preventDefault(); event.stopPropagation();">
                <input type="text" class="px-1 py-0.5 border rounded text-xs text-black font-normal" value="${baseName}" style="width: 150px;" placeholder="Filename">
                <span class="text-gray-500 text-xs">${ext}</span>
            </div>
        `;
        
        const input = span.querySelector('input');
        input.focus();
        
        // Prevent link click when clicking input
        input.addEventListener('click', (e) => {
            e.preventDefault();
            e.stopPropagation();
        });

        let isCanceling = false;

        const submitChange = () => {
            if (isCanceling) return;
            const newBaseName = input.value.trim();
            if (newBaseName && newBaseName !== baseName) {
                const finalName = newBaseName + ext;
                const form = document.createElement('form');
                form.method = 'POST';
                form.action = '/rename';
                
                const inputPath = document.createElement('input');
                inputPath.type = 'hidden';
                inputPath.name = 'file_path';
                inputPath.value = filePath;
                
                const inputName = document.createElement('input');
                inputName.type = 'hidden';
                inputName.name = 'new_name';
                inputName.value = finalName;
                
                form.appendChild(inputPath);
                form.appendChild(inputName);
                document.body.appendChild(form);
                form.submit();
            } else {
                span.innerHTML = originalContent;
            }
        };

        input.addEventListener('keydown', (e) => {
            if (e.key === 'Enter') {
                e.preventDefault();
                e.stopPropagation();
                input.blur(); // Trigger blur to save
            } else if (e.key === 'Escape') {
                 e.preventDefault();
                 e.stopPropagation();
                 isCanceling = true;
                 span.innerHTML = originalContent;
            }
        });
        
        // Auto-save on blur (click elsewhere)
        input.addEventListener('blur', () => {
            // Small delay to check if it was cancelled
            setTimeout(() => {
                if (!isCanceling) submitChange();
            }, 100);
        });
    }


    function triggerRename(fileName) {
        // Find the file item row
        const rows = document.querySelectorAll('.file-item');
        for (let row of rows) {
            if (row.getAttribute('data-filename') === fileName) {
                const span = row.querySelector('.truncate.editable-name') || row.querySelector('span[onclick^="handleRename"]');
                if (span) {
                    // Create a mock event to pass to handleRename
                    const mockEvent = {
                        target: span,
                        preventDefault: () => {},
                        stopPropagation: () => {}
                    };
                    const linkElem = row.querySelector('a');
                    const rawHref = linkElem ? linkElem.getAttribute('href') : '';
                    const filePath = rawHref.replace(/^\\/+/, '');
                    handleRename(mockEvent, filePath, fileName);
                }
                break;
            }
        }
    }

    document.addEventListener('DOMContentLoaded', () => {
        const editModeBtn = document.getElementById('editModeBtn');
        const createFolderBtn = document.getElementById('createFolderBtn'); // Although now handled by onclick
        const fileFilterInput = document.getElementById('fileFilter');
        const body = document.body;
        const modalPinFields = document.querySelectorAll('.edit-pin-wrapper'); // Updated class selector in new HTML
        
        let globalActiveConnections = [];
        const activeConnectionsContent = document.getElementById('active-connections-content');
        const systemStatsContent = document.getElementById('system-stats-content');
        const eventLogContent = document.getElementById('event-log-content');
        const networkConfigContent = document.getElementById('network-config-content');

        // --- LIVE SMART SEARCH (FILE FILTER) ---
        if (fileFilterInput) {
            fileFilterInput.addEventListener('input', function(e) {
                const term = e.target.value.toLowerCase();
                const items = document.querySelectorAll('.file-item');
                items.forEach(item => {
                    const filename = item.getAttribute('data-filename');
                    if (!filename) return; // Skip "Back" button
                    
                    if (filename.toLowerCase().includes(term)) {
                        item.style.display = '';
                    } else {
                        item.style.display = 'none';
                    }
                });
            });
        }

        // Chunked upload progress handler (supports Multiple Files + Full Directory Upload + Global Drag & Drop)
        const uploadForm = document.getElementById('uploadForm');
        const fileInput = document.getElementById('fileInput');
        const folderInput = document.getElementById('folderInput');
        const dropZone = document.getElementById('dropZone');
        const fileSelectedName = document.getElementById('fileSelectedName');
        const selectedFilesContainer = document.getElementById('selectedFilesContainer');
        const selectedFilesList = document.getElementById('selectedFilesList');
        const selectedFilesCount = document.getElementById('selectedFilesCount');
        const currentUploadFileName = document.getElementById('currentUploadFileName');
        const uploadFileCounter = document.getElementById('uploadFileCounter');
        let pendingUploadItems = []; // Array of { file: File, relativePath: string }

        function escapeUploadHtml(str) {
            return String(str || '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
        }

        function formatBytesLocal(bytes) {
            if (!bytes || bytes === 0) return '0 B';
            const k = 1024;
            const sizes = ['B', 'KB', 'MB', 'GB'];
            const i = Math.floor(Math.log(bytes) / Math.log(k));
            return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + ' ' + sizes[i];
        }

        function extractDirFromRelativePath(relFull) {
            if (!relFull) return '';
            const parts = String(relFull).replace(/\\\\/g, '/').replace(/^\\/+/, '').split('/');
            if (parts.length <= 1) return '';
            parts.pop();
            return parts.join('/');
        }

        function setPendingUploadItems(items) {
            pendingUploadItems = Array.isArray(items) ? items : [];
            renderSelectedFiles();
        }

        function clearPendingUploadItems() {
            pendingUploadItems = [];
            if (fileInput) fileInput.value = '';
            if (folderInput) folderInput.value = '';
            renderSelectedFiles();
        }
        window.clearPendingUploadItems = clearPendingUploadItems;

        async function collectDroppedItems(dataTransfer) {
            const collected = [];
            if (!dataTransfer) return collected;

            function readEntry(entry, prefix) {
                return new Promise((resolve) => {
                    if (!entry) return resolve();
                    if (entry.isFile) {
                        entry.file((file) => {
                            if (file) {
                                collected.push({ file: file, relativePath: prefix || '' });
                            }
                            resolve();
                        }, () => resolve());
                    } else if (entry.isDirectory) {
                        const reader = entry.createReader();
                        const nextPrefix = prefix ? (prefix + '/' + entry.name) : entry.name;
                        const readAll = () => {
                            reader.readEntries(async (entries) => {
                                if (!entries || entries.length === 0) {
                                    resolve();
                                    return;
                                }
                                for (const child of entries) {
                                    await readEntry(child, nextPrefix);
                                }
                                readAll();
                            }, () => resolve());
                        };
                        readAll();
                    } else {
                        resolve();
                    }
                });
            }

            const dtItems = dataTransfer.items ? Array.from(dataTransfer.items) : [];
            const hasEntries = dtItems.some(it => typeof it.webkitGetAsEntry === 'function');
            if (hasEntries && dtItems.length > 0) {
                for (const item of dtItems) {
                    if (item.kind !== 'file') continue;
                    const entry = item.webkitGetAsEntry();
                    if (entry) {
                        await readEntry(entry, '');
                    } else {
                        const f = item.getAsFile();
                        if (f) collected.push({ file: f, relativePath: '' });
                    }
                }
            } else if (dataTransfer.files && dataTransfer.files.length > 0) {
                Array.from(dataTransfer.files).forEach(f => {
                    collected.push({ file: f, relativePath: extractDirFromRelativePath(f.webkitRelativePath) });
                });
            }
            return collected;
        }

        function renderSelectedFiles() {
            if (!selectedFilesContainer || !selectedFilesList) return;
            const items = pendingUploadItems;
            selectedFilesList.innerHTML = '';
            if (items.length === 0) {
                selectedFilesContainer.classList.add('hidden');
                if (fileSelectedName) {
                    fileSelectedName.textContent = 'Drag & drop files or folders here';
                    fileSelectedName.classList.remove('text-indigo-400', 'font-bold');
                }
                return;
            }
            selectedFilesContainer.classList.remove('hidden');
            const totalSize = items.reduce((acc, it) => acc + (it.file ? it.file.size : 0), 0);
            const hasSubfolders = items.some(it => !!it.relativePath);
            if (selectedFilesCount) {
                selectedFilesCount.textContent = `${items.length} file(s) (${formatBytesLocal(totalSize)})`;
            }
            if (fileSelectedName) {
                if (hasSubfolders) {
                    fileSelectedName.textContent = `${items.length} files (folder structure preserved)`;
                } else {
                    fileSelectedName.textContent = items.length === 1 ? items[0].file.name : `${items.length} files selected`;
                }
                fileSelectedName.classList.add('text-indigo-400', 'font-bold');
            }

            const previewLimit = 120;
            items.slice(0, previewLimit).forEach((it, idx) => {
                const f = it.file;
                const dispPath = it.relativePath ? `${it.relativePath}/${f.name}` : f.name;
                const row = document.createElement('div');
                row.className = "flex items-center justify-between p-2 rounded-lg text-xs bg-white/5 border border-white/5 gap-2";
                row.innerHTML = `
                    <div class="flex items-center gap-2 truncate min-w-0 flex-1" title="${escapeUploadHtml(dispPath)}">
                        <i class="bi ${it.relativePath ? 'bi-folder-symlink text-amber-400' : 'bi-file-earmark-arrow-up text-indigo-400'} shrink-0"></i>
                        <span class="text-slate-200 truncate font-medium">${escapeUploadHtml(dispPath)}</span>
                    </div>
                    <div class="flex items-center gap-2 shrink-0">
                        <span class="text-slate-400 text-[11px] font-mono">${formatBytesLocal(f.size)}</span>
                        <span id="upload-file-status-${idx}" class="text-[10px] px-2 py-0.5 rounded-full bg-slate-800 text-slate-400 font-medium">Ready</span>
                    </div>
                `;
                selectedFilesList.appendChild(row);
            });
            if (items.length > previewLimit) {
                const moreRow = document.createElement('div');
                moreRow.className = "text-center text-[11px] text-slate-400 py-1";
                moreRow.textContent = `... and ${items.length - previewLimit} more file(s)`;
                selectedFilesList.appendChild(moreRow);
            }
        }

        if (fileInput) {
            fileInput.addEventListener('change', () => {
                const list = Array.from(fileInput.files || []).map(f => ({
                    file: f,
                    relativePath: extractDirFromRelativePath(f.webkitRelativePath)
                }));
                if (list.length > 0) setPendingUploadItems(list);
            });
        }

        if (folderInput) {
            folderInput.addEventListener('change', () => {
                const list = Array.from(folderInput.files || []).map(f => ({
                    file: f,
                    relativePath: extractDirFromRelativePath(f.webkitRelativePath)
                }));
                if (list.length > 0) setPendingUploadItems(list);
            });
        }

        if (dropZone) {
            ['dragenter', 'dragover'].forEach(eventName => {
                dropZone.addEventListener(eventName, (e) => {
                    e.preventDefault();
                    e.stopPropagation();
                    dropZone.classList.add('border-indigo-500', 'bg-indigo-50/10');
                }, false);
            });

            ['dragleave', 'drop'].forEach(eventName => {
                dropZone.addEventListener(eventName, async (e) => {
                    e.preventDefault();
                    e.stopPropagation();
                    dropZone.classList.remove('border-indigo-500', 'bg-indigo-50/10');
                    if (eventName === 'drop' && e.dataTransfer) {
                        const dropped = await collectDroppedItems(e.dataTransfer);
                        if (dropped.length > 0) setPendingUploadItems(dropped);
                    }
                }, false);
            });
        }

        // Global Fullscreen Drag & Drop Upload
        const globalDropOverlay = document.getElementById('globalDropOverlay');
        let globalDragCounter = 0;
        const hasFileDrag = (e) => e.dataTransfer && Array.from(e.dataTransfer.types || []).includes('Files');

        window.addEventListener('dragenter', (e) => {
            if (!hasFileDrag(e)) return;
            e.preventDefault();
            globalDragCounter++;
            const uploadModalEl = document.getElementById('uploadModal');
            const isUploadOpen = uploadModalEl && !uploadModalEl.classList.contains('hidden');
            if (globalDropOverlay && !isUploadOpen) {
                globalDropOverlay.classList.remove('hidden');
                globalDropOverlay.classList.add('flex');
            }
        });

        window.addEventListener('dragover', (e) => {
            if (!hasFileDrag(e)) return;
            e.preventDefault();
        });

        window.addEventListener('dragleave', (e) => {
            if (!hasFileDrag(e)) return;
            globalDragCounter = Math.max(0, globalDragCounter - 1);
            if (globalDragCounter === 0 && globalDropOverlay) {
                globalDropOverlay.classList.add('hidden');
                globalDropOverlay.classList.remove('flex');
            }
        });

        window.addEventListener('drop', async (e) => {
            if (!hasFileDrag(e)) return;
            e.preventDefault();
            globalDragCounter = 0;
            if (globalDropOverlay) {
                globalDropOverlay.classList.add('hidden');
                globalDropOverlay.classList.remove('flex');
            }
            const dropped = await collectDroppedItems(e.dataTransfer);
            if (dropped.length > 0 && document.getElementById('uploadBtn')) {
                setPendingUploadItems(dropped);
                openModal('uploadModal');
                const pinEl = document.getElementById('pinInput');
                if (pinEl) setTimeout(() => pinEl.focus(), 180);
            }
        });

        if (uploadForm) {
            uploadForm.addEventListener('submit', async function(e) {
                e.preventDefault();
                const pinInput = document.getElementById('pinInput');
                const progressContainer = document.getElementById('progressContainer');
                const progressBar = document.getElementById('progressBar');
                const progressText = document.getElementById('progressText');
                const btnStart = document.getElementById('btnStartUpload');
                const btnCancel = document.getElementById('btnCancelUpload');

                const items = pendingUploadItems.length > 0
                    ? pendingUploadItems
                    : Array.from(fileInput ? (fileInput.files || []) : []).map(f => ({
                        file: f,
                        relativePath: extractDirFromRelativePath(f.webkitRelativePath)
                    }));
                const totalFiles = items.length;
                const pin = pinInput ? pinInput.value : '';
                const requiresPin = !!pinInput;
                const targetPath = uploadForm.querySelector('[name="target_path"]').value;

                if (!totalFiles || (requiresPin && !pin)) {
                    showWfsToast(requiresPin ? "Please select at least one file/folder and enter the Upload PIN." : "Please select at least one file or folder to upload.", true);
                    return;
                }

                window._activeUploadAborted = false;
                window._activeUploadXhr = null;
                progressContainer.classList.remove('hidden');
                progressBar.style.width = '0%';
                btnStart.disabled = true;
                btnCancel.disabled = false;
                btnStart.classList.add('opacity-50', 'cursor-not-allowed');
                updateUploadDock({ visible: true, title: 'Uploading files...', counter: `1/${totalFiles}`, file: items[0].file.name, pct: 0, status: 'Uploading to ' + (targetPath || '/') });

                const CHUNK_SIZE = 10 * 1024 * 1024;

                function uploadSingleFile(item, fileIndex) {
                    const file = item.file;
                    const relSubdir = item.relativePath || '';
                    const dispName = relSubdir ? `${relSubdir}/${file.name}` : file.name;
                    return new Promise((resolve, reject) => {
                        if (window._activeUploadAborted) { reject('Upload cancelled.'); return; }
                        const totalChunks = Math.max(1, Math.ceil(file.size / CHUNK_SIZE));
                        const uploadId = Date.now().toString() + '_' + fileIndex + '_' + Math.random().toString(36).substr(2, 9);
                        let currentChunk = 0;

                        if (currentUploadFileName) currentUploadFileName.textContent = dispName;
                        if (uploadFileCounter) uploadFileCounter.textContent = `${fileIndex + 1} of ${totalFiles}`;
                        updateUploadDock({ visible: true, counter: `${fileIndex + 1}/${totalFiles}`, file: dispName, pct: 0, status: 'Uploading...' });
                        const statusBadge = document.getElementById(`upload-file-status-${fileIndex}`);
                        if (statusBadge) {
                            statusBadge.className = "text-[10px] px-2 py-0.5 rounded-full font-medium bg-indigo-500/20 text-indigo-300 flex items-center gap-1";
                            statusBadge.innerHTML = '<i class="bi bi-arrow-repeat animate-spin text-[9px]"></i> 0%';
                        }

                        function sendNextChunk() {
                            if (window._activeUploadAborted) { reject('Upload cancelled.'); return; }
                            const start = currentChunk * CHUNK_SIZE;
                            const end = Math.min(start + CHUNK_SIZE, file.size);
                            const chunk = file.slice(start, end);

                            const formData = new FormData();
                            formData.append('file', chunk, file.name);
                            formData.append('filename', file.name);
                            formData.append('chunk_index', currentChunk);
                            formData.append('total_chunks', totalChunks);
                            formData.append('upload_id', uploadId);
                            formData.append('pin', pin);
                            formData.append('target_path', targetPath);
                            if (relSubdir) {
                                formData.append('relative_path', relSubdir);
                            }

                            const xhr = new XMLHttpRequest();
                            window._activeUploadXhr = xhr;
                            xhr.open('POST', '/upload_chunk', true);

                            xhr.upload.onprogress = function(e) {
                                if (e.lengthComputable) {
                                    const chunkPercent = e.loaded / e.total;
                                    const overallPercent = Math.round(((currentChunk + chunkPercent) / totalChunks) * 100);
                                    progressBar.style.width = overallPercent + '%';
                                    progressText.innerText = `File (${fileIndex + 1}/${totalFiles}): ${dispName} - ${overallPercent}%`;
                                    updateUploadDock({ visible: true, counter: `${fileIndex + 1}/${totalFiles}`, file: dispName, pct: overallPercent, status: `Chunk ${currentChunk + 1}/${totalChunks}` });
                                    if (statusBadge) {
                                        statusBadge.innerHTML = `<i class="bi bi-arrow-repeat animate-spin text-[9px]"></i> ${overallPercent}%`;
                                    }
                                }
                            };

                            xhr.onload = function() {
                                window._activeUploadXhr = null;
                                if (xhr.status === 200) {
                                    currentChunk++;
                                    if (currentChunk < totalChunks) {
                                        sendNextChunk();
                                    } else {
                                        if (statusBadge) {
                                            statusBadge.className = "text-[10px] px-2 py-0.5 rounded-full font-medium bg-emerald-500/20 text-emerald-400 flex items-center gap-1";
                                            statusBadge.innerHTML = '<i class="bi bi-check2"></i> Done';
                                        }
                                        resolve();
                                    }
                                } else {
                                    if (statusBadge) {
                                        statusBadge.className = "text-[10px] px-2 py-0.5 rounded-full font-medium bg-rose-500/20 text-rose-400 flex items-center gap-1";
                                        statusBadge.innerHTML = '<i class="bi bi-x"></i> Failed';
                                    }
                                    try {
                                        const response = JSON.parse(xhr.responseText);
                                        reject(response.message || `Upload failed for ${dispName}`);
                                    } catch(err) {
                                        reject(`HTTP ${xhr.status}: Failed uploading ${dispName}`);
                                    }
                                }
                            };

                            xhr.onerror = function() {
                                window._activeUploadXhr = null;
                                if (statusBadge) {
                                    statusBadge.className = "text-[10px] px-2 py-0.5 rounded-full font-medium bg-rose-500/20 text-rose-400 flex items-center gap-1";
                                    statusBadge.innerHTML = '<i class="bi bi-x"></i> Failed';
                                }
                                reject(`Connection error occurred while uploading ${dispName}`);
                            };

                            xhr.onabort = function() {
                                window._activeUploadXhr = null;
                                reject('Upload cancelled.');
                            };

                            xhr.send(formData);
                        }

                        sendNextChunk();
                    });
                }

                try {
                    for (let i = 0; i < totalFiles; i++) {
                        progressBar.style.width = '0%';
                        progressText.innerText = `Preparing file ${i + 1} of ${totalFiles}...`;
                        await uploadSingleFile(items[i], i);
                    }
                    progressText.innerText = `All ${totalFiles} file(s) uploaded successfully!`;
                    progressBar.style.width = '100%';
                    updateUploadDock({ visible: true, title: 'Upload Complete', counter: `${totalFiles}/${totalFiles}`, file: `${totalFiles} file(s) uploaded`, pct: 100, status: 'Refreshing...' });
                    setTimeout(() => {
                        updateUploadDock({ visible: false });
                        closeModal('uploadModal');
                        resetUploadUI();
                        if (typeof showUploadSuccessPopup === 'function') {
                            showUploadSuccessPopup(totalFiles);
                        } else {
                            window.location.reload();
                        }
                    }, 450);
                } catch(err) {
                    updateUploadDock({ visible: false });
                    showWfsToast(String(err || 'Upload failed.'), true);
                    resetUploadUI();
                }

                function resetUploadUI() {
                    progressContainer.classList.add('hidden');
                    progressBar.style.width = '0%';
                    btnStart.disabled = false;
                    btnCancel.disabled = false;
                    btnStart.classList.remove('opacity-50', 'cursor-not-allowed');
                    progressBar.classList.remove('animate-pulse');
                    clearPendingUploadItems();
                }
            });
        }

        // --- EDIT MODE LOGIC ---
        function updateEditModeUI(isActive) {
            if (isActive) {
                body.classList.add('edit-mode-active');
                editModeBtn.innerHTML = '<i class="bi bi-unlock-fill"></i> Deactivate Edit';
                editModeBtn.className = 'px-4 py-2 rounded-lg text-sm font-medium flex items-center gap-2 transition-all duration-200 btn-accent';
                modalPinFields.forEach(div => div.style.display = 'none');
            } else {
                body.classList.remove('edit-mode-active');
                editModeBtn.innerHTML = '<i class="bi bi-lock-fill" style="color:#5865f2;"></i> Edit Mode';
                editModeBtn.className = 'px-4 py-2 rounded-lg text-sm font-medium flex items-center gap-2 transition-all duration-200 btn-glass';
                modalPinFields.forEach(div => {
                    div.style.display = 'block';
                    const pinInput = div.querySelector('.edit-pin-field');
                    if (pinInput) pinInput.value = '';
                });
            }
        }

        editModeBtn.addEventListener('click', () => {
            const isActive = body.classList.contains('edit-mode-active');
            if (isActive) {
                fetch('/toggle_edit_mode', {
                    method: 'POST',
                    headers: {'Content-Type': 'application/json'},
                    body: JSON.stringify({ action: 'deactivate' })
                })
                .then(r => r.json())
                .then(data => {
                    if(data.success) { updateEditModeUI(false); window.location.reload(); }
                    else { alert("Error deactivating Edit Mode."); }
                });
            } else {
                openEditModePinModal();
            }
        });

        window.openEditModePinModal = function() {
            const modal = document.getElementById('editModePinModal');
            const pinInput = document.getElementById('editModePinInput');
            if (!modal) return;
            pinInput.value = '';
            modal.classList.remove('hidden');
            modal.classList.add('flex');
            setTimeout(() => {
                modal.classList.remove('opacity-0');
                modal.querySelector('div[class*="transform"]').classList.remove('scale-95');
                modal.querySelector('div[class*="transform"]').classList.add('scale-100');
                pinInput.focus();
            }, 10);
        };

        window.closeEditModePinModal = function() {
            const modal = document.getElementById('editModePinModal');
            if (!modal) return;
            modal.classList.add('opacity-0');
            modal.querySelector('div[class*="transform"]').classList.remove('scale-100');
            modal.querySelector('div[class*="transform"]').classList.add('scale-95');
            setTimeout(() => {
                modal.classList.remove('flex');
                modal.classList.add('hidden');
            }, 300);
        };

        const btnSubmitEditModePin = document.getElementById('btnSubmitEditModePin');
        const editModePinInput = document.getElementById('editModePinInput');
        
        function submitEditModePin() {
            const userPin = editModePinInput.value;
            if (userPin) {
                btnSubmitEditModePin.disabled = true;
                btnSubmitEditModePin.innerHTML = '<i class="bi bi-arrow-repeat animate-spin"></i> Checking...';
                
                fetch('/toggle_edit_mode', {
                    method: 'POST',
                    headers: {'Content-Type': 'application/json'},
                    body: JSON.stringify({ action: 'activate', pin: userPin })
                })
                .then(r => r.json())
                .then(data => {
                    if(data.success) {
                        window.location.reload();
                    } else {
                        alert("Incorrect PIN! " + (data.message || ""));
                        btnSubmitEditModePin.disabled = false;
                        btnSubmitEditModePin.innerHTML = 'Submit';
                        editModePinInput.value = '';
                        editModePinInput.focus();
                    }
                })
                .catch(e => {
                    console.error(e);
                    alert("Failed to connect.");
                    btnSubmitEditModePin.disabled = false;
                    btnSubmitEditModePin.innerHTML = 'Submit';
                });
            }
        }

        if (btnSubmitEditModePin) {
            btnSubmitEditModePin.addEventListener('click', submitEditModePin);
        }
        if (editModePinInput) {
            editModePinInput.addEventListener('keydown', (e) => {
                if (e.key === 'Enter') {
                    submitEditModePin();
                }
            });
        }

        // --- CONNECTION FILTER ---
        const connectionFilter = document.getElementById('connectionFilter');
        if (connectionFilter) {
            connectionFilter.addEventListener('change', function() {
                if (globalActiveConnections.length > 0) {
                    renderConnectionsTable(globalActiveConnections, activeConnectionsContent, this.value);
                }
            });
        }

        window.fetchSystemStats = function(silent = false) {
            if (!silent) {
                systemStatsContent.innerHTML = '<div class="text-center text-gray-500 dark:text-slate-400 py-10"><i class="bi bi-arrow-repeat animate-spin me-2 text-2xl"></i><br>Fetching system statistics...</div>';
                if (activeConnectionsContent) {
                     activeConnectionsContent.innerHTML = '<div class="text-center text-gray-500 dark:text-slate-400 py-10"><i class="bi bi-arrow-repeat animate-spin me-2 text-2xl"></i><br>Fetching active connections...</div>';
                }
            }
            
            fetch('/system_stats?t=' + Date.now(), { cache: 'no-store' })
                .then(r => r.json())
                .then(data => {
                    if (data.error) {
                         const err = `<div class="bg-red-50 dark:bg-red-900/20 border border-red-200 dark:border-red-800 text-red-700 dark:text-red-400 px-4 py-3 rounded text-center"><i class="bi bi-exclamation-triangle me-2"></i>${data.error}</div>`;
                         systemStatsContent.innerHTML = err;
                         if(activeConnectionsContent) activeConnectionsContent.innerHTML = err;
                    } else {
                        const cpuVal = Number(data.cpu_percent || 0).toFixed(1);
                        const ramVal = Number(data.ram_percent || 0).toFixed(1);
                        const tempBadge = data.cpu_temp ? `<span class="ml-2 text-xs px-2 py-0.5 rounded-full bg-amber-500/15 text-amber-300 border border-amber-500/20"><i class="bi bi-thermometer-half mr-1"></i>${data.cpu_temp}</span>` : '';
                        const loadBadge = data.load_avg ? `<span class="text-xs text-slate-400">Load Avg: ${data.load_avg}</span>` : '';
                        const updatedTime = data.updated_at || new Date().toLocaleTimeString();

                        let html = '';
                        html += `<div class="flex items-center justify-between mb-3 border-b dark:border-slate-700 pb-2">
                                <h5 class="text-md font-bold flex items-center text-gray-700 dark:text-slate-200"><i class="bi bi-info-circle me-2 text-cyan-600 dark:text-cyan-400"></i>System Information</h5>
                                <span class="text-[11px] text-emerald-400 flex items-center gap-1.5 font-mono"><span class="w-2 h-2 rounded-full bg-emerald-400 animate-pulse"></span>Live • ${updatedTime}</span>
                            </div>
                            <div class="grid grid-cols-1 md:grid-cols-2 gap-4 mb-4 text-sm">
                                <div class="bg-gray-50 dark:bg-slate-800 p-3 rounded border dark:border-slate-700 text-slate-700 dark:text-slate-300"><strong>OS:</strong> ${data.os_version}</div>
                                <div class="bg-gray-50 dark:bg-slate-800 p-3 rounded border dark:border-slate-700 text-slate-700 dark:text-slate-300"><strong>Processor:</strong> ${data.processor_model}</div>
                            </div>`;
                        
                        html += `<div class="flex items-center justify-between mb-3 border-b dark:border-slate-700 pb-2">
                                <h5 class="text-md font-bold flex items-center text-gray-700 dark:text-slate-200"><i class="bi bi-cpu me-2 text-purple-600 dark:text-purple-400"></i>CPU (${data.cpu_cores} Cores)${tempBadge}</h5>
                                ${loadBadge}
                            </div>
                             <div class="mb-4">
                                <div class="flex justify-between text-sm mb-1 text-slate-600 dark:text-slate-400"><span>Usage</span><span class="font-bold text-slate-800 dark:text-slate-200">${cpuVal}%</span></div>
                                <div class="w-full bg-gray-200 dark:bg-slate-700 rounded-full h-2.5 overflow-hidden"><div class="bg-purple-600 dark:bg-purple-500 h-2.5 rounded-full transition-all duration-300" style="width: ${Math.min(100, parseFloat(cpuVal))}%"></div></div>
                             </div>`;

                        html += `<h5 class="text-md font-bold mb-3 border-b dark:border-slate-700 pb-2 flex items-center text-gray-700 dark:text-slate-200"><i class="bi bi-memory me-2 text-green-600 dark:text-green-400"></i>RAM Usage</h5>
                             <p class="text-xs text-gray-500 dark:text-slate-400 mb-2">Total: ${data.ram_total_gb} GB / Available: ${data.ram_available_gb} GB</p>
                             <div class="mb-4">
                                <div class="flex justify-between text-sm mb-1 text-slate-600 dark:text-slate-400"><span>Used: ${data.ram_used_gb} GB</span><span class="font-bold text-slate-800 dark:text-slate-200">${ramVal}%</span></div>
                                <div class="w-full bg-gray-200 dark:bg-slate-700 rounded-full h-2.5 overflow-hidden"><div class="bg-green-600 dark:bg-green-500 h-2.5 rounded-full transition-all duration-300" style="width: ${Math.min(100, parseFloat(ramVal))}%"></div></div>
                             </div>`;

                        html += `<h5 class="text-md font-bold mb-3 border-b dark:border-slate-700 pb-2 flex items-center text-gray-700 dark:text-slate-200"><i class="bi bi-hdd me-2 text-orange-600 dark:text-orange-400"></i>Disk Partitions</h5>
                                 <div class="space-y-3">`;
                        data.disk_partitions.forEach(disk => {
                             let color = 'bg-green-500';
                             if(disk.disk_used_percent > 80) color = 'bg-red-500';
                             else if(disk.disk_used_percent > 60) color = 'bg-yellow-500';
                             
                             html += `<div class="bg-gray-50 dark:bg-slate-800 p-3 rounded border dark:border-slate-700">
                                        <div class="flex justify-between items-center mb-1">
                                            <span class="font-bold text-sm text-gray-700 dark:text-slate-200">${disk.mountpoint || disk.device} <span class="text-xs font-normal text-slate-400">(${disk.device})</span></span>
                                            <span class="text-xs text-gray-500 dark:text-slate-400">${disk.fstype} • ${disk.disk_used_percent}%</span>
                                        </div>
                                        <div class="text-xs text-gray-600 dark:text-slate-400 mb-1">Used: ${disk.disk_used_gb} GB / Free: ${disk.disk_free_gb} GB / Total: ${disk.disk_total_gb} GB</div>
                                        <div class="w-full bg-gray-200 dark:bg-slate-700 rounded-full h-2 overflow-hidden"><div class="${color} h-2 rounded-full transition-all duration-300" style="width: ${Math.min(100, disk.disk_used_percent)}%"></div></div>
                                      </div>`;
                        });
                        html += `</div>`;

                        systemStatsContent.innerHTML = html;

                        // Active Connections
                        if(activeConnectionsContent) {
                            globalActiveConnections = data.active_connections;
                            if (globalActiveConnections.length === 0) {
                                activeConnectionsContent.innerHTML = '<div class="bg-yellow-50 dark:bg-yellow-900/20 border border-yellow-200 dark:border-yellow-800 text-yellow-700 dark:text-yellow-400 px-4 py-3 rounded text-center"><i class="bi bi-info-circle me-2"></i>No active connections.</div>';
                            } else {
                                renderConnectionsTable(globalActiveConnections, activeConnectionsContent, connectionFilter ? connectionFilter.value : 'all');
                            }
                        }
                    }
                })
                .catch(e => {
                    console.error(e);
                    if (!silent) {
                        systemStatsContent.innerHTML = '<div class="bg-red-50 dark:bg-red-900/20 border border-red-200 dark:border-red-800 text-red-700 dark:text-red-400 px-4 py-3 rounded text-center">Failed to fetch system stats.</div>';
                    }
                });
        };

        function renderConnectionsTable(connections, container, filterValue) {
             const filtered = connections.filter(conn => {
                if (filterValue === 'all') return true;
                return conn.type === filterValue || conn.status === filterValue;
            });
            
            if (filtered.length === 0) {
                container.innerHTML = '<div class="bg-yellow-50 dark:bg-yellow-900/20 border border-yellow-200 dark:border-yellow-800 text-yellow-700 dark:text-yellow-400 px-4 py-3 rounded text-center text-sm">No connections match filter.</div>';
                return;
            }

            let html = `<div class="overflow-x-auto w-full max-w-full"><table class="w-full text-sm text-left text-gray-500 dark:text-slate-400" style="table-layout: fixed;">
                        <colgroup>
                            <col style="width: 25%;">
                            <col style="width: 15%;">
                            <col style="width: 30%;">
                            <col style="width: 30%;">
                        </colgroup>
                        <thead class="text-xs text-gray-700 dark:text-slate-300 uppercase bg-gray-50 dark:bg-slate-800 border-b dark:border-slate-700">
                            <tr>
                                <th class="px-3 py-2 truncate">PID/Process</th>
                                <th class="px-3 py-2 truncate">Types</th>
                                <th class="px-3 py-2 truncate">Local</th>
                                <th class="px-3 py-2 truncate">Remote</th>
                            </tr>
                        </thead><tbody>`;
            
            filtered.forEach(conn => {
                html += `<tr class="bg-white dark:bg-slate-900 border-b dark:border-slate-800 hover:bg-gray-50 dark:hover:bg-slate-800/50">
                            <td class="px-3 py-2 font-medium text-gray-900 dark:text-slate-200 truncate" title="${conn.pid} - ${conn.process || '-'}">
                                ${conn.pid}<br><span class="text-xs font-normal text-gray-500 dark:text-slate-400">${conn.process || '-'}</span>
                            </td>
                            <td class="px-3 py-2">
                                <span class="bg-gray-100 dark:bg-slate-800 text-gray-800 dark:text-slate-200 text-xs font-medium px-2 py-0.5 rounded border border-gray-400 dark:border-slate-600">${conn.type}</span>
                                <div class="mt-1"><span class="bg-blue-100 dark:bg-blue-900/30 text-blue-800 dark:text-blue-300 text-xs font-medium px-2 py-0.5 rounded border border-blue-400 dark:border-blue-800">${conn.status}</span></div>
                            </td>
                            <td class="px-3 py-2 font-mono text-xs text-slate-700 dark:text-slate-300 break-all">${conn.local_address}</td>
                            <td class="px-3 py-2 font-mono text-xs text-slate-700 dark:text-slate-300 break-all">${conn.remote_address}</td>
                        </tr>`;
            });
            html += '</tbody></table></div>';
            container.innerHTML = html;
        }

        window.fetchEventLog = function() {
            if (!eventLogContent) return;
            const actionEl = document.getElementById('auditActionFilter');
            const searchEl = document.getElementById('auditSearchInput');
            const action = actionEl ? actionEl.value : 'all';
            const q = searchEl ? searchEl.value.trim() : '';
            eventLogContent.innerHTML = '<div class="text-center text-slate-400 py-10 text-xs"><i class="bi bi-arrow-repeat animate-spin me-2 text-xl"></i><br>Loading activity log...</div>';

            const params = new URLSearchParams({ action: action, q: q, limit: '150' });
            fetch('/api/audit_logs?' + params.toString(), { cache: 'no-store' })
                .then(r => r.json())
                .then(data => {
                    if (!data.success) {
                        eventLogContent.innerHTML = `<div class="bg-rose-500/15 border border-rose-500/30 text-rose-300 px-4 py-3 rounded-xl text-center text-xs">${data.message || 'Error loading activity log'}</div>`;
                        return;
                    }
                    const logs = data.logs || [];
                    const countEl = document.getElementById('auditTotalBadge');
                    if (countEl) countEl.textContent = `${data.total || logs.length} events`;

                    if (logs.length === 0) {
                        eventLogContent.innerHTML = `
                            <div class="text-center py-10 text-slate-400">
                                <i class="bi bi-journal-text text-3xl text-slate-600 block mb-2"></i>
                                <p class="text-sm font-medium text-slate-300">No activity records yet</p>
                                <p class="text-xs text-slate-500 mt-1">Logins, uploads, downloads, deletions, and link changes appear here automatically.</p>
                            </div>`;
                        return;
                    }

                    const esc = s => String(s || '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
                    const badgeStyle = (act, st) => {
                        if (st === 'failed') return 'bg-rose-500/20 text-rose-300 border-rose-500/30';
                        if (act === 'DELETE') return 'bg-rose-500/15 text-rose-300 border-rose-500/30';
                        if (act === 'UPLOAD' || act === 'CREATE_FOLDER') return 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30';
                        if (act === 'DOWNLOAD') return 'bg-sky-500/15 text-sky-300 border-sky-500/30';
                        if (act === 'LOGIN' || act === 'LOGOUT') return 'bg-indigo-500/15 text-indigo-300 border-indigo-500/30';
                        if (act.startsWith('LINK')) return 'bg-teal-500/15 text-teal-300 border-teal-500/30';
                        return 'bg-amber-500/15 text-amber-300 border-amber-500/30';
                    };

                    eventLogContent.innerHTML = '<div class="space-y-2">' + logs.map(log => {
                        const cls = badgeStyle(log.action, log.status);
                        const failTag = log.status === 'failed' ? '<span class="text-[10px] font-bold px-1.5 py-0.5 rounded bg-rose-500/25 text-rose-200">FAILED</span>' : '';
                        return `
                            <div class="p-3 rounded-xl bg-white/[0.03] border border-white/10 hover:bg-white/[0.05] transition-colors text-xs">
                                <div class="flex flex-wrap items-center justify-between gap-2 mb-1">
                                    <div class="flex items-center gap-1.5 flex-wrap">
                                        <span class="text-[10px] font-bold px-2 py-0.5 rounded border ${cls}">${esc(log.action)}</span>
                                        ${failTag}
                                        <span class="text-[11px] px-1.5 py-0.5 rounded bg-white/5 text-slate-300 border border-white/10">${esc(log.actor)}</span>
                                        <span class="font-mono text-[11px] text-slate-400"><i class="bi bi-globe2 mr-1"></i>${esc(log.ip)}</span>
                                    </div>
                                    <span class="font-mono text-[11px] text-slate-400">${esc(log.ts)}</span>
                                </div>
                                <div class="flex flex-wrap items-center justify-between gap-2 text-slate-200">
                                    <span class="font-medium break-all">${esc(log.target || '-')}</span>
                                    <span class="text-slate-400 text-[11px]">${esc(log.details)}</span>
                                </div>
                            </div>`;
                    }).join('') + '</div>';
                })
                .catch(() => {
                    eventLogContent.innerHTML = '<div class="bg-rose-500/15 border border-rose-500/30 text-rose-300 px-4 py-3 rounded-xl text-center text-xs">Failed to fetch activity log.</div>';
                });
        };
        window.fetchAuditLogs = window.fetchEventLog;
        window.clearAuditLogs = function() {
            showCustomConfirm('Clear all activity log entries?', () => {
                fetch('/api/audit_logs/clear', { method: 'POST', credentials: 'same-origin' })
                    .then(r => r.json())
                    .then(data => {
                        if (!data.success) {
                            alert(data.message || 'Edit Mode must be active to clear activity logs.');
                            return;
                        }
                        window.fetchEventLog();
                    });
            }, 'Yes, Clear');
        };
        window.fetchNetworkConfig = function() {
            if(!networkConfigContent) return;
            networkConfigContent.innerHTML = '<div class="text-center text-gray-500 dark:text-slate-400 py-10"><i class="bi bi-arrow-repeat animate-spin me-2 text-2xl"></i><br>Fetching network config...</div>';

            fetch('/network_config').then(r => r.json()).then(data => {
                if (data.error) {
                    networkConfigContent.innerHTML = `<div class="bg-red-100 dark:bg-red-900/30 text-red-800 dark:text-red-300 p-3 rounded">${data.error}</div>`;
                } else if (!data.network_configs || data.network_configs.length === 0) {
                     networkConfigContent.innerHTML = '<div class="bg-yellow-100 dark:bg-yellow-900/30 text-yellow-800 dark:text-yellow-300 p-3 rounded">No IPv4 config found.</div>';
                } else {
                    let html = '<div class="grid gap-4">';
                    data.network_configs.forEach(net => {
                        const isUp = net.status === "Up";
                        html += `<div class="bg-white dark:bg-slate-900 border ${isUp ? 'border-green-200 dark:border-green-800 ring-1 ring-green-100 dark:ring-green-900/20' : 'border-red-200 dark:border-red-800'} rounded-lg shadow-sm overflow-hidden">
                                    <div class="px-4 py-3 bg-gray-50 dark:bg-slate-800 border-b dark:border-slate-700 flex justify-between items-center">
                                        <h5 class="font-bold text-gray-700 dark:text-slate-200 flex items-center"><i class="bi bi-ethernet me-2"></i>${net.interface}</h5>
                                        <span class="px-2 py-1 text-xs font-bold rounded ${isUp ? 'bg-green-100 dark:bg-green-900/30 text-green-800 dark:text-green-300' : 'bg-red-100 dark:bg-red-900/30 text-red-800 dark:text-red-300'}">${net.status}</span>
                                    </div>
                                    <div class="p-4 text-sm grid grid-cols-1 md:grid-cols-2 gap-y-2 gap-x-4">
                                        <div><span class="text-gray-500 dark:text-slate-400 block text-xs uppercase tracking-wide">IP Address</span><span class="font-mono font-medium text-slate-700 dark:text-slate-200">${net.ip_address}</span> <span class="text-xs text-gray-400">${net.cidr}</span></div>
                                        <div><span class="text-gray-500 dark:text-slate-400 block text-xs uppercase tracking-wide">MAC Address</span><span class="font-mono text-slate-700 dark:text-slate-200">${net.mac_address}</span></div>
                                        <div><span class="text-gray-500 dark:text-slate-400 block text-xs uppercase tracking-wide">Subnet</span><span class="font-mono text-slate-700 dark:text-slate-200">${net.netmask}</span></div>
                                        <div><span class="text-gray-500 dark:text-slate-400 block text-xs uppercase tracking-wide">Gateway</span><span class="font-mono text-slate-700 dark:text-slate-200">${net.gateway}</span></div>
                                        <div class="md:col-span-2 border-t dark:border-slate-800 pt-2 mt-1"><span class="text-gray-500 dark:text-slate-400 block text-xs uppercase tracking-wide">DNS</span><span class="font-mono text-slate-700 dark:text-slate-200">${net.dns}</span></div>
                                    </div>
                                 </div>`;
                    });
                    html += '</div>';
                    networkConfigContent.innerHTML = html;
                }
            }).catch(e => {
                networkConfigContent.innerHTML = '<div class="bg-red-100 dark:bg-red-900/30 text-red-800 dark:text-red-300 p-3 rounded">Failed to load config.</div>';
            });
        };

        window.fetchFolderList = function(targetPath = '') {
            const container = document.getElementById('folderTreeContainer');
            const pathInput = document.getElementById('moveDestinationInput');
            if (!container) return;
            const cleanTarget = String(targetPath || '').replace(/^\\/+|\\/+$/g, '');
            container.innerHTML = '<div class="text-center p-6 text-slate-400 text-xs"><i class="bi bi-arrow-repeat animate-spin me-2"></i>Loading folders...</div>';

            fetch('/get_folder_list?path=' + encodeURIComponent(cleanTarget), { cache: 'no-store', credentials: 'same-origin' })
                .then(r => r.json())
                .then(data => {
                    if (data.error) {
                        container.innerHTML = `<div class="text-rose-300 text-xs p-3 m-2 border border-rose-500/30 bg-rose-500/15 rounded-lg">${data.error}</div>`;
                        return;
                    }
                    const curr = data.current_path || '';
                    const esc = s => String(s || '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
                    if (pathInput) pathInput.value = curr ? curr : '/';

                    // Breadcrumb navigation header
                    const parts = curr ? curr.split('/').filter(Boolean) : [];
                    let crumbs = `<button type="button" onclick="fetchFolderList('')" class="px-2 py-1 rounded-md text-xs font-semibold transition-colors ${!curr ? 'bg-teal-500/20 text-teal-300' : 'text-slate-300 hover:bg-white/10'}"><i class="bi bi-hdd-network mr-1"></i>Shared Root</button>`;
                    let built = '';
                    parts.forEach((part, idx) => {
                        built = built ? (built + '/' + part) : part;
                        const isLast = idx === parts.length - 1;
                        const safePathAttr = esc(built);
                        crumbs += `<i class="bi bi-chevron-right text-[10px] text-slate-500"></i><button type="button" data-fdir="${safePathAttr}" onclick="fetchFolderList(this.dataset.fdir)" class="px-2 py-1 rounded-md text-xs font-semibold truncate max-w-[160px] transition-colors ${isLast ? 'bg-teal-500/20 text-teal-300' : 'text-slate-300 hover:bg-white/10'}">${esc(part)}</button>`;
                    });

                    let html = `<div class="flex flex-wrap items-center gap-1 px-2.5 py-2 border-b border-white/10 bg-black/20">${crumbs}</div>`;
                    html += `<ul class="p-2 space-y-1">`;

                    if (curr) {
                        const parentAttr = esc(data.parent_path || '');
                        html += `<li data-fdir="${parentAttr}" onclick="fetchFolderList(this.dataset.fdir)" class="flex items-center gap-2.5 px-3 py-2 rounded-lg cursor-pointer text-xs text-slate-300 hover:bg-white/10 transition-colors">
                                    <i class="bi bi-arrow-90deg-up text-sky-400"></i>
                                    <span class="font-medium">.. (Parent Folder)</span>
                                 </li>`;
                    }

                    const folders = data.folders || [];
                    if (folders.length === 0) {
                        html += `<li class="px-3 py-6 text-center text-xs text-slate-500">No subfolders inside <span class="font-mono text-slate-300">/${esc(curr)}</span>. Click <strong>Move Item</strong> to move here.</li>`;
                    } else {
                        folders.forEach(f => {
                            const safePath = esc(f.path);
                            html += `<li data-fdir="${safePath}" onclick="fetchFolderList(this.dataset.fdir)" class="flex items-center justify-between gap-2 px-3 py-2 rounded-lg cursor-pointer text-xs text-slate-200 hover:bg-teal-500/15 hover:text-white border border-transparent hover:border-teal-500/25 transition-colors">
                                        <div class="flex items-center gap-2.5 min-w-0">
                                            <i class="bi bi-folder-fill text-amber-400 text-sm shrink-0"></i>
                                            <span class="truncate font-medium">${esc(f.name)}</span>
                                        </div>
                                        <i class="bi bi-chevron-right text-[11px] text-slate-500 shrink-0"></i>
                                     </li>`;
                        });
                    }
                    html += `</ul>`;
                    container.innerHTML = html;
                })
                .catch(() => {
                    container.innerHTML = '<div class="text-rose-300 text-xs p-4 text-center">Failed to load folders.</div>';
                });
        };

        window.selectFolder = function(path) {
            fetchFolderList(path);
        };

        // Copy Share Link
        const copyBtn = document.getElementById('copyShareLinkBtn');
        if(copyBtn) {
            copyBtn.addEventListener('click', function() {
                const input = document.getElementById('shareLinkInput');
                if (!input || !input.value) return;
                input.select();
                navigator.clipboard.writeText(input.value).then(() => {
                    const original = this.innerHTML;
                    this.innerHTML = '<i class="bi bi-check-lg text-emerald-400"></i>';
                    showShareModalFeedback('share', 'success', 'Link berhasil disalin ke clipboard!');
                    setTimeout(() => { this.innerHTML = original; }, 2000);
                });
            });
        }

        // Copy Share Upload Link
        const copyUploadBtn = document.getElementById('copyShareUploadLinkBtn');
        if(copyUploadBtn) {
            copyUploadBtn.addEventListener('click', function() {
                const input = document.getElementById('shareUploadLinkInput');
                if (!input || !input.value) return;
                input.select();
                navigator.clipboard.writeText(input.value).then(() => {
                    const original = this.innerHTML;
                    this.innerHTML = '<i class="bi bi-check-lg text-emerald-400"></i>';
                    showShareModalFeedback('upload', 'success', 'Link upload berhasil disalin ke clipboard!');
                    setTimeout(() => { this.innerHTML = original; }, 2000);
                });
            });
        }

        function openShareUploadModal() {
            const currentFolderPath = "{{ req_path }}";
            const modal = document.getElementById('shareUploadLinkModal');
            if (modal) {
                modal.dataset.folderPath = currentFolderPath;
                modal.dataset.currentToken = '';
                const expiryInput = modal.querySelector('#uploadLinkExpiryDate');
                const pwInput = modal.querySelector('#uploadLinkPasswordInput');
                const targetDisp = modal.querySelector('#shareUploadTargetDisplay');
                const resultBox = modal.querySelector('#shareUploadLinkResultBox');
                const feedbackBanner = modal.querySelector('#shareUploadLinkFeedbackBanner');
                const genBtn = modal.querySelector('#generateUploadLinkBtn');
                const shareLinkInput = modal.querySelector('#shareUploadLinkInput');
                const qrImg = modal.querySelector('#shareUploadQRCode');

                if (expiryInput) expiryInput.value = '';
                if (pwInput) {
                    pwInput.value = '';
                    pwInput.type = 'password';
                }
                if (shareLinkInput) shareLinkInput.value = '';
                if (qrImg) { qrImg.src = ''; qrImg.style.display = 'none'; }
                if (resultBox) resultBox.classList.add('hidden');
                if (feedbackBanner) feedbackBanner.classList.add('hidden');
                if (genBtn) genBtn.innerHTML = '<i class="bi bi-link-45deg text-base"></i><span>Generate Upload Link</span>';
                if (targetDisp) {
                    const cleanDir = currentFolderPath ? ('/' + currentFolderPath.replace(/^\\/+/, '')) : '/ (Root)';
                    targetDisp.textContent = cleanDir;
                    targetDisp.title = cleanDir;
                }
                highlightSharePreset('upload', 'unlimited');
                openModal('shareUploadLinkModal');

                const markUploadDirty = () => {
                    if (modal.dataset.currentToken && genBtn) {
                        genBtn.innerHTML = '<i class="bi bi-check2-circle text-sm"></i><span>Save & Update Link</span>';
                        showShareModalFeedback('upload', 'warning', 'Ada perubahan opsi. Klik "Save & Update Link" untuk menerapkan.');
                    }
                };
                if (expiryInput && !expiryInput.dataset.hasListener) {
                    expiryInput.addEventListener('change', () => {
                        highlightSharePreset('upload', expiryInput.value ? '' : 'unlimited');
                        markUploadDirty();
                    });
                    expiryInput.dataset.hasListener = 'true';
                }
                if (pwInput && !pwInput.dataset.hasListener) {
                    pwInput.addEventListener('input', markUploadDirty);
                    pwInput.dataset.hasListener = 'true';
                }
            }
        }

        function generateSharedUploadLinkFromModal(forceNew = false) {
            const modal = document.getElementById('shareUploadLinkModal');
            if (!modal) return;

            const folderPath = modal.dataset.folderPath || "";
            const expiryDate = modal.querySelector('#uploadLinkExpiryDate').value;
            const passwordVal = modal.querySelector('#uploadLinkPasswordInput') ? modal.querySelector('#uploadLinkPasswordInput').value : '';
            const shareLinkInput = modal.querySelector('#shareUploadLinkInput');
            const qrImg = modal.querySelector('#shareUploadQRCode');
            const resultBox = modal.querySelector('#shareUploadLinkResultBox');
            const genBtn = modal.querySelector('#generateUploadLinkBtn');
            const regenIcon = modal.querySelector('#regenUploadLinkIcon');
            const existingToken = modal.dataset.currentToken || '';
            const isUpdating = !forceNew && !!existingToken;

            if (genBtn) {
                genBtn.disabled = true;
                genBtn.classList.add('opacity-70');
                genBtn.innerHTML = '<i class="bi bi-arrow-repeat animate-spin text-sm"></i><span>' + (isUpdating ? 'Updating...' : 'Generating...') + '</span>';
            }
            if (forceNew && regenIcon) regenIcon.classList.add('animate-spin');

            fetch('/generate_upload_link', {
                method: 'POST',
                credentials: 'same-origin',
                headers: {'Content-Type': 'application/json'},
                body: JSON.stringify({
                    folder_path: folderPath,
                    expiry_date: expiryDate || null,
                    password: passwordVal,
                    update_token: forceNew ? '' : existingToken,
                    force_new: !!forceNew
                })
            })
            .then(async r => {
                const raw = await r.text();
                let res = null;
                try { res = JSON.parse(raw); } catch (_) { res = null; }
                if (!res) {
                    if (r.redirected || raw.includes('<!DOCTYPE') || r.status === 401 || r.status === 403) {
                        throw new Error('Sesi login habis atau akses ditolak. Silakan refresh halaman dan login ulang.');
                    }
                    throw new Error(`Respon server tidak valid (HTTP ${r.status}).`);
                }
                return res;
            })
            .then(res => {
                if (res.success) {
                    modal.dataset.currentToken = res.token;
                    const fullUrl = `${window.location.origin}/upload_request/${res.token}`;
                    shareLinkInput.value = fullUrl;
                    if (resultBox) resultBox.classList.remove('hidden');

                    if (qrImg) {
                        renderLocalQRCode('shareUploadQRCode', fullUrl);
                    }

                    const badges = [];
                    if (res.expiry) badges.push(`Exp: ${res.expiry.slice(0, 16)}`);
                    else badges.push('Unlimited');
                    if (passwordVal.trim()) badges.push('Password ON');
                    const metaText = badges.join(' | ');

                    if (forceNew && existingToken) {
                        showShareModalFeedback('upload', 'success', `Link upload baru berhasil di-generate! (${metaText})`);
                    } else if (isUpdating) {
                        showShareModalFeedback('upload', 'success', `Pengaturan link upload berhasil diperbarui! (${metaText})`);
                    } else {
                        showShareModalFeedback('upload', 'success', `Upload link berhasil dibuat! (${metaText})`);
                    }

                    if (genBtn) genBtn.innerHTML = '<i class="bi bi-check2-circle text-sm"></i><span>Update Settings</span>';
                    if (typeof fetchActiveLinks === 'function') fetchActiveLinks(true);
                } else {
                    showShareModalFeedback('upload', 'error', res.message || 'Gagal membuat upload link.');
                    if (genBtn) genBtn.innerHTML = '<i class="bi bi-link-45deg text-base"></i><span>Generate Upload Link</span>';
                }
            })
            .catch(e => {
                console.error(e);
                showShareModalFeedback('upload', 'error', (e && e.message) ? e.message : 'Gagal terhubung ke server.');
                if (genBtn) genBtn.innerHTML = '<i class="bi bi-link-45deg text-base"></i><span>Generate Upload Link</span>';
            })
            .finally(() => {
                if (genBtn) {
                    genBtn.disabled = false;
                    genBtn.classList.remove('opacity-70');
                }
                if (regenIcon) regenIcon.classList.remove('animate-spin');
            });
        }
        
        window.openShareUploadModal = openShareUploadModal;
        window.generateSharedUploadLinkFromModal = generateSharedUploadLinkFromModal;

        // File Filter
        if(fileFilterInput) {
            fileFilterInput.addEventListener('keyup', () => {
                const term = fileFilterInput.value.toLowerCase();
                document.querySelectorAll('.file-item').forEach(item => {
                    const name = item.getAttribute('data-filename').toLowerCase();
                    if(name.includes(term)) {
                        item.classList.remove('hidden');
                        item.classList.add('flex');
                    } else {
                        item.classList.add('hidden');
                        item.classList.remove('flex');
                    }
                });
            });
        }
        
        // Radial Menu Toggling
        window.toggleRadialMenu = function(event, btn) {
            event.preventDefault();
            event.stopPropagation();
            
            const isActive = btn.classList.contains('active');
            
            // Close all
            document.querySelectorAll('.mobile-action-toggle').forEach(t => t.classList.remove('active'));
            document.querySelectorAll('.action-buttons-container').forEach(c => c.classList.remove('active'));
            
            // Open this one if it wasn't already active
            if (!isActive) {
                btn.classList.add('active');
                const container = btn.nextElementSibling;
                if(container && container.classList.contains('action-buttons-container')) {
                    // Position fixed to avoid overflow clipping
                    const rect = btn.getBoundingClientRect();
                    const y = rect.top + rect.height / 2;
                    container.style.top = y + 'px';
                    container.style.left = (rect.left + rect.width / 2) + 'px';
                    
                    container.classList.remove('arc-up', 'arc-down');
                    if (y > window.innerHeight - 150) {
                        container.classList.add('arc-up');
                    } else if (y < 150) {
                        container.classList.add('arc-down');
                    }
                    
                    container.classList.add('active');
                }
            }
        };

        // Close radial menu when clicking anywhere else
        document.addEventListener('click', (e) => {
            if (!e.target.closest('.file-actions-wrap')) {
                document.querySelectorAll('.mobile-action-toggle').forEach(t => t.classList.remove('active'));
                document.querySelectorAll('.action-buttons-container').forEach(c => c.classList.remove('active'));
            }
        });

        // Close radial menu on scroll
        const scrollContainer = document.querySelector('.overflow-y-auto');
        if (scrollContainer) {
            scrollContainer.addEventListener('scroll', () => {
                document.querySelectorAll('.mobile-action-toggle.active').forEach(t => t.classList.remove('active'));
                document.querySelectorAll('.action-buttons-container.active').forEach(c => c.classList.remove('active'));
            }, { passive: true });
        }
        
        window.openFolderStatsModal = function() {
            openModal('folderStatsModal');
            const items = document.querySelectorAll('.file-item');
            let extCounts = {};
            let extSizes = {};
            let totalFiles = 0;
            let totalFolders = 0;
            let totalSizeBytes = 0;
            
            items.forEach(item => {
                const name = item.getAttribute('data-filename');
                if (!name) return; // Skip "Back" button row
                
                const isDir = item.getAttribute('data-isdir') === '1' || (item.querySelector('i') && (item.querySelector('i').className.includes('bi-folder-fill') || item.querySelector('i').className.includes('folder')));
                const lastDot = name.lastIndexOf('.');
                
                let ext = 'Folder';
                if (!isDir && lastDot > 0) {
                    ext = name.substring(lastDot).toUpperCase();
                    totalFiles++;
                } else if (!isDir) {
                    ext = 'OTHER';
                    totalFiles++;
                } else {
                    totalFolders++;
                }
                
                // Read raw size in bytes from data-size-bytes attribute
                let sizeBytes = 0;
                let rawAttr = item.getAttribute('data-size-bytes');
                if (rawAttr !== null && rawAttr !== '' && !isNaN(parseFloat(rawAttr))) {
                    sizeBytes = parseFloat(rawAttr) || 0;
                } else {
                    let sizeText = item.getAttribute('data-size') || '';
                    if ((!sizeText || sizeText === '-') && item.children && item.children.length > 2) {
                        sizeText = item.children[2].textContent.trim();
                    }
                    if (sizeText && sizeText !== '-') {
                        const parts = sizeText.trim().split(' ');
                        if (parts.length >= 2) {
                            let val = parseFloat(parts[0]);
                            let unit = parts[1].toUpperCase();
                            if (!isNaN(val)) {
                                if (unit === 'GB') sizeBytes = val * 1024 * 1024 * 1024;
                                else if (unit === 'MB') sizeBytes = val * 1024 * 1024;
                                else if (unit === 'KB') sizeBytes = val * 1024;
                                else if (unit === 'B') sizeBytes = val;
                            }
                        } else if (parts.length === 1) {
                            let val = parseFloat(parts[0]);
                            if (!isNaN(val)) sizeBytes = val * 1024 * 1024;
                        }
                    }
                }
                
                let sizeMB = sizeBytes / (1024 * 1024);
                totalSizeBytes += sizeBytes;
                if (!isDir) {
                    extCounts[ext] = (extCounts[ext] || 0) + 1;
                    extSizes[ext] = (extSizes[ext] || 0) + sizeMB;
                } else if (sizeBytes > 0) {
                    extCounts['Folder'] = (extCounts['Folder'] || 0) + 1;
                    extSizes['Folder'] = (extSizes['Folder'] || 0) + sizeMB;
                }
            });
            
            function formatAdaptiveBytes(bytes) {
                if (bytes <= 0) return '0 B';
                if (bytes < 1024) return bytes + ' B';
                if (bytes < 1024 * 1024) return (bytes / 1024).toFixed(2) + ' KB';
                if (bytes < 1024 * 1024 * 1024) return (bytes / (1024 * 1024)).toFixed(2) + ' MB';
                return (bytes / (1024 * 1024 * 1024)).toFixed(2) + ' GB';
            }
            
            // Update summary UI
            document.getElementById('statsTotalFiles').textContent = totalFiles;
            document.getElementById('statsTotalFolders').textContent = totalFolders;
            document.getElementById('statsTotalSize').textContent = formatAdaptiveBytes(totalSizeBytes);
            const sizeLabel = document.getElementById('statsTotalSizeLabel');
            if (sizeLabel) sizeLabel.textContent = 'Total Size';
            
            // Vibrant colors for dark mode glassmorphism
            const colors = ['#8b5cf6', '#3b82f6', '#10b981', '#f59e0b', '#ef4444', '#ec4899', '#6366f1', '#06b6d4', '#14b8a6', '#f43f5e'];
            const labels = Object.keys(extCounts);
            
            if(window.fileCountChartInst) window.fileCountChartInst.destroy();
            if(window.fileSizeChartInst) window.fileSizeChartInst.destroy();
            
            const chartOptions = {
                responsive: true,
                maintainAspectRatio: false,
                cutout: '75%',
                plugins: { 
                    legend: { position: 'right', labels: { color: '#cbd5e1', font: { size: 11 }, padding: 10 } }
                }
            };
            
            const ctxCount = document.getElementById('fileCountChart');
            if(ctxCount && labels.length > 0) {
                window.fileCountChartInst = new Chart(ctxCount, {
                    type: 'doughnut',
                    data: {
                        labels: labels,
                        datasets: [{ 
                            data: Object.values(extCounts), 
                            backgroundColor: colors.slice(0, labels.length),
                            borderWidth: 0,
                            hoverOffset: 4
                        }]
                    },
                    options: chartOptions
                });
            }
            
            const ctxSize = document.getElementById('fileSizeChart');
            const emptySizeMsg = document.getElementById('fileSizeEmptyMsg');
            const totalDataSize = Object.values(extSizes).reduce((a, b) => a + b, 0);
            
            if(ctxSize && labels.length > 0) {
                if (totalDataSize <= 0) {
                    if (emptySizeMsg) emptySizeMsg.classList.remove('hidden');
                    ctxSize.style.display = 'none';
                } else {
                    if (emptySizeMsg) emptySizeMsg.classList.add('hidden');
                    ctxSize.style.display = 'block';
                    const sizeData = labels.map(l => parseFloat(extSizes[l].toFixed(2)));
                    window.fileSizeChartInst = new Chart(ctxSize, {
                    type: 'doughnut',
                    data: {
                        labels: labels,
                        datasets: [{ 
                            data: sizeData, 
                            backgroundColor: colors.slice(0, labels.length),
                            borderWidth: 0,
                            hoverOffset: 4
                        }]
                    },
                    options: { 
                        ...chartOptions,
                        plugins: { 
                            ...chartOptions.plugins,
                            tooltip: {
                                callbacks: {
                                    label: function(context) {
                                        return (context.label ? context.label + ': ' : '') + context.parsed + ' MB';
                                    }
                                }
                            }
                        } 
                    }
                });
                }
            }
        };
    });
</script>
<script src="https://cdnjs.cloudflare.com/ajax/libs/monaco-editor/0.46.0/min/vs/loader.min.js"></script>
<script>
    require.config({ paths: { 'vs': 'https://cdnjs.cloudflare.com/ajax/libs/monaco-editor/0.46.0/min/vs' }});
    window.monacoEditorInstance = null;
    require(['vs/editor/editor.main'], function() {
        window.monacoEditorInstance = monaco.editor.create(document.getElementById('lightboxEditor'), {
            value: "",
            language: "plaintext",
            theme: "vs-dark",
            automaticLayout: true,
            minimap: { enabled: false },
            scrollBeyondLastLine: false,
            fontSize: 14
        });
    });
</script>
<script>
// === File Station UX Suite: Grid View, Context Menu, Details Drawer, Breadcrumb Drop, Upload Dock ===
(function initFileStationUX() {
    const CAN_DOWNLOAD = {{ 'true' if can_download_here else 'false' }};
    const CAN_EDIT = {{ 'true' if can_edit_here else 'false' }};
    const CAN_SHARE = {{ 'true' if can_share_here else 'false' }};
    const CURRENT_PATH = {{ req_path|tojson }};
    const CLIP_KEY = 'wfs_clipboard_v1';

    function _readClipboard() {
        try {
            const raw = sessionStorage.getItem(CLIP_KEY);
            if (!raw) return null;
            const parsed = JSON.parse(raw);
            if (!parsed || !Array.isArray(parsed.sources) || !parsed.sources.length) return null;
            return { mode: parsed.mode === 'cut' ? 'cut' : 'copy', sources: parsed.sources };
        } catch (e) {
            return null;
        }
    }

    function _renderClipboardBar() {
        const bar = document.getElementById('wfsClipboardBar');
        const label = document.getElementById('wfsClipLabel');
        const icon = document.getElementById('wfsClipIcon');
        const pasteBtn = document.getElementById('wfsClipPasteBtn');
        if (!bar) return;
        const clip = _readClipboard();
        const editActive = document.body.classList.contains('edit-mode-active') && CAN_EDIT;
        if (!clip || !clip.sources.length) {
            bar.classList.add('hidden');
            bar.classList.remove('flex');
            return;
        }
        const n = clip.sources.length;
        const verb = clip.mode === 'cut' ? 'cut' : 'copied';
        if (label) label.textContent = `${n} item${n > 1 ? 's' : ''} ${verb}`;
        if (icon) icon.className = clip.mode === 'cut' ? 'bi bi-scissors text-amber-300' : 'bi bi-files text-sky-300';
        if (pasteBtn) {
            pasteBtn.style.display = editActive ? '' : 'none';
        }
        bar.classList.remove('hidden');
        bar.classList.add('flex');
    }

    window.wfsSetClipboard = function(mode, sources) {
        const clean = (Array.isArray(sources) ? sources : [sources]).filter(Boolean);
        if (!clean.length) return;
        const safeMode = mode === 'cut' ? 'cut' : 'copy';
        try {
            sessionStorage.setItem(CLIP_KEY, JSON.stringify({ mode: safeMode, sources: clean }));
        } catch (e) {}
        _renderClipboardBar();
        const n = clean.length;
        showWfsToast(`${n} item${n > 1 ? 's' : ''} ${safeMode === 'cut' ? 'cut' : 'copied'}. Open target folder and click Paste Here (Ctrl+V).`);
    };

    window.wfsClearClipboard = function() {
        try { sessionStorage.removeItem(CLIP_KEY); } catch (e) {}
        _renderClipboardBar();
    };

    window.wfsCopySelected = function(mode) {
        const checked = Array.from(document.querySelectorAll('.file-checkbox:checked')).map(cb => cb.value).filter(Boolean);
        if (!checked.length) {
            showWfsToast('Select one or more items first.', true);
            return;
        }
        wfsSetClipboard(mode, checked);
        if (typeof clearBulkSelection === 'function') clearBulkSelection();
    };

    window.wfsPasteClipboard = async function() {
        const clip = _readClipboard();
        if (!clip || !clip.sources.length) {
            showWfsToast('Clipboard is empty.', true);
            return;
        }
        const pasteBtn = document.getElementById('wfsClipPasteBtn');
        if (pasteBtn) { pasteBtn.disabled = true; pasteBtn.textContent = 'Pasting...'; }
        try {
            const res = await fetch('/api/clipboard/paste', {
                method: 'POST',
                credentials: 'same-origin',
                headers: { 'Content-Type': 'application/json', 'Accept': 'application/json', 'X-Requested-With': 'XMLHttpRequest' },
                body: JSON.stringify({ mode: clip.mode, sources: clip.sources, destination: CURRENT_PATH }),
            });
            const d = await res.json();
            if (d.success) {
                wfsClearClipboard();
                showWfsToast(d.message || 'Pasted successfully.');
                setTimeout(() => window.location.reload(), 550);
            } else {
                showWfsToast(d.message || 'Could not paste items.', true);
                if (pasteBtn) { pasteBtn.disabled = false; pasteBtn.textContent = 'Paste Here'; }
            }
        } catch (err) {
            showWfsToast('Network error while pasting.', true);
            if (pasteBtn) { pasteBtn.disabled = false; pasteBtn.textContent = 'Paste Here'; }
        }
    };

    _renderClipboardBar();
    const _editObserver = new MutationObserver(_renderClipboardBar);
    _editObserver.observe(document.body, { attributes: true, attributeFilter: ['class'] });

    function _esc(s) {
        return String(s || '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
    }

    window.showWfsToast = function(msg, isError = false) {
        const el = document.getElementById('wfsInlineToast');
        if (!el) return;
        el.className = 'fixed bottom-5 left-1/2 -translate-x-1/2 z-[1110] px-4 py-2.5 rounded-xl text-xs font-semibold shadow-2xl border ' + (
            isError ? 'bg-rose-950/95 border-rose-500/45 text-rose-100' : 'bg-emerald-950/95 border-emerald-500/45 text-emerald-100'
        );
        el.textContent = msg;
        el.classList.remove('hidden');
        clearTimeout(window._wfsToastTimer);
        window._wfsToastTimer = setTimeout(() => el.classList.add('hidden'), 3400);
    };

    // 1. Floating Upload Progress Dock
    window.updateUploadDock = function(opts) {
        const dock = document.getElementById('uploadFloatingDock');
        if (!dock) return;
        if (!opts || !opts.visible) {
            dock.classList.add('hidden');
            return;
        }
        dock.classList.remove('hidden');
        if (opts.title !== undefined) document.getElementById('dockUploadTitle').textContent = opts.title;
        if (opts.counter !== undefined) document.getElementById('dockUploadCounter').textContent = opts.counter;
        if (opts.file !== undefined) document.getElementById('dockUploadFile').textContent = opts.file;
        if (opts.pct !== undefined) {
            document.getElementById('dockUploadPct').textContent = opts.pct + '%';
            document.getElementById('dockUploadBar').style.width = Math.max(0, Math.min(100, opts.pct)) + '%';
        }
        if (opts.status !== undefined) document.getElementById('dockUploadStatus').textContent = opts.status;
    };

    window.toggleUploadDockBody = function() {
        const body = document.getElementById('dockUploadBody');
        const btn = document.getElementById('dockToggleBtn');
        if (!body) return;
        const hidden = body.classList.toggle('hidden');
        if (btn) btn.innerHTML = hidden ? '<i class="bi bi-chevron-up text-xs"></i>' : '<i class="bi bi-dash text-xs"></i>';
    };

    window.cancelActiveUpload = function() {
        window._activeUploadAborted = true;
        if (window._activeUploadXhr) {
            try { window._activeUploadXhr.abort(); } catch (e) {}
        }
        updateUploadDock({ visible: false });
    };

    // 2. Grid / List View Toggle with Zero-Flash & Fast Lazy Thumbnail Loading
    function _hydrateGridThumbnails() {
        const list = document.getElementById('fileListContainer');
        if (!list) return;
        const imgs = Array.from(list.querySelectorAll('img.grid-lazy-thumb[data-thumb-src]')).filter(i => !i.getAttribute('src'));
        if (!imgs.length) return;
        if ('IntersectionObserver' in window) {
            if (!window._wfsThumbObserver) {
                window._wfsThumbObserver = new IntersectionObserver((entries, obs) => {
                    entries.forEach(entry => {
                        if (!entry.isIntersecting) return;
                        const el = entry.target;
                        if (el.dataset.thumbSrc && !el.getAttribute('src')) {
                            el.setAttribute('src', el.dataset.thumbSrc);
                        }
                        obs.unobserve(el);
                    });
                }, { root: list, rootMargin: '180px' });
            }
            imgs.forEach(img => window._wfsThumbObserver.observe(img));
        } else {
            imgs.forEach(img => img.setAttribute('src', img.dataset.thumbSrc));
        }
    }

    window.setFileViewMode = function(mode) {
        const btnList = document.getElementById('btnViewList');
        const btnGrid = document.getElementById('btnViewGrid');
        const isGrid = mode === 'grid';
        document.documentElement.classList.toggle('wfs-grid-mode', isGrid);
        if (btnList) {
            btnList.className = isGrid ? 'px-2 py-1 rounded-md text-xs text-slate-300 hover:text-white transition-colors' : 'px-2 py-1 rounded-md text-xs text-white bg-indigo-500/35 transition-colors';
            btnList.setAttribute('aria-pressed', isGrid ? 'false' : 'true');
        }
        if (btnGrid) {
            btnGrid.className = isGrid ? 'px-2 py-1 rounded-md text-xs text-white bg-indigo-500/35 transition-colors' : 'px-2 py-1 rounded-md text-xs text-slate-300 hover:text-white transition-colors';
            btnGrid.setAttribute('aria-pressed', isGrid ? 'true' : 'false');
        }
        if (isGrid) _hydrateGridThumbnails();
        try { localStorage.setItem('wfs_view_mode', isGrid ? 'grid' : 'list'); } catch (e) {}
    };

    if (document.documentElement.classList.contains('wfs-grid-mode')) {
        setFileViewMode('grid');
    }

    window.openContextMenuForCard = function(e, row) {
        if (!row) return;
        e.preventDefault();
        e.stopPropagation();
        const rect = e.currentTarget.getBoundingClientRect();
        openFileContextMenu({ preventDefault: () => {}, stopPropagation: () => {}, clientX: rect.left, clientY: rect.bottom + 4 }, row);
    };

    // 3. Breadcrumb Drag-and-Drop Move
    document.querySelectorAll('.file-item[draggable="true"][data-filepath]').forEach(row => {
        row.addEventListener('dragstart', (e) => {
            if (!e.dataTransfer) return;
            e.dataTransfer.setData('application/x-wfs-path', row.dataset.filepath || '');
            e.dataTransfer.effectAllowed = 'move';
        });
    });

    document.querySelectorAll('.breadcrumb-drop-target').forEach(crumb => {
        crumb.addEventListener('dragover', (e) => {
            const types = Array.from((e.dataTransfer && e.dataTransfer.types) || []);
            if (!types.includes('application/x-wfs-path')) return;
            e.preventDefault();
            crumb.classList.add('drop-active');
        });
        crumb.addEventListener('dragleave', () => crumb.classList.remove('drop-active'));
        crumb.addEventListener('drop', async (e) => {
            const srcPath = e.dataTransfer ? e.dataTransfer.getData('application/x-wfs-path') : '';
            crumb.classList.remove('drop-active');
            if (!srcPath) return;
            e.preventDefault();
            const destPath = crumb.dataset.dropDest || '';
            try {
                const res = await fetch('/move', {
                    method: 'POST',
                    credentials: 'same-origin',
                    headers: { 'Content-Type': 'application/json', 'Accept': 'application/json', 'X-Requested-With': 'XMLHttpRequest' },
                    body: JSON.stringify({ source_path: srcPath, destination_folder: destPath }),
                });
                const d = await res.json();
                if (d.success) {
                    showWfsToast(d.message || 'Moved successfully.');
                    setTimeout(() => window.location.reload(), 550);
                } else {
                    showWfsToast(d.message || 'Could not move item.', true);
                }
            } catch (err) {
                showWfsToast('Network error while moving item.', true);
            }
        });
    });

    // 4. Right-Click Context Menu
    const ctxMenu = document.getElementById('fileContextMenu');
    window.closeFileContextMenu = function() {
        if (ctxMenu) ctxMenu.classList.add('hidden');
    };

    function openFileContextMenu(e, row) {
        if (!ctxMenu || !row) return;
        e.preventDefault();
        e.stopPropagation();
        const filePath = row.dataset.filepath || '';
        const fileUrl = row.dataset.fileUrl || '#';
        const fileName = row.dataset.filename || '';
        const isDir = row.dataset.isdir === '1';
        const isPreviewable = row.dataset.isPreviewable === '1';
        const editActive = document.body.classList.contains('edit-mode-active') && CAN_EDIT;

        const items = [];
        if (isDir) {
            items.push({ label: 'Open Folder', icon: 'bi-folder2-open text-amber-300', action: () => { window.location.href = fileUrl; } });
        } else if (isPreviewable) {
            items.push({ label: 'Preview', icon: 'bi-eye-fill text-indigo-300', action: () => { openLightbox(fileUrl, fileName); } });
        }
        items.push({ label: 'Details', icon: 'bi-info-circle-fill text-sky-300', action: () => { openFileDetailsDrawer(filePath); } });
        if (!isDir && CAN_DOWNLOAD) {
            items.push({ label: 'Download', icon: 'bi-download text-emerald-300', action: () => { window.location.href = fileUrl; } });
        }
        if (CAN_SHARE) {
            items.push({ label: 'Share Link', icon: 'bi-share-fill text-teal-300', action: () => { openModal('shareLinkModal'); setModalData('shareLinkModal', { filePath }); } });
        }
        if (CAN_DOWNLOAD || editActive) {
            items.push({ divider: true });
            items.push({ label: 'Copy', icon: 'bi-files text-sky-300', action: () => { wfsSetClipboard('copy', [filePath]); } });
        }
        if (editActive) {
            items.push({ label: 'Cut', icon: 'bi-scissors text-amber-300', action: () => { wfsSetClipboard('cut', [filePath]); } });
            const clipNow = _readClipboard();
            if (clipNow && clipNow.sources.length) {
                items.push({ label: `Paste Here (${clipNow.sources.length})`, icon: 'bi-clipboard-check-fill text-emerald-300', action: () => { wfsPasteClipboard(); } });
            }
            items.push({ divider: true });
            items.push({ label: 'Rename', icon: 'bi-pencil-square text-amber-300', action: () => { triggerRename(fileName); } });
            items.push({ label: 'Move to...', icon: 'bi-arrows-move text-teal-300', action: () => { openModal('moveModal'); setModalData('moveModal', { sourcePath: filePath, fileName }); } });
            if (filePath.toLowerCase().endsWith('.zip')) {
                items.push({ label: 'Extract ZIP', icon: 'bi-box-seam text-indigo-300', action: () => { openModal('extractModal'); setModalData('extractModal', { targetPath: filePath, fileName }); } });
            } else {
                items.push({ label: 'Compress to ZIP', icon: 'bi-file-zip-fill text-indigo-300', action: () => { openModal('compressModal'); setModalData('compressModal', { targetPath: filePath, fileName }); } });
            }
            const delForm = row.querySelector('form[action*="delete"]');
            if (delForm) {
                items.push({ divider: true });
                items.push({ label: 'Delete', icon: 'bi-trash-fill text-rose-400', danger: true, action: () => { showCustomConfirm('Are you sure you want to delete ' + fileName + '?', delForm); } });
            }
        }

        ctxMenu.innerHTML = '';
        items.forEach(it => {
            if (it.divider) {
                const hr = document.createElement('div');
                hr.className = 'my-1 border-t border-white/10';
                ctxMenu.appendChild(hr);
                return;
            }
            const btn = document.createElement('button');
            btn.type = 'button';
            btn.className = 'ctx-menu-btn' + (it.danger ? ' danger' : '');
            btn.innerHTML = `<i class="bi ${it.icon}"></i><span class="truncate">${_esc(it.label)}</span>`;
            btn.onclick = () => { closeFileContextMenu(); it.action(); };
            ctxMenu.appendChild(btn);
        });

        ctxMenu.classList.remove('hidden');
        const mw = ctxMenu.offsetWidth || 208;
        const mh = ctxMenu.offsetHeight || 220;
        const x = Math.min(e.clientX, window.innerWidth - mw - 10);
        const y = Math.min(e.clientY, window.innerHeight - mh - 10);
        ctxMenu.style.left = Math.max(8, x) + 'px';
        ctxMenu.style.top = Math.max(8, y) + 'px';
    }

    document.querySelectorAll('.file-item[data-filepath]').forEach(row => {
        row.addEventListener('contextmenu', (e) => openFileContextMenu(e, row));
    });
    // Right-click on empty area of file list -> Paste Here if clipboard has items
    const fileListEl = document.getElementById('fileListContainer') || document.getElementById('fileList');
    if (fileListEl && ctxMenu) {
        fileListEl.addEventListener('contextmenu', (e) => {
            if (e.target.closest('.file-item')) return;
            const clip = _readClipboard();
            const editActive = document.body.classList.contains('edit-mode-active') && CAN_EDIT;
            if (!clip || !clip.sources.length || !editActive) return;
            e.preventDefault();
            e.stopPropagation();
            ctxMenu.innerHTML = '';
            const pasteItem = document.createElement('button');
            pasteItem.type = 'button';
            pasteItem.className = 'ctx-menu-btn';
            pasteItem.innerHTML = `<i class="bi bi-clipboard-check-fill text-emerald-300"></i><span class="truncate">Paste Here (${clip.sources.length})</span>`;
            pasteItem.onclick = () => { closeFileContextMenu(); wfsPasteClipboard(); };
            ctxMenu.appendChild(pasteItem);
            const clearItem = document.createElement('button');
            clearItem.type = 'button';
            clearItem.className = 'ctx-menu-btn';
            clearItem.innerHTML = '<i class="bi bi-x-circle text-slate-400"></i><span class="truncate">Clear Clipboard</span>';
            clearItem.onclick = () => { closeFileContextMenu(); wfsClearClipboard(); };
            ctxMenu.appendChild(clearItem);
            ctxMenu.classList.remove('hidden');
            ctxMenu.style.left = Math.max(8, Math.min(e.clientX, window.innerWidth - 220)) + 'px';
            ctxMenu.style.top = Math.max(8, Math.min(e.clientY, window.innerHeight - 100)) + 'px';
        });
    }
    // Keyboard shortcuts: Ctrl+C / Ctrl+X / Ctrl+V
    document.addEventListener('keydown', (e) => {
        if (!(e.ctrlKey || e.metaKey) || e.altKey) return;
        const tag = (document.activeElement && document.activeElement.tagName || '').toLowerCase();
        if (tag === 'input' || tag === 'textarea' || (document.activeElement && document.activeElement.isContentEditable)) return;
        const k = (e.key || '').toLowerCase();
        const editActive = document.body.classList.contains('edit-mode-active') && CAN_EDIT;
        if (k === 'c') {
            const checked = Array.from(document.querySelectorAll('.file-checkbox:checked')).map(cb => cb.value).filter(Boolean);
            if (checked.length && (CAN_DOWNLOAD || editActive)) {
                e.preventDefault();
                wfsSetClipboard('copy', checked);
            }
        } else if (k === 'x') {
            const checked = Array.from(document.querySelectorAll('.file-checkbox:checked')).map(cb => cb.value).filter(Boolean);
            if (checked.length && editActive) {
                e.preventDefault();
                wfsSetClipboard('cut', checked);
            }
        } else if (k === 'v') {
            const clip = _readClipboard();
            if (clip && clip.sources.length && editActive) {
                e.preventDefault();
                wfsPasteClipboard();
            }
        }
    });
    document.addEventListener('click', closeFileContextMenu);
    window.addEventListener('scroll', closeFileContextMenu, true);

    // 5. File Details Slide-Over Drawer
    window.closeFileDetailsDrawer = function() {
        const drawer = document.getElementById('fileDetailsDrawer');
        const backdrop = document.getElementById('fileDetailsBackdrop');
        if (drawer) {
            drawer.classList.add('translate-x-full');
            drawer.setAttribute('aria-hidden', 'true');
        }
        if (backdrop) backdrop.classList.add('hidden');
    };

    window.openFileDetailsDrawer = async function(relPath) {
        const drawer = document.getElementById('fileDetailsDrawer');
        const backdrop = document.getElementById('fileDetailsBackdrop');
        const body = document.getElementById('fileDetailsBody');
        const title = document.getElementById('drawerFileName');
        if (!drawer || !body) return;
        if (title) title.textContent = (relPath || '').replace(/\\/+$/, '').split('/').pop() || 'Details';
        body.innerHTML = '<div class="space-y-3 py-4"><div class="h-36 rounded-xl bg-white/5 animate-pulse"></div><div class="h-4 rounded bg-white/10 w-3/4 animate-pulse"></div><div class="h-4 rounded bg-white/5 w-1/2 animate-pulse"></div><p class="text-xs text-slate-400 text-center">Loading metadata...</p></div>';
        if (backdrop) backdrop.classList.remove('hidden');
        drawer.classList.remove('translate-x-full');
        drawer.setAttribute('aria-hidden', 'false');

        try {
            const res = await fetch('/api/file_info?path=' + encodeURIComponent(relPath || ''), { cache: 'no-store', credentials: 'same-origin' });
            const d = await res.json();
            if (!d.success) {
                body.innerHTML = `<div class="p-4 rounded-xl bg-rose-500/15 border border-rose-500/30 text-xs text-rose-200">${_esc(d.message || 'Could not load item metadata.')}</div>`;
                return;
            }
            if (title) title.textContent = d.name;

            let previewHtml = '';
            if (d.preview_kind === 'image' && d.preview_url) {
                previewHtml = `<div class="rounded-xl overflow-hidden bg-black/40 border border-white/10"><img src="${_esc(d.preview_url)}" alt="${_esc(d.name)}" class="w-full max-h-48 object-contain"></div>`;
            } else {
                const ic = d.is_dir ? 'bi-folder-fill text-amber-400' : (d.preview_kind === 'pdf' ? 'bi-file-earmark-pdf-fill text-rose-400' : (d.preview_kind === 'video' ? 'bi-file-earmark-play-fill text-emerald-400' : 'bi-file-earmark-text-fill text-indigo-300'));
                previewHtml = `<div class="h-28 rounded-xl bg-white/[0.04] border border-white/10 flex flex-col items-center justify-center gap-1.5"><i class="bi ${ic} text-4xl"></i><span class="text-[11px] font-mono uppercase px-2 py-0.5 rounded bg-white/10 text-slate-200">${_esc(d.type_label)}</span></div>`;
            }

            const lastEvHtml = d.last_event ? `
                <div class="p-3 rounded-xl bg-white/[0.03] border border-white/10 space-y-1">
                    <div class="text-[10px] font-bold uppercase tracking-wider text-slate-400">Last Recorded Activity</div>
                    <div class="text-xs text-white font-semibold">${_esc(d.last_event.action)} by <span class="text-indigo-300">${_esc(d.last_event.actor)}</span></div>
                    <div class="text-[11px] font-mono text-slate-400">${_esc(d.last_event.ts)}</div>
                </div>` : '';

            const shareLinkHtml = d.active_link ? `
                <div class="p-3 rounded-xl bg-teal-500/10 border border-teal-400/30 space-y-2">
                    <div class="flex items-center justify-between text-[11px]">
                        <span class="font-bold text-teal-200"><i class="bi bi-link-45deg mr-1"></i>Active Share Link</span>
                        <span class="font-mono text-teal-300">${d.active_link.downloads} dl</span>
                    </div>
                    <div class="flex items-center gap-1.5">
                        <input type="text" readonly value="${_esc(d.active_link.url)}" class="flex-1 px-2.5 py-1.5 rounded-lg bg-black/40 border border-white/10 text-[11px] font-mono text-slate-200">
                        <button type="button" onclick="navigator.clipboard.writeText('${_esc(d.active_link.url)}'); showWfsToast('Share link copied!');" class="px-2.5 py-1.5 rounded-lg bg-teal-600 hover:bg-teal-500 text-white text-xs font-semibold shrink-0">Copy</button>
                    </div>
                </div>` : '';

            const editActive = document.body.classList.contains('edit-mode-active') && d.can_edit;
            body.innerHTML = `
                ${previewHtml}
                <div class="rounded-xl bg-white/[0.03] border border-white/10 divide-y divide-white/10 text-xs">
                    <div class="px-3 py-2 flex justify-between gap-3"><span class="text-slate-400">Path</span><span class="font-mono text-slate-100 text-right break-all">${_esc(d.path)}</span></div>
                    <div class="px-3 py-2 flex justify-between gap-3"><span class="text-slate-400">${d.is_dir ? 'Contents' : 'Size'}</span><span class="font-mono text-slate-100">${_esc(d.size_label)}</span></div>
                    <div class="px-3 py-2 flex justify-between gap-3"><span class="text-slate-400">Type</span><span class="font-mono text-slate-200 truncate">${_esc(d.mime)}</span></div>
                    <div class="px-3 py-2 flex justify-between gap-3"><span class="text-slate-400">Modified</span><span class="font-mono text-slate-200">${_esc(d.modified)}</span></div>
                </div>
                ${lastEvHtml}
                ${shareLinkHtml}
                <div class="grid grid-cols-2 gap-2 pt-1">
                    ${d.is_dir
                        ? `<a href="${_esc(d.file_url)}" class="col-span-2 py-2 px-3 rounded-xl bg-indigo-600 hover:bg-indigo-500 text-white text-xs font-semibold text-center no-underline flex items-center justify-center gap-1.5"><i class="bi bi-folder2-open"></i>Open Folder</a>`
                        : `${d.preview_url ? `<button type="button" onclick="closeFileDetailsDrawer(); openLightbox('${_esc(d.file_url)}', '${_esc(d.name)}')" class="py-2 px-3 rounded-xl bg-indigo-600 hover:bg-indigo-500 text-white text-xs font-semibold flex items-center justify-center gap-1.5"><i class="bi bi-eye-fill"></i>Preview</button>` : ''}
                           ${d.can_download ? `<a href="${_esc(d.file_url)}" class="${d.preview_url ? '' : 'col-span-2 '}py-2 px-3 rounded-xl bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-semibold text-center no-underline flex items-center justify-center gap-1.5"><i class="bi bi-download"></i>Download</a>` : ''}`
                    }
                    ${d.can_share ? `<button type="button" onclick="closeFileDetailsDrawer(); openModal('shareLinkModal'); setModalData('shareLinkModal', {filePath: '${_esc(d.rel_path)}'})" class="py-2 px-3 rounded-xl bg-teal-500/20 hover:bg-teal-500/30 text-teal-200 border border-teal-400/30 text-xs font-semibold flex items-center justify-center gap-1.5"><i class="bi bi-share-fill"></i>Share Link</button>` : ''}
                    ${editActive ? `<button type="button" onclick="closeFileDetailsDrawer(); openModal('moveModal'); setModalData('moveModal', {sourcePath: '${_esc(d.rel_path)}', fileName: '${_esc(d.name)}'})" class="py-2 px-3 rounded-xl bg-white/10 hover:bg-white/15 text-slate-100 border border-white/10 text-xs font-semibold flex items-center justify-center gap-1.5"><i class="bi bi-arrows-move"></i>Move</button>` : ''}
                </div>
            `;
        } catch (err) {
            body.innerHTML = '<div class="p-4 rounded-xl bg-rose-500/15 border border-rose-500/30 text-xs text-rose-200">Network error while loading file details.</div>';
        }
    };

    document.addEventListener('keydown', (e) => {
        if (e.key === 'Escape') {
            closeFileContextMenu();
            closeFileDetailsDrawer();
        }
    });
})();
</script>
</body>
</html>
"""

MODALS_HTML = """
<style>
/* Glass Modals */
.modal-glass {
    background: rgba(15, 23, 42, 0.45);
    backdrop-filter: blur(25px) saturate(200%);
    -webkit-backdrop-filter: blur(25px) saturate(200%);
    border: 1px solid rgba(255,255,255,0.1);
    box-shadow: 0 40px 80px rgba(0,0,0,0.6), 0 0 0 0.5px rgba(255,255,255,0.05);
}
.modal-header {
    background: rgba(255,255,255,0.04);
    border-bottom: 1px solid rgba(255,255,255,0.07);
    padding: 14px 20px;
}
.modal-body { padding: 20px; }
.modal-footer {
    background: rgba(0,0,0,0.2);
    border-top: 1px solid rgba(255,255,255,0.06);
    padding: 14px 20px;
}
.modal-input {
    background: rgba(255,255,255,0.05);
    border: 1px solid rgba(255,255,255,0.12);
    color: #e2e8f0;
    border-radius: 8px;
    padding: 10px 14px;
    width: 100%;
    font-size: 13px;
    transition: all 0.2s;
}
.modal-input:focus {
    border-color: #5865f2;
    box-shadow: 0 0 0 2px rgba(88,101,242,0.25);
    background: rgba(255,255,255,0.08);
}
.modal-input:focus-visible {
    outline: 2px solid #5865f2;
    outline-offset: 1px;
}
.modal-input::placeholder { color: #8b949e; }
.modal-label {
    display: block;
    font-size: 11px;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.08em;
    color: #94a3b8;
    margin-bottom: 6px;
}
.modal-input-group {
    display: flex;
    align-items: center;
    background: rgba(255,255,255,0.05);
    border: 1px solid rgba(255,255,255,0.12);
    border-radius: 8px;
    overflow: hidden;
    transition: all 0.2s;
}
.modal-input-group:focus-within {
    border-color: #5865f2;
    box-shadow: 0 0 0 2px rgba(88,101,242,0.25);
}
.modal-input-group .group-icon {
    padding: 10px 12px;
    color: #5865f2;
    border-right: 1px solid rgba(255,255,255,0.08);
    flex-shrink: 0;
}
.modal-input-group input, .modal-input-group textarea {
    background: transparent;
    border: none;
    color: #e2e8f0;
    padding: 10px 14px;
    font-size: 13px;
    flex: 1;
}
.modal-input-group input:focus-visible, .modal-input-group textarea:focus-visible {
    outline: none;
}
.modal-input-group input::placeholder { color: #8b949e; }
.modal-btn-cancel {
    background: rgba(255,255,255,0.06);
    border: 1px solid rgba(255,255,255,0.1);
    color: #c9d1d9;
    padding: 9px 18px;
    border-radius: 9px;
    font-size: 13px;
    font-weight: 500;
    cursor: pointer;
    transition: all 0.15s;
}
.modal-btn-cancel:hover { background: rgba(255,255,255,0.1); }
.modal-btn-primary {
    padding: 9px 18px;
    border-radius: 9px;
    font-size: 13px;
    font-weight: 600;
    cursor: pointer;
    transition: all 0.15s;
    color: white;
    display: flex;
    align-items: center;
    gap: 6px;
}
.modal-btn-darkglass {
    background: rgba(255, 255, 255, 0.07);
    border: 1px solid rgba(255, 255, 255, 0.14);
    color: #f1f5f9;
    box-shadow: 0 4px 14px rgba(0, 0, 0, 0.25);
    transition: all 0.2s cubic-bezier(0.16, 1, 0.3, 1);
}
.modal-btn-darkglass:hover {
    background: rgba(255, 255, 255, 0.14);
    border-color: rgba(255, 255, 255, 0.26);
    color: #ffffff;
    box-shadow: 0 6px 20px rgba(0, 0, 0, 0.35);
    transform: translateY(-1.5px);
}
.modal-btn-darkglass:hover i {
    color: #ffffff;
}
.modal-btn-darkglass:active {
    background: rgba(255, 255, 255, 0.09);
    transform: translateY(0) scale(0.99);
}
.modal-btn-darkglass:focus-visible {
    outline: 2px solid #94a3b8;
    outline-offset: 2px;
}

.modal-info-box {
    background: rgba(88,101,242,0.08);
    border: 1px solid rgba(88,101,242,0.2);
    border-radius: 10px;
    padding: 12px 14px;
    font-size: 12px;
    color: #a5b4fc;
    display: flex;
    gap: 8px;
    align-items: flex-start;
}
.modal-info-box.warning {
    background: rgba(245,158,11,0.08);
    border-color: rgba(245,158,11,0.2);
    color: #fcd34d;
}
</style>

<!-- Folder Stats Modal -->
<div id="folderStatsModal" class="fixed inset-0 bg-black/50 z-[1060] hidden justify-center items-center backdrop-blur-sm px-4 opacity-0 transition-opacity duration-300">
  <div class="modal-glass rounded-2xl w-full max-w-2xl flex flex-col max-h-[90vh] scale-95 transition-transform duration-300 transform">
    <div class="modal-header flex justify-between items-center rounded-t-2xl">
      <h5 class="font-semibold flex items-center gap-2 text-slate-200"><i class="bi bi-pie-chart-fill text-base" style="color:#ec4899;"></i>Folder Statistics</h5>
      <button type="button" class="text-slate-400 hover:text-white transition-colors" onclick="closeModal('folderStatsModal')"><i class="bi bi-x-lg text-sm"></i></button>
    </div>
    <div class="modal-body overflow-y-auto">
      <!-- Summary Cards -->
      <div class="grid grid-cols-3 gap-3 mb-6">
          <div class="bg-white/5 border border-white/10 rounded-xl p-3 flex flex-col items-center justify-center">
              <i class="bi bi-file-earmark-fill text-xl mb-1" style="color:#6366f1;"></i>
              <span class="text-xs text-slate-400 font-medium">Files</span>
              <span id="statsTotalFiles" class="text-lg font-bold text-white">0</span>
          </div>
          <div class="bg-white/5 border border-white/10 rounded-xl p-3 flex flex-col items-center justify-center">
              <i class="bi bi-folder-fill text-xl mb-1" style="color:#f59e0b;"></i>
              <span class="text-xs text-slate-400 font-medium">Folders</span>
              <span id="statsTotalFolders" class="text-lg font-bold text-white">0</span>
          </div>
          <div class="bg-white/5 border border-white/10 rounded-xl p-3 flex flex-col items-center justify-center">
              <i class="bi bi-hdd-fill text-xl mb-1" style="color:#10b981;"></i>
              <span id="statsTotalSizeLabel" class="text-xs text-slate-400 font-medium">Total Size</span>
              <span id="statsTotalSize" class="text-lg font-bold text-white">0 B</span>
          </div>
      </div>
      <!-- Charts -->
      <div class="grid grid-cols-1 md:grid-cols-2 gap-6">
          <div class="flex flex-col items-center bg-white/5 border border-white/10 rounded-xl p-4">
              <h6 class="text-xs font-bold uppercase tracking-widest mb-3" style="color:#a5b4fc;">File Types (Count)</h6>
              <div class="relative w-full flex justify-center" style="height:200px;">
                  <canvas id="fileCountChart"></canvas>
              </div>
          </div>
          <div class="flex flex-col items-center bg-white/5 border border-white/10 rounded-xl p-4">
              <h6 class="text-xs font-bold uppercase tracking-widest mb-3" style="color:#a5b4fc;">Storage Usage</h6>
              <div class="relative w-full flex items-center justify-center" style="height:200px;">
                  <canvas id="fileSizeChart"></canvas>
                  <div id="fileSizeEmptyMsg" class="hidden text-xs text-slate-400 text-center py-8">
                      <i class="bi bi-inbox text-2xl mb-1 text-slate-500 block"></i>
                      <span>Berkas kosong / 0 B</span>
                  </div>
              </div>
          </div>
      </div>
    </div>
    <div class="modal-footer flex justify-end gap-3 rounded-b-2xl">
      <button type="button" class="modal-btn-cancel" onclick="closeModal('folderStatsModal')">Close</button>
    </div>
  </div>
</div>

<!-- Upload Modal -->
<div id="uploadModal" class="fixed inset-0 bg-black/50 z-[1060] hidden justify-center items-center backdrop-blur-sm px-4 opacity-0 transition-opacity duration-300">
  <div class="modal-glass rounded-2xl w-full max-w-lg flex flex-col max-h-[90vh] scale-95 transition-transform duration-300 transform">
    <div class="modal-header flex justify-between items-center rounded-t-2xl">
      <h5 class="font-semibold flex items-center gap-2 text-slate-200"><i class="bi bi-cloud-arrow-up-fill text-base" style="color:#5865f2;"></i>Upload File</h5>
      <button type="button" class="text-slate-400 hover:text-white transition-colors" onclick="closeModal('uploadModal')"><i class="bi bi-x-lg text-sm"></i></button>
    </div>
    <div class="modal-body overflow-y-auto space-y-4">
      <form action="/upload" method="post" enctype="multipart/form-data" id="uploadForm">
          <div class="mb-4">
              <label class="modal-label">Choose file(s), folder, or drag & drop:</label>
              <div id="dropZone" class="rounded-xl p-5 text-center relative transition-all" style="border: 2px dashed rgba(255,255,255,0.12);background:rgba(255,255,255,0.02);">
                  <input type="file" name="file" id="fileInput" class="hidden" multiple>
                  <input type="file" id="folderInput" class="hidden" webkitdirectory directory multiple>
                  <div class="flex flex-col items-center justify-center space-y-2">
                      <i class="bi bi-cloud-arrow-up text-3xl" style="color:#5865f2;"></i>
                      <p class="text-xs sm:text-sm font-medium text-slate-300" id="fileSelectedName">Drag & drop files or folders here</p>
                      <p class="text-[11px]" style="color:#8b949e;">Supports multiple files and full nested directory trees</p>
                      <div class="flex flex-wrap items-center justify-center gap-2 pt-1">
                          <button type="button" onclick="document.getElementById('fileInput').click()" class="px-3 py-1.5 rounded-lg text-xs font-semibold bg-indigo-500/20 hover:bg-indigo-500/30 text-indigo-300 border border-indigo-500/30 transition-colors flex items-center gap-1.5">
                              <i class="bi bi-file-earmark-plus"></i><span>Select Files</span>
                          </button>
                          <button type="button" onclick="document.getElementById('folderInput').click()" class="px-3 py-1.5 rounded-lg text-xs font-semibold bg-amber-500/15 hover:bg-amber-500/25 text-amber-300 border border-amber-500/30 transition-colors flex items-center gap-1.5">
                              <i class="bi bi-folder-plus"></i><span>Select Folder</span>
                          </button>
                      </div>
                  </div>
              </div>
              <div id="selectedFilesContainer" class="mt-3 hidden space-y-2">
                  <div class="flex justify-between items-center text-xs font-semibold px-1" style="color:#94a3b8;">
                      <span>Selected Queue</span>
                      <div class="flex items-center gap-2">
                          <span id="selectedFilesCount" class="text-[11px] px-2 py-0.5 rounded-full bg-white/10 text-white font-mono">0 files</span>
                          <button type="button" onclick="clearPendingUploadItems()" class="text-[11px] text-rose-400 hover:text-rose-300 transition-colors">Clear</button>
                      </div>
                  </div>
                  <div id="selectedFilesList" class="max-h-40 overflow-y-auto space-y-1.5 pr-1"></div>
              </div>
          </div>
          {% if is_admin %}
          <div class="mb-4">
              <label class="modal-label" for="pinInput">Upload PIN</label>
              <div class="modal-input-group">
                  <span class="group-icon"><i class="bi bi-key-fill text-sm"></i></span>
                  <input type="password" name="pin" id="pinInput" placeholder="Enter Upload PIN" required>
              </div>
          </div>
          {% endif %}
          <input type="hidden" name="target_path" value="{{ req_path }}">
          <div id="progressContainer" class="mt-2 hidden p-4 rounded-xl" style="background:rgba(255,255,255,0.04);border:1px solid rgba(255,255,255,0.08);">
              <div class="flex justify-between items-center text-xs mb-1.5">
                  <span id="currentUploadFileName" class="font-medium text-slate-200 truncate max-w-[62%]">Uploading...</span>
                  <div class="flex items-center gap-2 shrink-0">
                      <span id="uploadFileCounter" class="text-[11px] font-mono text-indigo-400">1 of 1</span>
                      <button type="button" onclick="closeModal('uploadModal')" class="text-[10px] px-2 py-0.5 rounded bg-white/10 hover:bg-white/20 text-slate-200 transition-colors" title="Continue browsing while upload runs in bottom-right dock">Minimize</button>
                  </div>
              </div>
              <p class="mb-2 text-center text-xs font-medium" style="color:#7d8590;" id="progressText">Uploading... 0%</p>
              <div class="w-full rounded-full h-1.5 overflow-hidden" style="background:rgba(255,255,255,0.08);">
                  <div id="progressBar" class="h-1.5 rounded-full transition-all duration-300" style="width: 0%;background:linear-gradient(90deg,#5865f2,#818cf8);box-shadow:0 0 10px rgba(88,101,242,0.5);"></div>
              </div>
          </div>
      </form>
    </div>
    <div class="modal-footer flex justify-end gap-3 rounded-b-2xl">
      <button type="button" class="modal-btn-cancel" onclick="closeModal('uploadModal')" id="btnCancelUpload">Cancel</button>
      <button type="submit" form="uploadForm" class="modal-btn-primary" style="background:linear-gradient(135deg,#5865f2,#818cf8);box-shadow:0 4px 15px rgba(88,101,242,0.3);" id="btnStartUpload"><i class="bi bi-upload text-xs"></i> Start Upload</button>
    </div>
  </div>
</div>

<!-- Create Folder Modal -->
<div id="createFolderModal" class="fixed inset-0 bg-black/50 z-[1060] hidden justify-center items-center backdrop-blur-sm px-4 opacity-0 transition-opacity duration-300">
  <div class="modal-glass rounded-2xl w-full max-w-md flex flex-col max-h-[90vh] scale-95 transition-transform duration-300 transform">
    <div class="modal-header flex justify-between items-center rounded-t-2xl">
      <h5 class="font-semibold flex items-center gap-2 text-slate-200"><i class="bi bi-folder-plus text-base" style="color:#10b981;"></i>Create New Folder</h5>
      <button type="button" class="text-slate-400 hover:text-white transition-colors" onclick="closeModal('createFolderModal')"><i class="bi bi-x-lg text-sm"></i></button>
    </div>
    <div class="modal-body overflow-y-auto space-y-4">
      <form action="{{ url_for('new_folder') }}" method="post" id="createFolderForm">
          <div class="mb-4">
              <label class="modal-label" for="folderNameInput">Folder Name</label>
              <div class="modal-input-group">
                  <span class="group-icon" style="color:#f59e0b;"><i class="bi bi-folder text-sm"></i></span>
                  <input type="text" name="folder_name" id="folderNameInput" placeholder="Enter folder name" required>
              </div>
          </div>
          <div class="mb-4 edit-pin-wrapper" {% if session.get('edit_mode_active') or not is_admin %} style="display: none !important;" {% endif %}>
              <label class="modal-label" for="folderPinInput">Edit PIN</label>
              <div class="modal-input-group">
                  <span class="group-icon"><i class="bi bi-shield-lock text-sm"></i></span>
                  <input type="password" name="pin" class="edit-pin-field" id="folderPinInput" placeholder="Enter Edit PIN"
                          {% if is_admin and not session.get('edit_mode_active') %} required {% endif %}>
              </div>
          </div>
          <input type="hidden" name="target_path" value="{{ req_path }}">
      </form>
    </div>
    <div class="modal-footer flex justify-end gap-3 rounded-b-2xl">
      <button type="button" class="modal-btn-cancel" onclick="closeModal('createFolderModal')">Cancel</button>
      <button type="submit" form="createFolderForm" class="modal-btn-primary" style="background:linear-gradient(135deg,#10b981,#34d399);box-shadow:0 4px 15px rgba(16,185,129,0.3);"><i class="bi bi-plus-lg text-xs"></i> Create</button>
    </div>
  </div>
</div>

<!-- Move Modal -->
<div id="moveModal" class="fixed inset-0 bg-black/50 z-[1060] hidden justify-center items-center backdrop-blur-sm px-4 opacity-0 transition-opacity duration-300">
  <div class="modal-glass rounded-2xl w-full max-w-4xl flex flex-col max-h-[85vh] scale-95 transition-transform duration-300 transform">
    <div class="modal-header flex justify-between items-center rounded-t-2xl">
      <h5 class="font-semibold flex items-center gap-2 text-slate-200"><i class="bi bi-arrows-move text-base" style="color:#14b8a6;"></i>Move File/Folder</h5>
      <button type="button" class="text-slate-400 hover:text-white transition-colors" onclick="closeModal('moveModal')"><i class="bi bi-x-lg text-sm"></i></button>
    </div>
    <div class="modal-body overflow-y-auto flex-1 flex flex-col">
      <form action="{{ url_for('move_file') }}" method="post" id="moveForm" class="h-full flex flex-col gap-4">
          <input type="hidden" name="source_path" id="moveSourcePath">
          <div>
              <h6 class="modal-label flex items-center gap-1.5 mb-2"><i class="bi bi-folder2-open" style="color:#14b8a6;"></i> Select Destination Folder:</h6>
              <div class="rounded-xl overflow-hidden overflow-y-auto" style="background:rgba(255,255,255,0.03);border:1px solid rgba(255,255,255,0.08);min-height:200px;max-height:250px;" id="folderTreeContainer">
                  <div class="text-center p-4" style="color:#7d8590;"><i class="bi bi-arrow-repeat animate-spin me-2"></i>Loading folders...</div>
              </div>
          </div>
          <div>
              <label class="modal-label" for="moveDestinationInput">Destination Path</label>
              <div class="modal-input-group">
                  <span class="group-icon" style="color:#14b8a6;"><i class="bi bi-folder2-open text-sm"></i></span>
                  <input type="text" name="destination_folder" id="moveDestinationInput" placeholder="/" value="{{ req_path if req_path else '/' }}" readonly>
              </div>
              <p class="text-xs mt-1.5" style="color:#7d8590;"><i class="bi bi-info-circle me-1"></i>Moving: <strong id="moveTargetName" style="color:#14b8a6;"></strong></p>
          </div>
          <div class="edit-pin-wrapper" {% if session.get('edit_mode_active') or not is_admin %} style="display: none !important;" {% endif %}>
              <label class="modal-label" for="movePinInput">Edit PIN</label>
              <div class="modal-input-group">
                  <span class="group-icon"><i class="bi bi-shield-lock text-sm"></i></span>
                  <input type="password" name="pin" class="edit-pin-field" id="movePinInput" placeholder="Enter Edit PIN"
                     {% if is_admin and not session.get('edit_mode_active') %} required {% endif %}>
              </div>
          </div>
      </form>
    </div>
    <div class="modal-footer flex justify-end gap-3 rounded-b-2xl">
      <button type="button" class="modal-btn-cancel" onclick="closeModal('moveModal')">Cancel</button>
      <button type="submit" form="moveForm" class="modal-btn-primary" style="background:linear-gradient(135deg,#14b8a6,#2dd4bf);box-shadow:0 4px 15px rgba(20,184,166,0.3);"><i class="bi bi-arrow-right text-xs"></i> Move Item</button>
    </div>
  </div>
</div>

<!-- Compress Modal -->
<div id="compressModal" class="fixed inset-0 bg-black/50 z-[1060] hidden justify-center items-center backdrop-blur-sm px-4 opacity-0 transition-opacity duration-300">
  <div class="modal-glass rounded-2xl w-full max-w-md flex flex-col max-h-[90vh] scale-95 transition-transform duration-300 transform">
    <div class="modal-header flex justify-between items-center rounded-t-2xl">
      <h5 class="font-semibold flex items-center gap-2 text-slate-200"><i class="bi bi-file-zip-fill text-base" style="color:#f59e0b;"></i>Compress to ZIP</h5>
      <button type="button" class="text-slate-400 hover:text-white transition-colors" onclick="closeModal('compressModal')"><i class="bi bi-x-lg text-sm"></i></button>
    </div>
    <div class="modal-body overflow-y-auto space-y-4">
      <form action="{{ url_for('compress_file') }}" method="post" id="compressForm">
          <input type="hidden" name="target_path" id="compressTargetPath">
          <div class="modal-info-box mb-4">
              <i class="bi bi-info-circle flex-shrink-0 mt-0.5"></i>
              <span>Compressing file/folder into a ZIP archive in the current directory ({{ req_path if req_path else '/' }}).</span>
          </div>
          <div class="mb-4">
              <label class="modal-label" for="compressOutputName">Archive Filename (.zip)</label>
              <div class="modal-input-group">
                  <span class="group-icon" style="color:#f59e0b;"><i class="bi bi-file-earmark-zip text-sm"></i></span>
                  <input type="text" name="output_name" id="compressOutputName" required>
              </div>
          </div>
          <div class="edit-pin-wrapper" {% if session.get('edit_mode_active') or not is_admin %} style="display: none !important;" {% endif %}>
              <label class="modal-label" for="compressPinInput">Edit PIN</label>
              <div class="modal-input-group">
                  <span class="group-icon"><i class="bi bi-shield-lock text-sm"></i></span>
                  <input type="password" name="pin" class="edit-pin-field" id="compressPinInput" placeholder="Enter Edit PIN"
                          {% if is_admin and not session.get('edit_mode_active') %} required {% endif %}>
              </div>
          </div>
      </form>
    </div>
    <div class="modal-footer flex justify-end gap-3 rounded-b-2xl">
      <button type="button" class="modal-btn-cancel" onclick="closeModal('compressModal')">Cancel</button>
      <button type="submit" form="compressForm" class="modal-btn-primary" style="background:linear-gradient(135deg,#f59e0b,#fbbf24);box-shadow:0 4px 15px rgba(245,158,11,0.3);color:#0d1117;"><i class="bi bi-file-zip-fill text-xs"></i> Compress</button>
    </div>
  </div>
</div>

<!-- Extract Modal -->
<div id="extractModal" class="fixed inset-0 bg-black/50 z-[1060] hidden justify-center items-center backdrop-blur-sm px-4 opacity-0 transition-opacity duration-300">
  <div class="modal-glass rounded-2xl w-full max-w-md flex flex-col max-h-[90vh] scale-95 transition-transform duration-300 transform">
    <div class="modal-header flex justify-between items-center rounded-t-2xl">
      <h5 class="font-semibold flex items-center gap-2 text-slate-200"><i class="bi bi-box-seam text-base" style="color:#a78bfa;"></i>Extract ZIP Archive</h5>
      <button type="button" class="text-slate-400 hover:text-white transition-colors" onclick="closeModal('extractModal')"><i class="bi bi-x-lg text-sm"></i></button>
    </div>
    <div class="modal-body overflow-y-auto space-y-4">
      <form action="{{ url_for('extract_file') }}" method="post" id="extractForm">
          <input type="hidden" name="archive_path" id="extractTargetPath">
          <div class="modal-info-box mb-4" style="background:rgba(167,139,250,0.08);border-color:rgba(167,139,250,0.2);color:#c4b5fd;">
              <i class="bi bi-info-circle flex-shrink-0 mt-0.5"></i>
              <span>Extracting archive to specified folder relative to shared root ({{ os.path.basename(base_directory) }}).</span>
          </div>
          <div class="mb-4">
              <label class="modal-label" for="extractDestinationInput">Destination Folder</label>
              <div class="modal-input-group">
                  <span class="group-icon" style="color:#a78bfa;"><i class="bi bi-folder2-open text-sm"></i></span>
                  <input type="text" name="destination_folder" id="extractDestinationInput" required>
              </div>
          </div>
          <div class="edit-pin-wrapper" {% if session.get('edit_mode_active') or not is_admin %} style="display: none !important;" {% endif %}>
              <label class="modal-label" for="extractPinInput">Edit PIN</label>
              <div class="modal-input-group">
                  <span class="group-icon"><i class="bi bi-shield-lock text-sm"></i></span>
                  <input type="password" name="pin" class="edit-pin-field" id="extractPinInput" placeholder="Enter Edit PIN"
                          {% if is_admin and not session.get('edit_mode_active') %} required {% endif %}>
              </div>
          </div>
      </form>
    </div>
    <div class="modal-footer flex justify-end gap-3 rounded-b-2xl">
      <button type="button" class="modal-btn-cancel" onclick="closeModal('extractModal')">Cancel</button>
      <button type="submit" form="extractForm" class="modal-btn-primary" style="background:linear-gradient(135deg,#7c3aed,#a78bfa);box-shadow:0 4px 15px rgba(124,58,237,0.3);"><i class="bi bi-box-seam text-xs"></i> Extract</button>
    </div>
  </div>
</div>

<!-- System Stats Modal -->
<div id="systemStatsModal" class="fixed inset-0 bg-black/50 z-[1060] hidden justify-center items-center backdrop-blur-sm px-4 opacity-0 transition-opacity duration-300">
    <div class="modal-glass rounded-2xl w-full max-w-2xl flex flex-col max-h-[90vh] scale-95 transition-transform duration-300 transform">
        <div class="modal-header flex justify-between items-center rounded-t-2xl">
            <h5 class="font-semibold flex items-center gap-2 text-slate-200"><i class="bi bi-hdd-rack-fill text-base" style="color:#06b6d4;"></i>System Resources</h5>
            <button type="button" class="text-slate-400 hover:text-white transition-colors" onclick="closeModal('systemStatsModal')"><i class="bi bi-x-lg text-sm"></i></button>
        </div>
        <div class="flex flex-col overflow-hidden flex-1">
            <div class="flex gap-1 p-2 shrink-0" style="background:rgba(0,0,0,0.2);border-bottom:1px solid rgba(255,255,255,0.06);">
                 <button class="px-4 py-1.5 rounded-lg text-xs font-semibold transition-colors" style="background:rgba(6,182,212,0.15);color:#67e8f9;border:1px solid rgba(6,182,212,0.25);" id="tab-overview" onclick="switchTab('overview')">Overview</button>
                 <button class="px-4 py-1.5 rounded-lg text-xs font-semibold transition-colors" style="color:#7d8590;" id="tab-connections" onclick="switchTab('connections')">Active Connections</button>
                 <button class="px-4 py-1.5 rounded-lg text-xs font-semibold transition-colors" style="color:#7d8590;" id="tab-eventlog" onclick="switchTab('eventlog')">Activity Log</button>
            </div>
            <div id="tab-content-overview" class="p-5 overflow-y-auto flex-1">
                 <div id="system-stats-content">
                    <div class="text-center py-10" style="color:#7d8590;"><i class="bi bi-arrow-repeat animate-spin me-2 text-2xl"></i><br>Loading system statistics...</div>
                 </div>
            </div>
            <div id="tab-content-connections" class="p-5 overflow-y-auto flex-1 hidden">
                <div class="mb-3 flex items-center gap-2">
                    <label class="text-xs font-semibold" style="color:#7d8590;">Filter:</label>
                    <select id="connectionFilter" class="rounded-lg px-3 py-1.5 text-xs outline-none" style="background:rgba(255,255,255,0.05);border:1px solid rgba(255,255,255,0.1);color:#c9d1d9;">
                        <option value="all">All Connections</option>
                        <option value="ESTABLISHED">Established</option>
                        <option value="LISTEN">Listening</option>
                    </select>
                </div>
                <div id="active-connections-content">
                     <div class="text-center py-10" style="color:#7d8590;"><i class="bi bi-arrow-repeat animate-spin me-2 text-2xl"></i><br>Loading active connections...</div>
                </div>
            </div>
            <div id="tab-content-eventlog" class="p-4 sm:p-5 overflow-y-auto flex-1 hidden space-y-3">
                 <div class="flex flex-wrap items-center gap-2">
                     <select id="auditActionFilter" onchange="fetchAuditLogs()" class="rounded-lg px-2.5 py-1.5 text-xs outline-none" style="background:rgba(255,255,255,0.06);border:1px solid rgba(255,255,255,0.12);color:#e2e8f0;">
                         <option value="all" class="bg-slate-900">All Actions</option>
                         <option value="LOGIN" class="bg-slate-900">Login</option>
                         <option value="LOGOUT" class="bg-slate-900">Logout</option>
                         <option value="UPLOAD" class="bg-slate-900">Upload</option>
                         <option value="DOWNLOAD" class="bg-slate-900">Download</option>
                         <option value="CREATE_FOLDER" class="bg-slate-900">Create Folder</option>
                         <option value="RENAME" class="bg-slate-900">Rename</option>
                         <option value="MOVE" class="bg-slate-900">Move</option>
                         <option value="DELETE" class="bg-slate-900">Delete</option>
                         <option value="LINK" class="bg-slate-900">Links</option>
                     </select>
                     <input type="text" id="auditSearchInput" oninput="clearTimeout(window._auditSearchTimer); window._auditSearchTimer = setTimeout(() => fetchAuditLogs(), 250);" placeholder="Filter by IP, file, or details..." class="flex-1 min-w-[150px] rounded-lg px-3 py-1.5 text-xs outline-none" style="background:rgba(255,255,255,0.05);border:1px solid rgba(255,255,255,0.12);color:#e2e8f0;">
                     <span id="auditTotalBadge" class="text-[11px] font-mono text-slate-400"></span>
                     <button type="button" onclick="fetchAuditLogs()" class="px-2.5 py-1.5 rounded-lg text-xs font-semibold bg-white/5 hover:bg-white/10 text-slate-200 border border-white/10 transition-colors" title="Refresh"><i class="bi bi-arrow-clockwise"></i></button>
                     <button type="button" onclick="clearAuditLogs()" class="px-2.5 py-1.5 rounded-lg text-xs font-semibold bg-rose-500/15 hover:bg-rose-500/25 text-rose-300 border border-rose-500/30 transition-colors" title="Clear logs"><i class="bi bi-trash"></i></button>
                 </div>
                 <div id="event-log-content">
                    <div class="text-center py-10 text-xs" style="color:#7d8590;"><i class="bi bi-arrow-repeat animate-spin me-2 text-2xl"></i><br>Loading activity log...</div>
                </div>
            </div>
        </div>
        <div class="modal-footer flex justify-end gap-3 rounded-b-2xl">
            <button type="button" class="modal-btn-cancel" onclick="closeModal('systemStatsModal')">Close</button>
        </div>
    </div>
</div>

<!-- Network Config Modal -->
<div id="networkConfigModal" class="fixed inset-0 bg-black/50 z-[1060] hidden justify-center items-center backdrop-blur-sm px-4 opacity-0 transition-opacity duration-300">
    <div class="modal-glass rounded-2xl w-full max-w-4xl flex flex-col max-h-[90vh] scale-95 transition-transform duration-300 transform">
        <div class="modal-header flex justify-between items-center rounded-t-2xl">
             <h5 class="font-semibold flex items-center gap-2 text-slate-200"><i class="bi bi-ethernet text-base" style="color:#f59e0b;"></i>Network Configuration</h5>
             <button type="button" class="text-slate-400 hover:text-white transition-colors" onclick="closeModal('networkConfigModal')"><i class="bi bi-x-lg text-sm"></i></button>
        </div>
        <div class="p-5 overflow-y-auto" id="network-config-content">
            <div class="text-center py-10" style="color:#7d8590;"><i class="bi bi-arrow-repeat animate-spin me-2 text-2xl"></i><br>Loading network configuration...</div>
        </div>
        <div class="modal-footer flex justify-end gap-3 rounded-b-2xl">
             <button type="button" class="modal-btn-cancel" onclick="closeModal('networkConfigModal')">Close</button>
        </div>
    </div>
</div>

<!-- Share Link Modal -->
<div id="shareLinkModal" class="fixed inset-0 bg-black/50 z-[1060] hidden justify-center items-center backdrop-blur-sm px-4 opacity-0 transition-opacity duration-300">
  <div class="modal-glass rounded-2xl w-full max-w-md flex flex-col max-h-[92vh] scale-95 transition-transform duration-300 transform">
    <div class="modal-header flex justify-between items-center rounded-t-2xl">
      <h5 class="font-semibold flex items-center gap-2 text-slate-200"><i class="bi bi-share-fill text-base" style="color:#14b8a6;"></i>Share File Link</h5>
      <button type="button" class="text-slate-400 hover:text-white transition-colors" onclick="closeModal('shareLinkModal')"><i class="bi bi-x-lg text-sm"></i></button>
    </div>
    <div class="modal-body overflow-y-auto space-y-3.5">
      <div class="flex items-center gap-2 px-3 py-2 rounded-xl bg-white/[0.04] border border-white/10 text-xs text-slate-200">
          <i class="bi bi-file-earmark-arrow-down text-teal-400 shrink-0 text-sm"></i>
          <span id="shareTargetDisplay" class="font-medium truncate"></span>
      </div>
      <div>
          <label class="modal-label" for="linkExpiryDate">Valid Until (Date & Time)</label>
          <div class="modal-input-group">
              <span class="group-icon" style="color:#14b8a6;"><i class="bi bi-clock-history text-sm"></i></span>
              <input type="datetime-local" id="linkExpiryDate" style="color-scheme:dark;" title="Leave empty for unlimited access">
              <button type="button" onclick="setShareExpiryPreset('share', 'unlimited')" class="px-3 text-xs font-bold hover:opacity-80 transition-opacity border-l shrink-0" style="color:#14b8a6;border-color:rgba(255,255,255,0.08);" title="Clear to make Unlimited">Unlimited</button>
          </div>
          <div id="shareExpiryPresets" class="flex flex-wrap items-center gap-1.5 mt-2">
              <button type="button" data-preset="1h" onclick="setShareExpiryPreset('share', '1h')" class="px-2.5 py-1 rounded-lg text-[11px] font-semibold border bg-white/5 text-slate-400 border-white/10 hover:bg-white/10 transition-colors">1h</button>
              <button type="button" data-preset="6h" onclick="setShareExpiryPreset('share', '6h')" class="px-2.5 py-1 rounded-lg text-[11px] font-semibold border bg-white/5 text-slate-400 border-white/10 hover:bg-white/10 transition-colors">6h</button>
              <button type="button" data-preset="24h" onclick="setShareExpiryPreset('share', '24h')" class="px-2.5 py-1 rounded-lg text-[11px] font-semibold border bg-white/5 text-slate-400 border-white/10 hover:bg-white/10 transition-colors">24h</button>
              <button type="button" data-preset="3d" onclick="setShareExpiryPreset('share', '3d')" class="px-2.5 py-1 rounded-lg text-[11px] font-semibold border bg-white/5 text-slate-400 border-white/10 hover:bg-white/10 transition-colors">3d</button>
              <button type="button" data-preset="7d" onclick="setShareExpiryPreset('share', '7d')" class="px-2.5 py-1 rounded-lg text-[11px] font-semibold border bg-white/5 text-slate-400 border-white/10 hover:bg-white/10 transition-colors">7d</button>
              <button type="button" data-preset="unlimited" onclick="setShareExpiryPreset('share', 'unlimited')" class="px-2.5 py-1 rounded-lg text-[11px] font-semibold border bg-teal-500/20 text-teal-300 border-teal-500/40 transition-colors">Unlimited</button>
          </div>
      </div>
      <div class="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
          <div>
              <label class="modal-label" for="linkPasswordInput">Password (Optional)</label>
              <div class="modal-input-group">
                  <span class="group-icon" style="color:#a78bfa;"><i class="bi bi-lock-fill text-xs"></i></span>
                  <input type="password" id="linkPasswordInput" placeholder="None" autocomplete="new-password" class="text-xs">
                  <button type="button" onclick="toggleLinkPasswordVis('linkPasswordInput', this)" class="px-2.5 border-l text-slate-400 hover:text-white transition-colors shrink-0" style="border-color:rgba(255,255,255,0.08);" title="Show/hide password">
                      <i class="bi bi-eye text-xs"></i>
                  </button>
              </div>
          </div>
          <div>
              <label class="modal-label" for="linkMaxDownloadsInput">Max Downloads</label>
              <div class="modal-input-group">
                  <span class="group-icon" style="color:#38bdf8;"><i class="bi bi-download text-xs"></i></span>
                  <input type="number" id="linkMaxDownloadsInput" min="1" step="1" placeholder="Unlimited" class="text-xs">
              </div>
          </div>
      </div>
      <button type="button" id="generateShareLinkBtn" onclick="generateSharedLinkFromModal(false)" class="w-full py-2.5 px-4 rounded-xl text-xs font-semibold text-white flex items-center justify-center gap-2 transition-all hover:opacity-95" style="background:linear-gradient(135deg,#0d9488,#14b8a6);box-shadow:0 4px 14px rgba(20,184,166,0.28);">
          <i class="bi bi-link-45deg text-base"></i><span>Generate Share Link</span>
      </button>
      <div id="shareLinkFeedbackBanner" class="hidden"></div>
      <div id="shareLinkResultBox" class="hidden space-y-3 pt-1 border-t border-white/10">
          <div class="space-y-1.5">
              <label class="modal-label !mb-0" for="shareLinkInput">Generated Share URL</label>
              <div class="modal-input-group">
                  <input type="text" id="shareLinkInput" class="font-mono text-xs" style="color:#c9d1d9;" readonly>
                  <button class="px-3 border-l flex-shrink-0 hover:opacity-80 transition-opacity" style="color:#38bdf8;border-color:rgba(255,255,255,0.08);" type="button" onclick="generateSharedLinkFromModal(true)" title="Generate new token">
                    <i id="regenShareLinkIcon" class="bi bi-arrow-repeat text-sm"></i>
                  </button>
                  <button class="px-3.5 border-l flex-shrink-0 hover:opacity-80 transition-opacity" style="color:#14b8a6;border-color:rgba(255,255,255,0.08);" type="button" id="copyShareLinkBtn" title="Copy to clipboard">
                    <i class="bi bi-clipboard-fill text-sm"></i>
                  </button>
              </div>
          </div>
          <div class="flex flex-col items-center justify-center">
              <p class="text-[11px] font-semibold mb-1.5" style="color:#94a3b8;">Scan QR Code</p>
              <div id="shareQRCode" class="rounded-xl p-2 items-center justify-center" style="width:152px;height:152px;display:none;background:#ffffff;border:1px solid rgba(255,255,255,0.15);"></div>
          </div>
      </div>
    </div>
    <div class="modal-footer flex justify-end gap-3 rounded-b-2xl">
      <button type="button" class="modal-btn-cancel" onclick="closeModal('shareLinkModal')">Close</button>
    </div>
  </div>
</div>

<!-- Share Upload Link Modal -->
<div id="shareUploadLinkModal" class="fixed inset-0 bg-black/50 z-[1060] hidden justify-center items-center backdrop-blur-sm px-4 opacity-0 transition-opacity duration-300">
  <div class="modal-glass rounded-2xl w-full max-w-md flex flex-col max-h-[92vh] scale-95 transition-transform duration-300 transform">
    <div class="modal-header flex justify-between items-center rounded-t-2xl">
      <h5 class="font-semibold flex items-center gap-2 text-slate-200"><i class="bi bi-cloud-arrow-up-fill text-base" style="color:#10b981;"></i>Share Upload Link</h5>
      <button type="button" class="text-slate-400 hover:text-white transition-colors" onclick="closeModal('shareUploadLinkModal')"><i class="bi bi-x-lg text-sm"></i></button>
    </div>
    <div class="modal-body overflow-y-auto space-y-3.5">
      <div class="flex items-center gap-2 px-3 py-2 rounded-xl bg-white/[0.04] border border-white/10 text-xs text-slate-200">
          <i class="bi bi-folder2-open text-emerald-400 shrink-0 text-sm"></i>
          <span class="text-slate-400 shrink-0">Destination:</span>
          <span id="shareUploadTargetDisplay" class="font-medium truncate"></span>
      </div>
      <div>
          <label class="modal-label" for="uploadLinkExpiryDate">Valid Until (Date & Time)</label>
          <div class="modal-input-group">
              <span class="group-icon" style="color:#10b981;"><i class="bi bi-clock-history text-sm"></i></span>
              <input type="datetime-local" id="uploadLinkExpiryDate" style="color-scheme:dark;" title="Leave empty for unlimited access">
              <button type="button" onclick="setShareExpiryPreset('upload', 'unlimited')" class="px-3 text-xs font-bold hover:opacity-80 transition-opacity border-l shrink-0" style="color:#10b981;border-color:rgba(255,255,255,0.08);" title="Clear to make Unlimited">Unlimited</button>
          </div>
          <div id="uploadExpiryPresets" class="flex flex-wrap items-center gap-1.5 mt-2">
              <button type="button" data-preset="1h" onclick="setShareExpiryPreset('upload', '1h')" class="px-2.5 py-1 rounded-lg text-[11px] font-semibold border bg-white/5 text-slate-400 border-white/10 hover:bg-white/10 transition-colors">1h</button>
              <button type="button" data-preset="6h" onclick="setShareExpiryPreset('upload', '6h')" class="px-2.5 py-1 rounded-lg text-[11px] font-semibold border bg-white/5 text-slate-400 border-white/10 hover:bg-white/10 transition-colors">6h</button>
              <button type="button" data-preset="24h" onclick="setShareExpiryPreset('upload', '24h')" class="px-2.5 py-1 rounded-lg text-[11px] font-semibold border bg-white/5 text-slate-400 border-white/10 hover:bg-white/10 transition-colors">24h</button>
              <button type="button" data-preset="3d" onclick="setShareExpiryPreset('upload', '3d')" class="px-2.5 py-1 rounded-lg text-[11px] font-semibold border bg-white/5 text-slate-400 border-white/10 hover:bg-white/10 transition-colors">3d</button>
              <button type="button" data-preset="7d" onclick="setShareExpiryPreset('upload', '7d')" class="px-2.5 py-1 rounded-lg text-[11px] font-semibold border bg-white/5 text-slate-400 border-white/10 hover:bg-white/10 transition-colors">7d</button>
              <button type="button" data-preset="unlimited" onclick="setShareExpiryPreset('upload', 'unlimited')" class="px-2.5 py-1 rounded-lg text-[11px] font-semibold border bg-emerald-500/20 text-emerald-300 border-emerald-500/40 transition-colors">Unlimited</button>
          </div>
      </div>
      <div>
          <label class="modal-label" for="uploadLinkPasswordInput">Password (Optional)</label>
          <div class="modal-input-group">
              <span class="group-icon" style="color:#a78bfa;"><i class="bi bi-lock-fill text-xs"></i></span>
              <input type="password" id="uploadLinkPasswordInput" placeholder="Leave blank for open upload" autocomplete="new-password" class="text-xs">
              <button type="button" onclick="toggleLinkPasswordVis('uploadLinkPasswordInput', this)" class="px-2.5 border-l text-slate-400 hover:text-white transition-colors shrink-0" style="border-color:rgba(255,255,255,0.08);" title="Show/hide password">
                  <i class="bi bi-eye text-xs"></i>
              </button>
          </div>
      </div>
      <button type="button" id="generateUploadLinkBtn" onclick="generateSharedUploadLinkFromModal(false)" class="w-full py-2.5 px-4 rounded-xl text-xs font-semibold text-white flex items-center justify-center gap-2 transition-all hover:opacity-95" style="background:linear-gradient(135deg,#059669,#10b981);box-shadow:0 4px 14px rgba(16,185,129,0.28);">
          <i class="bi bi-link-45deg text-base"></i><span>Generate Upload Link</span>
      </button>
      <div id="shareUploadLinkFeedbackBanner" class="hidden"></div>
      <div id="shareUploadLinkResultBox" class="hidden space-y-3 pt-1 border-t border-white/10">
          <div class="space-y-1.5">
              <label class="modal-label !mb-0" for="shareUploadLinkInput">Generated Upload URL</label>
              <div class="modal-input-group">
                  <input type="text" id="shareUploadLinkInput" class="font-mono text-xs" style="color:#c9d1d9;" readonly>
                  <button class="px-3 border-l flex-shrink-0 hover:opacity-80 transition-opacity" style="color:#38bdf8;border-color:rgba(255,255,255,0.08);" type="button" onclick="generateSharedUploadLinkFromModal(true)" title="Generate new link">
                    <i id="regenUploadLinkIcon" class="bi bi-arrow-repeat text-sm"></i>
                  </button>
                  <button class="px-3.5 border-l flex-shrink-0 hover:opacity-80 transition-opacity" style="color:#10b981;border-color:rgba(255,255,255,0.08);" type="button" id="copyShareUploadLinkBtn" title="Copy to clipboard">
                    <i class="bi bi-clipboard-fill text-sm"></i>
                  </button>
              </div>
          </div>
          <div class="flex flex-col items-center justify-center">
              <p class="text-[11px] font-semibold mb-1.5" style="color:#94a3b8;">Scan QR Code</p>
              <div id="shareUploadQRCode" class="rounded-xl p-2 items-center justify-center" style="width:152px;height:152px;display:none;background:#ffffff;border:1px solid rgba(255,255,255,0.15);"></div>
          </div>
      </div>
    </div>
    <div class="modal-footer flex justify-end gap-3 rounded-b-2xl">
      <button type="button" class="modal-btn-cancel" onclick="closeModal('shareUploadLinkModal')">Close</button>
    </div>
  </div>
</div>

<!-- Edit Mode PIN Modal -->
<div id="editModePinModal" class="fixed inset-0 bg-black/50 z-[2000] hidden justify-center items-center backdrop-blur-sm px-4 opacity-0 transition-opacity duration-300">
  <div class="modal-glass rounded-2xl w-full max-w-sm flex flex-col scale-95 transition-transform duration-300 transform">
    <div class="modal-header flex justify-between items-center rounded-t-2xl">
      <h5 class="font-semibold flex items-center gap-2 text-slate-200 text-sm"><i class="bi bi-shield-lock-fill" style="color:#5865f2;"></i>Enter PIN</h5>
      <button type="button" class="text-slate-400 hover:text-white transition-colors" onclick="closeEditModePinModal()"><i class="bi bi-x-lg text-sm"></i></button>
    </div>
    <div class="modal-body space-y-3">
      <p class="text-xs" style="color:#7d8590;">Please enter the Edit PIN to activate Edit Mode.</p>
      <div class="modal-input-group">
          <span class="group-icon"><i class="bi bi-key-fill text-sm"></i></span>
          <input type="password" id="editModePinInput" class="text-center font-bold tracking-[0.4em]" placeholder="••••" required>
      </div>
    </div>
    <div class="modal-footer flex justify-end gap-3 rounded-b-2xl">
      <button type="button" class="modal-btn-cancel" onclick="closeEditModePinModal()">Cancel</button>
      <button type="button" id="btnSubmitEditModePin" class="modal-btn-primary" style="background:linear-gradient(135deg,#5865f2,#818cf8);box-shadow:0 4px 15px rgba(88,101,242,0.3);">Submit</button>
    </div>
  </div>
</div>

<!-- Custom Confirm Modal -->
<div id="customConfirmModal" class="fixed inset-0 bg-black/55 z-[2000] hidden justify-center items-center backdrop-blur-sm px-4 opacity-0 transition-opacity duration-300">
  <div class="modal-glass rounded-2xl w-full max-w-sm flex flex-col scale-95 transition-transform duration-300 transform">
    <div class="modal-header flex justify-between items-center rounded-t-2xl">
      <h5 class="font-semibold flex items-center gap-2 text-slate-200 text-sm"><i class="bi bi-question-circle-fill" style="color:#eab308;"></i>Confirmation</h5>
      <button type="button" class="text-slate-400 hover:text-white transition-colors" onclick="closeModal('customConfirmModal')"><i class="bi bi-x-lg text-sm"></i></button>
    </div>
    <div class="modal-body space-y-3 overflow-hidden">
      <p id="customConfirmMessage" class="text-sm font-medium break-words leading-relaxed" style="color:#c9d1d9;overflow-wrap:anywhere;word-break:break-word;"></p>
    </div>
    <div class="modal-footer flex justify-end gap-3 rounded-b-2xl">
      <button type="button" class="modal-btn-cancel" onclick="closeModal('customConfirmModal')">Cancel</button>
      <button type="button" id="customConfirmYesBtn" class="modal-btn-primary" style="background:linear-gradient(135deg,#ef4444,#f87171);box-shadow:0 4px 15px rgba(239,68,68,0.3);" onclick="executeCustomConfirm()">Yes, Delete</button>
    </div>
  </div>
</div>
<script>
    let customConfirmPendingForm = null;
    let customConfirmPendingCallback = null;
    function showCustomConfirm(message, formOrCallback, confirmLabel = 'Yes, Delete') {
        customConfirmPendingForm = (typeof formOrCallback === 'function') ? null : formOrCallback;
        customConfirmPendingCallback = (typeof formOrCallback === 'function') ? formOrCallback : null;
        document.getElementById('customConfirmMessage').textContent = message;
        const yesBtn = document.getElementById('customConfirmYesBtn');
        if (yesBtn) yesBtn.textContent = confirmLabel;
        openModal('customConfirmModal');
    }
    function executeCustomConfirm() {
        const fn = customConfirmPendingCallback;
        const form = customConfirmPendingForm;
        customConfirmPendingCallback = null;
        customConfirmPendingForm = null;
        closeModal('customConfirmModal');
        if (fn) { fn(); }
        else if (form) { form.submit(); }
    }
</script>

<!-- Global Recursive Search Modal -->
<div id="globalSearchModal" class="fixed inset-0 bg-black/60 z-[1070] hidden justify-center items-start pt-14 sm:pt-20 backdrop-blur-sm px-4 opacity-0 transition-opacity duration-300">
  <div class="modal-glass rounded-2xl w-full max-w-2xl flex flex-col max-h-[82vh] scale-95 transition-transform duration-300 transform">
    <div class="p-3.5 border-b border-white/10 flex items-center gap-2.5">
      <i class="bi bi-search text-sky-400 text-base pl-1"></i>
      <input type="text" id="globalSearchInput" placeholder="Ketik min. 2 huruf (atau Enter) untuk cari di semua folder..." autocomplete="off" class="flex-1 bg-transparent border-0 outline-none text-sm text-slate-100 placeholder-slate-500">
      <span id="globalSearchCount" class="text-[11px] font-mono text-slate-400 hidden sm:inline shrink-0"></span>
      <button type="button" onclick="runGlobalSearch(document.getElementById('globalSearchInput').value, true)" class="text-slate-400 hover:text-sky-300 transition-colors px-1.5" title="Refresh search index" aria-label="Refresh index"><i class="bi bi-arrow-clockwise text-sm"></i></button>
      <button type="button" class="text-slate-400 hover:text-white transition-colors px-1.5" onclick="closeModal('globalSearchModal')" aria-label="Close"><i class="bi bi-x-lg text-sm"></i></button>
    </div>
    <div id="globalSearchResults" class="p-3 overflow-y-auto flex-1 space-y-1.5 min-h-[200px]">
      <div class="text-center py-12 text-slate-400">
        <i class="bi bi-folder2-open text-3xl text-slate-600 block mb-2"></i>
        <p class="text-xs sm:text-sm text-slate-300 font-medium">Type at least 2 characters to search recursively</p>
        <p class="text-[11px] text-slate-500 mt-1">Uses an in-memory fast index across all subfolders. Press <kbd class="px-1.5 py-0.5 rounded bg-white/10 text-slate-300 font-mono">Esc</kbd> to close.</p>
      </div>
    </div>
  </div>
</div>

<script>
    window._globalSearchTimer = null;
    window._globalSearchAbort = null;

    window.openGlobalSearchModal = function(prefill) {
        openModal('globalSearchModal');
        const input = document.getElementById('globalSearchInput');
        if (input) {
            if (typeof prefill === 'string') input.value = prefill;
            setTimeout(() => {
                input.focus();
                input.select();
                if (input.value.trim().length >= 2) runGlobalSearch(input.value.trim(), false);
            }, 80);
        }
    };

    function _escSearchHtml(s) {
        return String(s || '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
    }

    function runGlobalSearch(query, forceRefresh = false) {
        const container = document.getElementById('globalSearchResults');
        const countEl = document.getElementById('globalSearchCount');
        if (!container) return;
        const q = String(query || '').trim();
        if (window._globalSearchAbort) {
            try { window._globalSearchAbort.abort(); } catch (_) {}
            window._globalSearchAbort = null;
        }
        if (!q) {
            if (countEl) countEl.textContent = '';
            container.innerHTML = `
                <div class="text-center py-12 text-slate-400">
                    <i class="bi bi-folder2-open text-3xl text-slate-600 block mb-2"></i>
                    <p class="text-xs sm:text-sm text-slate-300 font-medium">Type at least 2 characters to search recursively</p>
                    <p class="text-[11px] text-slate-500 mt-1">Press Enter to search a 1-character keyword.</p>
                </div>`;
            return;
        }
        container.innerHTML = '<div class="text-center py-10 text-slate-400 text-xs"><i class="bi bi-arrow-repeat animate-spin text-xl block mb-2"></i>' + (forceRefresh ? 'Refreshing index & searching...' : 'Searching...') + '</div>';
        const controller = new AbortController();
        window._globalSearchAbort = controller;
        const qs = new URLSearchParams({ q: q });
        if (forceRefresh) qs.set('refresh', '1');

        fetch('/api/search?' + qs.toString(), { cache: 'no-store', credentials: 'same-origin', signal: controller.signal })
            .then(async r => {
                const raw = await r.text();
                let data = null;
                try { data = JSON.parse(raw); } catch (_) { data = null; }
                if (!data) throw new Error(`HTTP ${r.status}`);
                return data;
            })
            .then(data => {
                if (!data.success) {
                    container.innerHTML = `<div class="p-3 rounded-xl bg-rose-500/15 border border-rose-500/30 text-rose-300 text-xs text-center">${_escSearchHtml(data.message || 'Search error')}</div>`;
                    return;
                }
                const items = data.results || [];
                const msTag = (typeof data.elapsed_ms === 'number') ? ` (${data.elapsed_ms}ms)` : '';
                if (countEl) {
                    countEl.textContent = (data.truncated ? `${items.length}/${data.total_found}+` : `${items.length} match`) + msTag;
                }
                if (items.length === 0) {
                    container.innerHTML = `
                        <div class="text-center py-12 text-slate-400">
                            <i class="bi bi-search text-3xl text-slate-600 block mb-2"></i>
                            <p class="text-sm font-medium text-slate-300">No matches for "${_escSearchHtml(q)}"</p>
                            <p class="text-xs text-slate-500 mt-1">Try a shorter filename or click Refresh if a file was just added externally.</p>
                        </div>`;
                    return;
                }
                const partialNotice = data.partial_index
                    ? '<div class="px-3 py-1.5 rounded-lg bg-amber-500/10 border border-amber-500/25 text-amber-300 text-[11px] mb-2">Index capped for speed (large storage). Narrow your search term if needed.</div>'
                    : '';
                container.innerHTML = partialNotice + items.map(item => {
                    const encodedRel = item.rel_path.split('/').map(encodeURIComponent).join('/');
                    const encodedParent = item.parent_path ? item.parent_path.split('/').map(encodeURIComponent).join('/') : '';
                    const folderHref = '/' + (item.is_dir ? encodedRel : encodedParent);
                    const locLabel = item.parent_path ? '/' + item.parent_path : '/';
                    const iconHtml = item.is_dir
                        ? '<i class="bi bi-folder-fill text-amber-400 text-base shrink-0"></i>'
                        : '<i class="bi bi-file-earmark-text text-sky-400 text-base shrink-0"></i>';
                    const dlBtn = item.is_dir
                        ? ''
                        : `<a href="/${encodedRel}" class="px-2 py-1 rounded-lg text-[11px] font-semibold bg-sky-500/15 hover:bg-sky-500/25 text-sky-300 border border-sky-500/30 transition-colors no-underline shrink-0" title="Download file"><i class="bi bi-download"></i></a>`;
                    return `
                        <div class="flex items-center justify-between gap-2 p-2.5 rounded-xl bg-white/[0.03] hover:bg-white/[0.07] border border-white/5 transition-colors">
                            <a href="${folderHref}" class="flex items-center gap-2.5 min-w-0 flex-1 no-underline">
                                ${iconHtml}
                                <div class="min-w-0 flex-1">
                                    <div class="text-xs sm:text-sm font-medium text-slate-100 truncate">${_escSearchHtml(item.name)}</div>
                                    <div class="text-[11px] text-slate-400 font-mono truncate">${_escSearchHtml(locLabel)}</div>
                                </div>
                            </a>
                            <div class="flex items-center gap-2 shrink-0">
                                <span class="text-[10px] font-semibold px-1.5 py-0.5 rounded bg-white/5 text-slate-300 border border-white/10 hidden sm:inline">${_escSearchHtml(item.file_type)}</span>
                                <span class="text-[11px] font-mono text-slate-400 hidden sm:inline">${_escSearchHtml(item.size_formatted)}</span>
                                ${dlBtn}
                                <a href="${folderHref}" class="px-2 py-1 rounded-lg text-[11px] font-semibold bg-white/5 hover:bg-white/15 text-slate-200 border border-white/10 transition-colors no-underline" title="${item.is_dir ? 'Open folder' : 'Open containing folder'}">
                                    <i class="bi bi-folder2-open"></i>
                                </a>
                            </div>
                        </div>`;
                }).join('');
            })
            .catch(err => {
                if (err && err.name === 'AbortError') return;
                container.innerHTML = '<div class="p-3 rounded-xl bg-rose-500/15 border border-rose-500/30 text-rose-300 text-xs text-center">Failed to connect to search API.</div>';
            });
    }
    window.runGlobalSearch = runGlobalSearch;

    document.addEventListener('DOMContentLoaded', () => {
        const gsInput = document.getElementById('globalSearchInput');
        if (gsInput) {
            gsInput.addEventListener('input', () => {
                clearTimeout(window._globalSearchTimer);
                const val = gsInput.value.trim();
                if (!val) {
                    runGlobalSearch('');
                    return;
                }
                if (val.length < 2) {
                    const container = document.getElementById('globalSearchResults');
                    if (container) {
                        container.innerHTML = '<div class="text-center py-10 text-slate-400 text-xs">Type 1 more character, or press <kbd class="px-1.5 py-0.5 rounded bg-white/10 text-slate-200 font-mono">Enter</kbd> to search.</div>';
                    }
                    return;
                }
                window._globalSearchTimer = setTimeout(() => runGlobalSearch(val, false), 300);
            });
            gsInput.addEventListener('keydown', (e) => {
                if (e.key === 'Enter') {
                    e.preventDefault();
                    clearTimeout(window._globalSearchTimer);
                    runGlobalSearch(gsInput.value.trim(), false);
                }
            });
        }
        document.addEventListener('keydown', (e) => {
            if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
                e.preventDefault();
                openGlobalSearchModal();
            } else if (e.key === 'Escape') {
                const gsModal = document.getElementById('globalSearchModal');
                if (gsModal && !gsModal.classList.contains('hidden')) {
                    closeModal('globalSearchModal');
                }
            }
        });
    });
</script>

<!-- Active Links Manager Modal -->
<div id="activeLinksModal" class="fixed inset-0 bg-black/60 z-[1060] hidden justify-center items-center backdrop-blur-sm px-3 sm:px-4 opacity-0 transition-opacity duration-300">
  <div class="modal-glass rounded-2xl w-full max-w-3xl flex flex-col max-h-[90vh] scale-95 transition-transform duration-300 transform">
    <div class="modal-header flex justify-between items-center rounded-t-2xl">
      <h5 class="font-semibold flex items-center gap-2 text-slate-200 text-sm sm:text-base">
        <i class="bi bi-link-45deg text-lg" style="color:#14b8a6;"></i>
        <span>Active Links Manager</span>
      </h5>
      <button type="button" class="text-slate-400 hover:text-white transition-colors" onclick="closeModal('activeLinksModal')">
        <i class="bi bi-x-lg text-sm"></i>
      </button>
    </div>

    <!-- Filter Tabs & Bulk Actions -->
    <div class="flex flex-wrap items-center justify-between gap-2 px-4 py-2.5 shrink-0" style="background:rgba(0,0,0,0.22);border-bottom:1px solid rgba(255,255,255,0.06);">
      <div class="flex items-center gap-1.5">
        <button type="button" id="linksTabAll" onclick="setLinksFilter('all')" class="px-3 py-1 rounded-lg text-xs font-semibold transition-colors bg-teal-500/20 text-teal-300 border border-teal-500/30">All (<span id="linksCountAll">0</span>)</button>
        <button type="button" id="linksTabUpload" onclick="setLinksFilter('upload')" class="px-3 py-1 rounded-lg text-xs font-semibold transition-colors text-slate-400 hover:text-white border border-transparent">Upload (<span id="linksCountUpload">0</span>)</button>
        <button type="button" id="linksTabShare" onclick="setLinksFilter('share')" class="px-3 py-1 rounded-lg text-xs font-semibold transition-colors text-slate-400 hover:text-white border border-transparent">Share (<span id="linksCountShare">0</span>)</button>
      </div>
      <div class="flex items-center gap-1.5">
        {% if is_admin %}
        <button type="button" onclick="bulkLinksAction('clear_expired')" class="px-2.5 py-1 rounded-lg text-xs font-medium bg-amber-500/15 hover:bg-amber-500/25 text-amber-300 border border-amber-500/25 transition-colors flex items-center gap-1" title="Remove expired and already-used links">
          <i class="bi bi-broom"></i><span>Clear Expired</span>
        </button>
        <button type="button" onclick="bulkLinksAction('reset_all')" class="px-2.5 py-1 rounded-lg text-xs font-medium bg-rose-500/15 hover:bg-rose-500/25 text-rose-300 border border-rose-500/25 transition-colors flex items-center gap-1" title="Delete all links including Unlimited">
          <i class="bi bi-trash3"></i><span>Reset All</span>
        </button>
        {% endif %}
        <button type="button" onclick="fetchActiveLinks()" class="px-2.5 py-1 rounded-lg text-xs font-medium bg-white/5 hover:bg-white/10 text-slate-300 border border-white/10 transition-colors" title="Refresh">
          <i class="bi bi-arrow-clockwise"></i>
        </button>
      </div>
    </div>

    <!-- Links List Container -->
    <div id="activeLinksContent" class="p-4 overflow-y-auto flex-1 space-y-3">
      <div class="text-center py-10 text-slate-400 text-xs">
        <i class="bi bi-arrow-repeat animate-spin text-2xl block mb-2"></i>
        Loading links...
      </div>
    </div>

    <div class="modal-footer flex justify-between items-center rounded-b-2xl">
      <span id="activeLinksFeedback" class="text-xs text-teal-300 font-medium truncate pr-2"></span>
      <button type="button" class="modal-btn-cancel" onclick="closeModal('activeLinksModal')">Close</button>
    </div>
  </div>
</div>
<script>
    let _activeLinksCache = { upload_links: [], share_links: [], active_count: 0 };
    let _activeLinksFilter = 'all';

    function _escapeLinkHtml(str) {
        return String(str || '')
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;')
            .replace(/'/g, '&#39;');
    }

    function updateLinksBadges(count) {
        const sb = document.getElementById('sidebarActiveLinksBadge');
        const mb = document.getElementById('mobileActiveLinksBadge');
        [sb, mb].forEach(el => {
            if (!el) return;
            el.textContent = count;
            if (count > 0) el.classList.remove('hidden');
            else el.classList.add('hidden');
        });
    }

    function showLinksFeedback(msg, isError = false) {
        const el = document.getElementById('activeLinksFeedback');
        if (!el) return;
        el.textContent = msg;
        el.className = isError ? 'text-xs text-rose-400 font-medium truncate pr-2' : 'text-xs text-teal-300 font-medium truncate pr-2';
        clearTimeout(window._linksFeedbackTimer);
        window._linksFeedbackTimer = setTimeout(() => { el.textContent = ''; }, 4000);
    }

    window.setLinksFilter = function(filter) {
        _activeLinksFilter = filter;
        const tabMap = { all: 'linksTabAll', upload: 'linksTabUpload', share: 'linksTabShare' };
        Object.keys(tabMap).forEach(k => {
            const btn = document.getElementById(tabMap[k]);
            if (!btn) return;
            if (k === filter) {
                btn.className = 'px-3 py-1 rounded-lg text-xs font-semibold transition-colors bg-teal-500/20 text-teal-300 border border-teal-500/30';
            } else {
                btn.className = 'px-3 py-1 rounded-lg text-xs font-semibold transition-colors text-slate-400 hover:text-white border border-transparent';
            }
        });
        renderActiveLinksList();
    };

    window.fetchActiveLinks = function(badgeOnly = false) {
        const container = document.getElementById('activeLinksContent');
        if (!badgeOnly && container && !_activeLinksCache.loaded) {
            container.innerHTML = '<div class="text-center py-10 text-slate-400 text-xs"><i class="bi bi-arrow-repeat animate-spin text-2xl block mb-2"></i>Loading links...</div>';
        }
        fetch('/api/links?t=' + Date.now(), { cache: 'no-store' })
            .then(r => r.json())
            .then(data => {
                if (!data.success) return;
                _activeLinksCache = { ...data, loaded: true };
                updateLinksBadges(data.active_count || 0);
                if (!badgeOnly) renderActiveLinksList();
            })
            .catch(err => {
                if (!badgeOnly && container) {
                    container.innerHTML = '<div class="text-center py-8 text-rose-400 text-xs">Failed to load links.</div>';
                }
            });
    };

    function renderActiveLinksList() {
        const container = document.getElementById('activeLinksContent');
        if (!container) return;

        const uList = _activeLinksCache.upload_links || [];
        const sList = _activeLinksCache.share_links || [];

        const cAll = document.getElementById('linksCountAll');
        const cUp = document.getElementById('linksCountUpload');
        const cSh = document.getElementById('linksCountShare');
        if (cAll) cAll.textContent = uList.length + sList.length;
        if (cUp) cUp.textContent = uList.length;
        if (cSh) cSh.textContent = sList.length;

        let combined = [];
        if (_activeLinksFilter === 'all') combined = [...uList, ...sList];
        else if (_activeLinksFilter === 'upload') combined = [...uList];
        else combined = [...sList];

        combined.sort((a, b) => String(b.created_at || '').localeCompare(String(a.created_at || '')));

        if (combined.length === 0) {
            container.innerHTML = `
                <div class="text-center py-12 text-slate-400">
                    <i class="bi bi-link-45deg text-4xl text-slate-600 block mb-2"></i>
                    <p class="text-sm font-medium text-slate-300">No links found</p>
                    <p class="text-xs text-slate-500 mt-1">Create a Share Link or Upload Link from the dashboard or Telegram bot.</p>
                </div>`;
            return;
        }

        const origin = window.location.origin;
        const statusMeta = {
            active:   { cls: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30', label: 'Active' },
            disabled: { cls: 'bg-amber-500/15 text-amber-300 border-amber-500/30',       label: 'Disabled' },
            used:     { cls: 'bg-sky-500/15 text-sky-300 border-sky-500/30',             label: 'Used' },
            expired:  { cls: 'bg-rose-500/15 text-rose-300 border-rose-500/30',          label: 'Expired' }
        };

        container.innerHTML = combined.map(item => {
            const fullUrl = origin + item.url;
            const st = statusMeta[item.status] || statusMeta.active;
            const kindBadge = item.kind === 'upload'
                ? '<span class="text-[10px] font-bold uppercase px-2 py-0.5 rounded bg-indigo-500/20 text-indigo-300 border border-indigo-500/30"><i class="bi bi-cloud-arrow-up mr-1"></i>Upload</span>'
                : '<span class="text-[10px] font-bold uppercase px-2 py-0.5 rounded bg-teal-500/20 text-teal-300 border border-teal-500/30"><i class="bi bi-cloud-arrow-down mr-1"></i>Share</span>';
            const pwBadge = item.has_password
                ? '<span class="text-[10px] font-semibold px-1.5 py-0.5 rounded bg-violet-500/15 text-violet-300 border border-violet-500/30" title="Password protected"><i class="bi bi-lock-fill mr-0.5"></i>Locked</span>'
                : '';
            const dlBadge = (item.kind === 'share' && item.max_downloads)
                ? `<span class="text-[10px] font-semibold px-1.5 py-0.5 rounded bg-sky-500/15 text-sky-300 border border-sky-500/30" title="Download limit"><i class="bi bi-download mr-0.5"></i>${item.download_count || 0}/${item.max_downloads}</span>`
                : '';
            const ownerBadge = item.created_by
                ? `<span class="text-[10px] font-medium px-1.5 py-0.5 rounded bg-white/5 text-slate-400 border border-white/10"><i class="bi bi-person mr-0.5"></i>${_escapeLinkHtml(item.created_by)}</span>`
                : '';
            const expLabel = item.expiry ? _escapeLinkHtml(item.expiry) : 'Unlimited';
            const dtInputVal = item.expiry ? String(item.expiry).replace(' ', 'T').slice(0, 16) : '';
            const toggleLabel = item.disabled ? 'Enable' : 'Disable';
            const toggleIcon = item.disabled ? 'bi-play-circle-fill' : 'bi-pause-circle-fill';
            const toggleCls = item.disabled
                ? 'bg-emerald-500/15 hover:bg-emerald-500/25 text-emerald-300 border-emerald-500/30'
                : 'bg-amber-500/15 hover:bg-amber-500/25 text-amber-300 border-amber-500/30';
            const inputId = `link-exp-dt-${item.kind}-${item.token}`;

            return `
            <div class="p-3.5 rounded-xl bg-white/[0.03] border border-white/10 space-y-2.5">
                <div class="flex flex-wrap items-center justify-between gap-2">
                    <div class="flex flex-wrap items-center gap-1.5 min-w-0 flex-1">
                        ${kindBadge}
                        <span class="text-xs sm:text-sm font-semibold text-slate-100 truncate" title="${_escapeLinkHtml(item.rel_path)}">${_escapeLinkHtml(item.rel_path)}</span>
                        <span class="text-[10px] font-semibold px-2 py-0.5 rounded-full border ${st.cls}">${st.label}</span>
                        ${pwBadge}
                        ${dlBadge}
                        ${ownerBadge}
                    </div>
                    <div class="flex items-center gap-1.5 shrink-0">
                        <button type="button" onclick="copyManagedLink('${_escapeLinkHtml(fullUrl)}', this)" class="px-2 py-1 rounded-lg text-[11px] font-medium bg-white/5 hover:bg-white/15 text-slate-200 border border-white/10 transition-colors" title="Copy URL">
                            <i class="bi bi-clipboard"></i>
                        </button>
                        <button type="button" onclick="toggleManagedLink('${item.kind}', '${item.token}')" class="px-2.5 py-1 rounded-lg text-[11px] font-semibold border transition-colors flex items-center gap-1 ${toggleCls}">
                            <i class="bi ${toggleIcon}"></i><span>${toggleLabel}</span>
                        </button>
                        <button type="button" onclick="deleteManagedLink('${item.kind}', '${item.token}')" class="px-2 py-1 rounded-lg text-[11px] font-semibold bg-rose-500/15 hover:bg-rose-500/30 text-rose-300 border border-rose-500/30 transition-colors" title="Delete permanently">
                            <i class="bi bi-trash"></i>
                        </button>
                    </div>
                </div>

                <div class="flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-400">
                    <span class="font-mono truncate max-w-full sm:max-w-[60%] text-slate-400">${_escapeLinkHtml(fullUrl)}</span>
                    <span><i class="bi bi-clock-history mr-1 text-amber-400"></i>Expires: <strong class="text-slate-200">${expLabel}</strong></span>
                </div>

                <div class="flex flex-wrap items-center gap-1.5 pt-2 border-t border-white/5">
                    <span class="text-[10px] uppercase tracking-wider font-semibold text-slate-500 mr-1">Extend:</span>
                    <button type="button" onclick="extendManagedLink('${item.kind}', '${item.token}', '+1h')" class="px-2 py-0.5 rounded text-[11px] bg-white/5 hover:bg-indigo-500/25 text-slate-300 hover:text-indigo-200 border border-white/10 transition-colors">+1h</button>
                    <button type="button" onclick="extendManagedLink('${item.kind}', '${item.token}', '+24h')" class="px-2 py-0.5 rounded text-[11px] bg-white/5 hover:bg-indigo-500/25 text-slate-300 hover:text-indigo-200 border border-white/10 transition-colors">+24h</button>
                    <button type="button" onclick="extendManagedLink('${item.kind}', '${item.token}', '+7d')" class="px-2 py-0.5 rounded text-[11px] bg-white/5 hover:bg-indigo-500/25 text-slate-300 hover:text-indigo-200 border border-white/10 transition-colors">+7d</button>
                    <button type="button" onclick="extendManagedLink('${item.kind}', '${item.token}', 'unlimited')" class="px-2 py-0.5 rounded text-[11px] bg-white/5 hover:bg-teal-500/25 text-slate-300 hover:text-teal-200 border border-white/10 transition-colors">Unlimited</button>
                    <div class="flex items-center gap-1 ml-auto">
                        <input type="datetime-local" id="${inputId}" value="${dtInputVal}" style="color-scheme:dark;" class="px-2 py-0.5 rounded text-[11px] bg-black/30 border border-white/10 text-slate-200 focus:outline-none focus:border-teal-400">
                        <button type="button" onclick="extendManagedLinkCustom('${item.kind}', '${item.token}', '${inputId}')" class="px-2 py-0.5 rounded text-[11px] font-semibold bg-teal-500/20 hover:bg-teal-500/35 text-teal-200 border border-teal-500/30 transition-colors">Set</button>
                    </div>
                </div>
            </div>`;
        }).join('');
    }

    window.copyManagedLink = function(url, btn) {
        if (navigator.clipboard && navigator.clipboard.writeText) {
            navigator.clipboard.writeText(url).then(() => {
                const orig = btn.innerHTML;
                btn.innerHTML = '<i class="bi bi-check2 text-emerald-400"></i>';
                setTimeout(() => { btn.innerHTML = orig; }, 1500);
                showLinksFeedback('Link copied to clipboard.');
            });
        }
    };

    window.toggleManagedLink = function(kind, token) {
        fetch('/api/links/toggle', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ kind, token })
        })
        .then(r => r.json())
        .then(data => {
            if (data.success) {
                showLinksFeedback(data.message);
                fetchActiveLinks();
            } else {
                showLinksFeedback(data.message || 'Failed to update link.', true);
            }
        });
    };

    window.extendManagedLink = function(kind, token, action) {
        fetch('/api/links/extend', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ kind, token, action })
        })
        .then(r => r.json())
        .then(data => {
            if (data.success) {
                showLinksFeedback(data.expiry ? `Updated expiry: ${data.expiry}` : 'Updated expiry: Unlimited');
                fetchActiveLinks();
            } else {
                showLinksFeedback(data.message || 'Failed to extend expiry.', true);
            }
        });
    };

    window.extendManagedLinkCustom = function(kind, token, inputId) {
        const inp = document.getElementById(inputId);
        const val = inp ? inp.value : '';
        fetch('/api/links/extend', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ kind, token, action: 'custom', expiry: val })
        })
        .then(r => r.json())
        .then(data => {
            if (data.success) {
                showLinksFeedback(data.expiry ? `Updated expiry: ${data.expiry}` : 'Updated expiry: Unlimited');
                fetchActiveLinks();
            } else {
                showLinksFeedback(data.message || 'Invalid date/time.', true);
            }
        });
    };

    window.deleteManagedLink = function(kind, token) {
        fetch('/api/links/delete', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ kind, token })
        })
        .then(r => r.json())
        .then(data => {
            if (data.success) {
                showLinksFeedback('Link deleted.');
                fetchActiveLinks();
            } else {
                showLinksFeedback(data.message || 'Failed to delete link.', true);
            }
        });
    };

    window.bulkLinksAction = function(action) {
        const runAction = () => {
            fetch('/api/links/bulk', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ action })
            })
            .then(r => r.json())
            .then(data => {
                if (data.success) {
                    showLinksFeedback(data.message);
                    fetchActiveLinks();
                } else {
                    showLinksFeedback(data.message || 'Bulk action failed.', true);
                }
            });
        };
        if (action === 'reset_all') {
            showCustomConfirm('Disable and delete ALL active links (including Unlimited)?', runAction, 'Yes, Reset All');
            return;
        }
        runAction();
    };

    document.addEventListener('DOMContentLoaded', () => {
        fetchActiveLinks(true);
        if (typeof fetchTrashItems === 'function') fetchTrashItems(true);
    });
</script>

<!-- Recycle Bin Modal -->
<div id="recycleBinModal" class="fixed inset-0 bg-black/60 z-[1060] hidden justify-center items-center backdrop-blur-sm px-3 sm:px-4 opacity-0 transition-opacity duration-300">
  <div class="modal-glass rounded-2xl w-full max-w-3xl flex flex-col max-h-[88vh] scale-95 transition-transform duration-300 transform">
    <div class="modal-header flex justify-between items-center rounded-t-2xl">
      <h5 class="font-semibold flex items-center gap-2 text-slate-200 text-sm sm:text-base">
        <i class="bi bi-trash3-fill text-base" style="color:#f43f5e;"></i>
        <span>Recycle Bin</span>
        <span class="text-[11px] font-normal text-slate-400">(Auto-purged after 30 days)</span>
      </h5>
      <button type="button" class="text-slate-400 hover:text-white transition-colors" onclick="closeModal('recycleBinModal')">
        <i class="bi bi-x-lg text-sm"></i>
      </button>
    </div>

    <div class="flex flex-wrap items-center justify-between gap-2 px-4 py-2.5 shrink-0" style="background:rgba(0,0,0,0.22);border-bottom:1px solid rgba(255,255,255,0.06);">
      <span id="trashSummaryText" class="text-xs text-slate-400">0 item(s) in Recycle Bin</span>
      <div class="flex items-center gap-1.5">
        {% if is_admin %}
        <button type="button" onclick="emptyTrashBin()" class="px-2.5 py-1 rounded-lg text-xs font-medium bg-rose-500/15 hover:bg-rose-500/25 text-rose-300 border border-rose-500/25 transition-colors flex items-center gap-1">
          <i class="bi bi-trash3"></i><span>Empty Bin</span>
        </button>
        {% endif %}
        <button type="button" onclick="fetchTrashItems(false)" class="px-2.5 py-1 rounded-lg text-xs font-medium bg-white/5 hover:bg-white/10 text-slate-300 border border-white/10 transition-colors" title="Refresh">
          <i class="bi bi-arrow-clockwise"></i>
        </button>
      </div>
    </div>

    <div id="recycleBinContent" class="p-4 overflow-y-auto flex-1 space-y-2.5">
      <div class="text-center py-10 text-slate-400 text-xs">
        <i class="bi bi-arrow-repeat animate-spin text-2xl block mb-2"></i>
        Loading Recycle Bin...
      </div>
    </div>

    <div class="modal-footer flex justify-between items-center rounded-b-2xl">
      <span id="trashFeedback" class="text-xs text-emerald-300 font-medium truncate pr-2"></span>
      <button type="button" class="modal-btn-cancel" onclick="closeModal('recycleBinModal')">Close</button>
    </div>
  </div>
</div>
<script>
    const _nasIsAdminUser = {{ 'true' if is_admin else 'false' }};

    function updateTrashBadges(count) {
        const sb = document.getElementById('sidebarTrashBadge');
        const mb = document.getElementById('mobileTrashBadge');
        [sb, mb].forEach(el => {
            if (!el) return;
            el.textContent = count;
            if (count > 0) el.classList.remove('hidden');
            else el.classList.add('hidden');
        });
    }

    function showTrashFeedback(msg, isError = false) {
        const el = document.getElementById('trashFeedback');
        if (!el) return;
        el.textContent = msg;
        el.className = isError ? 'text-xs text-rose-400 font-medium truncate pr-2' : 'text-xs text-emerald-300 font-medium truncate pr-2';
        clearTimeout(window._trashFeedbackTimer);
        window._trashFeedbackTimer = setTimeout(() => { el.textContent = ''; }, 4000);
    }

    window.fetchTrashItems = function(badgeOnly = false) {
        const container = document.getElementById('recycleBinContent');
        const summary = document.getElementById('trashSummaryText');
        if (!badgeOnly && container) {
            container.innerHTML = '<div class="text-center py-10 text-slate-400 text-xs"><i class="bi bi-arrow-repeat animate-spin text-2xl block mb-2"></i>Loading Recycle Bin...</div>';
        }
        fetch('/api/trash?t=' + Date.now(), { cache: 'no-store' })
            .then(r => r.json())
            .then(data => {
                if (!data.success) return;
                const items = data.items || [];
                updateTrashBadges(items.length);
                if (summary) summary.textContent = `${items.length} item(s) in Recycle Bin`;
                if (badgeOnly || !container) return;

                if (items.length === 0) {
                    container.innerHTML = `
                        <div class="text-center py-12 text-slate-400">
                            <i class="bi bi-trash3 text-4xl text-slate-600 block mb-2"></i>
                            <p class="text-sm font-medium text-slate-300">Recycle Bin is empty</p>
                            <p class="text-xs text-slate-500 mt-1">Deleted files and folders appear here so you can restore them anytime.</p>
                        </div>`;
                    return;
                }

                container.innerHTML = items.map(item => {
                    const icon = item.is_dir
                        ? '<i class="bi bi-folder-fill text-amber-400"></i>'
                        : '<i class="bi bi-file-earmark-text-fill text-sky-400"></i>';
                    const permBtn = _nasIsAdminUser
                        ? `<button type="button" onclick="deleteTrashItem('${_escapeLinkHtml(item.id)}')" class="px-2 py-1 rounded-lg text-[11px] font-semibold bg-rose-500/15 hover:bg-rose-500/30 text-rose-300 border border-rose-500/30 transition-colors" title="Delete permanently"><i class="bi bi-x-lg"></i></button>`
                        : '';
                    return `
                    <div class="p-3 rounded-xl bg-white/[0.03] border border-white/10 flex flex-wrap items-center justify-between gap-3">
                        <div class="min-w-0 flex-1">
                            <div class="flex items-center gap-2">
                                ${icon}
                                <span class="text-xs sm:text-sm font-semibold text-slate-100 truncate">${_escapeLinkHtml(item.name)}</span>
                                <span class="text-[10px] font-mono px-1.5 py-0.5 rounded bg-white/5 text-slate-400 border border-white/10">${_escapeLinkHtml(item.size_label || '-')}</span>
                            </div>
                            <div class="flex flex-wrap items-center gap-x-3 gap-y-0.5 text-[11px] text-slate-400 mt-1">
                                <span class="font-mono truncate max-w-full">/${_escapeLinkHtml(item.orig_rel_path || '')}</span>
                                <span><i class="bi bi-person mr-0.5"></i>${_escapeLinkHtml(item.deleted_by || 'admin')}</span>
                                <span><i class="bi bi-clock mr-0.5"></i>${_escapeLinkHtml(item.deleted_at || '')}</span>
                            </div>
                        </div>
                        <div class="flex items-center gap-1.5 shrink-0">
                            <button type="button" onclick="restoreTrashItem('${_escapeLinkHtml(item.id)}')" class="px-2.5 py-1 rounded-lg text-[11px] font-semibold bg-emerald-500/15 hover:bg-emerald-500/30 text-emerald-300 border border-emerald-500/30 transition-colors flex items-center gap-1">
                                <i class="bi bi-arrow-counterclockwise"></i><span>Restore</span>
                            </button>
                            ${permBtn}
                        </div>
                    </div>`;
                }).join('');
            })
            .catch(() => {
                if (!badgeOnly && container) {
                    container.innerHTML = '<div class="text-center py-8 text-rose-400 text-xs">Failed to load Recycle Bin.</div>';
                }
            });
    };

    window.restoreTrashItem = function(itemId) {
        fetch('/api/trash/restore', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ id: itemId })
        })
        .then(r => r.json())
        .then(data => {
            if (data.success) {
                showTrashFeedback(data.message || 'Item restored.');
                fetchTrashItems(false);
                setTimeout(() => window.location.reload(), 700);
            } else {
                showTrashFeedback(data.message || 'Failed to restore item.', true);
            }
        });
    };

    window.deleteTrashItem = function(itemId) {
        showCustomConfirm('Delete this item permanently from Recycle Bin?', () => {
            fetch('/api/trash/delete', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ id: itemId })
            })
            .then(r => r.json())
            .then(data => {
                if (data.success) {
                    showTrashFeedback(data.message || 'Deleted permanently.');
                    fetchTrashItems(false);
                } else {
                    showTrashFeedback(data.message || 'Failed to delete item.', true);
                }
            });
        }, 'Delete Permanently');
    };

    window.emptyTrashBin = function() {
        showCustomConfirm('Empty the entire Recycle Bin permanently?', () => {
            fetch('/api/trash/empty', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({})
            })
            .then(r => r.json())
            .then(data => {
                if (data.success) {
                    showTrashFeedback(data.message || 'Recycle Bin emptied.');
                    fetchTrashItems(false);
                } else {
                    showTrashFeedback(data.message || 'Failed to empty Recycle Bin.', true);
                }
            });
        }, 'Yes, Empty Bin');
    };
</script>

<!-- Upload Success Modal -->
<div id="uploadSuccessModal" class="fixed inset-0 bg-black/60 z-[2000] hidden justify-center items-center backdrop-blur-sm px-4 opacity-0 transition-opacity duration-300">
  <div class="modal-glass rounded-2xl w-full max-w-sm flex flex-col p-6 items-center text-center scale-95 transition-transform duration-300 transform shadow-2xl border border-white/10 overflow-hidden">
    <div class="w-14 h-14 rounded-full bg-emerald-500/20 text-emerald-400 flex items-center justify-center text-2xl mb-3.5 border border-emerald-500/30 shadow-lg shadow-emerald-500/10">
      <i class="bi bi-check-circle-fill"></i>
    </div>
    <h4 class="text-base sm:text-lg font-bold text-slate-100 mb-1">Upload Successful!</h4>
    <p id="uploadSuccessMessage" class="text-xs sm:text-sm text-slate-300 mb-5 leading-relaxed w-full" style="overflow-wrap:anywhere;word-break:break-word;">All files have been uploaded to the server successfully.</p>
    <button type="button" id="btnUploadSuccessDone" class="modal-btn-darkglass w-full py-2.5 px-4 rounded-xl text-xs sm:text-sm font-semibold flex items-center justify-center gap-2 cursor-pointer" onclick="closeUploadSuccessModal();">
      <i class="bi bi-check2 text-base text-slate-300 transition-colors"></i>
      <span>Done</span>
    </button>
  </div>
</div>
<script>
    window.closeUploadSuccessModal = function() {
        if (window.uploadSuccessReloadTimer) clearTimeout(window.uploadSuccessReloadTimer);
        closeModal('uploadSuccessModal');
        window.location.reload();
    };
    window.showUploadSuccessPopup = function(count) {
        const msgEl = document.getElementById('uploadSuccessMessage');
        if (msgEl) {
            if (count > 1) {
                msgEl.textContent = `All ${count} files have been uploaded to the server successfully.`;
            } else {
                msgEl.textContent = 'File has been uploaded to the server successfully.';
            }
        }
        openModal('uploadSuccessModal');
        const doneBtn = document.getElementById('btnUploadSuccessDone');
        if (doneBtn) {
            setTimeout(() => doneBtn.focus(), 50);
        }
        if (window.uploadSuccessReloadTimer) clearTimeout(window.uploadSuccessReloadTimer);
        window.uploadSuccessReloadTimer = setTimeout(() => {
            window.location.reload();
        }, 5000);
    };
    document.addEventListener('keydown', function(e) {
        if (e.key !== 'Escape') return;
        const confirmM = document.getElementById('customConfirmModal');
        if (confirmM && !confirmM.classList.contains('hidden')) {
            closeModal('customConfirmModal');
            return;
        }
        const upSuccess = document.getElementById('uploadSuccessModal');
        if (upSuccess && !upSuccess.classList.contains('hidden')) {
            closeUploadSuccessModal();
            return;
        }
        const lb = document.getElementById('lightboxOverlay');
        if (lb && !lb.classList.contains('hidden')) {
            return; // Handled by lightbox Escape listener
        }
        const openModals = Array.from(document.querySelectorAll('div[id$="Modal"]:not(.hidden)'));
        if (openModals.length > 0) {
            const topModal = openModals[openModals.length - 1];
            closeModal(topModal.id);
        }
    });
</script>
"""

DOWNLOAD_TEMPLATE = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>Download - {{ filename }}</title>
    <link rel="icon" type="image/svg+xml" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 16 16' fill='%23818cf8'%3E%3Cpath fill-rule='evenodd' d='M15.528 2.973a.75.75 0 0 1 .472.696v8.662a.75.75 0 0 1-.472.696l-7.25 2.9a.75.75 0 0 1-.557 0l-7.25-2.9A.75.75 0 0 1 0 12.331V3.669a.75.75 0 0 1 .471-.696L7.443.184l.01-.003.268-.108a.75.75 0 0 1 .558 0l.269.108.01.003zM10.404 2 4.25 4.461 1.846 3.5 1 3.839v.4l6.5 2.6v7.922l.5.2.5-.2V6.84l6.5-2.6v-.4l-.846-.339L8 5.961 5.596 5l6.154-2.461z'/%3E%3C/svg%3E">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <link rel="stylesheet" href="/static/vendor/bootstrap-icons/bootstrap-icons.min.css">
    <link href="https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700&display=swap" rel="stylesheet">
    <style>
        * { box-sizing: border-box; margin: 0; padding: 0; }
        body {
            font-family: 'Inter', -apple-system, BlinkMacSystemFont, sans-serif;
            background: #0d1117 url('/image.jpg?v={{ wallpaper_version }}') center/cover no-repeat fixed;
            min-height: 100vh;
            display: flex;
            flex-direction: column;
            align-items: center;
            padding: 24px;
            color: #e6edf3;
            position: relative;
            overflow-x: hidden;
            overflow-y: auto;
        }
        body::before {
            content: '';
            position: fixed;
            inset: 0;
            background: rgba(13, 17, 23, 0.6);
            pointer-events: none;
            z-index: 0;
        }
        .card {
            background: rgba(15, 23, 42, 0.45);
            backdrop-filter: blur(25px) saturate(200%);
            -webkit-backdrop-filter: blur(25px) saturate(200%);
            border: 1px solid rgba(255,255,255,0.1);
            box-shadow: 0 40px 80px rgba(0,0,0,0.6), 0 0 0 0.5px rgba(255,255,255,0.05);
            border-radius: 24px;
            overflow: hidden;
            max-width: 440px;
            width: 100%;
            margin: auto 0;
            position: relative;
            z-index: 10;
        }
        .card-header {
            background: linear-gradient(135deg, rgba(88,101,242,0.3), rgba(124,133,245,0.2));
            border-bottom: 1px solid rgba(255,255,255,0.08);
            padding: 32px 28px;
            text-align: center;
        }
        .icon-wrap {
            display: inline-flex;
            align-items: center;
            justify-content: center;
            width: 72px;
            height: 72px;
            border-radius: 50%;
            background: rgba(88,101,242,0.2);
            border: 1px solid rgba(88,101,242,0.3);
            margin-bottom: 16px;
        }
        .card-header h1 {
            font-size: 18px;
            font-weight: 600;
            line-height: 1.4;
            margin-bottom: 6px;
            color: #e2e8f0;
            max-width: 100%;
            overflow-wrap: anywhere;
            word-break: break-word;
        }
        .card-header p { font-size: 12px; color: rgba(200,210,230,0.65); }
        .card-body { padding: 28px; }
        .stat-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 12px; margin-bottom: 16px; }
        .stat-box {
            background: rgba(255,255,255,0.04);
            border: 1px solid rgba(255,255,255,0.08);
            border-radius: 12px;
            padding: 14px 10px;
            text-align: center;
            min-width: 0;
        }
        .stat-label { font-size: 10px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.08em; color: #7d8590; margin-bottom: 4px; }
        .stat-value { font-size: 15px; font-weight: 600; color: #c9d1d9; overflow-wrap: anywhere; }
        .expiry-box {
            background: rgba(245,158,11,0.08);
            border: 1px solid rgba(245,158,11,0.2);
            border-radius: 12px;
            padding: 14px 12px;
            text-align: center;
            margin-bottom: 24px;
        }
        .expiry-label { font-size: 10px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.08em; color: #f59e0b; margin-bottom: 4px; display: flex; align-items: center; justify-content: center; gap: 4px; }
        .expiry-value { font-size: 15px; font-weight: 600; color: #fcd34d; overflow-wrap: anywhere; }
        .btn-download {
            display: flex;
            align-items: center;
            justify-content: center;
            gap: 10px;
            width: 100%;
            padding: 14px 20px;
            background: #5865f2;
            color: white;
            font-weight: 600;
            font-size: 15px;
            border-radius: 10px;
            text-decoration: none;
            transition: all 0.15s ease;
            box-shadow: 0 2px 6px rgba(0,0,0,0.25);
        }
        .btn-download:hover {
            background: #4752c4;
            box-shadow: 0 4px 10px rgba(0,0,0,0.3);
            transform: translateY(-1px);
        }
        .btn-download:focus-visible {
            outline: 2px solid #ffffff;
            outline-offset: 2px;
        }
        .footer { text-align: center; font-size: 10px; color: #8b949e; margin-top: 20px; letter-spacing: 0.15em; text-transform: uppercase; font-weight: 600; }
        @media (max-width: 480px) {
            body { padding: 14px; }
            .card { border-radius: 20px; }
            .card-header { padding: 24px 18px; }
            .icon-wrap { width: 58px; height: 58px; margin-bottom: 12px; }
            .card-header h1 { font-size: 15px; }
            .card-body { padding: 20px 18px; }
            .stat-grid { gap: 10px; }
            .stat-value, .expiry-value { font-size: 14px; }
            .btn-download { padding: 13px 16px; font-size: 14px; }
        }
    </style>
</head>
<body>
    <div class="card">
        <div class="card-header">
            <div class="icon-wrap">
                <i class="bi bi-file-earmark-arrow-down" style="font-size: 28px; color: #818cf8;"></i>
            </div>
            <h1>{{ filename }}</h1>
            <p>Secure Download Link</p>
        </div>
        <div class="card-body">
            <div class="stat-grid">
                <div class="stat-box">
                    <div class="stat-label">Size</div>
                    <div class="stat-value">{{ file_size }}</div>
                </div>
                <div class="stat-box">
                    <div class="stat-label">Type</div>
                    <div class="stat-value">{{ file_type }}</div>
                </div>
            </div>
            <div class="expiry-box">
                <div class="expiry-label"><i class="bi bi-clock-history"></i> Valid Until</div>
                <div class="expiry-value">{{ expiry_date }}</div>
            </div>
            <a href="{{ download_url }}" class="btn-download">
                <i class="bi bi-cloud-arrow-down-fill" style="font-size: 20px;"></i>
                Download File
            </a>
            <p class="footer">Powered by NoraNAS</p>
        </div>
    </div>
</body>
</html>
"""


SHARED_FOLDER_TEMPLATE = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>Shared Folder - {{ folder_name }}</title>
    <link rel="icon" type="image/svg+xml" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 16 16' fill='%23818cf8'%3E%3Cpath fill-rule='evenodd' d='M15.528 2.973a.75.75 0 0 1 .472.696v8.662a.75.75 0 0 1-.472.696l-7.25 2.9a.75.75 0 0 1-.557 0l-7.25-2.9A.75.75 0 0 1 0 12.331V3.669a.75.75 0 0 1 .471-.696L7.443.184l.01-.003.268-.108a.75.75 0 0 1 .558 0l.269.108.01.003zM10.404 2 4.25 4.461 1.846 3.5 1 3.839v.4l6.5 2.6v7.922l.5.2.5-.2V6.84l6.5-2.6v-.4l-.846-.339L8 5.961 5.596 5l6.154-2.461z'/%3E%3C/svg%3E">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <link rel="stylesheet" href="/static/vendor/tailwind.min.css">
    <link rel="stylesheet" href="/static/vendor/bootstrap-icons/bootstrap-icons.min.css">
    <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&display=swap" rel="stylesheet">
    <style>
        body { 
            font-family: 'Inter', sans-serif; 
            background: #0d1117 url('/image.jpg?v={{ wallpaper_version }}') center/cover no-repeat fixed;
            color: #e6edf3;
        }
        body::before {
            content: '';
            position: fixed;
            inset: 0;
            background: rgba(13, 17, 23, 0.6);
            pointer-events: none;
            z-index: -1;
        }
        .glass-panel {
            background: rgba(15, 23, 42, 0.45);
            backdrop-filter: blur(25px) saturate(200%);
            -webkit-backdrop-filter: blur(25px) saturate(200%);
            border: 1px solid rgba(255,255,255,0.1);
            box-shadow: 0 32px 80px rgba(0,0,0,0.6), 0 0 0 0.5px rgba(255,255,255,0.05);
        }
        ::-webkit-scrollbar { width: 8px; height: 8px; }
        ::-webkit-scrollbar-track { background: transparent; }
        ::-webkit-scrollbar-thumb { background: rgba(255, 255, 255, 0.15); border-radius: 4px; }
        ::-webkit-scrollbar-thumb:hover { background: rgba(255, 255, 255, 0.3); }
    </style>
</head>
<body class="min-h-screen p-4 sm:p-8 relative">
    <div class="max-w-4xl mx-auto glass-panel rounded-3xl overflow-hidden relative z-10">
        <div class="bg-slate-900/40 border-b border-white/10 p-4 sm:p-6 text-white flex flex-wrap items-center justify-between gap-3">
            <div class="flex items-center min-w-0 flex-1">
                <div class="w-10 h-10 sm:w-12 sm:h-12 bg-white/10 rounded-xl flex items-center justify-center me-3 sm:me-4 border border-white/5 shrink-0">
                    <i class="bi bi-folder-fill text-xl sm:text-2xl text-blue-400"></i>
                </div>
                <div class="min-w-0 flex-1">
                    <h1 class="text-base sm:text-xl font-bold break-words leading-snug">{{ folder_name }}</h1>
                    <p class="text-slate-400 text-xs">Shared Folder</p>
                </div>
            </div>
            <div class="text-right flex gap-4 sm:gap-6 items-center shrink-0">
                <a href="{{ url_for('zip_folder', token=token, subpath=current_subpath) }}" 
                   class="inline-flex items-center px-3 py-1.5 bg-white/10 hover:bg-blue-600 text-white rounded-xl text-xs font-bold transition-all border border-white/5"
                   title="Download entire folder as ZIP">
                    <i class="bi bi-file-zip-fill me-1.5"></i> Download ZIP
                </a>
                <div class="hidden sm:block">
                    <p class="text-xs text-slate-400 uppercase tracking-wider font-semibold">Valid Until</p>
                    <p class="text-white font-bold">{{ expiry_date }}</p>
                </div>
                <div class="hidden sm:block text-right">
                    <p class="text-xs text-slate-400 uppercase tracking-wider font-semibold">Total Items</p>
                    <p class="text-white font-bold text-lg leading-tight">{{ items|length }}</p>
                </div>
            </div>
        </div>
        
        <div class="p-0">
            <div class="overflow-x-auto">
                <table class="w-full text-left">
                    <thead class="bg-slate-900/30 border-b border-white/5">
                        <tr>
                            <th class="px-4 py-3 text-xs font-semibold text-slate-400 uppercase tracking-wider">Name</th>
                            <th class="px-4 py-3 text-xs font-semibold text-slate-400 uppercase tracking-wider text-center">Size</th>
                            <th class="px-4 py-3 text-xs font-semibold text-slate-400 uppercase tracking-wider text-right">Action</th>
                        </tr>
                    </thead>
                    <tbody class="divide-y divide-white/5">
                        {% if not is_root %}
                        <tr class="hover:bg-white/5 transition-colors">
                            <td class="px-4 py-3" colspan="3">
                                <a href="{{ url_for('public_share', token=token, subpath=parent_subpath) }}" class="flex items-center text-sm font-medium text-blue-400 hover:text-blue-300">
                                    <i class="bi bi-arrow-up-circle-fill text-lg me-3"></i>
                                    <span>.. Back</span>
                                </a>
                            </td>
                        </tr>
                        {% endif %}
                        {% for item in items %}
                        <tr class="hover:bg-white/5 transition-colors group">
                            <td class="px-4 py-3">
                                <div class="flex items-center">
                                    <div class="w-8 text-lg mr-3 
                                        {% if item.is_dir %} text-yellow-500
                                        {% elif item.name.endswith(('.png', '.jpg', '.jpeg', '.gif')) %} text-cyan-400
                                        {% elif item.name.endswith('.pdf') %} text-red-400
                                        {% elif item.name.endswith(('.mp4', '.mov', '.avi')) %} text-green-400
                                        {% elif item.name.endswith(('.zip', '.rar', '.7z')) %} text-orange-400
                                        {% else %} text-blue-400
                                        {% endif %}">
                                        {% if item.is_dir %}<i class="bi bi-folder-fill"></i>
                                        {% elif item.name.endswith(('.png', '.jpg', '.jpeg', '.gif')) %}<i class="bi bi-file-earmark-image-fill"></i>
                                        {% elif item.name.endswith('.pdf') %}<i class="bi bi-file-earmark-pdf-fill"></i>
                                        {% elif item.name.endswith(('.zip', '.rar', '.7z')) %}<i class="bi bi-file-earmark-zip-fill"></i>
                                        {% else %}<i class="bi bi-file-earmark-text-fill"></i>
                                        {% endif %}
                                    </div>
                                    {% if item.is_dir %}
                                    <a href="{{ url_for('public_share', token=token, subpath=item.rel_path) }}" class="text-sm font-medium text-slate-200 hover:text-white hover:underline break-all sm:break-normal sm:truncate max-w-[160px] sm:max-w-md">
                                        {{ item.name }}
                                    </a>
                                    {% else %}
                                    <span class="text-sm font-medium text-slate-300 break-all sm:break-normal sm:truncate max-w-[160px] sm:max-w-md">{{ item.name }}</span>
                                    {% endif %}
                                </div>
                            </td>
                            <td class="px-4 py-3 text-center text-sm text-slate-400 font-mono">
                                {{ item.size }}
                            </td>
                            <td class="px-4 py-3 text-right">
                                {% if not item.is_dir %}
                                <a href="{{ url_for('download_from_folder', token=token, filename=item.rel_path) }}" 
                                   class="inline-flex items-center px-3 py-1.5 bg-white/10 hover:bg-blue-600 hover:border-transparent text-slate-200 border border-white/5 rounded-lg text-xs font-bold transition-all duration-200">
                                    <i class="bi bi-cloud-arrow-down-fill me-1.5"></i> Download
                                </a>
                                {% else %}
                                <a href="{{ url_for('zip_folder', token=token, subpath=item.rel_path) }}" 
                                   class="inline-flex items-center px-3 py-1.5 bg-white/10 hover:bg-blue-600 hover:border-transparent text-slate-200 border border-white/5 rounded-lg text-xs font-bold transition-all duration-200">
                                    <i class="bi bi-file-zip-fill me-1.5"></i> Download ZIP
                                </a>
                                {% endif %}
                            </td>
                        </tr>
                        {% endfor %}
                    </tbody>
                </table>
            </div>
            
            {% if not items %}
            <div class="p-12 text-center">
                <i class="bi bi-folder2-open text-5xl text-white/20 mb-4 block"></i>
                <p class="text-slate-400 text-sm">This folder is empty</p>
            </div>
            {% endif %}
            <div class="p-6 bg-slate-900/20 border-t border-white/5 text-center">
                <p class="text-[10px] text-slate-500 font-bold uppercase tracking-widest">Powered by NoraNAS</p>
            </div>
        </div>
    </div>
</body>
</html>
"""

LOGIN_TEMPLATE = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>Sign In - NoraNAS</title>
    <link rel="icon" type="image/svg+xml" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 16 16' fill='%23818cf8'%3E%3Cpath fill-rule='evenodd' d='M15.528 2.973a.75.75 0 0 1 .472.696v8.662a.75.75 0 0 1-.472.696l-7.25 2.9a.75.75 0 0 1-.557 0l-7.25-2.9A.75.75 0 0 1 0 12.331V3.669a.75.75 0 0 1 .471-.696L7.443.184l.01-.003.268-.108a.75.75 0 0 1 .558 0l.269.108.01.003zM10.404 2 4.25 4.461 1.846 3.5 1 3.839v.4l6.5 2.6v7.922l.5.2.5-.2V6.84l6.5-2.6v-.4l-.846-.339L8 5.961 5.596 5l6.154-2.461z'/%3E%3C/svg%3E">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <link rel="stylesheet" href="/static/vendor/tailwind.min.css">
    <link rel="stylesheet" href="/static/vendor/bootstrap-icons/bootstrap-icons.min.css">
    <link href="https://fonts.googleapis.com/css2?family=Plus+Jakarta+Sans:wght@300;400;500;600;700&display=swap" rel="stylesheet">
    <style>
        body {
            background: #0d1117 url('/image.jpg?v={{ wallpaper_version }}') center/cover no-repeat fixed;
            min-height: 100vh;
            overflow-x: hidden;
            overflow-y: auto;
        }
        body::before {
            content: '';
            position: fixed;
            inset: 0;
            background: rgba(13, 17, 23, 0.6);
            pointer-events: none;
            z-index: 0;
        }
        .bg-blur-overlay {
            backdrop-filter: blur(8px);
            -webkit-backdrop-filter: blur(8px);
        }
        .glass-card {
            background: rgba(15, 23, 42, 0.45);
            backdrop-filter: blur(25px);
            -webkit-backdrop-filter: blur(25px);
            border: 1px solid rgba(255, 255, 255, 0.08);
            box-shadow: 0 30px 60px -15px rgba(0, 0, 0, 0.6);
        }
        .glow-input {
            background: rgba(255,255,255,0.04);
            border: 1px solid rgba(255,255,255,0.1);
            color: #ffffff;
            transition: all 0.3s cubic-bezier(0.4, 0, 0.2, 1);
        }
        .glow-input:focus {
            border-color: #5865f2;
            box-shadow: 0 0 0 3px rgba(88,101,242,0.2);
            background: rgba(255,255,255,0.07);
            outline: none;
        }
        .btn-gradient {
            background: linear-gradient(135deg, #5865f2 0%, #7c85f5 100%);
            transition: all 0.3s cubic-bezier(0.4, 0, 0.2, 1);
            box-shadow: 0 4px 15px rgba(88,101,242,0.3);
        }
        .btn-gradient:hover {
            background: linear-gradient(135deg, #6674ff 0%, #8b94f8 100%);
            box-shadow: 0 10px 25px -5px rgba(88,101,242,0.5);
            transform: translateY(-1px);
        }
        .btn-gradient:active {
            transform: translateY(1px) scale(0.98);
        }
        @keyframes fadeIn {
            from { opacity: 0; transform: translateY(20px); }
            to { opacity: 1; transform: translateY(0); }
        }
        .animate-fade-in {
            animation: fadeIn 0.6s cubic-bezier(0.16, 1, 0.3, 1) forwards;
        }
        /* Custom scrollbar just in case */
        ::-webkit-scrollbar {
            width: 6px;
        }
        ::-webkit-scrollbar-track {
            background: transparent;
        }
        ::-webkit-scrollbar-thumb {
            background: rgba(255, 255, 255, 0.1);
            border-radius: 3px;
        }
    </style>
</head>
<body class="antialiased font-sans relative flex items-center justify-center min-h-screen w-screen p-0 m-0">
    <!-- Clean dark background via CSS body class -->

    <!-- Responsive Layout Container -->
    <div class="w-full min-h-screen flex flex-col md:flex-row items-center justify-between p-6 md:p-16 lg:p-24 relative z-10 overflow-y-auto">
        
        <!-- Left Side: Custom NAS Clock & Status Info (Hidden or repositioned on mobile) -->
        <div class="flex flex-col text-white mb-8 md:mb-0 md:max-w-md w-full md:w-auto text-left select-none animate-fade-in mt-4 md:mt-0">
            <div class="mb-4">
                <div class="text-5xl md:text-7xl lg:text-8xl font-light tracking-tight font-sans drop-shadow-md" id="live-time">00:00</div>
                <div class="text-sm md:text-base lg:text-lg font-medium text-slate-200 tracking-wide mt-2 opacity-90 drop-shadow-sm" id="live-date">Monday, 1 January 2026</div>
            </div>
            <div class="mt-4 border-l-2 border-indigo-500 pl-4 py-1 hidden md:block">
                <h2 class="text-lg font-semibold tracking-wide text-white drop-shadow-md">NoraNAS</h2>
                <p class="text-xs text-slate-300 mt-1 opacity-80">Connected to your private self-hosted NAS. Ready to share and manage your files.</p>
            </div>
        </div>

        <!-- Right Side: Login Glassmorphism Box -->
        <div class="w-full max-w-[420px] animate-fade-in">
            <div class="glass-card rounded-2xl overflow-hidden p-8 sm:p-10 border border-white/10">
                <!-- Header / Logo -->
                <div class="text-center mb-8">
                    <div class="inline-flex items-center justify-center w-14 h-14 rounded-2xl bg-slate-950/60 border border-white/10 shadow-inner mb-4 relative group">
                        <i class="bi bi-box-seam-fill text-2xl text-indigo-400 group-hover:scale-110 transition-transform duration-300"></i>
                    </div>
                    <h1 class="text-xl font-bold text-white tracking-tight">Sign In</h1>
                    <p class="text-xs text-slate-400 mt-1">Accessing NoraNAS Portal</p>
                </div>

                <!-- Notification Messages -->
                {% with messages = get_flashed_messages(with_categories=true) %}
                    {% if messages %}
                        {% for category, message in messages %}
                            <div class="mb-6 {{ 'bg-red-500/15 border-red-500/30 text-red-200' if category == 'danger' else 'bg-emerald-500/15 border-emerald-500/30 text-emerald-200' }} border rounded-xl p-3.5 flex items-start gap-3 animate-fade-in">
                                <i class="bi {{ 'bi-exclamation-triangle-fill text-red-400' if category == 'danger' else 'bi-check-circle-fill text-emerald-400' }} mt-0.5 text-base"></i>
                                <div class="flex-1">
                                    <p class="text-xs opacity-90 leading-relaxed font-medium">{{ message }}</p>
                                </div>
                            </div>
                        {% endfor %}
                    {% endif %}
                {% endwith %}

                <!-- Tab Headers -->
                <div class="flex bg-slate-950/50 p-1 rounded-xl border border-white/5 mb-6">
                    <button type="button" onclick="switchLoginMethod('pin')" id="tab-pin" class="flex-1 py-2 text-xs font-semibold rounded-lg transition-all border-b-0 border-transparent bg-transparent text-white focus:outline-none">Account Login</button>
                    <button type="button" onclick="switchLoginMethod('telegram')" id="tab-telegram" class="flex-1 py-2 text-xs font-semibold rounded-lg transition-all border-b-0 border-transparent bg-transparent text-slate-400 hover:text-white focus:outline-none">Admin OTP</button>
                </div>

                <!-- Username + Password Form -->
                <form id="form-pin" method="post" action="{{ url_for('login') }}" class="space-y-4">
                    <input type="hidden" name="login_method" value="password">
                    <div>
                        <label class="block text-xs font-medium text-slate-300 mb-1.5 ml-1">Username</label>
                        <div class="relative group">
                            <div class="absolute inset-y-0 left-0 pl-3.5 flex items-center pointer-events-none text-slate-400 group-focus-within:text-blue-400 transition-colors">
                                <i class="bi bi-person text-sm"></i>
                            </div>
                            <input type="text" name="username" id="username-input"
                                   class="glow-input block w-full pl-10 pr-4 py-2.5 rounded-xl text-sm placeholder-slate-500"
                                   placeholder="Enter Username" autocomplete="username" required autofocus>
                        </div>
                    </div>
                    <div>
                        <label class="block text-xs font-medium text-slate-300 mb-1.5 ml-1">Password / PIN</label>
                        <div class="relative group">
                            <div class="absolute inset-y-0 left-0 pl-3.5 flex items-center pointer-events-none text-slate-400 group-focus-within:text-blue-400 transition-colors">
                                <i class="bi bi-shield-lock text-sm"></i>
                            </div>
                            <input type="password" name="password" id="pin-input"
                                   class="glow-input block w-full pl-10 pr-10 py-2.5 rounded-xl text-sm placeholder-slate-500"
                                   placeholder="Enter Password" autocomplete="current-password" required>
                            <button type="button" onclick="togglePasswordVisibility()" class="absolute inset-y-0 right-0 pr-3.5 flex items-center text-slate-400 hover:text-slate-200 transition-colors focus:outline-none">
                                <i id="password-toggle-icon" class="bi bi-eye"></i>
                            </button>
                        </div>
                    </div>

                    <button type="submit" 
                            class="btn-gradient w-full text-white font-medium py-3 px-5 rounded-xl flex items-center justify-center gap-2">
                        <span>Sign In</span>
                        <i class="bi bi-chevron-right text-xs"></i>
                    </button>
                </form>

                <!-- Telegram Form -->
                <div id="form-telegram" class="hidden space-y-5">
                    <div id="otp-request-section">
                        <div class="flex items-start gap-3 p-3.5 bg-blue-500/10 border border-blue-500/20 rounded-xl mb-5">
                            <i class="bi bi-info-circle text-blue-400 mt-0.5 text-sm"></i>
                            <p class="text-xs text-slate-300 leading-relaxed">Request a security code sent to the administrator Telegram bot.</p>
                        </div>
                        <button type="button" onclick="requestOTP()" id="btn-request-otp"
                                class="w-full bg-slate-800/80 hover:bg-slate-700/80 text-white font-medium py-3 px-5 rounded-xl flex items-center justify-center gap-2 border border-white/5 hover:border-white/10 transition-all duration-200 active:scale-[0.98]">
                            <i class="bi bi-telegram text-sm"></i>
                            <span>Send Security Code</span>
                        </button>
                    </div>

                    <form method="post" action="{{ url_for('login') }}" id="otp-verify-section" class="hidden space-y-5">
                        <input type="hidden" name="login_method" value="telegram">
                        <div>
                            <label class="block text-xs font-medium text-slate-300 mb-2 ml-1">Telegram OTP</label>
                            <div class="relative group">
                                <div class="absolute inset-y-0 left-0 pl-3.5 flex items-center pointer-events-none text-slate-400">
                                    <i class="bi bi-shield-check text-sm"></i>
                                </div>
                                <input type="text" name="otp" maxlength="6"
                                       class="glow-input block w-full pl-10 pr-4 py-2.5 rounded-xl text-sm tracking-[0.4em] text-center font-bold placeholder-slate-600 text-white" 
                                       placeholder="······" required>
                            </div>
                        </div>

                        <button type="submit" 
                                class="btn-gradient w-full text-white font-medium py-3 px-5 rounded-xl flex items-center justify-center gap-2">
                            <span>Verify & Sign In</span>
                            <i class="bi bi-shield-check-fill text-sm"></i>
                        </button>
                        
                        <button type="button" onclick="resetOTPRequest()" class="w-full text-center text-xs text-slate-400 hover:text-slate-200 transition-colors pt-1">
                            Resend Code
                        </button>
                    </form>
                </div>

                <!-- Footer details -->
                <div class="mt-6 pt-5 border-t border-white/5 flex justify-center items-center text-[10px] text-slate-500 font-semibold select-none">
                    <span class="flex items-center gap-1.5"><i class="bi bi-shield-lock-fill text-blue-500/70"></i> Secured Connection</span>
                </div>
            </div>
            
            <div class="mt-6 text-center select-none">
                <p class="text-slate-500 text-[11px]">
                    &copy; {{ current_year }} WAN Portal. All Rights Reserved.
                </p>
            </div>
        </div>
    </div>

    <script>
        // Update Live Clock & Date
        function updateClock() {
            const timeEl = document.getElementById('live-time');
            const dateEl = document.getElementById('live-date');
            if (!timeEl || !dateEl) return;

            const now = new Date();
            let hours = now.getHours().toString().padStart(2, '0');
            let minutes = now.getMinutes().toString().padStart(2, '0');
            timeEl.textContent = `${hours}:${minutes}`;

            const options = { weekday: 'long', year: 'numeric', month: 'long', day: 'numeric' };
            dateEl.textContent = now.toLocaleDateString('en-US', options);
        }
        setInterval(updateClock, 1000);
        updateClock();

        function togglePasswordVisibility() {
            const pinInput = document.getElementById('pin-input');
            const icon = document.getElementById('password-toggle-icon');
            if (pinInput.type === 'password') {
                pinInput.type = 'text';
                icon.classList.remove('bi-eye');
                icon.classList.add('bi-eye-slash');
            } else {
                pinInput.type = 'password';
                icon.classList.add('bi-eye');
                icon.classList.remove('bi-eye-slash');
            }
        }

        function switchLoginMethod(method) {
            const formPin = document.getElementById('form-pin');
            const formTelegram = document.getElementById('form-telegram');
            const tabPin = document.getElementById('tab-pin');
            const tabTelegram = document.getElementById('tab-telegram');

            if (method === 'pin') {
                formPin.classList.remove('hidden');
                formTelegram.classList.add('hidden');
                
                tabPin.classList.add('bg-slate-800/80', 'text-white');
                tabPin.classList.remove('text-slate-400');
                
                tabTelegram.classList.remove('bg-slate-800/80', 'text-white');
                tabTelegram.classList.add('text-slate-400');
            } else {
                formPin.classList.add('hidden');
                formTelegram.classList.remove('hidden');
                
                tabTelegram.classList.add('bg-slate-800/80', 'text-white');
                tabTelegram.classList.remove('text-slate-400');
                
                tabPin.classList.remove('bg-slate-800/80', 'text-white');
                tabPin.classList.add('text-slate-400');
            }
        }
        
        // Initialize switch state
        switchLoginMethod('pin');

        function requestOTP() {
            const btn = document.getElementById('btn-request-otp');
            const originalText = btn.innerHTML;
            btn.disabled = true;
            btn.innerHTML = '<i class="bi bi-arrow-repeat animate-spin"></i> Sending...';

            fetch('/request_telegram_otp', { method: 'POST' })
            .then(r => r.json())
            .then(data => {
                if (data.success) {
                    document.getElementById('otp-request-section').classList.add('hidden');
                    document.getElementById('otp-verify-section').classList.remove('hidden');
                } else {
                    alert(data.message);
                    btn.disabled = false;
                    btn.innerHTML = originalText;
                }
            })
            .catch(e => {
                alert("Failed to connect to server.");
                btn.disabled = false;
                btn.innerHTML = originalText;
            });
        }

        function resetOTPRequest() {
            document.getElementById('otp-request-section').classList.remove('hidden');
            document.getElementById('otp-verify-section').classList.add('hidden');
            const btn = document.getElementById('btn-request-otp');
            btn.disabled = false;
            btn.innerHTML = '<i class="bi bi-telegram text-sm"></i> <span>Send Security Code</span>';
        }
    </script>
</body>
</html>
"""

# Edit mode session management
@app.route("/toggle_edit_mode", methods=["POST"])
@login_required
def toggle_edit_mode():
    user = _nas_get_current_user()
    if not _nas_is_admin(user):
        return jsonify({"success": False, "message": "Only administrators use Edit Mode PIN."}), 403
    data = request.get_json(silent=True) or {}
    action = data.get("action")
    pin = data.get("pin", "")
    client_ip = get_real_client_ip()
    if action == "activate":
        allowed, retry_after = _check_auth_rate_limit("edit_pin", client_ip)
        if not allowed:
            return jsonify({"success": False, "message": f"Too many failed PIN attempts. Retry in {retry_after}s."}), 429
        if verify_pin(pin, edit_pin):
            _clear_auth_failures("edit_pin", client_ip)
            session["edit_mode_active"] = True
            logging.info(f"Edit mode activated via PIN from {client_ip}.")
            return jsonify({"success": True})
        else:
            _record_auth_failure("edit_pin", client_ip)
            session["edit_mode_active"] = False
            logging.warning(f"Failed attempt to activate edit mode from {client_ip}.")
            return jsonify({"success": False, "message": "Incorrect PIN."}), 403
    elif action == "deactivate":
        session["edit_mode_active"] = False
        logging.info("Edit mode deactivated.")
        return jsonify({"success": True})
    return jsonify({"success": False, "message": "Invalid action."}), 400

@app.route("/check_edit_mode_status", methods=["GET"])
@login_required
def check_edit_mode_status():
    return jsonify({"active": session.get("edit_mode_active", False)})

# Network configuration
@app.route("/network_config", methods=["GET"])
@login_required
def get_network_config():
    if not _nas_is_admin(_nas_get_current_user()):
        return jsonify({"success": False, "error": "Administrator privileges required."}), 403
    network_data = []
    try:
        interface_addrs = psutil.net_if_addrs()
        gateway_default = "N/A"
        try:
            if platform.system() == "Windows":
                flags = subprocess.CREATE_NO_WINDOW if hasattr(subprocess, 'CREATE_NO_WINDOW') else 0
                output = subprocess.check_output("ipconfig", text=True, encoding='utf-8', errors='replace', creationflags=flags)
                for line in output.splitlines():
                    if "Default Gateway" in line or "Gerbang Default" in line:
                        parts = line.split(":")
                        if len(parts) > 1 and parts[1].strip():
                            gw = parts[1].strip()
                            if gw and not gw.startswith("::"):
                                gateway_default = gw
                                break
            else:
                if os.path.exists("/proc/net/route"):
                    with open("/proc/net/route", "r") as f:
                        for line in f.readlines()[1:]:
                            fields = line.strip().split()
                            if len(fields) >= 3 and fields[1] == '00000000':
                                gateway_default = socket.inet_ntoa(struct.pack("<L", int(fields[2], 16)))
                                break
        except Exception as e:
            logging.debug(f"Failed to resolve default gateway: {e}")
        interface_stats = psutil.net_if_stats()
        for name, addrs in interface_addrs.items():
            is_relevant = False
            ipv4_config = {}
            mac_address = "N/A"
            for addr in addrs:
                if addr.family == socket.AF_INET:
                    if addr.address.startswith('127.'):
                         continue
                    ipv4_config = {
                        "ip_address": addr.address,
                        "netmask": addr.netmask,
                    }
                    is_relevant = True
                elif addr.family == psutil.AF_LINK:
                    mac_address = addr.address
            if is_relevant:
                cidr = ""
                try:
                    if ipv4_config.get("netmask") and ipv4_config.get("ip_address"):
                        network = ipaddress.ip_network(f'{ipv4_config["ip_address"]}/{ipv4_config["netmask"]}', strict=False)
                        cidr = f"/{network.prefixlen}"
                except Exception:
                    cidr = ""
                status = "Down"
                if interface_stats.get(name) and interface_stats[name].isup:
                    status = "Up"
                network_data.append({
                    "interface": name,
                    "mac_address": mac_address,
                    "ip_address": ipv4_config.get("ip_address", "N/A"),
                    "netmask": ipv4_config.get("netmask", "N/A"),
                    "cidr": cidr,
                    "gateway": gateway_default,
                    "dns": "N/A (OS-dependent, check OS settings)",
                    "status": status
                })
        return jsonify({"success": True, "network_configs": network_data})
    except Exception as e:
        logging.error(f"Failed to get network config: {e}")
        return jsonify({"success": False, "error": f"Failed to get network configuration: {e}"}), 500

# Windows Event Log 1074
if platform.system() == "Windows":
    def clean_time_string(time_raw):
        try:
            if 'T' in time_raw and ('Z' in time_raw or '.' in time_raw):
                time_raw = time_raw.split('.')[0] 
                time_obj = datetime.strptime(time_raw, '%Y-%m-%dT%H:%M:%S')
                return time_obj.strftime('%Y-%m-%d %H:%M:%S')
            try:
                time_obj = datetime.strptime(time_raw.split('.')[0], '%Y-%m-%d %H:%M:%S')
                return time_obj.strftime('%Y-%m-%d %H:%M:%S')
            except ValueError:
                time_obj = datetime.strptime(time_raw.split('.')[0], '%m/%d/%Y %I:%M:%S %p')
                return time_obj.strftime('%Y-%m-%d %H:%M:%S')
            except:
                return time_raw
        except Exception as e:
            logging.debug(f"Time parsing failed for '{time_raw}': {e}")
            return time_raw

    @app.route("/event_log/1074", methods=["GET"])
    @login_required
    def get_event_log_1074():
        if not _nas_is_admin(_nas_get_current_user()):
            return jsonify({"success": False, "error": "Administrator privileges required."}), 403
        start_time = datetime.now() - timedelta(days=30)
        start_time_str = start_time.strftime('%Y-%m-%dT%H:%M:%S')
        xpath_query = (
            f"*[System[("
            f"EventID=1074) and ("
            f"TimeCreated[@SystemTime>='{start_time_str}']"
            f")]]"
        )
        command = [
            'wevtutil', 'qe', 'System', f'/q:{xpath_query}',
            '/c:100', '/rd:true', '/f:text'
        ]
        try:
            result = subprocess.run(
                command,
                capture_output=True,
                text=True,
                check=True,
                encoding='utf-8',
                errors='replace',
                creationflags=subprocess.CREATE_NO_WINDOW
            )
            logs = []
            current_log = {}
            for line in result.stdout.splitlines():
                if line.strip().startswith(('Tanggal:', 'Date:', 'Log Name:')):
                    if current_log and (current_log.get("TimeCreated") != "N/A" or len(logs) > 0): 
                        logs.append(current_log)
                    current_log = {"TimeCreated": "N/A", "Process": "N/A", "Reason": "N/A"}
                    if line.strip().startswith(('Tanggal:', 'Date:')):
                         try:
                             time_raw = line.split(': ', 1)[-1].strip()
                             current_log["TimeCreated"] = clean_time_string(time_raw)
                         except:
                             pass
                elif 'Pengguna Yang Melakukan Log On:' in line or 'User:' in line:
                    pass
                elif 'Nama Proses:' in line or 'Process Name:' in line:
                    current_log['Process'] = line.split(': ', 1)[-1].strip()
                elif 'Alasan:' in line or 'Reason:' in line or 'Shutdown Type:' in line or 'Comment:' in line:
                    reason_detail = line.split(":", 1)[-1].strip()
                    if "telah memulai" in line or "has initiated" in line or "Reason:" in line:
                         current_log['Reason'] = reason_detail
                    else:
                         current_log['Reason'] = current_log.get('Reason', '').strip() + " | " + reason_detail
            if current_log and current_log not in logs:
                 logs.append(current_log)
            logs.reverse() 
            if not logs:
                 return jsonify({"success": True, "logs": [], "message": f"No Event ID 1074 logs found since {start_time_str.split('T')[0]}."})
            return jsonify({"success": True, "logs": logs, "message": "Logs retrieved successfully."})
        except subprocess.CalledProcessError as e:
            logging.error(f"Failed to run wevtutil: {e.stderr}")
            return jsonify({"success": False, "error": f"Failed to retrieve logs. Check server privileges (Error: {e.stderr.strip()})."}), 500
        except Exception as e:
            logging.error(f"Error accessing event log: {e}")
            return jsonify({"success": False, "error": f"Error accessing Event Log: {e}"}), 500
else:
    @app.route("/event_log/1074", methods=["GET"])
    @login_required
    def get_event_log_1074():
        if not _nas_is_admin(_nas_get_current_user()):
            return jsonify({"success": False, "error": "Administrator privileges required."}), 403
        return jsonify({"success": False, "error": "Event Log (ID 1074) feature is only available on Windows."})

@app.route("/get_folder_list", methods=["GET"])
@login_required
def get_folder_list():
    """Fast lazy single-level folder lister using os.scandir (never blocks on large NAS)."""
    user = _nas_get_current_user()
    is_admin = _nas_is_admin(user)
    target_rel_path = request.args.get("path", "").strip().replace("\\", "/").strip("/")
    if target_rel_path in ("", "."):
        current_path = ""
    else:
        current_path = target_rel_path

    base_dir = os.path.abspath(directory)
    target_abs = os.path.abspath(os.path.join(base_dir, current_path)) if current_path else base_dir
    if not is_safe_path(base_dir, target_abs) or not os.path.isdir(target_abs):
        # Fallback cleanly to root if requested folder no longer exists
        current_path = ""
        target_abs = base_dir

    if not is_admin and current_path and _nas_access_for_rel(user, current_path) == "none":
        current_path = ""
        target_abs = base_dir

    parent_path = ""
    if current_path:
        parent_path = os.path.dirname(current_path).replace("\\", "/").strip("/")
        if parent_path == ".":
            parent_path = ""
        if not is_admin and parent_path and _nas_access_for_rel(user, parent_path) == "none":
            parent_path = ""

    folder_data = []
    try:
        if not is_admin and current_path == "" and _nas_access_for_rel(user, "") == "none":
            seen = set()
            for sh in _nas_visible_root_shares(user):
                sp = str(sh.get("path") or "").replace("\\", "/").strip("/")
                if not sp or sp in seen:
                    continue
                seen.add(sp)
                sh_abs = os.path.abspath(os.path.join(base_dir, sp))
                if is_safe_path(base_dir, sh_abs) and os.path.isdir(sh_abs):
                    folder_data.append({"name": sh.get("name") or sp, "path": sp})
        else:
            with os.scandir(target_abs) as it:
                for de in it:
                    name = de.name
                    if name.startswith(".") or de.is_symlink():
                        continue
                    try:
                        if not de.is_dir(follow_symlinks=False):
                            continue
                    except OSError:
                        continue
                    if not is_safe_path(base_dir, de.path, follow_symlinks=True):
                        continue
                    rel = f"{current_path}/{name}" if current_path else name
                    if not is_admin and _nas_access_for_rel(user, rel) == "none":
                        continue
                    folder_data.append({
                        "name": name,
                        "path": rel
                    })
        folder_data.sort(key=lambda x: x["name"].lower())
        return jsonify({
            "folders": folder_data,
            "current_path": current_path,
            "parent_path": parent_path
        })
    except Exception as e:
        logging.error(f"Failed to load folder list: {e}")
        return jsonify({"error": "Failed to load folder list due to a server error."}), 500

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        login_method = request.form.get("login_method", "pin")
        client_ip = get_real_client_ip()
        user_agent = request.headers.get('User-Agent', 'Unknown Browser')

        allowed, retry_after = _check_auth_rate_limit("login", client_ip)
        if not allowed:
            flash(f"Too many failed login attempts. Please wait {retry_after} seconds.", "danger")
            return render_template_string(LOGIN_TEMPLATE, current_year=datetime.now().year), 429
        
        if login_method == "telegram":
            otp_input = request.form.get("otp", "").strip()
            stored_otp = session.get("login_otp")
            expiry_str = session.get("login_otp_expiry")
            
            if not stored_otp or not expiry_str:
                flash("OTP not requested or session expired.", "danger")
                return render_template_string(LOGIN_TEMPLATE, current_year=datetime.now().year)
            
            try:
                expiry_dt = datetime.strptime(expiry_str, "%Y-%m-%d %H:%M:%S")
                if datetime.now() > expiry_dt:
                    session.pop("login_otp", None)
                    session.pop("login_otp_expiry", None)
                    session.pop("login_otp_attempts", None)
                    flash("OTP has expired. Please request a new one.", "danger")
                    return render_template_string(LOGIN_TEMPLATE, current_year=datetime.now().year)
            except Exception:
                flash("Internal session error. Please try again.", "danger")
                return render_template_string(LOGIN_TEMPLATE, current_year=datetime.now().year)
                
            if otp_input and stored_otp and secrets.compare_digest(str(otp_input), str(stored_otp)):
                _clear_auth_failures("login", client_ip)
                _clear_auth_failures("login_user", "admin")
                _clear_auth_failures("tg_otp", client_ip)
                session.clear()
                admin_u = _nas_get_user_by_username("admin")
                session["logged_in"] = True
                if admin_u:
                    session["user_id"] = admin_u["id"]
                    session["username"] = admin_u["username"]
                    session["user_role"] = admin_u["role"]
                    session["edit_mode_active"] = (admin_u["role"] == "admin")
                    session["sid"] = _register_web_session(admin_u["id"], admin_u["username"], client_ip, user_agent)
                log_audit_event("LOGIN", target="NAS Portal", details="Admin Telegram OTP", status="success", actor="admin", ip=client_ip)
                send_login_notification("SUCCESS✅ (Admin Telegram OTP)", client_ip, user_agent)
                next_url = request.args.get("next")
                if not next_url or next_url == "/" or not next_url.startswith("/") or next_url.startswith("//") or "\\" in next_url:
                    next_url = url_for("nas_portal.portal_home")
                return redirect(next_url)
            else:
                _record_auth_failure("login", client_ip)
                attempts = int(session.get("login_otp_attempts") or 0) + 1
                session["login_otp_attempts"] = attempts
                if attempts >= 5:
                    session.pop("login_otp", None)
                    session.pop("login_otp_expiry", None)
                    session.pop("login_otp_attempts", None)
                    flash("Too many wrong OTP attempts. OTP invalidated; please request a new one.", "danger")
                else:
                    flash("Invalid OTP code.", "danger")
                log_audit_event("LOGIN", target="NAS Portal", details="Failed Telegram OTP", status="failed", actor="guest", ip=client_ip)
                send_login_notification("❌FAILED (Wrong OTP)❌", client_ip, user_agent)
                return render_template_string(LOGIN_TEMPLATE, current_year=datetime.now().year)

        else: # Username + Password (with legacy PIN fallback for admin)
            username_in = (request.form.get("username") or "admin").strip().lower()
            password_in = request.form.get("password")
            if password_in is None:
                password_in = request.form.get("pin", "")

            allowed_user, retry_user = _check_auth_rate_limit("login_user", username_in)
            if not allowed_user:
                flash(f"Too many failed login attempts for this account. Please wait {retry_user} seconds.", "danger")
                return render_template_string(LOGIN_TEMPLATE, current_year=datetime.now().year), 429

            user_rec = _nas_get_user_by_username(username_in)
            authed_user = None
            if user_rec:
                if not user_rec.get("is_active"):
                    flash("This account has been suspended by the administrator.", "danger")
                    log_audit_event("LOGIN", target="NAS Portal", details=f"Suspended user: {username_in}", status="failed", actor=username_in, ip=client_ip)
                    return render_template_string(LOGIN_TEMPLATE, current_year=datetime.now().year), 403
                if _nas_verify_password(password_in, user_rec["password_hash"]) or (
                    username_in == "admin" and verify_pin(password_in, login_pin)
                ):
                    authed_user = user_rec
            elif username_in == "admin" and verify_pin(password_in, login_pin):
                _nas_init_tables(login_pin, directory)
                authed_user = _nas_get_user_by_username("admin")

            if authed_user:
                _clear_auth_failures("login", client_ip)
                _clear_auth_failures("login_user", username_in)
                session.clear()
                session["logged_in"] = True
                session["user_id"] = authed_user["id"]
                session["username"] = authed_user["username"]
                session["user_role"] = authed_user["role"]
                session["edit_mode_active"] = (authed_user["role"] == "admin")
                session["sid"] = _register_web_session(authed_user["id"], authed_user["username"], client_ip, user_agent)
                log_audit_event("LOGIN", target="NAS Portal", details=f"Account login ({authed_user['role']})", status="success", actor=_nas_actor_label(authed_user), ip=client_ip)
                send_login_notification(f"SUCCESS✅ ({authed_user['username']})", client_ip, user_agent)
                next_url = request.args.get("next")
                if not next_url or next_url == "/" or not next_url.startswith("/") or next_url.startswith("//") or "\\" in next_url:
                    next_url = url_for("nas_portal.portal_home")
                return redirect(next_url)
            else:
                locked_ip = _record_auth_failure("login", client_ip)
                locked_u = _record_auth_failure("login_user", username_in)
                locked = locked_ip or locked_u
                log_audit_event("LOGIN", target="NAS Portal", details=f"Failed login ({username_in})" + (" (locked)" if locked else ""), status="failed", actor="guest", ip=client_ip)
                send_login_notification(f"❌FAILED ({username_in})❌", client_ip, user_agent)
                flash("Access denied: Invalid username or password.", "danger")
                
    return render_template_string(LOGIN_TEMPLATE, current_year=datetime.now().year)

WALLPAPER_PRESETS = [
    {
        "id": "default",
        "name": "Default Photo",
        "description": "Original built-in NAS background image",
        "swatch": "linear-gradient(135deg, #1b2434 0%, #3d2c2e 55%, #121722 100%)",
    },
    {
        "id": "obsidian",
        "name": "Obsidian Slate",
        "description": "Calm dark graphite with subtle indigo depth",
        "swatch": "linear-gradient(135deg, #0b0f17 0%, #162033 55%, #0e131f 100%)",
    },
    {
        "id": "midnight_ocean",
        "name": "Midnight Ocean",
        "description": "Deep maritime slate-teal surface",
        "swatch": "linear-gradient(135deg, #061217 0%, #0d2733 55%, #08151d 100%)",
    },
    {
        "id": "deep_forest",
        "name": "Deep Pine",
        "description": "Muted dark spruce for low-glare reading",
        "swatch": "linear-gradient(135deg, #08130f 0%, #112921 55%, #0a1612 100%)",
    },
    {
        "id": "warm_charcoal",
        "name": "Warm Charcoal",
        "description": "Matte dark espresso-stone backdrop",
        "swatch": "linear-gradient(135deg, #141110 0%, #261e1a 55%, #12100f 100%)",
    },
]

_WALLPAPER_SVG_DEFS = {
    "obsidian": ("#0b0f17", "#162033", "#0e131f", "#334155"),
    "midnight_ocean": ("#061217", "#0d2733", "#08151d", "#0f4c5c"),
    "deep_forest": ("#08130f", "#112921", "#0a1612", "#1b4332"),
    "warm_charcoal": ("#141110", "#261e1a", "#12100f", "#4a3728"),
}

_CUSTOM_WALLPAPER_EXTS = {".jpg", ".jpeg", ".png", ".webp"}


def _build_preset_wallpaper_svg(preset_id):
    c1, c2, c3, spot = _WALLPAPER_SVG_DEFS.get(preset_id, _WALLPAPER_SVG_DEFS["obsidian"])
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1600 900" preserveAspectRatio="xMidYMid slice">'
        f'<defs>'
        f'<linearGradient id="bg" x1="0%" y1="0%" x2="100%" y2="100%">'
        f'<stop offset="0%" stop-color="{c1}"/>'
        f'<stop offset="52%" stop-color="{c2}"/>'
        f'<stop offset="100%" stop-color="{c3}"/>'
        f'</linearGradient>'
        f'<radialGradient id="soft" cx="22%" cy="18%" r="65%">'
        f'<stop offset="0%" stop-color="{spot}" stop-opacity="0.34"/>'
        f'<stop offset="100%" stop-color="{c1}" stop-opacity="0"/>'
        f'</radialGradient>'
        f'</defs>'
        f'<rect width="1600" height="900" fill="url(#bg)"/>'
        f'<rect width="1600" height="900" fill="url(#soft)"/>'
        f'</svg>'
    )


def _get_custom_wallpaper_path():
    fname = (get_setting("wallpaper_custom_file", "") or "").strip()
    if fname and "/" not in fname and "\\" not in fname:
        p = os.path.join(APP_DIR, fname)
        if os.path.isfile(p):
            return p
    return None


def _wallpaper_cache_headers(resp):
    """Cache aggressively when a version query (?v=...) is present so tab switches never flicker or re-render."""
    if request.args.get("v"):
        resp.headers["Cache-Control"] = "public, max-age=31536000, immutable"
        resp.headers.pop("Pragma", None)
        resp.headers.pop("Expires", None)
    else:
        resp.headers["Cache-Control"] = "no-cache, must-revalidate"
    return resp


def _new_wallpaper_version():
    return str(int(time.time() * 1000))


@app.context_processor
def inject_wallpaper_version():
    try:
        ver = get_setting("wallpaper_version", "1") or "1"
    except Exception:
        ver = "1"
    try:
        dim_pct = int(get_setting("wallpaper_dim", "38") or 38)
        dim_pct = max(0, min(80, dim_pct))
    except Exception:
        dim_pct = 38
    return {
        "wallpaper_version": ver,
        "wallpaper_dim": dim_pct,
        "wallpaper_dim_alpha": f"{dim_pct / 100:.2f}",
    }


@app.route("/image.jpg")
def serve_wallpaper():
    """Serve active NAS wallpaper (custom upload, built-in dark preset SVG, or default image.jpg)."""
    has_ver = bool(request.args.get("v"))
    preset = (get_setting("wallpaper_preset", "default") or "default").strip().lower()
    if preset == "custom":
        custom_path = _get_custom_wallpaper_path()
        if custom_path:
            resp = send_from_directory(
                os.path.dirname(custom_path),
                os.path.basename(custom_path),
                conditional=has_ver,
                etag=has_ver,
            )
            return _wallpaper_cache_headers(resp)
    if preset in _WALLPAPER_SVG_DEFS:
        svg = _build_preset_wallpaper_svg(preset)
        return _wallpaper_cache_headers(Response(svg, mimetype="image/svg+xml"))
    wallpaper_path = get_resource_path('image.jpg')
    if os.path.exists(wallpaper_path):
        resp = send_from_directory(
            os.path.dirname(wallpaper_path),
            os.path.basename(wallpaper_path),
            conditional=has_ver,
            etag=has_ver,
        )
        return _wallpaper_cache_headers(resp)
    return _wallpaper_cache_headers(Response(_build_preset_wallpaper_svg("obsidian"), mimetype="image/svg+xml"))


@app.route("/api/settings/wallpaper/custom", methods=["GET"])
@login_required
def serve_custom_wallpaper_preview():
    """Always serve the uploaded custom wallpaper file for the Settings preview thumbnail."""
    custom_path = _get_custom_wallpaper_path()
    if not custom_path:
        return Response("No custom wallpaper uploaded.", status=404)
    has_ver = bool(request.args.get("v"))
    resp = send_from_directory(
        os.path.dirname(custom_path),
        os.path.basename(custom_path),
        conditional=has_ver,
        etag=has_ver,
    )
    return _wallpaper_cache_headers(resp)


@app.route("/api/settings/wallpaper", methods=["GET", "POST", "DELETE"])
@login_required
def api_settings_wallpaper():
    user = _nas_get_current_user()
    if not _nas_is_admin(user):
        return jsonify({"success": False, "message": "Administrator privileges required."}), 403

    if request.method == "GET":
        preset = (get_setting("wallpaper_preset", "default") or "default").strip().lower()
        custom_path = _get_custom_wallpaper_path()
        default_path = os.path.abspath(get_resource_path('image.jpg'))
        ver = get_setting("wallpaper_version", "1") or "1"
        if preset == "custom" and not custom_path:
            preset = "default"
        if preset == "custom" and custom_path:
            active_path = os.path.abspath(custom_path)
        elif preset in _WALLPAPER_SVG_DEFS:
            active_path = f"Built-in SVG Preset ({preset})"
        else:
            active_path = default_path
        custom_size = 0
        if custom_path:
            try:
                custom_size = os.path.getsize(custom_path)
            except OSError:
                custom_size = 0
        try:
            dim_pct = int(get_setting("wallpaper_dim", "38") or 38)
            dim_pct = max(0, min(80, dim_pct))
        except Exception:
            dim_pct = 38
        return jsonify({
            "success": True,
            "active_preset": preset,
            "has_custom": bool(custom_path),
            "wallpaper_dir": os.path.abspath(APP_DIR),
            "default_path": default_path,
            "custom_path": os.path.abspath(custom_path) if custom_path else "",
            "custom_url": f"/api/settings/wallpaper/custom?v={ver}" if custom_path else "",
            "custom_size": custom_size,
            "active_path": active_path,
            "active_url": f"/image.jpg?v={ver}",
            "version": ver,
            "dim": dim_pct,
            "presets": WALLPAPER_PRESETS,
        })

    if request.method == "DELETE":
        old_custom = _get_custom_wallpaper_path()
        if old_custom:
            try:
                os.unlink(old_custom)
            except OSError:
                pass
        set_setting("wallpaper_custom_file", "")
        set_setting("wallpaper_preset", "default")
        ver = _new_wallpaper_version()
        set_setting("wallpaper_version", ver)
        log_audit_event("WALLPAPER_RESET", target="default", details="Reset wallpaper to default")
        return jsonify({"success": True, "active_preset": "default", "has_custom": False, "custom_url": "", "active_url": f"/image.jpg?v={ver}", "version": ver, "message": "Wallpaper reset to default."})

    # POST: either multipart custom upload or JSON preset switch
    if "wallpaper" in request.files and request.files["wallpaper"].filename:
        up = request.files["wallpaper"]
        ext = os.path.splitext(up.filename)[1].lower()
        if ext not in _CUSTOM_WALLPAPER_EXTS:
            return jsonify({"success": False, "message": "Unsupported image format. Use JPG, PNG, or WEBP."}), 400
        raw_bytes = up.read(10 * 1024 * 1024 + 1)
        if len(raw_bytes) > 10 * 1024 * 1024:
            return jsonify({"success": False, "message": "Wallpaper file exceeds 10 MB limit."}), 413
        if len(raw_bytes) < 32:
            return jsonify({"success": False, "message": "Uploaded image file appears empty."}), 400
        # Verify real image magic bytes & decode integrity (prevent spoofed non-image uploads)
        is_jpeg = raw_bytes[:3] == b"\xff\xd8\xff"
        is_png = raw_bytes[:8] == b"\x89PNG\r\n\x1a\n"
        is_webp = raw_bytes[:4] == b"RIFF" and raw_bytes[8:12] == b"WEBP"
        if not (is_jpeg or is_png or is_webp):
            return jsonify({"success": False, "message": "Invalid image file signature. Only real JPG, PNG, or WEBP images are allowed."}), 400
        try:
            import io
            from PIL import Image
            with Image.open(io.BytesIO(raw_bytes)) as _im:
                _im.verify()
        except Exception:
            return jsonify({"success": False, "message": "Uploaded file is not a valid or intact image."}), 400
        out_name = f"custom_wallpaper{ext}"
        out_path = os.path.join(APP_DIR, out_name)
        tmp_path = out_path + ".tmp"
        with open(tmp_path, "wb") as f:
            f.write(raw_bytes)
        old_custom = _get_custom_wallpaper_path()
        os.replace(tmp_path, out_path)
        if old_custom and os.path.abspath(old_custom) != os.path.abspath(out_path):
            try:
                os.unlink(old_custom)
            except OSError:
                pass
        ver = _new_wallpaper_version()
        set_setting("wallpaper_custom_file", out_name)
        set_setting("wallpaper_preset", "custom")
        set_setting("wallpaper_version", ver)
        log_audit_event("WALLPAPER_UPLOAD", target=out_name, details=f"Uploaded custom wallpaper ({len(raw_bytes)} bytes)")
        return jsonify({
            "success": True,
            "active_preset": "custom",
            "has_custom": True,
            "custom_url": f"/api/settings/wallpaper/custom?v={ver}",
            "custom_size": len(raw_bytes),
            "active_url": f"/image.jpg?v={ver}",
            "version": ver,
            "message": "Custom wallpaper applied.",
        })

    data = request.get_json(silent=True) or {}
    if "dim" in data and not data.get("preset"):
        try:
            dim_val = max(0, min(80, int(data.get("dim"))))
        except (TypeError, ValueError):
            return jsonify({"success": False, "message": "Invalid dimming value (0-80)."}), 400
        set_setting("wallpaper_dim", str(dim_val))
        log_audit_event("WALLPAPER_DIM", target=f"{dim_val}%", details=f"Updated backdrop dimming to {dim_val}%")
        return jsonify({"success": True, "dim": dim_val, "message": f"Backdrop dimming set to {dim_val}%."})
    preset = str(data.get("preset") or "").strip().lower()
    valid_ids = {p["id"] for p in WALLPAPER_PRESETS}
    if preset == "custom" and _get_custom_wallpaper_path():
        pass
    elif preset not in valid_ids:
        return jsonify({"success": False, "message": "Invalid wallpaper preset."}), 400
    ver = _new_wallpaper_version()
    set_setting("wallpaper_preset", preset)
    set_setting("wallpaper_version", ver)
    log_audit_event("WALLPAPER_CHANGE", target=preset, details=f"Switched wallpaper preset to {preset}")
    custom_path = _get_custom_wallpaper_path()
    return jsonify({
        "success": True,
        "active_preset": preset,
        "has_custom": bool(custom_path),
        "custom_url": f"/api/settings/wallpaper/custom?v={ver}" if custom_path else "",
        "active_url": f"/image.jpg?v={ver}",
        "version": ver,
        "message": f"Wallpaper updated to '{preset}'.",
    })


@app.route("/api/file_info", methods=["GET"])
@login_required
def api_file_info():
    """Return real filesystem metadata, last audit actor, and active share link for the File Details drawer."""
    user = _nas_get_current_user()
    is_admin = _nas_is_admin(user)
    raw_path = (request.args.get("path") or "").replace("\\", "/").strip("/")
    if not raw_path:
        return jsonify({"success": False, "message": "Path is required."}), 400

    abs_path = os.path.abspath(os.path.join(directory, raw_path))
    if not is_safe_path(directory, abs_path) or not os.path.exists(abs_path):
        return jsonify({"success": False, "message": "Item not found."}), 404

    access_lvl = "full" if is_admin else _nas_access_for_rel(user, raw_path)
    if not is_admin and access_lvl == "none":
        return jsonify({"success": False, "message": "Access denied."}), 403

    is_dir = os.path.isdir(abs_path)
    name = os.path.basename(abs_path)
    ext = "" if is_dir else os.path.splitext(name)[1].lstrip(".").upper()
    st = os.stat(abs_path)
    size_bytes = 0 if is_dir else int(st.st_size)

    item_count = None
    if is_dir:
        cnt = 0
        try:
            with os.scandir(abs_path) as it:
                for de in it:
                    if not de.name.startswith("."):
                        cnt += 1
        except OSError:
            pass
        item_count = cnt

    lower = name.lower()
    preview_kind = "none"
    if not is_dir:
        if lower.endswith((".png", ".jpg", ".jpeg", ".gif", ".webp")):
            preview_kind = "image"
        elif lower.endswith(".pdf"):
            preview_kind = "pdf"
        elif lower.endswith((".mp4", ".mov", ".avi", ".mkv", ".webm")):
            preview_kind = "video"
        elif lower.endswith((".mp3", ".wav", ".ogg", ".flac")):
            preview_kind = "audio"
        elif lower.endswith((".txt", ".py", ".js", ".html", ".css", ".json", ".md", ".ini", ".yml", ".sh", ".conf", ".sql")):
            preview_kind = "text"

    import mimetypes
    mime_guess, _ = mimetypes.guess_type(name)
    file_url = url_for("list_files", req_path=raw_path + ("/" if is_dir else ""))

    # Find last recorded audit activity for this exact path (real data only)
    last_event = None
    try:
        conn = get_db_connection()
        row = conn.execute(
            "SELECT ts, action, actor, details FROM audit_logs WHERE target = ? OR target = ? ORDER BY id DESC LIMIT 1",
            ("/" + raw_path, raw_path),
        ).fetchone()
        conn.close()
        if row:
            last_event = {
                "ts": row["ts"],
                "action": row["action"],
                "actor": row["actor"],
                "details": row["details"],
            }
    except Exception:
        pass

    # Find active unexpired share link for this path (if any)
    active_link = None
    try:
        links = load_shared_links()
        now_ts = time.time()
        norm_cmp = raw_path.strip("/")
        base_share_origin = (public_base_url or request.host_url).rstrip("/")
        for tok, info in links.items():
            if info.get("expires_at", 0) > now_ts:
                lp = str(info.get("file_path") or "").replace("\\", "/").strip("/")
                if lp == norm_cmp:
                    active_link = {
                        "token": tok,
                        "url": f"{base_share_origin}/s/{tok}",
                        "downloads": int(info.get("downloads", 0)),
                        "has_password": bool(info.get("password")),
                    }
                    break
    except Exception:
        pass

    return jsonify({
        "success": True,
        "name": name,
        "path": "/" + raw_path,
        "rel_path": raw_path + ("/" if is_dir else ""),
        "is_dir": is_dir,
        "type_label": "Folder" if is_dir else (ext or "File"),
        "mime": "inode/directory" if is_dir else (mime_guess or "application/octet-stream"),
        "size_bytes": size_bytes,
        "size_label": f"{item_count} item(s)" if is_dir else format_bytes(size_bytes),
        "item_count": item_count,
        "modified": datetime.fromtimestamp(st.st_mtime).strftime("%Y-%m-%d %H:%M:%S"),
        "created": datetime.fromtimestamp(st.st_ctime).strftime("%Y-%m-%d %H:%M:%S"),
        "preview_kind": preview_kind,
        "preview_url": (file_url + "?preview=1") if (not is_dir and preview_kind != "none") else None,
        "file_url": file_url,
        "can_download": is_admin or _nas_user_has_feature(user, "can_download"),
        "can_edit": is_admin or (_nas_user_has_feature(user, "can_edit_delete") and access_lvl == "full"),
        "can_share": is_admin or (_nas_user_has_feature(user, "can_share_link") and access_lvl != "none"),
        "last_event": last_event,
        "active_link": active_link,
    })


_THUMB_CACHE = {}
_THUMB_CACHE_ORDER = []
_THUMB_CACHE_MAX = 120
_THUMB_LOCK = threading.Lock()


@app.route("/api/thumbnail", methods=["GET"])
@login_required
def api_thumbnail():
    """Serve fast resized JPEG thumbnails (~15 KB) with ETag + in-memory LRU cache for Grid View."""
    user = _nas_get_current_user()
    is_admin = _nas_is_admin(user)
    raw_path = (request.args.get("path") or "").replace("\\", "/").strip("/")
    if not raw_path:
        abort(400)
    abs_path = os.path.abspath(os.path.join(directory, raw_path))
    if not is_safe_path(directory, abs_path) or not os.path.isfile(abs_path):
        abort(404)
    if not is_admin and _nas_access_for_rel(user, raw_path) == "none":
        abort(403)
    if not abs_path.lower().endswith((".png", ".jpg", ".jpeg", ".gif", ".webp")):
        abort(415)

    st = os.stat(abs_path)
    etag = f'"{st.st_mtime_ns}-{st.st_size}"'
    if request.headers.get("If-None-Match") == etag:
        return Response(status=304, headers={"ETag": etag, "Cache-Control": "private, max-age=86400"})

    cache_key = (abs_path, st.st_mtime_ns, st.st_size)
    with _THUMB_LOCK:
        cached = _THUMB_CACHE.get(cache_key)
    if cached is not None:
        return Response(cached, mimetype="image/jpeg", headers={"ETag": etag, "Cache-Control": "private, max-age=86400"})

    try:
        import io
        from PIL import Image, ImageOps
        with Image.open(abs_path) as im:
            im = ImageOps.exif_transpose(im)
            if im.mode not in ("RGB", "L"):
                im = im.convert("RGB")
            im.thumbnail((360, 270))
            buf = io.BytesIO()
            im.save(buf, format="JPEG", quality=78, optimize=True)
            thumb_bytes = buf.getvalue()
        with _THUMB_LOCK:
            if len(_THUMB_CACHE_ORDER) >= _THUMB_CACHE_MAX:
                old_k = _THUMB_CACHE_ORDER.pop(0)
                _THUMB_CACHE.pop(old_k, None)
            _THUMB_CACHE[cache_key] = thumb_bytes
            _THUMB_CACHE_ORDER.append(cache_key)
        return Response(thumb_bytes, mimetype="image/jpeg", headers={"ETag": etag, "Cache-Control": "private, max-age=86400"})
    except Exception:
        resp = send_from_directory(os.path.dirname(abs_path), os.path.basename(abs_path))
        resp.headers["ETag"] = etag
        resp.headers["Cache-Control"] = "private, max-age=3600"
        return resp

@app.route("/api/settings/sessions", methods=["GET"])
@login_required
def api_list_web_sessions():
    user = _nas_get_current_user()
    if not _nas_is_admin(user):
        return jsonify({"success": False, "message": "Administrator privileges required."}), 403
    cur_sid = session.get("sid") or ""
    # Auto-register current legacy session if it predated web_sessions tracking
    if not cur_sid and user:
        cur_sid = _register_web_session(user["id"], user["username"], get_real_client_ip(), request.headers.get("User-Agent", ""))
        session["sid"] = cur_sid
    rows = []
    viewer_uname = str(user.get("username") or "").strip().lower()
    is_root_admin = (viewer_uname == "admin")
    other_admins = set()
    if not is_root_admin:
        try:
            with sqlite3.connect(DB_FILE) as conn:
                other_admins = {
                    str(r[0]).strip().lower()
                    for r in conn.execute("SELECT username FROM users WHERE LOWER(role) = 'admin'").fetchall()
                    if str(r[0]).strip().lower() != viewer_uname
                }
        except Exception:
            other_admins = {"admin"}
    try:
        with sqlite3.connect(DB_FILE) as conn:
            cur = conn.execute(
                "SELECT sid, user_id, username, ip, device, created_at, last_seen FROM web_sessions WHERE revoked = 0 ORDER BY last_seen DESC LIMIT 30"
            )
            for r in cur.fetchall():
                if not is_root_admin and str(r[2] or "").strip().lower() in other_admins:
                    continue
                rows.append({
                    "sid": r[0],
                    "user_id": r[1],
                    "username": r[2],
                    "ip": r[3],
                    "network_label": _classify_ip_label(r[3]),
                    "device": r[4] or "Unknown",
                    "created_at": r[5],
                    "last_seen": r[6],
                    "is_current": (r[0] == cur_sid),
                })
    except Exception as e:
        return jsonify({"success": False, "message": str(e), "sessions": []}), 500
    return jsonify({"success": True, "sessions": rows})


@app.route("/api/settings/sessions/<sid>", methods=["DELETE"])
@login_required
def api_revoke_web_session(sid):
    user = _nas_get_current_user()
    if not _nas_is_admin(user):
        return jsonify({"success": False, "message": "Administrator privileges required."}), 403
    cur_sid = session.get("sid") or ""
    viewer_uname = str(user.get("username") or "").strip().lower()
    is_root_admin = (viewer_uname == "admin")
    other_admins = set()
    if not is_root_admin:
        try:
            with sqlite3.connect(DB_FILE) as conn:
                other_admins = {
                    str(r[0]).strip().lower()
                    for r in conn.execute("SELECT username FROM users WHERE LOWER(role) = 'admin'").fetchall()
                    if str(r[0]).strip().lower() != viewer_uname
                }
        except Exception:
            other_admins = {"admin"}
    try:
        with sqlite3.connect(DB_FILE) as conn:
            if sid == "others":
                if is_root_admin or not other_admins:
                    cur = conn.execute("UPDATE web_sessions SET revoked = 1 WHERE revoked = 0 AND sid != ?", (cur_sid,))
                else:
                    placeholders = ",".join("?" for _ in other_admins)
                    cur = conn.execute(
                        f"UPDATE web_sessions SET revoked = 1 WHERE revoked = 0 AND sid != ? AND LOWER(username) NOT IN ({placeholders})",
                        (cur_sid, *other_admins),
                    )
                revoked_count = cur.rowcount
                conn.commit()
                log_audit_event("SESSION_REVOKE", target="all_others", details=f"Revoked {revoked_count} other web session(s)")
                return jsonify({"success": True, "revoked": revoked_count, "message": f"Logged out {revoked_count} other device(s)."})
            else:
                row = conn.execute("SELECT username FROM web_sessions WHERE sid = ?", (sid,)).fetchone()
                if row and not is_root_admin and str(row[0] or "").strip().lower() in other_admins:
                    return jsonify({"success": False, "message": "Only root admin can revoke other administrator sessions."}), 403
                conn.execute("UPDATE web_sessions SET revoked = 1 WHERE sid = ?", (sid,))
                conn.commit()
                log_audit_event("SESSION_REVOKE", target=sid[:8], details="Revoked web session")
                return jsonify({"success": True, "revoked": 1, "message": "Session revoked."})
    except Exception as e:
        return jsonify({"success": False, "message": str(e)}), 500


@app.route("/logout")
def logout():
    if session.get("logged_in"):
        _revoke_web_session(session.get("sid"))
        log_audit_event("LOGOUT", target="Web Dashboard", details="Session ended", actor=_nas_actor_label())
    session.clear()
    return redirect(url_for("login"))

@app.route("/system_stats", methods=["GET"])
@login_required
def get_system_stats():
    if not _nas_is_admin(_nas_get_current_user()):
        return jsonify({"error": "Administrator privileges required."}), 403
    GB = 1024 ** 3
    try:
        processor_model = platform.processor()
        if platform.system() == "Windows":
            try:
                key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, 
                                     r"HARDWARE\DESCRIPTION\System\CentralProcessor\0", 
                                     0, 
                                     winreg.KEY_READ)
                processor_model, _ = winreg.QueryValueEx(key, "ProcessorNameString")
                winreg.CloseKey(key)
            except Exception as e:
                logging.warning(f"Failed to read ProcessorNameString from Registry: {e}")
                processor_model = platform.processor()
        elif platform.system() == "Linux":
            try:
                with open("/proc/cpuinfo", "r", encoding="utf-8", errors="replace") as f:
                    for line in f:
                        if line.lower().startswith("model name"):
                            parts = line.split(":", 1)
                            if len(parts) == 2 and parts[1].strip():
                                processor_model = parts[1].strip()
                                break
            except Exception:
                pass
        os_version = platform.platform()
        if platform.system() == "Linux":
            try:
                with open("/etc/os-release", "r", encoding="utf-8", errors="replace") as f:
                    for line in f:
                        if line.startswith("PRETTY_NAME="):
                            pretty = line.split("=", 1)[1].strip().strip('"')
                            if pretty:
                                os_version = f"{pretty} (Kernel {platform.release()})"
                            break
            except Exception:
                pass
        if platform.system() == "Windows":
            try:
                key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, 
                                     r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", 
                                     0, 
                                     winreg.KEY_READ)
                product_name, _ = winreg.QueryValueEx(key, "ProductName")
                current_build, _ = winreg.QueryValueEx(key, "CurrentBuild")
                version_info = ""
                try:
                    display_version, _ = winreg.QueryValueEx(key, "DisplayVersion")
                    version_info = f"Version {display_version}"
                except FileNotFoundError:
                    try:
                        release_id, _ = winreg.QueryValueEx(key, "ReleaseId")
                        version_info = f"Release {release_id}"
                    except FileNotFoundError:
                        pass
                if "windows 10" in product_name.lower() and int(current_build) >= 22000:
                    product_name = product_name.replace("10", "11")
                os_version = f"{product_name} {version_info} (Build {current_build})"
                winreg.CloseKey(key)
            except Exception as e:
                logging.warning(f"Failed to read Windows OS details from Registry: {e}")
                os_version = platform.platform()
        cpu_percent = round(psutil.cpu_percent(interval=0.5), 1)
        cpu_cores = psutil.cpu_count(logical=True)
        cpu_temp = _get_local_cpu_temp()
        load_avg = None
        try:
            if hasattr(os, "getloadavg"):
                l1, l5, l15 = os.getloadavg()
                load_avg = f"{l1:.2f} / {l5:.2f} / {l15:.2f}"
        except OSError:
            pass
        ram_info = psutil.virtual_memory()
        ram_total_gb = round(ram_info.total / GB, 2)
        ram_available_gb = round(ram_info.available / GB, 2)
        ram_used_gb = round(ram_info.used / GB, 2)
        ram_percent = ram_info.percent
        disk_partitions_data = []
        partitions = psutil.disk_partitions(all=False)
        for p in partitions:
            if 'cdrom' in p.opts or p.fstype == '':
                continue
            try:
                usage = psutil.disk_usage(p.mountpoint)
                disk_total_gb = round(usage.total / GB, 2)
                disk_used_gb = round(usage.used / GB, 2)
                disk_free_gb = round(usage.free / GB, 2)
                disk_used_percent = usage.percent
                disk_partitions_data.append({
                    "device": p.device,
                    "mountpoint": p.mountpoint,
                    "fstype": p.fstype,
                    "disk_total_gb": disk_total_gb,
                    "disk_used_gb": disk_used_gb,
                    "disk_free_gb": disk_free_gb,
                    "disk_used_percent": round(disk_used_percent, 2)
                })
            except Exception as e:
                logging.warning(f"Could not get disk usage for {p.mountpoint}: {e}")
        active_connections_data = []
        try:
            for conn in psutil.net_connections(kind='inet'): 
                process_name = "N/A"
                if conn.pid:
                    try:
                        p = psutil.Process(conn.pid)
                        process_name = p.name()
                    except psutil.NoSuchProcess:
                        process_name = f"PID {conn.pid} (Dead)"
                    except Exception:
                        process_name = f"PID {conn.pid} (Error)"
                local_addr = f"{conn.laddr.ip}:{conn.laddr.port}" if conn.laddr and conn.laddr.ip else "N/A"
                remote_addr = f"{conn.raddr.ip}:{conn.raddr.port}" if conn.raddr and conn.raddr.ip else "-"
                conn_type = "TCP" if conn.type == socket.SOCK_STREAM else "UDP"
                active_connections_data.append({
                    "pid": conn.pid if conn.pid else "-",
                    "process": process_name,
                    "type": conn_type,
                    "local_address": local_addr,
                    "remote_address": remote_addr,
                    "status": conn.status if conn.status else "N/A"
                })
        except Exception as e:
            logging.debug(f"Could not retrieve full active network connections: {e}")
        return jsonify({
            "processor_model": processor_model,
            "os_version": os_version,
            "cpu_percent": cpu_percent,
            "cpu_cores": cpu_cores,
            "cpu_temp": cpu_temp,
            "load_avg": load_avg,
            "updated_at": datetime.now().strftime("%H:%M:%S"),
            "ram_total_gb": ram_total_gb,
            "ram_available_gb": ram_available_gb,
            "ram_used_gb": ram_used_gb,
            "ram_percent": ram_percent,
            "disk_partitions": disk_partitions_data,
            "active_connections": active_connections_data 
        })
    except Exception as e:
        logging.error(f"Failed to get system stats (general error): {e}")
        return jsonify({"error": f"Failed to get system statistics: {e}"}), 500

@app.route("/", defaults={"req_path": ""})
@app.route("/<path:req_path>")
@login_required
def list_files(req_path):
    user = _nas_get_current_user()
    is_admin = _nas_is_admin(user)
    clean_req = str(req_path or "").replace("\\", "/").strip("/")
    abs_path = os.path.abspath(os.path.join(directory, clean_req))
    if not is_safe_path(directory, abs_path):
        logging.warning(f"Unauthorized access attempt: {abs_path}")
        abort(403)

    # Multi-User Department Folder ACL Enforcement
    current_access = "full" if is_admin else _nas_access_for_rel(user, clean_req)
    if not is_admin and clean_req != "" and current_access == "none":
        logging.warning(f"RBAC blocked access to '/{clean_req}' for user '{user['username']}'")
        abort(403)

    if os.path.isfile(abs_path):
        ext = os.path.splitext(abs_path)[1].lower()
        if not is_allowed_extension(ext, allow_zip=True):
            logging.warning(f"Direct access blocked for disallowed extension ({ext}): {abs_path}")
            abort(403)
        as_attachment = request.args.get('preview') != '1'
        if as_attachment and not _nas_user_has_feature(user, "can_download"):
            abort(403)
        unsafe_inline_exts = {".html", ".htm", ".xhtml", ".svg", ".svgz", ".xml", ".xsl", ".js", ".mjs", ".swf"}
        if not as_attachment and ext in unsafe_inline_exts:
            resp = send_from_directory(
                os.path.dirname(abs_path),
                os.path.basename(abs_path),
                as_attachment=False,
                mimetype="text/plain; charset=utf-8"
            )
            resp.headers["Content-Security-Policy"] = "default-src 'none'; sandbox"
            resp.headers["X-Content-Type-Options"] = "nosniff"
            return resp
        return send_from_directory(os.path.dirname(abs_path), os.path.basename(abs_path), as_attachment=as_attachment)
    if not os.path.isdir(abs_path):
        logging.warning(f"Path not found: {abs_path}")
        abort(404)

    file_list = []
    if not is_admin and clean_req == "" and current_access == "none":
        # Non-admin root shows ONLY the shares/folders explicitly granted to their user/departments
        seen_paths = set()
        for sh in _nas_visible_root_shares(user):
            sp = str(sh.get("path") or "").replace("\\", "/").strip("/")
            if sp in seen_paths:
                continue
            seen_paths.add(sp)
            sh_abs = os.path.abspath(os.path.join(directory, sp)) if sp else os.path.abspath(directory)
            if is_safe_path(directory, sh_abs) and os.path.isdir(sh_abs):
                created_time = os.path.getctime(sh_abs)
                created_date = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(created_time))
                file_list.append((sp + "/", "-", "-", created_date, 0))
    else:
        for item in os.listdir(abs_path):
            if item.startswith('.'):
                continue
            item_path = os.path.join(abs_path, item)
            rel_path = os.path.relpath(item_path, directory).replace("\\", "/")
            if not is_admin and _nas_access_for_rel(user, rel_path) == "none":
                continue
            if os.path.isdir(item_path):
                created_time = os.path.getctime(item_path)
                created_date = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(created_time))
                file_list.append((rel_path + "/", "-", "-", created_date, 0))
            elif os.path.isfile(item_path):
                ext = os.path.splitext(item)[1].lower()
                if is_allowed_extension(ext, allow_zip=True):
                    size, version, created_date, raw_bytes = get_file_info(item_path)
                    file_list.append((rel_path, size, version, created_date, raw_bytes))
                else:
                    logging.warning(f"File {item} is not allowed.")
    file_list.sort(key=lambda x: (not x[0].endswith("/"), os.path.basename(x[0].rstrip("/")).lower()))
    parent_path = os.path.relpath(os.path.dirname(abs_path), directory).replace("\\", "/")
    if parent_path == ".":
        parent_path = ""
    if not is_admin and parent_path and _nas_access_for_rel(user, parent_path) == "none":
        parent_path = ""
    final_template = HTML_TEMPLATE.replace("{% include 'modals.html' %}", MODALS_HTML)
    return render_template_string(
        final_template,
        files=file_list,
        directory=abs_path,
        base_directory=directory,
        parent_path=parent_path,
        req_path=clean_req,
        current_user=user,
        is_admin=is_admin,
        current_access=current_access,
        can_upload_here=is_admin or (_nas_user_has_feature(user, "can_upload") and current_access in ("read_upload", "full")),
        can_edit_here=is_admin or (_nas_user_has_feature(user, "can_edit_delete") and current_access == "full"),
        can_download_here=is_admin or _nas_user_has_feature(user, "can_download"),
        can_share_here=is_admin or (_nas_user_has_feature(user, "can_share_link") and current_access != "none"),
        can_upload_link_here=is_admin or (_nas_user_has_feature(user, "can_upload_link") and current_access in ("read_upload", "full")),
        os=os,
        current_year=datetime.now().year
    )


@app.route("/upload", methods=["POST"])
@login_required
def upload_file():
    user = _nas_get_current_user()
    target_rel_path = request.form.get("target_path", "").strip().replace("/", os.sep)
    if _nas_is_admin(user):
        if "pin" not in request.form or "target_path" not in request.form:
            flash("File, PIN, and target path must be included.", "danger")
            return redirect(url_for("list_files", req_path=target_rel_path))
        client_ip = get_real_client_ip()
        allowed, retry_after = _check_auth_rate_limit("upload_pin", client_ip)
        if not allowed:
            flash(f"Too many failed PIN attempts. Retry in {retry_after}s.", "danger")
            return redirect(url_for("list_files", req_path=target_rel_path))
        pin = request.form.get("pin", "")
        if not verify_pin(pin, upload_pin):
            _record_auth_failure("upload_pin", client_ip)
            logging.warning(f"Incorrect PIN for upload from {client_ip}")
            flash("Incorrect PIN! Access denied.", "danger")
            return redirect(url_for("list_files", req_path=target_rel_path))
        _clear_auth_failures("upload_pin", client_ip)
    else:
        if not _nas_user_has_feature(user, "can_upload"):
            abort(403)
        if _nas_access_for_rel(user, target_rel_path.replace(os.sep, "/")) not in ("read_upload", "full"):
            abort(403)
    
    uploaded_files = request.files.getlist("file")
    if not uploaded_files or all(not f or f.filename == "" for f in uploaded_files):
        flash("No file selected.", "danger")
        return redirect(url_for("list_files", req_path=target_rel_path))

    target_abs_path = os.path.abspath(os.path.join(directory, target_rel_path))
    if not is_safe_path(directory, target_abs_path):
        logging.warning(f"Unauthorized upload path: {target_abs_path}")
        flash("Unauthorized upload path.", "danger")
        return redirect(url_for("list_files", req_path=target_rel_path))
    if os.path.exists(target_abs_path) and not os.path.isdir(target_abs_path):
        flash("Target path is not a directory.", "danger")
        return redirect(url_for("list_files", req_path=target_rel_path))

    os.makedirs(target_abs_path, exist_ok=True)
    success_count = 0
    errors = []

    for file in uploaded_files:
        if not file or not file.filename:
            continue
        filename = get_secure_filename(file.filename)
        if not filename:
            errors.append(f"Invalid filename for {file.filename}.")
            continue
        ext = os.path.splitext(filename)[1].lower()
        if not is_allowed_extension(ext):
            errors.append(f"File type not allowed: {filename}.")
            continue

        file.seek(0, os.SEEK_END)
        file_size_bytes = file.tell()
        file.seek(0)
        file_size_mb = file_size_bytes / (1024 * 1024)
        if file_size_mb > MAX_FILE_SIZE_MB:
            errors.append(f"File too large: {filename} (Max {MAX_FILE_SIZE_MB} MB).")
            continue

        quota_ok, quota_msg = _check_share_quota(target_rel_path.replace(os.sep, "/"), file_size_bytes)
        if not quota_ok:
            errors.append(quota_msg)
            continue

        file_path = os.path.abspath(os.path.join(target_abs_path, filename))
        if not is_safe_path(target_abs_path, file_path) or not is_safe_path(directory, file_path):
            errors.append(f"Unauthorized path for file: {filename}.")
            continue

        if os.path.exists(file_path):
            try:
                timestamp = time.strftime("%Y%m%d_%H%M%S")
                base, ext_part = os.path.splitext(filename)
                backup_filename = f"{base}.BAK_{timestamp}{ext_part}"
                backup_path = os.path.abspath(os.path.join(target_abs_path, backup_filename))
                if is_safe_path(target_abs_path, backup_path):
                    shutil.move(file_path, backup_path)
                    logging.info(f"Existing file backed up to: {backup_filename}")
            except Exception as e:
                logging.error(f"Failed to backup existing file {filename}: {e}")
                errors.append(f"Failed to backup existing file {filename}.")
                continue

        try:
            file.save(file_path)
            logging.info(f"File uploaded to {target_abs_path}: {filename} ({file_size_mb:.2f} MB)")
            success_count += 1
        except Exception as e:
            logging.error(f"Failed to save file {filename}: {e}")
            errors.append(f"Failed to save {filename}.")

    if success_count > 0:
        flash(f"Successfully uploaded {success_count} file(s).", "success")
    for err in errors:
        flash(err, "danger")

    return redirect(url_for("list_files", req_path=target_rel_path))

@app.route("/delete", methods=["POST"])
@login_required
def delete_file():
    user = _nas_get_current_user()
    file_to_delete_rel = (request.form.get("file_path") or "").strip().lstrip("/\\").rstrip("/\\")
    pin = request.form.get("pin")
    if not file_to_delete_rel or file_to_delete_rel in [".", "/", "\\"]:
        flash("Cannot delete root directory.", "danger")
        return redirect(url_for("list_files"))

    if _nas_is_admin(user):
        if not session.get("edit_mode_active"):
            pin_ok, pin_msg, _ = _verify_edit_pin_rate_limited(pin)
            if not pin_ok:
                logging.warning(f"Failed Edit PIN for file deletion from {get_real_client_ip()}")
                flash(pin_msg, "danger")
                return redirect(url_for("list_files"))
    else:
        if not _nas_user_has_feature(user, "can_edit_delete") or _nas_access_for_rel(user, file_to_delete_rel) != "full":
            abort(403)
    file_to_delete_abs = os.path.abspath(os.path.join(directory, file_to_delete_rel))
    current_path_rel = os.path.dirname(file_to_delete_rel).replace(os.sep, "/")
    if current_path_rel == ".":
        current_path_rel = ""

    if file_to_delete_abs == os.path.abspath(directory) or not is_safe_path(directory, file_to_delete_abs):
        logging.warning(f"Unauthorized deletion attempt outside the allowed directory: {file_to_delete_abs}")
        flash("Operation not allowed.", "danger")
        return redirect(url_for("list_files", req_path=current_path_rel))
    if not os.path.exists(file_to_delete_abs):
        flash("File not found.", "danger")
        return redirect(url_for("list_files", req_path=current_path_rel))
    try:
        if os.path.isfile(file_to_delete_abs) or os.path.isdir(file_to_delete_abs):
            entry = _move_to_trash(file_to_delete_abs, file_to_delete_rel, deleted_by=user["username"] if user else "admin")
            log_audit_event("DELETE", target="/" + file_to_delete_rel, details=f"Moved to Recycle Bin ({entry['id']})")
            _invalidate_search_index()
            logging.info(f"Item moved to Recycle Bin: {file_to_delete_abs}")
            flash(f"'{entry['name']}' moved to Recycle Bin.", "success")
        else:
            flash("Cannot delete, path is not a file or directory.", "danger")
    except OSError as e:
        logging.error(f"Error deleting {file_to_delete_abs}: {e}")
        flash(f"Failed to delete file/directory: {e}", "danger")
    return redirect(url_for("list_files", req_path=current_path_rel))

@app.route("/bulk_delete", methods=["POST"])
@login_required
def bulk_delete():
    user = _nas_get_current_user()
    files_json = request.form.get("files")
    pin = request.form.get("pin")
    current_path_rel = request.form.get("current_path", "")
    
    if not files_json:
        flash("No files provided for deletion.", "danger")
        return redirect(url_for("list_files", req_path=current_path_rel))
    
    if _nas_is_admin(user):
        if not session.get("edit_mode_active"):
            pin_ok, pin_msg, _ = _verify_edit_pin_rate_limited(pin)
            if not pin_ok:
                logging.warning(f"Failed Edit PIN for bulk deletion from {get_real_client_ip()}")
                flash(pin_msg, "danger")
                return redirect(url_for("list_files", req_path=current_path_rel))
    else:
        if not _nas_user_has_feature(user, "can_edit_delete"):
            abort(403)
        
    try:
        files = json.loads(files_json)
    except json.JSONDecodeError:
        flash("Invalid file list format.", "danger")
        return redirect(url_for("list_files", req_path=current_path_rel))
        
    success_count = 0
    error_count = 0
    
    for file_rel in files:
        file_to_delete_rel = file_rel.lstrip("/\\").rstrip("/\\")
        if not file_to_delete_rel or file_to_delete_rel in [".", "/", "\\"]:
            error_count += 1
            continue
        if not _nas_is_admin(user) and _nas_access_for_rel(user, file_to_delete_rel) != "full":
            error_count += 1
            continue
        file_to_delete_abs = os.path.abspath(os.path.join(directory, file_to_delete_rel))
        if file_to_delete_abs == os.path.abspath(directory) or not is_safe_path(directory, file_to_delete_abs) or not os.path.exists(file_to_delete_abs):
            error_count += 1
            continue
            
        try:
            if os.path.isfile(file_to_delete_abs) or os.path.isdir(file_to_delete_abs):
                _move_to_trash(file_to_delete_abs, file_to_delete_rel, deleted_by=user["username"] if user else "admin")
                success_count += 1
        except Exception as e:
            logging.error(f"Error bulk deleting {file_to_delete_abs}: {e}")
            error_count += 1
            
    if success_count > 0:
        _invalidate_search_index()
        log_audit_event("DELETE", target="/" + (current_path_rel or ""), details=f"Moved {success_count} item(s) to Recycle Bin")
        flash(f"Moved {success_count} item(s) to Recycle Bin.", "success")
    if error_count > 0:
        flash(f"Failed to delete {error_count} item(s).", "danger")
        
    return redirect(url_for("list_files", req_path=current_path_rel))

@app.route("/bulk_compress", methods=["POST"])
@login_required
def bulk_compress():
    user = _nas_get_current_user()
    files_json = request.form.get("files")
    output_name = request.form.get("output_name")
    pin = request.form.get("pin")
    current_path_rel = request.form.get("current_path", "")
    
    if not files_json or not output_name:
        flash("Files and output name must be provided.", "danger")
        return redirect(url_for("list_files", req_path=current_path_rel))
        
    if _nas_is_admin(user):
        if not session.get("edit_mode_active"):
            pin_ok, pin_msg, _ = _verify_edit_pin_rate_limited(pin)
            if not pin_ok:
                logging.warning(f"Failed Edit PIN for bulk compression from {get_real_client_ip()}")
                flash(pin_msg, "danger")
                return redirect(url_for("list_files", req_path=current_path_rel))
    else:
        if not _nas_user_has_feature(user, "can_edit_delete") or _nas_access_for_rel(user, current_path_rel) != "full":
            abort(403)
        
    sanitized_output = get_secure_filename(output_name)
    if not sanitized_output:
        flash("Invalid output file name.", "danger")
        return redirect(url_for("list_files", req_path=current_path_rel))
    if not sanitized_output.lower().endswith(".zip"):
        sanitized_output += ".zip"
        
    try:
        files = json.loads(files_json)
    except json.JSONDecodeError:
        flash("Invalid file list format.", "danger")
        return redirect(url_for("list_files", req_path=current_path_rel))
        
    current_dir_abs = os.path.abspath(os.path.join(directory, current_path_rel))
    if not is_safe_path(directory, current_dir_abs):
        flash("Operation not allowed.", "danger")
        return redirect(url_for("list_files", req_path=current_path_rel))
    output_abs = os.path.abspath(os.path.join(current_dir_abs, sanitized_output))
    if not is_safe_path(current_dir_abs, output_abs) or not is_safe_path(directory, output_abs):
        flash("Operation not allowed.", "danger")
        return redirect(url_for("list_files", req_path=current_path_rel))
    
    if os.path.exists(output_abs):
        flash(f"File '{sanitized_output}' already exists. Delete the existing file first.", "danger")
        return redirect(url_for("list_files", req_path=current_path_rel))
        
    try:
        with zipfile.ZipFile(output_abs, 'w', zipfile.ZIP_DEFLATED) as zipf:
            for file_rel in files:
                cleaned_item = file_rel.lstrip("/\\").rstrip("/\\")
                if not _nas_is_admin(user) and _nas_access_for_rel(user, cleaned_item) == "none":
                    continue
                target_abs = os.path.abspath(os.path.join(directory, cleaned_item))
                if target_abs == output_abs or target_abs == os.path.abspath(directory):
                    continue
                if is_safe_path(directory, target_abs) and os.path.exists(target_abs):
                    zip_folder_or_file(target_abs, zipf, os.path.dirname(target_abs))
                    
        flash(f"Successfully compressed {len(files)} item(s) to '{sanitized_output}'.", "success")
        logging.info(f"Bulk compression completed to {output_abs}")
    except Exception as e:
        logging.error(f"Bulk compression failed: {e}")
        if os.path.exists(output_abs):
            try:
                os.remove(output_abs)
            except Exception:
                pass
        flash(f"Bulk compression failed: {e}", "danger")
        
    return redirect(url_for("list_files", req_path=current_path_rel))

@app.route("/rename", methods=["POST"])
@login_required
def rename_file():
    user = _nas_get_current_user()
    old_file_rel = (request.form.get("file_path") or "").lstrip("/\\").rstrip("/\\")
    new_name_base = request.form.get("new_name")
    pin = request.form.get("pin")
    if not old_file_rel or not new_name_base:
        flash("File path or new name not provided.", "danger")
        return redirect(url_for("list_files"))
    if _nas_is_admin(user):
        if not session.get("edit_mode_active"):
            pin_ok, pin_msg, _ = _verify_edit_pin_rate_limited(pin)
            if not pin_ok:
                logging.warning(f"Failed Edit PIN for file renaming from {get_real_client_ip()}")
                flash(pin_msg, "danger")
                return redirect(url_for("list_files"))
    else:
        if not _nas_user_has_feature(user, "can_edit_delete") or _nas_access_for_rel(user, old_file_rel) != "full":
            abort(403)
    old_file_abs = os.path.abspath(os.path.join(directory, old_file_rel))
    current_path_rel = os.path.dirname(old_file_rel).replace(os.sep, "/")
    if current_path_rel == ".":
        current_path_rel = ""

    if old_file_abs == os.path.abspath(directory) or not is_safe_path(directory, old_file_abs):
        logging.warning(f"Unauthorized renaming attempt: {old_file_abs}")
        flash("Operation not allowed.", "danger")
        return redirect(url_for("list_files", req_path=current_path_rel))
    if not os.path.exists(old_file_abs):
        flash("File or directory not found.", "danger")
        return redirect(url_for("list_files", req_path=current_path_rel))
    try:
        sanitized_name = get_secure_filename(new_name_base)
        if not sanitized_name:
            flash("Invalid new name.", "danger")
            return redirect(url_for("list_files", req_path=current_path_rel))
        if os.path.isfile(old_file_abs):
            _, old_ext = os.path.splitext(os.path.basename(old_file_abs))
            new_name_root, _ = os.path.splitext(sanitized_name)
            final_new_name = new_name_root + old_ext
        elif os.path.isdir(old_file_abs):
            final_new_name = sanitized_name
        else:
            flash("Cannot rename, path is not a file or directory.", "danger")
            return redirect(url_for("list_files", req_path=current_path_rel))
        parent_dir = os.path.dirname(old_file_abs)
        new_name_abs = os.path.abspath(os.path.join(parent_dir, final_new_name))
        if not is_safe_path(parent_dir, new_name_abs) or not is_safe_path(directory, new_name_abs):
            logging.warning(f"Unauthorized renaming destination: {new_name_abs}")
            flash("Operation not allowed.", "danger")
            return redirect(url_for("list_files", req_path=current_path_rel))
        if os.path.exists(new_name_abs):
             flash(f"A file or directory named '{final_new_name}' already exists.", "danger")
             return redirect(url_for("list_files", req_path=current_path_rel))
        os.rename(old_file_abs, new_name_abs)
        log_audit_event("RENAME", target="/" + old_file_rel, details=f"Renamed to '{final_new_name}'")
        _invalidate_search_index()
        logging.info(f"File/directory successfully renamed from '{old_file_rel}' to '{final_new_name}'")
        flash(f"'{os.path.basename(old_file_rel)}' was successfully renamed to '{final_new_name}'.", "success")
    except OSError as e:
        logging.error(f"Error renaming {old_file_abs}: {e}")
        flash(f"Failed to rename file: {e}", "danger")
    return redirect(url_for("list_files", req_path=current_path_rel))

@app.route("/new_folder", methods=["POST"])
@login_required
def new_folder():
    user = _nas_get_current_user()
    raw_folder_name = request.form.get("folder_name", "")
    pin = request.form.get("pin")
    target_rel_path = request.form.get("target_path", "").replace("/", os.sep)
    if not raw_folder_name:
        flash("Folder name must be included.", "danger")
        return redirect(url_for("list_files", req_path=target_rel_path))
    if _nas_is_admin(user):
        if not session.get("edit_mode_active"):
            pin_ok, pin_msg, _ = _verify_edit_pin_rate_limited(pin)
            if not pin_ok:
                logging.warning(f"Failed Edit PIN for creating a folder from {get_real_client_ip()}")
                flash(pin_msg, "danger")
                return redirect(url_for("list_files", req_path=target_rel_path))
    else:
        if not _nas_user_has_feature(user, "can_edit_delete") or _nas_access_for_rel(user, target_rel_path.replace(os.sep, "/")) != "full":
            abort(403)
    folder_name = get_secure_filename(raw_folder_name)
    if not folder_name:
        flash("Invalid folder name.", "danger")
        return redirect(url_for("list_files", req_path=target_rel_path))
    parent_abs_path = os.path.abspath(os.path.join(directory, target_rel_path))
    if not is_safe_path(directory, parent_abs_path) or not os.path.isdir(parent_abs_path):
        logging.warning(f"Attempt to create folder outside the allowed directory or non-folder: {parent_abs_path}")
        flash("Operation not allowed.", "danger")
        return redirect(url_for("list_files", req_path=target_rel_path))
    target_abs_path = os.path.abspath(os.path.join(parent_abs_path, folder_name))
    if not is_safe_path(parent_abs_path, target_abs_path) or not is_safe_path(directory, target_abs_path):
        logging.warning(f"Attempt to create folder outside the allowed directory: {target_abs_path}")
        flash("Operation not allowed.", "danger")
        return redirect(url_for("list_files", req_path=target_rel_path))
    if os.path.exists(target_abs_path):
        flash("A folder with that name already exists.", "danger")
        return redirect(url_for("list_files", req_path=target_rel_path))
    try:
        os.makedirs(target_abs_path)
        created_rel = (target_rel_path.replace("\\", "/").strip("/") + "/" + folder_name).lstrip("/")
        log_audit_event("CREATE_FOLDER", target="/" + created_rel, details="Folder created")
        _invalidate_search_index()
        logging.info(f"New folder successfully created: {target_abs_path}")
        flash(f"Folder '{folder_name}' successfully created.", "success")
    except OSError as e:
        logging.error(f"Failed to create folder {target_abs_path}: {e}")
        flash(f"Failed to create folder: {e}", "danger")
    return redirect(url_for("list_files", req_path=target_rel_path))

@app.route("/move", methods=["POST"])
@login_required
def move_file():
    wants_json = (
        request.headers.get("X-Requested-With") == "XMLHttpRequest"
        or "application/json" in (request.headers.get("Accept") or "")
        or request.is_json
    )

    def _move_resp(ok, msg, redirect_path="", status=200):
        if wants_json:
            return jsonify({"success": ok, "message": msg}), status
        flash(msg, "success" if ok else "danger")
        return redirect(url_for("list_files", req_path=redirect_path))

    user = _nas_get_current_user()
    payload = request.get_json(silent=True) if request.is_json else None
    source_rel = (payload.get("source_path") if payload else request.form.get("source_path")) or ""
    destination_rel = ((payload.get("destination_folder") if payload else request.form.get("destination_folder", "")) or "").strip().replace("\\", "/")
    pin = (payload.get("pin") if payload else request.form.get("pin")) or ""
    if not source_rel:
        return _move_resp(False, "Source path must be included.", "", 400)
    current_path_rel = os.path.dirname(source_rel.rstrip("/")).replace(os.sep, "/")
    if _nas_is_admin(user):
        if not session.get("edit_mode_active"):
            pin_ok, pin_msg, pin_status = _verify_edit_pin_rate_limited(pin)
            if not pin_ok:
                logging.warning(f"Failed Edit PIN for file move from {get_real_client_ip()}")
                return _move_resp(False, pin_msg if pin_status == 429 else "Activate Edit Mode or provide Edit PIN to move items.", current_path_rel, pin_status)
    else:
        if not _nas_user_has_feature(user, "can_edit_delete") or _nas_access_for_rel(user, source_rel) != "full":
            if wants_json:
                return jsonify({"success": False, "message": "Permission denied for source item."}), 403
            abort(403)
    source_abs = os.path.abspath(os.path.join(directory, source_rel))
    destination_rel_cleaned = destination_rel.strip().strip("/\\")
    if destination_rel_cleaned == os.path.basename(directory):
        destination_rel_cleaned = ""
    elif destination_rel_cleaned.startswith(os.path.basename(directory) + "/"):
        destination_rel_cleaned = destination_rel_cleaned[len(os.path.basename(directory)) + 1:].lstrip("/\\")
    if not _nas_is_admin(user) and _nas_access_for_rel(user, destination_rel_cleaned) != "full":
        if wants_json:
            return jsonify({"success": False, "message": "Permission denied for destination folder."}), 403
        abort(403)
    destination_abs = os.path.abspath(os.path.join(directory, destination_rel_cleaned))
    if source_abs == os.path.abspath(directory) or not is_safe_path(directory, source_abs) or not os.path.exists(source_abs):
        logging.warning(f"Unauthorized move source or source not found: {source_abs}")
        return _move_resp(False, "Source file/folder not found or operation not allowed.", current_path_rel, 404)
    if not is_safe_path(directory, destination_abs):
        logging.warning(f"Unauthorized move destination outside the allowed directory: {destination_abs}")
        return _move_resp(False, "Destination folder not allowed.", current_path_rel, 403)
    if not os.path.isdir(destination_abs):
        logging.warning(f"Move destination is not a directory or does not exist: {destination_abs}")
        return _move_resp(False, f"Destination folder '{destination_rel_cleaned if destination_rel_cleaned else '/'}' does not exist.", current_path_rel, 400)
    target_name = os.path.basename(source_abs)
    target_abs = os.path.abspath(os.path.join(destination_abs, target_name))
    if not is_safe_path(destination_abs, target_abs) or not is_safe_path(directory, target_abs):
        return _move_resp(False, "Destination folder not allowed.", current_path_rel, 403)
    if os.path.normcase(source_abs) == os.path.normcase(target_abs):
        return _move_resp(False, f"'{target_name}' is already in that folder.", current_path_rel, 400)
    if os.path.exists(target_abs):
        return _move_resp(False, f"Cannot move: A file/folder named '{target_name}' already exists in the destination.", current_path_rel, 409)
    if os.path.isdir(source_abs) and target_abs.startswith(source_abs + os.sep):
        return _move_resp(False, "Cannot move a folder into its own sub-directory.", current_path_rel, 400)
    try:
        shutil.move(source_abs, target_abs)
        destination_display = destination_rel_cleaned if destination_rel_cleaned else '/'
        log_audit_event("MOVE", target="/" + source_rel.lstrip("/"), details=f"Moved to '{destination_display}'")
        _invalidate_search_index()
        logging.info(f"File/directory successfully moved from '{source_rel}' to '{destination_display}'")
        return _move_resp(True, f"'{target_name}' successfully moved to '{destination_display}'.", current_path_rel, 200)
    except Exception as e:
        logging.error(f"Error moving {source_abs} to {destination_abs}: {e}")
        return _move_resp(False, f"Failed to move file/directory: {e}", current_path_rel, 500)


def _unique_copy_target(dst_dir_abs, base_name):
    """Return a non-colliding target path in dst_dir_abs (e.g. 'file (Copy).txt', 'file (Copy 2).txt')."""
    cand = os.path.abspath(os.path.join(dst_dir_abs, base_name))
    if not os.path.exists(cand):
        return cand
    stem, ext = os.path.splitext(base_name)
    if os.path.isdir(cand):
        stem, ext = base_name, ""
    idx = 1
    while True:
        suffix = " (Copy)" if idx == 1 else f" (Copy {idx})"
        cand = os.path.abspath(os.path.join(dst_dir_abs, f"{stem}{suffix}{ext}"))
        if not os.path.exists(cand):
            return cand
        idx += 1


@app.route("/api/clipboard/paste", methods=["POST"])
@login_required
def api_clipboard_paste():
    """Copy or Cut/Move one or more files/folders into a target folder inside the NAS root."""
    user = _nas_get_current_user()
    if not user:
        return jsonify({"success": False, "message": "Authentication required."}), 401
    payload = request.get_json(silent=True) or {}
    mode = str(payload.get("mode") or "copy").strip().lower()
    if mode not in ("copy", "cut"):
        return jsonify({"success": False, "message": "Invalid clipboard mode. Use 'copy' or 'cut'."}), 400
    sources = payload.get("sources")
    if not isinstance(sources, list) or not sources:
        return jsonify({"success": False, "message": "No source items provided."}), 400
    if len(sources) > 200:
        return jsonify({"success": False, "message": "Too many items in one paste operation (max 200)."}), 400

    dest_rel = str(payload.get("destination") or "").strip().replace("\\", "/").strip("/")
    pin = str(payload.get("pin") or "")
    is_admin = _nas_is_admin(user)

    if is_admin:
        if not session.get("edit_mode_active"):
            pin_ok, pin_msg, pin_status = _verify_edit_pin_rate_limited(pin)
            if not pin_ok:
                return jsonify({"success": False, "message": pin_msg if pin_status == 429 else "Activate Edit Mode to paste items."}), pin_status
    else:
        if not _nas_user_has_feature(user, "can_edit_delete") or _nas_access_for_rel(user, dest_rel) != "full":
            return jsonify({"success": False, "message": "Permission denied for destination folder."}), 403

    dst_dir_abs = os.path.abspath(os.path.join(directory, dest_rel)) if dest_rel else os.path.abspath(directory)
    if not is_safe_path(directory, dst_dir_abs) or not os.path.isdir(dst_dir_abs):
        return jsonify({"success": False, "message": "Destination folder not found or not allowed."}), 400

    base_root_abs = os.path.abspath(directory)
    done_count = 0
    errors = []

    for raw_src in sources:
        src_rel = str(raw_src or "").strip().replace("\\", "/").strip("/")
        if not src_rel or src_rel in (".", ".."):
            errors.append("Invalid source path")
            continue
        if not is_admin:
            src_acl = _nas_access_for_rel(user, src_rel)
            if mode == "cut" and src_acl != "full":
                errors.append(f"No move permission for '{src_rel}'")
                continue
            if mode == "copy" and src_acl == "none":
                errors.append(f"No read permission for '{src_rel}'")
                continue
        src_abs = os.path.abspath(os.path.join(directory, src_rel))
        if src_abs == base_root_abs or not is_safe_path(directory, src_abs) or not os.path.exists(src_abs) or os.path.islink(src_abs):
            errors.append(f"Item not found or not allowed: '{src_rel}'")
            continue

        base_name = os.path.basename(src_abs)
        if os.path.isdir(src_abs):
            norm_src = os.path.normcase(src_abs)
            norm_dst = os.path.normcase(dst_dir_abs)
            if norm_dst == norm_src or norm_dst.startswith(norm_src + os.sep):
                errors.append(f"Cannot {mode} folder '{base_name}' into itself")
                continue

        try:
            if mode == "copy":
                src_bytes = _calc_path_bytes(src_abs)
                q_ok, q_msg = _check_share_quota(dest_rel, src_bytes)
                if not q_ok:
                    errors.append(q_msg)
                    continue
                target_abs = _unique_copy_target(dst_dir_abs, base_name)
                if not is_safe_path(dst_dir_abs, target_abs) or not is_safe_path(directory, target_abs):
                    errors.append(f"Target path not allowed for '{base_name}'")
                    continue
                if os.path.isdir(src_abs):
                    shutil.copytree(src_abs, target_abs, symlinks=False)
                else:
                    shutil.copy2(src_abs, target_abs)
                done_count += 1
            else:
                target_abs = os.path.abspath(os.path.join(dst_dir_abs, base_name))
                if not is_safe_path(dst_dir_abs, target_abs) or not is_safe_path(directory, target_abs):
                    errors.append(f"Target path not allowed for '{base_name}'")
                    continue
                if os.path.normcase(src_abs) == os.path.normcase(target_abs):
                    errors.append(f"'{base_name}' is already in this folder")
                    continue
                if os.path.exists(target_abs):
                    errors.append(f"'{base_name}' already exists in destination")
                    continue
                shutil.move(src_abs, target_abs)
                done_count += 1
        except Exception as e:
            logging.error(f"Clipboard {mode} error for {src_abs}: {e}")
            errors.append(f"Failed for '{base_name}': {e}")

    dest_display = "/" + dest_rel if dest_rel else "/"
    if done_count > 0:
        _invalidate_search_index()
        log_audit_event(
            "COPY" if mode == "copy" else "MOVE",
            target=dest_display,
            details=f"{'Copied' if mode == 'copy' else 'Moved'} {done_count} item(s) via clipboard",
        )
        verb = "Copied" if mode == "copy" else "Moved"
        msg = f"{verb} {done_count} item(s) to '{dest_display}'."
        if errors:
            msg += f" ({len(errors)} skipped: {errors[0]})"
        return jsonify({"success": True, "count": done_count, "errors": errors, "message": msg})

    return jsonify({"success": False, "count": 0, "errors": errors, "message": errors[0] if errors else "Nothing was pasted."}), 400

@app.route("/compress", methods=["POST"])
@login_required
def compress_file():
    user = _nas_get_current_user()
    target_rel = request.form.get("target_path")
    output_name = request.form.get("output_name")
    pin = request.form.get("pin")
    if not target_rel or not output_name:
        flash("Target path and output name must be provided.", "danger")
        return redirect(url_for("list_files"))
    if _nas_is_admin(user):
        if not session.get("edit_mode_active"):
            pin_ok, pin_msg, _ = _verify_edit_pin_rate_limited(pin)
            if not pin_ok:
                logging.warning(f"Failed Edit PIN for compression from {get_real_client_ip()}")
                flash(pin_msg, "danger")
                return redirect(url_for("list_files"))
    else:
        if not _nas_user_has_feature(user, "can_edit_delete") or _nas_access_for_rel(user, target_rel) != "full":
            abort(403)
    if not output_name.lower().endswith(".zip"):
        output_name += ".zip"
    target_abs = os.path.abspath(os.path.join(directory, target_rel))
    current_dir_abs = os.path.dirname(target_abs)
    current_path_rel = os.path.dirname(target_rel).replace(os.sep, "/")
    if target_abs == os.path.abspath(directory) or not is_safe_path(directory, target_abs) or not os.path.exists(target_abs):
        flash("File or folder not found or operation not allowed.", "danger")
        return redirect(url_for("list_files", req_path=current_path_rel))
    sanitized_output = get_secure_filename(output_name)
    if not sanitized_output:
        flash("Invalid output file name.", "danger")
        return redirect(url_for("list_files", req_path=current_path_rel))
    if not sanitized_output.lower().endswith(".zip"):
        sanitized_output += ".zip"
    output_abs = os.path.abspath(os.path.join(current_dir_abs, sanitized_output))
    if not is_safe_path(current_dir_abs, output_abs) or not is_safe_path(directory, output_abs):
        flash("Operation not allowed.", "danger")
        return redirect(url_for("list_files", req_path=current_path_rel))
    if os.path.exists(output_abs):
        flash(f"File '{sanitized_output}' already exists. Delete the existing file first.", "danger")
        return redirect(url_for("list_files", req_path=current_path_rel))
    try:
        with zipfile.ZipFile(output_abs, 'w', zipfile.ZIP_DEFLATED) as zipf:
            zip_folder_or_file(target_abs, zipf, os.path.dirname(target_abs))
            flash(f"'{os.path.basename(target_abs)}' successfully compressed to '{sanitized_output}'.", "success")
            logging.info(f"Item compressed: {target_abs} to {output_abs}")
    except Exception as e:
        logging.error(f"Compression failed for {target_rel}: {e}")
        if os.path.exists(output_abs):
            try:
                os.remove(output_abs)
            except Exception:
                pass
        flash(f"Compression failed: {e}", "danger")
    return redirect(url_for("list_files", req_path=current_path_rel))

@app.route("/extract", methods=["POST"])
@login_required
def extract_file():
    user = _nas_get_current_user()
    archive_rel = request.form.get("archive_path")
    destination_rel = request.form.get("destination_folder")
    pin = request.form.get("pin")
    if not archive_rel or not destination_rel:
        flash("Archive path and destination folder must be provided.", "danger")
        return redirect(url_for("list_files"))
    if _nas_is_admin(user):
        if not session.get("edit_mode_active"):
            pin_ok, pin_msg, _ = _verify_edit_pin_rate_limited(pin)
            if not pin_ok:
                logging.warning(f"Failed Edit PIN for extraction from {get_real_client_ip()}")
                flash(pin_msg, "danger")
                return redirect(url_for("list_files"))
    else:
        if (
            not _nas_user_has_feature(user, "can_edit_delete")
            or _nas_access_for_rel(user, archive_rel) == "none"
            or _nas_access_for_rel(user, destination_rel) != "full"
        ):
            abort(403)
    if not archive_rel.lower().endswith(".zip"):
        flash("File is not a supported ZIP archive.", "danger")
        return redirect(url_for("list_files"))
    archive_abs = os.path.abspath(os.path.join(directory, archive_rel))
    destination_abs = os.path.abspath(os.path.join(directory, destination_rel))
    current_path_rel = os.path.dirname(archive_rel).replace(os.sep, "/")
    if not is_safe_path(directory, archive_abs) or not os.path.exists(archive_abs) or not os.path.isfile(archive_abs):
        flash("Archive file not found or operation not allowed.", "danger")
        return redirect(url_for("list_files", req_path=current_path_rel))
    if not is_safe_path(directory, destination_abs):
        flash("Destination folder not allowed (must be inside shared directory).", "danger")
        return redirect(url_for("list_files", req_path=current_path_rel))
    if os.path.exists(destination_abs) and not os.path.isdir(destination_abs):
        flash("Destination must be a folder, not a file.", "danger")
        return redirect(url_for("list_files", req_path=current_path_rel))
    if not os.path.exists(destination_abs):
        try:
            os.makedirs(destination_abs)
        except OSError as e:
            flash(f"Failed to create destination folder: {e}", "danger")
            return redirect(url_for("list_files", req_path=current_path_rel))
    try:
        max_extract_bytes = MAX_FILE_SIZE_MB * 1024 * 1024
        with zipfile.ZipFile(archive_abs, 'r') as zipf:
            declared_total = 0
            valid_entries = []
            for info in zipf.infolist():
                # Reject symlinks embedded in ZIP archives (Unix mode S_IFLNK)
                unix_mode = info.external_attr >> 16
                if stat.S_ISLNK(unix_mode):
                    flash("Archive contains symlinks, which are blocked for security. Extraction aborted.", "danger")
                    logging.error(f"Symlink entry blocked in ZIP archive: {archive_rel} ({info.filename})")
                    return redirect(url_for("list_files", req_path=current_path_rel))

                declared_total += info.file_size
                member = info.filename.replace("\\", "/")
                sanitized_member = os.path.normpath(member)
                if sanitized_member.startswith('..') or os.path.isabs(sanitized_member) or ":" in sanitized_member:
                    flash("Path traversal detected in archive. Extraction aborted.", "danger")
                    logging.error(f"Path traversal detected in archive: {archive_rel}")
                    return redirect(url_for("list_files", req_path=current_path_rel))
                member_path = os.path.abspath(os.path.join(destination_abs, sanitized_member))
                if not is_safe_path(destination_abs, member_path) or not is_safe_path(directory, member_path):
                    flash("Archive contains files that try to extract outside the destination. Extraction aborted.", "danger")
                    logging.error(f"Zip Slip attempt detected in archive: {archive_rel}")
                    return redirect(url_for("list_files", req_path=current_path_rel))
                if not info.is_dir():
                    _, ext = os.path.splitext(sanitized_member)
                    if not is_allowed_extension(ext, allow_zip=True):
                        flash(f"Archive contains disallowed file type ({ext}). Extraction aborted.", "danger")
                        logging.warning(f"Disallowed file type in archive: {member}")
                        return redirect(url_for("list_files", req_path=current_path_rel))
                valid_entries.append((info, member_path))

            if declared_total > max_extract_bytes:
                flash(f"Archive uncompressed size exceeds limit ({MAX_FILE_SIZE_MB} MB). Extraction aborted.", "danger")
                logging.warning(f"Zip bomb rejected (header): {archive_rel} ({declared_total} bytes)")
                return redirect(url_for("list_files", req_path=current_path_rel))

            # Stream extraction chunk-by-chunk while enforcing actual decompressed byte limit
            written_bytes = 0
            created_files = []
            for info, member_path in valid_entries:
                if info.is_dir():
                    os.makedirs(member_path, exist_ok=True)
                    continue
                os.makedirs(os.path.dirname(member_path), exist_ok=True)
                with zipf.open(info, 'r') as src, open(member_path, 'wb') as dst:
                    created_files.append(member_path)
                    while True:
                        buf = src.read(65536)
                        if not buf:
                            break
                        written_bytes += len(buf)
                        if written_bytes > max_extract_bytes:
                            dst.close()
                            for cf in created_files:
                                try:
                                    if os.path.isfile(cf):
                                        os.remove(cf)
                                except OSError:
                                    pass
                            flash(f"Archive actual decompressed size exceeds limit ({MAX_FILE_SIZE_MB} MB). Extraction aborted.", "danger")
                            logging.warning(f"Zip bomb rejected (stream): {archive_rel}")
                            return redirect(url_for("list_files", req_path=current_path_rel))
                        dst.write(buf)
            _invalidate_search_index()
            flash(f"Archive '{os.path.basename(archive_abs)}' successfully extracted to '{destination_rel}'.", "success")
            logging.info(f"Archive extracted: {archive_abs} to {destination_abs}")
    except zipfile.BadZipFile:
        flash("Extraction failed: The file is not a valid ZIP archive.", "danger")
    except Exception as e:
        logging.error(f"Extraction failed for {archive_rel}: {e}")
        flash(f"Extraction failed: {e}", "danger")
    return redirect(url_for("list_files", req_path=current_path_rel))

def _detect_lan_ipv4() -> str | None:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("8.8.8.8", 80))
            ip = s.getsockname()[0]
            if ip and not ip.startswith("127."):
                return ip
    except Exception:
        pass
    return None

def run_server():
    try:
        worker_threads = max(2, int(os.environ.get("NORANAS_THREADS", "8")))
    except ValueError:
        worker_threads = 8
    if host == "0.0.0.0":
        lan_ip = _detect_lan_ipv4()
        lan_note = f" | LAN: http://{lan_ip}:{port}" if lan_ip else ""
        logging.info(f"Server is running -> Local: http://127.0.0.1:{port}{lan_note} (bind {host}, threads={worker_threads})")
    else:
        logging.info(f"Server is running at http://{host}:{port} (threads={worker_threads})")
    serve(app, host=host, port=port, threads=worker_threads)

def create_tray_icon():
    from pystray import Icon, MenuItem, Menu
    from PIL import Image
    image = None
    icon_path = get_resource_path("icon.ico")
    if os.path.exists(icon_path):
        try:
            image = Image.open(icon_path)
        except Exception as e:
            logging.error(f"Failed to load icon.ico: {e}")
            
    if image is None:
        try:
            # Create a professional, transparent fallback icon with a dark navy/black gradient
            image = Image.new("RGBA", (64, 64), (0, 0, 0, 0))
            from PIL import ImageDraw
            
            # Draw gradient and elements on a temporary canvas
            temp_canvas = Image.new("RGBA", (64, 64), (0, 0, 0, 0))
            draw = ImageDraw.Draw(temp_canvas)
            
            # Smooth dark-navy to black background gradient
            for y in range(4, 60):
                ratio = (y - 4) / 56
                r = int(15 * (1 - ratio) + 2 * ratio)
                g = int(23 * (1 - ratio) + 6 * ratio)
                b = int(42 * (1 - ratio) + 23 * ratio)
                draw.line([(4, y), (59, y)], fill=(r, g, b, 255))
            
            # Draw rounded border and server bays
            draw.rounded_rectangle([4, 4, 59, 59], radius=12, outline=(0, 102, 204, 220), width=2)
            draw.rounded_rectangle([18, 18, 45, 25], radius=2, fill=(240, 240, 240, 230))
            draw.rounded_rectangle([18, 28, 45, 35], radius=2, fill=(240, 240, 240, 230))
            draw.rounded_rectangle([18, 38, 45, 45], radius=2, fill=(240, 240, 240, 230))
            
            # Small green LEDs
            draw.ellipse([40, 20, 42, 22], fill=(34, 197, 94, 255))
            draw.ellipse([40, 30, 42, 32], fill=(34, 197, 94, 255))
            draw.ellipse([40, 40, 42, 42], fill=(34, 197, 94, 255))
            
            # Rounded corner mask
            mask = Image.new("L", (64, 64), 0)
            mask_draw = ImageDraw.Draw(mask)
            mask_draw.rounded_rectangle([4, 4, 59, 59], radius=12, fill=255)
            
            # Combine canvas with mask
            image.paste(temp_canvas, (0, 0), mask=mask)
        except Exception as e:
            logging.error(f"Failed to generate dynamic tray image: {e}")
            image = Image.new("RGB", (64, 64), (0, 102, 204))

    import webbrowser
    lan_ip = _detect_lan_ipv4()
    local_url = f"http://127.0.0.1:{port}"
    lan_url = f"http://{lan_ip}:{port}" if lan_ip else local_url

    def open_browser(icon_instance, item):
        webbrowser.open(local_url)

    def open_lan_browser(icon_instance, item):
        webbrowser.open(lan_url)

    def restart_app(icon_instance, item):
        logging.info("Restarting NoraNAS from System Tray...")
        try:
            env = dict(os.environ)
            env["NORANAS_RESTARTING"] = "1"
            cmd = [sys.executable] if getattr(sys, "frozen", False) else [sys.executable, os.path.abspath(__file__)]
            subprocess.Popen(cmd, cwd=APP_DIR, env=env)
        except Exception as exc:
            logging.error(f"Failed to relaunch NoraNAS: {exc}")
        icon_instance.stop()
        os._exit(0)

    menu_items = [MenuItem(f"Open NoraNAS ({local_url})", open_browser, default=True)]
    if lan_ip and host in ("0.0.0.0", lan_ip):
        menu_items.append(MenuItem(f"Open LAN ({lan_url})", open_lan_browser))
    menu_items.append(MenuItem("Restart NoraNAS", restart_app))
    menu_items.append(MenuItem("Exit NoraNAS", exit_app))

    icon = Icon("NoraNAS", image, title=f"NoraNAS ({local_url})", menu=Menu(*menu_items))
    icon.run()

def exit_app(icon, item):
    logging.info("Shutting down application...")
    icon.stop()
    os._exit(0)

SETTINGS_HTML = """
<!DOCTYPE html>
<html lang="en" class="dark">
<head>
    <meta charset="UTF-8">
    <title>Settings - NoraNAS</title>
    <link rel="icon" type="image/svg+xml" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 16 16' fill='%235865f2'%3E%3Cpath fill-rule='evenodd' d='M15.528 2.973a.75.75 0 0 1 .472.696v8.662a.75.75 0 0 1-.472.696l-7.25 2.9a.75.75 0 0 1-.557 0l-7.25-2.9A.75.75 0 0 1 0 12.331V3.669a.75.75 0 0 1 .471-.696L7.443.184l.01-.003.268-.108a.75.75 0 0 1 .558 0l.269.108.01.003zM10.404 2 4.25 4.461 1.846 3.5 1 3.839v.4l6.5 2.6v7.922l.5.2.5-.2V6.84l6.5-2.6v-.4l-.846-.339L8 5.961 5.596 5l6.154-2.461z'/%3E%3C/svg%3E">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <link rel="stylesheet" href="/static/vendor/tailwind.min.css">
    <link rel="stylesheet" href="/static/vendor/bootstrap-icons/bootstrap-icons.min.css">
    <style>
        body {
            font-family: 'Inter', -apple-system, BlinkMacSystemFont, sans-serif;
            background: #0d1117 url('/image.jpg?v={{ wallpaper_version }}') center/cover no-repeat fixed;
            color: #e6edf3;
        }
        body::before {
            content: '';
            position: fixed;
            inset: 0;
            background: rgba(13, 17, 23, 0.6);
            pointer-events: none;
            z-index: -1;
        }
        .glass-panel {
            background: rgba(22, 27, 34, 0.45);
            backdrop-filter: blur(35px) saturate(200%);
            -webkit-backdrop-filter: blur(35px) saturate(200%);
            border: 1px solid rgba(255,255,255,0.1);
            box-shadow: 0 32px 80px rgba(0,0,0,0.6), 0 0 0 0.5px rgba(255,255,255,0.05);
        }
        .input-glass {
            background: rgba(0,0,0,0.2);
            border: 1px solid rgba(255,255,255,0.1);
            color: white;
            transition: all 0.2s;
        }
        .input-glass:focus {
            outline: none;
            border-color: #6366f1;
            background: rgba(0,0,0,0.4);
            box-shadow: 0 0 0 2px rgba(99, 102, 241, 0.2);
        }
    </style>
</head>
<body class="min-h-screen p-4 md:p-8">
    <div class="max-w-3xl mx-auto">
        <div class="flex items-center justify-between mb-8">
            <h1 class="text-2xl font-bold text-white flex items-center gap-3">
                <i class="bi bi-gear-fill text-indigo-400"></i> Settings Dashboard
            </h1>
            <div class="flex items-center gap-2">
                <a href="/portal" class="px-3.5 py-2 bg-slate-800 hover:bg-slate-700 text-sm rounded-lg transition-colors border border-white/10 flex items-center gap-2">
                    <i class="bi bi-grid-fill text-indigo-400"></i> Portal
                </a>
                <a href="/" class="px-3.5 py-2 bg-slate-800 hover:bg-slate-700 text-sm rounded-lg transition-colors border border-white/10 flex items-center gap-2">
                    <i class="bi bi-folder-fill text-amber-400"></i> File Station
                </a>
            </div>
        </div>
        
        {% with messages = get_flashed_messages(with_categories=true) %}
            {% if messages %}
                <!-- Glassmorphism Toast Container -->
                <div class="fixed top-6 left-1/2 -translate-x-1/2 z-[100] flex flex-col gap-3 pointer-events-none w-[90%] sm:w-auto min-w-[320px] max-w-lg" id="toastContainer">
                {% for category, message in messages %}
                    <div class="toast-message pointer-events-auto p-3.5 sm:p-4 rounded-2xl text-sm flex items-center justify-between bg-slate-800/85 backdrop-blur-xl shadow-2xl border transition-all duration-500
                        {{ 'border-emerald-500/30' if category == 'success' else 'border-red-500/30' }}" role="alert"
                        style="box-shadow: 0 10px 40px -10px rgba(0,0,0,0.5); animation: toastSlideDown 0.4s cubic-bezier(0.175, 0.885, 0.32, 1.275) forwards;">
                        <div class="flex items-center gap-3">
                            <div class="flex-shrink-0 w-8 h-8 rounded-full flex items-center justify-center 
                                {{ 'bg-emerald-500/20 text-emerald-400' if category == 'success' else 'bg-red-500/20 text-red-400' }}">
                                <i class="bi {{ 'bi-check-lg' if category == 'success' else 'bi-exclamation-triangle-fill' }} text-lg"></i>
                            </div>
                            <span class="text-slate-200 font-medium">{{ message }}</span>
                        </div>
                        <button type="button" class="ml-4 opacity-60 hover:opacity-100 transition-opacity bg-white/5 hover:bg-white/10 rounded-full w-7 h-7 flex items-center justify-center shrink-0" onclick="closeToast(this.closest('.toast-message'))">
                            <i class="bi bi-x-lg text-xs text-white"></i>
                        </button>
                    </div>
                {% endfor %}
                </div>
                <style>
                    @keyframes toastSlideDown {
                        0% { opacity: 0; transform: translateY(-20px) scale(0.95); }
                        100% { opacity: 1; transform: translateY(0) scale(1); }
                    }
                    .toast-hide {
                        opacity: 0 !important;
                        transform: translateY(-20px) scale(0.95) !important;
                        margin-top: -80px !important;
                    }
                </style>
                <script>
                    function closeToast(el) {
                        el.classList.add('toast-hide');
                        setTimeout(() => el.remove(), 500);
                    }
                    setTimeout(() => {
                        document.querySelectorAll('.toast-message').forEach(toast => closeToast(toast));
                    }, 4000);
                </script>
            {% endif %}
        {% endwith %}

        <form method="POST" action="/settings" class="space-y-6">
            <!-- Server Settings -->
            <div class="glass-panel p-6 rounded-2xl">
                <h2 class="text-lg font-semibold mb-4 text-indigo-300 border-b border-white/10 pb-2">Server Settings</h2>
                <div class="grid grid-cols-1 md:grid-cols-2 gap-4">
                    <div>
                        <label class="block text-sm text-slate-400 mb-1">Host (IP Address)</label>
                        <input type="text" name="host" value="{{ config.host }}" class="w-full px-3 py-2 rounded-lg input-glass text-sm">
                    </div>
                    <div>
                        <label class="block text-sm text-slate-400 mb-1">Port <span class="text-xs text-yellow-500">(Requires Restart)</span></label>
                        <input type="number" name="port" value="{{ config.port }}" class="w-full px-3 py-2 rounded-lg input-glass text-sm">
                    </div>
                    <div class="md:col-span-2">
                        <label class="block text-sm text-slate-400 mb-1">Shared Directory Path</label>
                        <input type="text" name="directory" value="{{ config.directory }}" class="w-full px-3 py-2 rounded-lg input-glass text-sm">
                    </div>
                    <div class="md:col-span-2">
                        <label class="block text-sm text-slate-400 mb-1">Allowed Extensions (Comma separated)</label>
                        <input type="text" name="allowed_extensions" value="{{ config.raw_extensions }}" class="w-full px-3 py-2 rounded-lg input-glass text-sm">
                        <p class="text-xs text-slate-500 mt-1.5"><i class="bi bi-info-circle mr-1"></i> Leave blank to allow all file types.</p>
                    </div>
                </div>
            </div>

            <!-- Security PINs -->
            <div class="glass-panel p-6 rounded-2xl">
                <h2 class="text-lg font-semibold mb-1 text-indigo-300 border-b border-white/10 pb-2">Security PINs</h2>
                <p class="text-xs text-slate-400 mb-4">PINs are stored securely hashed (PBKDF2). Leave blank to keep existing PINs unchanged.</p>
                <div class="grid grid-cols-1 md:grid-cols-3 gap-4">
                    <div>
                        <label class="block text-sm text-slate-400 mb-1">Login PIN</label>
                        <input type="password" name="login_pin" value="" placeholder="•••••••• (unchanged)" autocomplete="new-password" class="w-full px-3 py-2 rounded-lg input-glass text-sm">
                    </div>
                    <div>
                        <label class="block text-sm text-slate-400 mb-1">Upload PIN</label>
                        <input type="password" name="upload_pin" value="" placeholder="•••••••• (unchanged)" autocomplete="new-password" class="w-full px-3 py-2 rounded-lg input-glass text-sm">
                    </div>
                    <div>
                        <label class="block text-sm text-slate-400 mb-1">Edit PIN</label>
                        <input type="password" name="edit_pin" value="" placeholder="•••••••• (unchanged)" autocomplete="new-password" class="w-full px-3 py-2 rounded-lg input-glass text-sm">
                    </div>
                </div>
            </div>

            <!-- Telegram Bot -->
            <div class="glass-panel p-6 rounded-2xl">
                <h2 class="text-lg font-semibold mb-4 text-indigo-300 border-b border-white/10 pb-2">Telegram Bot Notifications</h2>
                <div class="grid grid-cols-1 gap-4">
                    <div class="flex items-center gap-3 mb-2">
                        <label class="relative inline-flex items-center cursor-pointer">
                            <input type="checkbox" name="tg_enabled" value="true" class="sr-only peer" {% if config.tg_enabled %}checked{% endif %}>
                            <div class="w-11 h-6 bg-slate-700 peer-focus:outline-none rounded-full peer peer-checked:after:translate-x-full peer-checked:after:border-white after:content-[''] after:absolute after:top-[2px] after:left-[2px] after:bg-white after:border-gray-300 after:border after:rounded-full after:h-5 after:w-5 after:transition-all peer-checked:bg-indigo-500"></div>
                        </label>
                        <span class="text-sm font-medium text-slate-300">Enable Telegram Notifications</span>
                    </div>
                    <div>
                        <label class="block text-sm text-slate-400 mb-1">Bot Token</label>
                        <input type="password" name="tg_bot_token" value="" placeholder="{{ 'Configured (leave blank to keep)' if config.has_tg_token else 'Paste BotFather token' }}" autocomplete="new-password" class="w-full px-3 py-2 rounded-lg input-glass text-sm">
                    </div>
                    <div>
                        <label class="block text-sm text-slate-400 mb-1">Chat ID</label>
                        <input type="text" name="tg_chat_id" value="{{ config.tg_chat_id }}" class="w-full px-3 py-2 rounded-lg input-glass text-sm">
                    </div>
                    <div>
                        <label class="block text-sm text-slate-400 mb-1">Public Base URL (untuk Link dari Bot Telegram)</label>
                        <input type="text" name="public_base_url" value="{{ config.public_base_url }}" placeholder="Contoh: https://files.domainanda.com atau http://192.168.1.10:5000" class="w-full px-3 py-2 rounded-lg input-glass text-sm">
                        <p class="text-xs text-slate-500 mt-1.5"><i class="bi bi-info-circle mr-1"></i> Kosongkan untuk deteksi IP lokal otomatis. Bisa juga diubah lewat bot dengan <code>/seturl</code>.</p>
                    </div>
                </div>
            </div>

            <!-- Beszel Monitoring Integration -->
            <div class="glass-panel p-6 rounded-2xl">
                <h2 class="text-lg font-semibold mb-4 text-indigo-300 border-b border-white/10 pb-2">Beszel Monitoring (Optional)</h2>
                <div class="grid grid-cols-1 md:grid-cols-2 gap-4">
                    <div class="md:col-span-2">
                        <label class="block text-sm text-slate-400 mb-1">Beszel Hub URL</label>
                        <input type="text" name="beszel_url" value="{{ config.beszel_url }}" placeholder="Contoh: http://192.168.1.10:8090 atau https://beszel.domainanda.com" class="w-full px-3 py-2 rounded-lg input-glass text-sm">
                        <p class="text-xs text-slate-500 mt-1.5"><i class="bi bi-info-circle mr-1"></i> Jika diisi, perintah <code>/status</code> di bot Telegram akan mengambil metrik CPU, RAM, Disk, dan Suhu langsung dari Beszel.</p>
                    </div>
                    <div>
                        <label class="block text-sm text-slate-400 mb-1">Beszel Email</label>
                        <input type="email" name="beszel_email" value="{{ config.beszel_email }}" placeholder="admin@domain.com" class="w-full px-3 py-2 rounded-lg input-glass text-sm">
                    </div>
                    <div>
                        <label class="block text-sm text-slate-400 mb-1">Beszel Password</label>
                        <input type="password" name="beszel_password" value="" placeholder="{{ 'Configured (leave blank to keep)' if config.has_beszel_password else 'Password akun Beszel' }}" autocomplete="new-password" class="w-full px-3 py-2 rounded-lg input-glass text-sm">
                    </div>
                </div>
            </div>

            <div class="flex justify-end pt-4">
                <button type="submit" class="px-6 py-2.5 bg-indigo-600 hover:bg-indigo-500 text-white font-medium rounded-lg transition-colors shadow-lg shadow-indigo-900/50 flex items-center gap-2">
                    <i class="bi bi-save2"></i> Save Settings
                </button>
            </div>
        </form>
    </div>
</body>
</html>
"""

@app.route('/settings', methods=['GET', 'POST'])
@login_required
def settings_dashboard():
    if not _nas_is_admin(_nas_get_current_user()):
        abort(403)
        
    if request.method == 'POST':
        set_setting('host', request.form.get('host', '0.0.0.0'))
        raw_port = request.form.get('port', '5000').strip()
        try:
            val_port = int(raw_port)
            if 1 <= val_port <= 65535:
                set_setting('port', str(val_port))
            else:
                flash("Port must be between 1 and 65535; previous port retained.", "warning")
        except ValueError:
            flash("Invalid port number; previous port retained.", "warning")
        new_dir = request.form.get('directory', '').strip()
        if not new_dir:
            new_dir = 'shared_files'
        if _is_dangerous_root_dir(new_dir):
            flash("System root directory is blocked for security. Previous directory retained.", "danger")
        else:
            set_setting('directory', new_dir)
            _invalidate_search_index()
        set_setting('allowed_extensions', request.form.get('allowed_extensions', ''))
        
        new_login_pin = request.form.get('login_pin', '').strip()
        new_upload_pin = request.form.get('upload_pin', '').strip()
        new_edit_pin = request.form.get('edit_pin', '').strip()
        
        if new_login_pin:
            hashed_lp = hash_pin_value(new_login_pin)
            set_setting('login_pin', hashed_lp)
            _nas_sync_admin_pw(hashed_lp)
        if new_upload_pin:
            set_setting('upload_pin', hash_pin_value(new_upload_pin))
        if new_edit_pin:
            set_setting('edit_pin', hash_pin_value(new_edit_pin))
        
        new_tg_token = request.form.get('tg_bot_token', '').strip()
        if new_tg_token:
            set_setting('tg_bot_token', new_tg_token)
        set_setting('tg_chat_id', request.form.get('tg_chat_id', '').strip())
        set_setting('tg_enabled', 'true' if request.form.get('tg_enabled') else 'false')
        set_setting('public_base_url', request.form.get('public_base_url', '').strip().rstrip('/'))
        set_setting('beszel_url', request.form.get('beszel_url', '').strip().rstrip('/'))
        set_setting('beszel_email', request.form.get('beszel_email', '').strip())
        new_beszel_pw = request.form.get('beszel_password', '').strip()
        if new_beszel_pw:
            set_setting('beszel_password', new_beszel_pw)
        
        reload_global_settings()
        log_audit_event("SETTINGS", target="/settings", details="Configuration updated")
        flash("Settings saved successfully! Directory and PIN changes are active.", "success")
        return redirect(url_for('settings_dashboard'))
        
    current_config = {
        'host': host,
        'port': port,
        'directory': directory,
        'raw_extensions': raw_extensions,
        'has_tg_token': bool(tg_bot_token),
        'tg_chat_id': tg_chat_id,
        'tg_enabled': tg_enabled,
        'public_base_url': public_base_url,
        'beszel_url': beszel_url,
        'beszel_email': beszel_email,
        'has_beszel_password': bool(beszel_password)
    }
    
    return render_template(
        "settings_hub.html",
        current_user=_nas_get_current_user(),
        is_admin=True,
        config=current_config,
    )

@app.route('/api/save_text', methods=['POST'])
@login_required
def save_text():
    user = _nas_get_current_user()
    is_admin = _nas_is_admin(user)
    if is_admin and not session.get('edit_mode_active'):
        return jsonify({'success': False, 'message': 'Edit mode is not active'}), 403
    
    data = request.get_json(silent=True) or {}
    req_path = data.get('req_path') or data.get('file_path')
    content = data.get('content')
    
    if not req_path:
        return jsonify({'success': False, 'message': 'No path provided'}), 400
    if content is None:
        content = ""
        
    clean_req_path = req_path.lstrip("/\\")
    if not is_admin:
        if not _nas_user_has_feature(user, "can_edit_delete") or _nas_access_for_rel(user, clean_req_path) != "full":
            return jsonify({'success': False, 'message': 'Insufficient permissions to edit this file.'}), 403
    abs_path = os.path.abspath(os.path.join(directory, clean_req_path))
    if not is_safe_path(directory, abs_path) or abs_path == os.path.abspath(directory):
        return jsonify({'success': False, 'message': 'Unauthorized path'}), 403
    if os.path.isdir(abs_path):
        return jsonify({'success': False, 'message': 'Target path is a directory'}), 400
        
    _, ext = os.path.splitext(abs_path)
    if not is_allowed_extension(ext):
        return jsonify({'success': False, 'message': 'File type is not allowed'}), 403
        
    try:
        with open(abs_path, 'w', encoding='utf-8') as f:
            f.write(content)
        logging.info(f"File updated via web editor: {clean_req_path}")
        return jsonify({'success': True, 'message': 'File saved successfully'})
    except Exception as e:
        logging.error(f"Failed to save file {clean_req_path}: {e}")
        return jsonify({'success': False, 'message': str(e)}), 500


# ==============================================================================
# ACTIVE LINKS MANAGER API (WEB DASHBOARD)
# ==============================================================================
def _compute_link_status(info, is_upload=False):
    if is_upload and info.get("used"):
        return "used"
    if not is_upload and _is_share_limit_reached(info):
        return "expired"
    if info.get("disabled"):
        return "disabled"
    if is_link_expired(info):
        return "expired"
    return "active"


def _parse_expiry_dt(expiry_val):
    if not expiry_val:
        return None
    s = str(expiry_val).strip()
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%dT%H:%M", "%Y-%m-%d %H:%M", "%Y-%m-%d"):
        try:
            dt = datetime.strptime(s, fmt)
            if fmt == "%Y-%m-%d":
                dt = dt.replace(hour=23, minute=59, second=59)
            return dt
        except ValueError:
            continue
    return None


@app.route("/api/links", methods=["GET"])
@login_required
def api_list_links():
    user = _nas_get_current_user()
    is_admin = _nas_is_admin(user)
    upload_links = load_shared_upload_links()
    share_links = load_shared_links()

    def _serialize(links_dict, kind):
        is_upload = (kind == "upload")
        rows = []
        for tok, info in links_dict.items():
            owner = info.get("created_by") or "admin"
            if not is_admin and owner != user["username"]:
                continue
            status = _compute_link_status(info, is_upload=is_upload)
            rel = (info.get("rel_path") or "").strip("/")
            ts_raw = str(info.get("ts") or "")
            created_clean = ts_raw.split(".")[0] if ts_raw else "-"
            rows.append({
                "token": tok,
                "kind": kind,
                "rel_path": "/" + rel if rel else "/",
                "created_at": created_clean,
                "created_by": owner,
                "expiry": info.get("expiry") or None,
                "used": bool(info.get("used")) if is_upload else False,
                "disabled": bool(info.get("disabled")),
                "expired": is_link_expired(info) or (not is_upload and _is_share_limit_reached(info)),
                "has_password": bool(info.get("password_hash")),
                "max_downloads": info.get("max_downloads"),
                "download_count": int(info.get("download_count") or 0) if not is_upload else 0,
                "status": status,
                "url": f"/upload_request/{tok}" if is_upload else f"/share/{tok}"
            })
        rows.sort(key=lambda r: r["created_at"], reverse=True)
        return rows

    u_rows = _serialize(upload_links, "upload")
    s_rows = _serialize(share_links, "share")
    active_count = sum(1 for r in (u_rows + s_rows) if r["status"] == "active")

    return jsonify({
        "success": True,
        "active_count": active_count,
        "upload_links": u_rows,
        "share_links": s_rows
    })


@app.route("/api/links/toggle", methods=["POST"])
@login_required
def api_toggle_link():
    user = _nas_get_current_user()
    is_admin = _nas_is_admin(user)
    if is_admin and not session.get("edit_mode_active"):
        return jsonify({"success": False, "message": "Edit Mode must be active to manage links."}), 403
    data = request.get_json(silent=True) or {}
    kind = data.get("kind")
    token = (data.get("token") or "").strip()
    if kind not in ("upload", "share") or not token:
        return jsonify({"success": False, "message": "Invalid parameters."}), 400

    loader = load_shared_upload_links if kind == "upload" else load_shared_links
    saver = save_shared_upload_links if kind == "upload" else save_shared_links
    links = loader()
    if token not in links:
        return jsonify({"success": False, "message": "Link not found."}), 404
    if not is_admin and (links[token].get("created_by") or "admin") != user["username"]:
        return jsonify({"success": False, "message": "You can only manage your own links."}), 403

    new_disabled = not bool(links[token].get("disabled"))
    links[token]["disabled"] = new_disabled
    saver(links)
    return jsonify({
        "success": True,
        "disabled": new_disabled,
        "status": _compute_link_status(links[token], is_upload=(kind == "upload")),
        "message": "Link disabled." if new_disabled else "Link enabled."
    })


@app.route("/api/links/extend", methods=["POST"])
@login_required
def api_extend_link():
    user = _nas_get_current_user()
    is_admin = _nas_is_admin(user)
    if is_admin and not session.get("edit_mode_active"):
        return jsonify({"success": False, "message": "Edit Mode must be active to manage links."}), 403
    data = request.get_json(silent=True) or {}
    kind = data.get("kind")
    token = (data.get("token") or "").strip()
    action = (data.get("action") or "").strip().lower()
    custom_expiry = (data.get("expiry") or "").strip()

    if kind not in ("upload", "share") or not token:
        return jsonify({"success": False, "message": "Invalid parameters."}), 400

    loader = load_shared_upload_links if kind == "upload" else load_shared_links
    saver = save_shared_upload_links if kind == "upload" else save_shared_links
    links = loader()
    if token not in links:
        return jsonify({"success": False, "message": "Link not found."}), 404
    if not is_admin and (links[token].get("created_by") or "admin") != user["username"]:
        return jsonify({"success": False, "message": "You can only manage your own links."}), 403

    now = datetime.now()
    current_dt = _parse_expiry_dt(links[token].get("expiry"))
    base_dt = current_dt if (current_dt and current_dt > now) else now

    delta_map = {
        "+1h": timedelta(hours=1),
        "+6h": timedelta(hours=6),
        "+24h": timedelta(hours=24),
        "+3d": timedelta(days=3),
        "+7d": timedelta(days=7),
        "+30d": timedelta(days=30),
    }

    if action == "unlimited":
        if not is_admin and int(user.get("max_link_hours") or 0) > 0:
            return jsonify({"success": False, "message": f"Your account limit is {int(user['max_link_hours'])} hour(s) max."}), 403
        links[token]["expiry"] = None
    elif action in delta_map:
        new_dt = base_dt + delta_map[action]
        max_h = int(user.get("max_link_hours") or 0) if not is_admin else 0
        if max_h > 0 and new_dt > now + timedelta(hours=max_h, minutes=5):
            return jsonify({"success": False, "message": f"Your account limit is {max_h} hour(s) max."}), 403
        links[token]["expiry"] = new_dt.strftime("%Y-%m-%d %H:%M:%S")
    elif action == "custom":
        if not custom_expiry:
            if not is_admin and int(user.get("max_link_hours") or 0) > 0:
                return jsonify({"success": False, "message": f"Your account limit is {int(user['max_link_hours'])} hour(s) max."}), 403
            links[token]["expiry"] = None
        else:
            parsed = _parse_expiry_dt(custom_expiry)
            if not parsed:
                return jsonify({"success": False, "message": "Invalid date/time format."}), 400
            max_h = int(user.get("max_link_hours") or 0) if not is_admin else 0
            if max_h > 0 and parsed > now + timedelta(hours=max_h, minutes=5):
                return jsonify({"success": False, "message": f"Your account limit is {max_h} hour(s) max."}), 403
            links[token]["expiry"] = parsed.strftime("%Y-%m-%d %H:%M:%S")
    else:
        return jsonify({"success": False, "message": "Unsupported extend action."}), 400

    if data.get("reactivate") and kind == "upload":
        links[token]["used"] = False
        links[token]["disabled"] = False

    saver(links)
    return jsonify({
        "success": True,
        "expiry": links[token].get("expiry"),
        "status": _compute_link_status(links[token], is_upload=(kind == "upload")),
        "message": "Link expiration updated."
    })


@app.route("/api/links/delete", methods=["POST"])
@login_required
def api_delete_link():
    user = _nas_get_current_user()
    is_admin = _nas_is_admin(user)
    if is_admin and not session.get("edit_mode_active"):
        return jsonify({"success": False, "message": "Edit Mode must be active to delete links."}), 403
    data = request.get_json(silent=True) or {}
    kind = data.get("kind")
    token = (data.get("token") or "").strip()
    if kind not in ("upload", "share") or not token:
        return jsonify({"success": False, "message": "Invalid parameters."}), 400

    loader = load_shared_upload_links if kind == "upload" else load_shared_links
    saver = save_shared_upload_links if kind == "upload" else save_shared_links
    links = loader()
    if token not in links:
        return jsonify({"success": False, "message": "Link not found."}), 404
    if not is_admin and (links[token].get("created_by") or "admin") != user["username"]:
        return jsonify({"success": False, "message": "You can only delete your own links."}), 403

    del links[token]
    saver(links)
    return jsonify({"success": True, "message": "Link deleted."})


@app.route("/api/links/bulk", methods=["POST"])
@login_required
def api_bulk_links():
    if not _nas_is_admin(_nas_get_current_user()):
        return jsonify({"success": False, "message": "Administrator privileges required."}), 403
    if not session.get("edit_mode_active"):
        return jsonify({"success": False, "message": "Edit Mode must be active for bulk link actions."}), 403
    data = request.get_json(silent=True) or {}
    action = (data.get("action") or "").strip().lower()

    if action == "clear_expired":
        u_links = load_shared_upload_links()
        u_clean = {k: v for k, v in u_links.items() if not v.get("used") and not is_link_expired(v)}
        u_removed = len(u_links) - len(u_clean)
        if u_removed > 0:
            save_shared_upload_links(u_clean)

        s_links = load_shared_links()
        s_clean = {k: v for k, v in s_links.items() if not is_link_expired(v) and not _is_share_limit_reached(v)}
        s_removed = len(s_links) - len(s_clean)
        if s_removed > 0:
            save_shared_links(s_clean)

        log_audit_event("LINK_MANAGE", target="Active Links", details=f"Cleared expired ({u_removed} upload, {s_removed} share)")
        return jsonify({
            "success": True,
            "removed_upload": u_removed,
            "removed_share": s_removed,
            "message": f"Cleared {u_removed} upload link(s) and {s_removed} share link(s)."
        })

    elif action == "reset_all":
        u_total = len(load_shared_upload_links())
        s_total = len(load_shared_links())
        save_shared_upload_links({})
        save_shared_links({})
        log_audit_event("LINK_MANAGE", target="Active Links", details=f"Reset all links ({u_total} upload, {s_total} share)")
        return jsonify({
            "success": True,
            "removed_upload": u_total,
            "removed_share": s_total,
            "message": f"Reset all links ({u_total} upload, {s_total} share)."
        })

    return jsonify({"success": False, "message": "Unsupported bulk action."}), 400


# ==============================================================================
# AUDIT TRAIL & GLOBAL RECURSIVE SEARCH API
# ==============================================================================
@app.route("/api/audit_logs", methods=["GET"])
@login_required
def api_get_audit_logs():
    if not _nas_is_admin(_nas_get_current_user()):
        return jsonify({"success": False, "message": "Administrator privileges required."}), 403
    action_filter = (request.args.get("action") or "all").strip().upper()
    query = (request.args.get("q") or "").strip().lower()
    try:
        limit = min(500, max(1, int(request.args.get("limit", 150))))
    except (ValueError, TypeError):
        limit = 150

    try:
        conn = get_db_connection()
        clauses = []
        params = []
        if action_filter and action_filter != "ALL":
            if action_filter == "LINK":
                clauses.append("action LIKE ?")
                params.append("LINK%")
            else:
                clauses.append("action = ?")
                params.append(action_filter)
        if query:
            like = f"%{query}%"
            clauses.append("(LOWER(target) LIKE ? OR LOWER(details) LIKE ? OR LOWER(ip) LIKE ? OR LOWER(actor) LIKE ? OR LOWER(action) LIKE ?)")
            params.extend([like, like, like, like, like])

        where_sql = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        sql = f"SELECT id, ts, action, actor, ip, target, details, status FROM audit_logs{where_sql} ORDER BY id DESC LIMIT ?"
        params.append(limit)
        rows = conn.execute(sql, params).fetchall()
        total_row = conn.execute(f"SELECT COUNT(*) FROM audit_logs{where_sql}", params[:-1]).fetchone()
        conn.close()

        logs = [dict(r) for r in rows]
        return jsonify({
            "success": True,
            "logs": logs,
            "total": int(total_row[0]) if total_row else len(logs)
        })
    except Exception as e:
        logging.error(f"Failed to read audit_logs: {e}")
        return jsonify({"success": False, "message": "Failed to load activity logs."}), 500


@app.route("/api/audit_logs/clear", methods=["POST"])
@login_required
def api_clear_audit_logs():
    if not _nas_is_admin(_nas_get_current_user()):
        return jsonify({"success": False, "message": "Administrator privileges required."}), 403
    if not session.get("edit_mode_active"):
        return jsonify({"success": False, "message": "Edit Mode must be active to clear activity logs."}), 403
    try:
        conn = get_db_connection()
        conn.execute("DELETE FROM audit_logs")
        conn.commit()
        conn.close()
        log_audit_event("AUDIT_CLEAR", target="Activity Log", details="Audit trail cleared by administrator")
        return jsonify({"success": True, "message": "Activity logs cleared."})
    except Exception as e:
        logging.error(f"Failed to clear audit_logs: {e}")
        return jsonify({"success": False, "message": "Failed to clear logs."}), 500


_search_index_lock = threading.Lock()
_search_index_cache = {
    "base_dir": None,
    "built_at": 0.0,
    "entries": [],
    "partial": False
}
_SEARCH_INDEX_TTL = 60.0
_SEARCH_SKIP_DIRS = {".git", ".upload_temp", "node_modules", "__pycache__", "$recycle.bin", "system volume information", ".trash"}
_SEARCH_INTERNAL_FILES = {"settings.db", "settings.db-wal", "settings.db-shm", ".secret_key", "shared_links.json", "shared_upload_links.json"}


def _invalidate_search_index():
    with _search_index_lock:
        _search_index_cache["built_at"] = 0.0


def _get_search_index(force_refresh=False, max_entries=50000, max_seconds=3.5):
    """Build or return a fast in-memory os.scandir() index of the shared root."""
    base_dir = os.path.abspath(directory)
    now = time.monotonic()
    with _search_index_lock:
        if (
            not force_refresh
            and _search_index_cache["base_dir"] == base_dir
            and (now - _search_index_cache["built_at"]) < _SEARCH_INDEX_TTL
            and _search_index_cache["built_at"] > 0.0
        ):
            return _search_index_cache["entries"], _search_index_cache["partial"], True

    entries = []
    partial = False
    deadline = time.monotonic() + max_seconds
    stack = [(base_dir, "")]

    while stack:
        if time.monotonic() > deadline or len(entries) >= max_entries:
            partial = True
            break
        curr_abs, curr_rel = stack.pop()
        try:
            with os.scandir(curr_abs) as it:
                subdirs = []
                for de in it:
                    if len(entries) >= max_entries:
                        partial = True
                        break
                    name = de.name
                    if name.startswith("."):
                        continue
                    name_lower = name.lower()
                    try:
                        is_dir = de.is_dir(follow_symlinks=False)
                    except OSError:
                        continue
                    rel = f"{curr_rel}/{name}" if curr_rel else name
                    if is_dir:
                        if name_lower in _SEARCH_SKIP_DIRS:
                            continue
                        entries.append((name, name_lower, rel, curr_rel, True, 0, "Folder"))
                        subdirs.append((de.path, rel))
                    else:
                        if name_lower in _SEARCH_INTERNAL_FILES:
                            continue
                        ext = os.path.splitext(name_lower)[1]
                        if not is_allowed_extension(ext, allow_zip=True):
                            continue
                        try:
                            raw_bytes = de.stat(follow_symlinks=False).st_size
                        except OSError:
                            raw_bytes = 0
                        ftype = ext.lstrip(".").upper() if ext else "FILE"
                        entries.append((name, name_lower, rel, curr_rel, False, raw_bytes, ftype))
                if subdirs:
                    stack.extend(reversed(subdirs))
        except OSError:
            continue

    with _search_index_lock:
        _search_index_cache["base_dir"] = base_dir
        _search_index_cache["built_at"] = time.monotonic()
        _search_index_cache["entries"] = entries
        _search_index_cache["partial"] = partial
    return entries, partial, False


@app.route("/api/search", methods=["GET"])
@login_required
def api_global_search():
    t0 = time.monotonic()
    q = (request.args.get("q") or "").strip()
    if not q:
        return jsonify({"success": True, "query": "", "results": [], "total_found": 0, "truncated": False, "elapsed_ms": 0})
    try:
        limit = min(200, max(1, int(request.args.get("limit", 100))))
    except (ValueError, TypeError):
        limit = 100
    force_refresh = request.args.get("refresh") == "1"

    q_lower = q.lower()
    check_path = "/" in q_lower
    results = []
    total_found = 0
    truncated = False

    try:
        user = _nas_get_current_user()
        is_admin = _nas_is_admin(user)
        entries, partial_index, cache_hit = _get_search_index(force_refresh=force_refresh)
        for name, name_lower, rel, parent_rel, is_dir, raw_bytes, ftype in entries:
            if not is_admin and _nas_access_for_rel(user, rel) == "none":
                continue
            if q_lower in name_lower or (check_path and q_lower in rel.lower()):
                total_found += 1
                if len(results) < limit:
                    results.append({
                        "name": name,
                        "rel_path": rel,
                        "parent_path": parent_rel,
                        "is_dir": is_dir,
                        "size_formatted": "-" if is_dir else format_bytes(raw_bytes),
                        "size_bytes": raw_bytes,
                        "file_type": ftype
                    })
                else:
                    truncated = True

        results.sort(key=lambda r: (not r["is_dir"], r["name"].lower(), r["rel_path"].lower()))
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        return jsonify({
            "success": True,
            "query": q,
            "results": results,
            "total_found": total_found,
            "truncated": truncated,
            "partial_index": partial_index,
            "cache_hit": cache_hit,
            "elapsed_ms": elapsed_ms
        })
    except Exception as e:
        logging.error(f"Global search error: {e}")
        return jsonify({"success": False, "message": "Search failed."}), 500


# ==============================================================================
# RECYCLE BIN API (SOFT DELETE, RESTORE, PERMANENT DELETE, EMPTY TRASH)
# ==============================================================================
@app.route("/api/trash", methods=["GET"])
@login_required
def api_list_trash():
    user = _nas_get_current_user()
    is_admin = _nas_is_admin(user)
    tdir = _get_trash_dir()
    items = _load_trash_index()
    visible = []
    for it in items:
        stored_abs = os.path.abspath(os.path.join(tdir, it.get("stored_name", "")))
        if not os.path.exists(stored_abs):
            continue
        if not is_admin and it.get("deleted_by") != user["username"]:
            continue
        row = dict(it)
        row["size_formatted"] = format_bytes(int(it.get("size_bytes") or 0))
        visible.append(row)
    return jsonify({"success": True, "items": visible, "count": len(visible)})


@app.route("/api/trash/restore", methods=["POST"])
@login_required
def api_restore_trash():
    user = _nas_get_current_user()
    is_admin = _nas_is_admin(user)
    data = request.get_json(silent=True) or {}
    item_id = str(data.get("id") or "").strip()
    if not item_id:
        return jsonify({"success": False, "message": "Item ID is required."}), 400

    items = _load_trash_index()
    target = next((it for it in items if it.get("id") == item_id), None)
    if not target:
        return jsonify({"success": False, "message": "Item not found in Recycle Bin."}), 404
    if not is_admin:
        if target.get("deleted_by") != user["username"] or not _nas_user_has_feature(user, "can_edit_delete"):
            return jsonify({"success": False, "message": "Permission denied to restore this item."}), 403
        if _nas_access_for_rel(user, target.get("original_rel_path", "")) != "full":
            return jsonify({"success": False, "message": "No full access to target folder."}), 403

    tdir = _get_trash_dir()
    stored_abs = os.path.abspath(os.path.join(tdir, target.get("stored_name", "")))
    if not is_safe_path(tdir, stored_abs) or not os.path.exists(stored_abs):
        return jsonify({"success": False, "message": "Trashed payload is missing."}), 404

    orig_rel = str(target.get("original_rel_path") or target.get("name")).replace("\\", "/").strip("/")
    dest_abs = os.path.abspath(os.path.join(directory, orig_rel))
    if not is_safe_path(directory, dest_abs) or dest_abs == os.path.abspath(directory):
        return jsonify({"success": False, "message": "Invalid restore destination."}), 403

    os.makedirs(os.path.dirname(dest_abs), exist_ok=True)
    final_dest = dest_abs
    if os.path.exists(final_dest):
        base, ext = os.path.splitext(final_dest)
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        final_dest = f"{base}_restored_{stamp}{ext}"
        if not is_safe_path(directory, final_dest):
            return jsonify({"success": False, "message": "Invalid restore path."}), 403

    try:
        shutil.move(stored_abs, final_dest)
        remaining = [it for it in items if it.get("id") != item_id]
        _save_trash_index(remaining)
        _invalidate_search_index()
        rel_restored = os.path.relpath(final_dest, directory).replace("\\", "/")
        log_audit_event("RESTORE", target="/" + rel_restored, details=f"Restored from Recycle Bin ({item_id})")
        return jsonify({"success": True, "message": f"Restored to /{rel_restored}", "restored_path": "/" + rel_restored})
    except Exception as e:
        logging.error(f"Failed to restore trash item {item_id}: {e}")
        return jsonify({"success": False, "message": f"Restore failed: {e}"}), 500


@app.route("/api/trash/delete", methods=["POST"])
@login_required
def api_delete_trash_item():
    user = _nas_get_current_user()
    if not _nas_is_admin(user) or not session.get("edit_mode_active"):
        return jsonify({"success": False, "message": "Admin Edit Mode required to permanently delete items."}), 403
    data = request.get_json(silent=True) or {}
    item_id = str(data.get("id") or "").strip()
    items = _load_trash_index()
    target = next((it for it in items if it.get("id") == item_id), None)
    if not target:
        return jsonify({"success": False, "message": "Item not found."}), 404
    tdir = _get_trash_dir()
    stored_abs = os.path.abspath(os.path.join(tdir, target.get("stored_name", "")))
    if is_safe_path(tdir, stored_abs) and os.path.exists(stored_abs):
        if os.path.isdir(stored_abs):
            shutil.rmtree(stored_abs, ignore_errors=True)
        else:
            os.remove(stored_abs)
    _save_trash_index([it for it in items if it.get("id") != item_id])
    log_audit_event("TRASH_PURGE", target="/" + target.get("original_rel_path", ""), details="Permanently deleted from Recycle Bin")
    return jsonify({"success": True, "message": "Item permanently deleted."})


@app.route("/api/trash/empty", methods=["POST"])
@login_required
def api_empty_trash():
    user = _nas_get_current_user()
    if not _nas_is_admin(user) or not session.get("edit_mode_active"):
        return jsonify({"success": False, "message": "Admin Edit Mode required to empty Recycle Bin."}), 403
    items = _load_trash_index()
    tdir = _get_trash_dir()
    count = 0
    for it in items:
        stored_abs = os.path.abspath(os.path.join(tdir, it.get("stored_name", "")))
        if is_safe_path(tdir, stored_abs) and os.path.exists(stored_abs):
            if os.path.isdir(stored_abs):
                shutil.rmtree(stored_abs, ignore_errors=True)
            else:
                try:
                    os.remove(stored_abs)
                except OSError:
                    pass
            count += 1
    _save_trash_index([])
    log_audit_event("TRASH_EMPTY", target="/.trash", details=f"Emptied Recycle Bin ({count} item(s))")
    return jsonify({"success": True, "removed": count, "message": f"Emptied Recycle Bin ({count} item(s))."})

# ==============================================================================
# INTERACTIVE 2-WAY TELEGRAM BOT ENGINE (LONG POLLING)
# ==============================================================================
_tg_bot_started = False
_tg_bot_lock = threading.Lock()
_tg_folder_cache = {}
_tg_selected_folder = {}
_tg_browse_state = {}
_tg_last_msg_id = {}
_beszel_token_cache = {"token": "", "url": ""}


def _get_primary_tg_chat_id():
    raw = str(tg_chat_id or "").strip()
    if "," in raw:
        return raw.split(",")[0].strip()
    return raw


def is_authorized_tg_chat(chat_id):
    if not tg_chat_id:
        return False
    allowed = {c.strip() for c in str(tg_chat_id).split(",") if c.strip()}
    return str(chat_id).strip() in allowed


def get_effective_base_url():
    if public_base_url:
        return public_base_url.rstrip("/")
    detected_ip = "127.0.0.1"
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(2)
        s.connect(("8.8.8.8", 80))
        detected_ip = s.getsockname()[0]
        s.close()
    except Exception:
        pass
    return f"http://{detected_ip}:{port}"


def tg_api_call(method, payload=None, timeout=15):
    """Helper to call Telegram Bot HTTP API using standard urllib."""
    if not tg_bot_token:
        return None
    url = f"https://api.telegram.org/bot{tg_bot_token}/{method}"
    body = json.dumps(payload or {}).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST"
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            parsed = json.loads(resp.read().decode("utf-8"))
            if (
                method in ("sendMessage", "sendPhoto", "sendDocument")
                and isinstance(parsed, dict)
                and parsed.get("ok")
            ):
                res_obj = parsed.get("result") or {}
                r_chat_id = (res_obj.get("chat") or {}).get("id")
                r_msg_id = res_obj.get("message_id")
                if r_chat_id is not None and r_msg_id is not None:
                    prev = _tg_last_msg_id.get(str(r_chat_id), 0)
                    if not prev:
                        try:
                            prev = int(get_setting(f"tg_last_msg_id_{r_chat_id}", "0") or 0)
                        except Exception:
                            prev = 0
                    if int(r_msg_id) > int(prev):
                        _tg_last_msg_id[str(r_chat_id)] = int(r_msg_id)
                        try:
                            set_setting(f"tg_last_msg_id_{r_chat_id}", str(int(r_msg_id)))
                        except Exception:
                            pass
            return parsed
    except urllib.error.HTTPError as e:
        try:
            err_body = e.read().decode("utf-8", errors="replace")
        except Exception:
            err_body = str(e)
        logging.warning(f"Telegram API {method} HTTP {e.code}: {err_body}")
        return None
    except Exception as e:
        logging.warning(f"Telegram API {method} error: {e}")
        return None


def parse_expiry_duration(code):
    """Parse duration code (e.g. '1h', '6h', '24h', '3d', '7d', 'none') to (expiry_str, label)."""
    c = str(code or "").strip().lower()
    if c in ("", "none", "unlimited", "0", "inf"):
        return None, "Unlimited"
    m_hour = re.fullmatch(r"(\d+)h", c)
    if m_hour:
        hrs = max(1, min(720, int(m_hour.group(1))))
        dt = datetime.now() + timedelta(hours=hrs)
        return dt.strftime("%Y-%m-%d %H:%M:%S"), f"{hrs} Jam"
    m_day = re.fullmatch(r"(\d+)d", c)
    if m_day:
        days = max(1, min(365, int(m_day.group(1))))
        dt = datetime.now() + timedelta(days=days)
        return dt.strftime("%Y-%m-%d %H:%M:%S"), f"{days} Hari"
    return None, "Unlimited"


def get_bot_upload_folders(max_folders=15):
    """Return list of relative folder paths (starting with '' for root)."""
    folders = [""]
    try:
        if os.path.isdir(directory):
            entries = sorted(os.listdir(directory), key=lambda x: x.lower())
            for item in entries:
                if item.startswith("."):
                    continue
                full = os.path.join(directory, item)
                if os.path.isdir(full):
                    folders.append(item)
                    if len(folders) >= max_folders + 1:
                        break
    except Exception as e:
        logging.warning(f"Failed listing folders for Telegram bot: {e}")
    return folders


def create_upload_link_for_bot(rel_path, expiry_str):
    """Generate and persist a fresh public upload link token."""
    clean_rel = (rel_path or "").strip().replace("\\", "/").strip("/")
    target_abs = os.path.abspath(os.path.join(directory, clean_rel))
    if not is_safe_path(directory, target_abs) or not os.path.isdir(target_abs):
        return None, None

    links = load_shared_upload_links()
    new_token = secrets.token_hex(8)
    links[new_token] = {
        "rel_path": clean_rel,
        "ts": datetime.now().strftime("%Y-%m-%d %H:%M:%S.%f"),
        "expiry": expiry_str
    }
    save_shared_upload_links(links)
    base_url = get_effective_base_url()
    return new_token, f"{base_url}/upload_request/{new_token}"


def create_share_link_for_bot(rel_path, expiry_str):
    """Generate and persist a fresh public download/share link token for a file or folder."""
    clean_rel = (rel_path or "").strip().replace("\\", "/").strip("/")
    if not clean_rel:
        return None, None
    target_abs = os.path.abspath(os.path.join(directory, clean_rel))
    if not is_safe_path(directory, target_abs) or not os.path.exists(target_abs):
        return None, None
    if os.path.isfile(target_abs):
        ext = os.path.splitext(target_abs)[1].lower()
        if not is_allowed_extension(ext, allow_zip=True):
            return None, None

    links = load_shared_links()
    new_token = secrets.token_hex(8)
    links[new_token] = {
        "rel_path": clean_rel,
        "ts": datetime.now().strftime("%Y-%m-%d %H:%M:%S.%f"),
        "expiry": expiry_str
    }
    save_shared_links(links)
    base_url = get_effective_base_url()
    return new_token, f"{base_url}/share/{new_token}"


def get_bot_dir_entries(rel_path="", include_files=False):
    """Return sorted list of entries inside rel_path: dicts with name, rel_path, is_dir, size_str."""
    clean_rel = (rel_path or "").strip().replace("\\", "/").strip("/")
    target_abs = os.path.abspath(os.path.join(directory, clean_rel))
    if not is_safe_path(directory, target_abs) or not os.path.isdir(target_abs):
        return []

    dirs_list = []
    files_list = []
    try:
        for item in sorted(os.listdir(target_abs), key=lambda x: x.lower()):
            if item.startswith("."):
                continue
            full = os.path.join(target_abs, item)
            item_rel = f"{clean_rel}/{item}" if clean_rel else item
            if os.path.isdir(full):
                dirs_list.append({"name": item, "rel_path": item_rel, "is_dir": True, "size_str": ""})
            elif include_files and os.path.isfile(full):
                ext = os.path.splitext(item)[1].lower()
                if is_allowed_extension(ext, allow_zip=True):
                    try:
                        sz = format_bytes(os.path.getsize(full))
                    except OSError:
                        sz = "-"
                    files_list.append({"name": item, "rel_path": item_rel, "is_dir": False, "size_str": sz})
    except Exception as e:
        logging.warning(f"Failed listing directory entries for Telegram bot: {e}")

    return dirs_list + files_list


def build_tg_main_menu():
    text = (
        "🤖 <b>NoraNAS Bot</b>\n\n"
        "Pilih menu di bawah untuk mengelola server &amp; link langsung dari Telegram:\n\n"
        "• <code>/menu</code> - Tampilkan menu utama\n"
        "• <code>/uploadlink</code> - Browse folder &amp; buat link upload\n"
        "• <code>/sharelink</code> - Browse file/folder &amp; buat link download\n"
        "• <code>/links</code> - Lihat, clear expired &amp; reset link\n"
        "• <code>/status</code> - Cek CPU, RAM, Disk &amp; Beszel\n"
        "• <code>/cleanup</code> - Cek &amp; bersihkan file temp\n"
        "• <code>/seturl https://domain.com</code> - Set domain publik"
    )
    markup = {
        "inline_keyboard": [
            [
                {"text": "📤 Buat Upload Link", "callback_data": "upl_menu"},
                {"text": "📥 Buat Download Link", "callback_data": "shr_menu"}
            ],
            [{"text": "🔗 Kelola Link Aktif", "callback_data": "links_menu"}],
            [
                {"text": "📊 Status Server", "callback_data": "sys_status"},
                {"text": "🧹 Cek Temp", "callback_data": "cleanup_check"}
            ]
        ]
    }
    return text, markup


def build_tg_browser_menu(chat_id, mode="upload", cwd="", page=0):
    """Interactive subfolder & file browser for Telegram bot."""
    clean_cwd = (cwd or "").strip().replace("\\", "/").strip("/")
    include_files = (mode == "share")
    entries = get_bot_dir_entries(clean_cwd, include_files=include_files)

    per_page = 10
    total_pages = max(1, (len(entries) + per_page - 1) // per_page)
    page = max(0, min(page, total_pages - 1))
    start_idx = page * per_page
    page_entries = entries[start_idx:start_idx + per_page]

    _tg_browse_state[str(chat_id)] = {
        "mode": mode,
        "cwd": clean_cwd,
        "entries": entries,
        "page": page
    }

    display_cwd = "/" if not clean_cwd else f"/{clean_cwd}"
    rows = []

    if mode == "upload":
        title = "📤 <b>Buat Public Upload Link</b>"
        hint = "Klik folder untuk masuk ke dalamnya, atau klik tombol hijau untuk memilih folder saat ini."
        rows.append([{"text": f"✅ Pilih Folder Ini ({display_cwd[:26]})", "callback_data": "br_pick_dir"}])
    else:
        title = "📥 <b>Buat Public Download / Share Link</b>"
        hint = "Klik 📁 untuk masuk subfolder, atau klik 📄 file untuk membuat link download."
        if clean_cwd:
            rows.append([{"text": f"📦 Share Folder Ini ({display_cwd[:26]})", "callback_data": "br_pick_dir"}])

    if clean_cwd:
        rows.append([{"text": "⬆️ .. Kembali ke Folder Induk", "callback_data": "br_up"}])

    for local_i, entry in enumerate(page_entries):
        global_idx = start_idx + local_i
        if entry["is_dir"]:
            btn_label = f"📁 {entry['name'][:36]}"
            rows.append([{"text": btn_label, "callback_data": f"br_cd:{global_idx}"}])
        else:
            sz = entry["size_str"]
            btn_label = f"📄 {entry['name'][:28]} ({sz})"
            rows.append([{"text": btn_label, "callback_data": f"br_pick_file:{global_idx}"}])

    if total_pages > 1:
        nav = []
        if page > 0:
            nav.append({"text": "◀️ Prev", "callback_data": f"br_pg:{page - 1}"})
        nav.append({"text": f"{page + 1}/{total_pages}", "callback_data": "br_noop"})
        if page < total_pages - 1:
            nav.append({"text": "Next ▶️", "callback_data": f"br_pg:{page + 1}"})
        rows.append(nav)

    rows.append([{"text": "⬅️ Menu Utama", "callback_data": "main_menu"}])

    empty_note = "\n\n<i>(Tidak ada subfolder di lokasi ini)</i>" if (not entries and mode == "upload") else ("\n\n<i>(Folder kosong)</i>" if not entries else "")
    text = (
        f"{title}\n"
        f"📍 <b>Lokasi:</b> <code>{html.escape(display_cwd)}</code>\n\n"
        f"{hint}{empty_note}"
    )
    return text, {"inline_keyboard": rows}


def build_tg_folder_menu(chat_id):
    return build_tg_browser_menu(chat_id, mode="upload", cwd="", page=0)


def build_tg_expiry_menu(rel_path, mode="upload"):
    display_target = "/" if not rel_path else f"/{rel_path}"
    if mode == "share":
        title = "📥 <b>Buat Public Download / Share Link</b>"
        prefix = "shr_e"
        back_cb = "shr_back"
        item_label = "📦 Target"
    else:
        title = "📤 <b>Buat Public Upload Link</b>"
        prefix = "upl_e"
        back_cb = "upl_back"
        item_label = "📁 Folder"

    text = (
        f"{title}\n"
        f"{item_label}: <code>{html.escape(display_target)}</code>\n\n"
        f"Langkah 2/2: Pilih <b>masa berlaku (expired)</b> link:"
    )
    markup = {
        "inline_keyboard": [
            [
                {"text": "⏱ 1 Jam", "callback_data": f"{prefix}:1h"},
                {"text": "⏱ 6 Jam", "callback_data": f"{prefix}:6h"}
            ],
            [
                {"text": "📅 24 Jam", "callback_data": f"{prefix}:24h"},
                {"text": "📅 3 Hari", "callback_data": f"{prefix}:3d"}
            ],
            [
                {"text": "📅 7 Hari", "callback_data": f"{prefix}:7d"},
                {"text": "♾️ Unlimited", "callback_data": f"{prefix}:none"}
            ],
            [{"text": "⬅️ Kembali ke Browser", "callback_data": back_cb}]
        ]
    }
    return text, markup


def build_tg_links_menu():
    upload_links = load_shared_upload_links()
    share_links = load_shared_links()
    base_url = get_effective_base_url()

    active_uploads = []
    for tok, info in upload_links.items():
        if not info.get("used") and not info.get("disabled") and not is_link_expired(info):
            active_uploads.append((tok, info))

    active_shares = []
    for tok, info in share_links.items():
        if not info.get("disabled") and not is_link_expired(info) and not _is_share_limit_reached(info):
            active_shares.append((tok, info))

    lines = ["🔗 <b>Daftar Link Aktif</b>\n"]
    buttons = []

    if active_uploads:
        lines.append(f"<b>📤 Upload Links ({len(active_uploads)}):</b>")
        for idx, (tok, info) in enumerate(active_uploads[:8], 1):
            folder = "/" + info.get("rel_path", "").strip("/") if info.get("rel_path") else "/"
            exp = info.get("expiry") or "Unlimited"
            pw_tag = " 🔒" if info.get("password_hash") else ""
            lines.append(f"{idx}. <code>{html.escape(folder)}</code>{pw_tag} | Exp: {html.escape(str(exp))}\n   {base_url}/upload_request/{tok}")
            buttons.append([{"text": f"🚫 Revoke Upload #{idx} ({folder[:18]})", "callback_data": f"rev_u:{tok}"}])
        lines.append("")
    else:
        lines.append("📤 <i>Tidak ada Upload Link aktif.</i>\n")

    if active_shares:
        lines.append(f"<b>📥 Share Download Links ({len(active_shares)}):</b>")
        for idx, (tok, info) in enumerate(active_shares[:8], 1):
            target = info.get("rel_path", "")
            exp = info.get("expiry") or "Unlimited"
            pw_tag = " 🔒" if info.get("password_hash") else ""
            dl_tag = f" ({int(info.get('download_count') or 0)}/{info.get('max_downloads')} DL)" if info.get("max_downloads") else ""
            lines.append(f"{idx}. <code>{html.escape(target)}</code>{pw_tag}{dl_tag} | Exp: {html.escape(str(exp))}")
            buttons.append([{"text": f"🚫 Revoke Share #{idx} ({os.path.basename(target.rstrip('/'))[:18]})", "callback_data": f"rev_s:{tok}"}])
    else:
        lines.append("📥 <i>Tidak ada Share Link aktif.</i>")

    expired_u_count = len(upload_links) - len(active_uploads)
    expired_s_count = len(share_links) - len(active_shares)
    if expired_u_count > 0 or expired_s_count > 0:
        lines.append(f"\n🗑️ <i>Expired / Terpakai: {expired_u_count} upload, {expired_s_count} share</i>")

    buttons.append([
        {"text": "🧹 Clear Link Expired", "callback_data": "purge_links"},
        {"text": "🔥 Reset Semua Link", "callback_data": "reset_all_confirm"}
    ])
    buttons.append([
        {"text": "🔄 Refresh", "callback_data": "links_menu"},
        {"text": "⬅️ Menu Utama", "callback_data": "main_menu"}
    ])
    return "\n".join(lines), {"inline_keyboard": buttons}


def fetch_beszel_systems(http_requester=None):
    """Fetch live system metrics from Beszel Hub (PocketBase REST API)."""
    if not beszel_url or not beszel_email or not beszel_password:
        return None, None

    def _default_req(url, method="GET", headers=None, payload=None, timeout=4):
        data = json.dumps(payload).encode("utf-8") if payload is not None else None
        req_headers = {"Content-Type": "application/json"}
        if headers:
            req_headers.update(headers)
        req = urllib.request.Request(url, data=data, headers=req_headers, method=method)
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.getcode(), json.loads(resp.read().decode("utf-8"))

    do_req = http_requester or _default_req
    base = beszel_url.rstrip("/")

    def _auth():
        auth_url = f"{base}/api/collections/users/auth-with-password"
        code, data = do_req(auth_url, method="POST", payload={"identity": beszel_email, "password": beszel_password})
        tok = data.get("token", "") if isinstance(data, dict) else ""
        if tok:
            _beszel_token_cache["token"] = tok
            _beszel_token_cache["url"] = base
        return tok

    try:
        token = _beszel_token_cache.get("token") if _beszel_token_cache.get("url") == base else ""
        if not token:
            token = _auth()
        if not token:
            return None, "Login Beszel gagal (token kosong)"

        systems_url = f"{base}/api/collections/systems/records?perPage=20"
        try:
            _, data = do_req(systems_url, method="GET", headers={"Authorization": f"Bearer {token}"})
        except urllib.error.HTTPError as he:
            if he.code in (401, 403):
                token = _auth()
                if not token:
                    return None, "Token Beszel expired dan re-login gagal"
                _, data = do_req(systems_url, method="GET", headers={"Authorization": f"Bearer {token}"})
            else:
                return None, f"HTTP {he.code}"

        items = data.get("items", []) if isinstance(data, dict) else []
        return items, None
    except Exception as e:
        logging.warning(f"Beszel API fetch failed: {e}")
        return None, str(e)


def _get_local_cpu_temp():
    try:
        if hasattr(psutil, "sensors_temperatures"):
            temps = psutil.sensors_temperatures() or {}
            for key in ("coretemp", "k10temp", "cpu_thermal", "soc_thermal", "acpitz"):
                if key in temps and temps[key]:
                    val = temps[key][0].current
                    if val is not None and val > 0:
                        return f"{val:.1f}°C"
            for entries in temps.values():
                if entries and entries[0].current and entries[0].current > 0:
                    return f"{entries[0].current:.1f}°C"
    except Exception:
        pass
    return None


def build_tg_status_text(beszel_requester=None):
    upload_links = load_shared_upload_links()
    active_u = sum(1 for v in upload_links.values() if not v.get("used") and not v.get("disabled") and not is_link_expired(v))
    share_links = load_shared_links()
    active_s = sum(1 for v in share_links.values() if not v.get("disabled") and not is_link_expired(v))

    beszel_items, beszel_err = fetch_beszel_systems(http_requester=beszel_requester)

    if beszel_items:
        lines = ["📊 <b>Status Server (via Beszel)</b>\n"]
        for sys_item in beszel_items:
            name = html.escape(str(sys_item.get("name", "Server")))
            status = str(sys_item.get("status", "unknown")).lower()
            icon = "🟢" if status == "up" else ("🟡" if status == "paused" else "🔴")
            info = sys_item.get("info") or {}
            cpu_v = info.get("cpu")
            mem_v = info.get("mp")
            disk_v = info.get("dp")
            temp_v = info.get("t")
            bw_v = info.get("b")
            up_v = info.get("u")

            parts = []
            if cpu_v is not None:
                parts.append(f"CPU: <b>{float(cpu_v):.1f}%</b>")
            if mem_v is not None:
                parts.append(f"RAM: <b>{float(mem_v):.1f}%</b>")
            if disk_v is not None:
                parts.append(f"Disk: <b>{float(disk_v):.1f}%</b>")

            sub_parts = []
            if temp_v is not None and float(temp_v) > 0:
                sub_parts.append(f"🌡 {float(temp_v):.1f}°C")
            if bw_v is not None:
                sub_parts.append(f"🌐 {float(bw_v):.2f} MB/s")
            if up_v is not None:
                up_d, rem = divmod(int(up_v), 86400)
                up_h, _ = divmod(rem, 3600)
                sub_parts.append(f"⏱ {up_d}h {up_h}j")

            lines.append(f"{icon} <b>{name}</b> ({status.upper()})")
            if parts:
                lines.append("   " + " | ".join(parts))
            if sub_parts:
                lines.append("   " + " | ".join(sub_parts))
            lines.append("")

        disk = psutil.disk_usage(directory)
        lines.append(f"💾 <b>Sisa Disk File Station:</b> {format_bytes(disk.free)} / {format_bytes(disk.total)}")
        lines.append(f"🔗 <b>Link Aktif:</b> {active_u} Upload, {active_s} Share")
        lines.append(f"🌐 <b>Base URL:</b> <code>{html.escape(get_effective_base_url())}</code>")
        lines.append(f"🕒 <b>Updated:</b> {datetime.now().strftime('%H:%M:%S')}")
        text = "\n".join(lines)
    else:
        cpu_pct = psutil.cpu_percent(interval=1.0)
        mem = psutil.virtual_memory()
        disk = psutil.disk_usage(directory)
        boot_ts = psutil.boot_time()
        uptime_sec = int(time.time() - boot_ts)
        up_days, rem = divmod(uptime_sec, 86400)
        up_hrs, rem = divmod(rem, 3600)
        up_mins, _ = divmod(rem, 60)

        load_line = ""
        try:
            if hasattr(os, "getloadavg"):
                l1, l5, l15 = os.getloadavg()
                load_line = f"📈 <b>Load Avg:</b> {l1:.2f} / {l5:.2f} / {l15:.2f}\n"
        except OSError:
            pass

        temp_str = _get_local_cpu_temp()
        temp_line = f"🌡 <b>Suhu CPU:</b> {temp_str}\n" if temp_str else ""
        beszel_note = f"\n<i>⚠️ Beszel gagal dihubungi: {html.escape(beszel_err)}</i>" if beszel_err else ""

        text = (
            f"📊 <b>Status Server &amp; NAS</b>\n\n"
            f"🖥️ <b>OS:</b> {html.escape(platform.system())} {html.escape(platform.release())}\n"
            f"⚡ <b>CPU:</b> {cpu_pct:.1f}%\n"
            f"{load_line}"
            f"{temp_line}"
            f"🧠 <b>RAM:</b> {format_bytes(mem.used)} / {format_bytes(mem.total)} ({mem.percent:.1f}%)\n"
            f"💾 <b>Disk NAS:</b> {format_bytes(disk.used)} / {format_bytes(disk.total)} ({disk.percent:.1f}%)\n"
            f"🆓 <b>Sisa Disk:</b> {format_bytes(disk.free)}\n"
            f"⏱ <b>Uptime:</b> {up_days}h {up_hrs}j {up_mins}m\n"
            f"🔗 <b>Link Aktif:</b> {active_u} Upload, {active_s} Share\n"
            f"🌐 <b>Base URL:</b> <code>{html.escape(get_effective_base_url())}</code>\n"
            f"🕒 <b>Updated:</b> {datetime.now().strftime('%H:%M:%S')}"
            f"{beszel_note}"
        )

    markup = {
        "inline_keyboard": [
            [
                {"text": "🔄 Refresh", "callback_data": "sys_status"},
                {"text": "⬅️ Menu Utama", "callback_data": "main_menu"}
            ]
        ]
    }
    return text, markup


def _scan_temp_uploads():
    temp_dir = os.path.join(directory, ".upload_temp")
    if not os.path.isdir(temp_dir):
        return 0, 0
    total_size = 0
    item_count = 0
    for root, dirs, files in os.walk(temp_dir):
        for f in files:
            item_count += 1
            try:
                total_size += os.path.getsize(os.path.join(root, f))
            except OSError:
                pass
    return item_count, total_size


def build_tg_cleanup_menu():
    count, total_bytes = _scan_temp_uploads()
    text = (
        f"🧹 <b>Pemeriksaan File Sementara (.upload_temp)</b>\n\n"
        f"📄 <b>Jumlah File Temp:</b> {count}\n"
        f"📦 <b>Total Ukuran:</b> {format_bytes(total_bytes)}\n\n"
        f"Klik tombol di bawah untuk membersihkan partisi upload yang gagal/tertinggal."
    )
    rows = []
    if count > 0 or total_bytes > 0:
        rows.append([{"text": "🧹 Bersihkan Sekarang", "callback_data": "cleanup_run"}])
    rows.append([{"text": "⬅️ Menu Utama", "callback_data": "main_menu"}])
    return text, {"inline_keyboard": rows}


def _send_upload_link_result(chat_id, rel_path, duration_code, api_caller):
    expiry_str, dur_label = parse_expiry_duration(duration_code)
    token, full_url = create_upload_link_for_bot(rel_path, expiry_str)
    if not token:
        api_caller("sendMessage", {
            "chat_id": chat_id,
            "text": f"❌ Folder <code>{html.escape(rel_path or '/')}</code> tidak ditemukan atau tidak diizinkan.",
            "parse_mode": "HTML"
        })
        return
    log_audit_event("LINK_CREATE", target="/" + (rel_path or "").strip("/"), details=f"Telegram upload link ({token[:8]})", actor="telegram", ip="telegram")

    display_folder = "/" if not rel_path else f"/{rel_path}"
    exp_display = expiry_str if expiry_str else "Unlimited"
    caption = (
        f"✅ <b>Public Upload Link Siap!</b>\n\n"
        f"📁 <b>Folder:</b> <code>{html.escape(display_folder)}</code>\n"
        f"⏳ <b>Berlaku:</b> {html.escape(dur_label)} (<code>{html.escape(exp_display)}</code>)\n"
        f"🔗 <b>Link:</b>\n{full_url}\n\n"
        f"<i>Scan QR atau teruskan link di atas. Link otomatis hangus setelah selesai dipakai.</i>"
    )
    markup = {
        "inline_keyboard": [
            [{"text": "🚫 Revoke Link Ini", "callback_data": f"rev_u:{token}"}],
            [
                {"text": "📤 Buat Lagi", "callback_data": "upl_menu"},
                {"text": "⬅️ Menu Utama", "callback_data": "main_menu"}
            ]
        ]
    }
    qr_url = "https://api.qrserver.com/v1/create-qr-code/?size=300x300&data=" + urllib.parse.quote(full_url, safe="")
    res = api_caller("sendPhoto", {
        "chat_id": chat_id,
        "photo": qr_url,
        "caption": caption,
        "parse_mode": "HTML",
        "reply_markup": markup
    })
    if not res or not res.get("ok"):
        api_caller("sendMessage", {
            "chat_id": chat_id,
            "text": caption,
            "parse_mode": "HTML",
            "reply_markup": markup
        })


def _send_share_link_result(chat_id, rel_path, duration_code, api_caller):
    expiry_str, dur_label = parse_expiry_duration(duration_code)
    token, full_url = create_share_link_for_bot(rel_path, expiry_str)
    if not token:
        api_caller("sendMessage", {
            "chat_id": chat_id,
            "text": f"❌ File/Folder <code>{html.escape(rel_path or '/')}</code> tidak ditemukan atau tidak diizinkan.",
            "parse_mode": "HTML"
        })
        return
    log_audit_event("LINK_CREATE", target="/" + (rel_path or "").strip("/"), details=f"Telegram share link ({token[:8]})", actor="telegram", ip="telegram")

    target_abs = os.path.abspath(os.path.join(directory, rel_path.strip("/")))
    is_folder = os.path.isdir(target_abs)
    kind_label = "📁 Folder" if is_folder else "📄 File"
    exp_display = expiry_str if expiry_str else "Unlimited"
    caption = (
        f"✅ <b>Public Download / Share Link Siap!</b>\n\n"
        f"{kind_label}: <code>/{html.escape(rel_path.strip('/'))}</code>\n"
        f"⏳ <b>Berlaku:</b> {html.escape(dur_label)} (<code>{html.escape(exp_display)}</code>)\n"
        f"🔗 <b>Link:</b>\n{full_url}\n\n"
        f"<i>Scan QR atau bagikan link di atas untuk mengunduh langsung.</i>"
    )
    markup = {
        "inline_keyboard": [
            [{"text": "🚫 Revoke Link Ini", "callback_data": f"rev_s:{token}"}],
            [
                {"text": "📥 Share Lainnya", "callback_data": "shr_menu"},
                {"text": "⬅️ Menu Utama", "callback_data": "main_menu"}
            ]
        ]
    }
    qr_url = "https://api.qrserver.com/v1/create-qr-code/?size=300x300&data=" + urllib.parse.quote(full_url, safe="")
    res = api_caller("sendPhoto", {
        "chat_id": chat_id,
        "photo": qr_url,
        "caption": caption,
        "parse_mode": "HTML",
        "reply_markup": markup
    })
    if not res or not res.get("ok"):
        api_caller("sendMessage", {
            "chat_id": chat_id,
            "text": caption,
            "parse_mode": "HTML",
            "reply_markup": markup
        })


def process_telegram_update(update, api_caller=None):
    """Process a single Telegram update (message or callback_query)."""
    call = api_caller or tg_api_call

    if "message" in update:
        msg = update["message"]
        chat_id = msg.get("chat", {}).get("id")
        if not is_authorized_tg_chat(chat_id):
            logging.warning(f"Unauthorized Telegram command attempt from chat_id={chat_id}")
            return

        text = (msg.get("text") or "").strip()
        if not text:
            return

        parts = text.split()
        cmd = parts[0].split("@")[0].lower()

        if cmd in ("/start", "/menu", "/help"):
            body, markup = build_tg_main_menu()
            call("sendMessage", {"chat_id": chat_id, "text": body, "parse_mode": "HTML", "reply_markup": markup})
        elif cmd == "/uploadlink":
            if len(parts) >= 2:
                raw_folder = "" if parts[1] in ("/", "root", ".") else parts[1].strip("/")
                dur_code = parts[2] if len(parts) >= 3 else "24h"
                _send_upload_link_result(chat_id, raw_folder, dur_code, call)
            else:
                body, markup = build_tg_browser_menu(chat_id, mode="upload", cwd="", page=0)
                call("sendMessage", {"chat_id": chat_id, "text": body, "parse_mode": "HTML", "reply_markup": markup})
        elif cmd in ("/share", "/sharelink"):
            if len(parts) >= 2:
                raw_target = parts[1].strip("/")
                dur_code = parts[2] if len(parts) >= 3 else "24h"
                _send_share_link_result(chat_id, raw_target, dur_code, call)
            else:
                body, markup = build_tg_browser_menu(chat_id, mode="share", cwd="", page=0)
                call("sendMessage", {"chat_id": chat_id, "text": body, "parse_mode": "HTML", "reply_markup": markup})
        elif cmd == "/links":
            body, markup = build_tg_links_menu()
            call("sendMessage", {"chat_id": chat_id, "text": body, "parse_mode": "HTML", "reply_markup": markup})
        elif cmd == "/resetlinks":
            u_count = len(load_shared_upload_links())
            s_count = len(load_shared_links())
            warn_text = (
                f"⚠️ <b>Konfirmasi Reset Semua Link</b>\n\n"
                f"Tindakan ini akan langsung mematikan &amp; menghapus <b>SEMUA</b> link (termasuk yang <b>Unlimited</b>):\n"
                f"• Upload Links: <b>{u_count}</b>\n"
                f"• Share Links: <b>{s_count}</b>\n\n"
                f"Lanjutkan?"
            )
            warn_markup = {
                "inline_keyboard": [
                    [
                        {"text": "✅ Ya, Reset Semua", "callback_data": "reset_all_exec"},
                        {"text": "❌ Batal", "callback_data": "links_menu"}
                    ]
                ]
            }
            call("sendMessage", {"chat_id": chat_id, "text": warn_text, "parse_mode": "HTML", "reply_markup": warn_markup})
        elif cmd == "/status":
            body, markup = build_tg_status_text()
            call("sendMessage", {"chat_id": chat_id, "text": body, "parse_mode": "HTML", "reply_markup": markup})
        elif cmd == "/cleanup":
            body, markup = build_tg_cleanup_menu()
            call("sendMessage", {"chat_id": chat_id, "text": body, "parse_mode": "HTML", "reply_markup": markup})
        elif cmd == "/seturl":
            if len(parts) < 2 or not (parts[1].startswith("http://") or parts[1].startswith("https://")):
                call("sendMessage", {
                    "chat_id": chat_id,
                    "text": "ℹ️ Format: <code>/seturl https://domain-anda.com</code>\nURL saat ini: <code>" + html.escape(get_effective_base_url()) + "</code>",
                    "parse_mode": "HTML"
                })
            else:
                new_url = parts[1].strip().rstrip("/")
                set_setting("public_base_url", new_url)
                reload_global_settings()
                call("sendMessage", {
                    "chat_id": chat_id,
                    "text": f"✅ Public Base URL diperbarui menjadi:\n<code>{html.escape(new_url)}</code>",
                    "parse_mode": "HTML"
                })

    elif "callback_query" in update:
        cb = update["callback_query"]
        cb_id = cb.get("id")
        data = cb.get("data") or ""
        msg = cb.get("message") or {}
        chat_id = msg.get("chat", {}).get("id")
        msg_id = msg.get("message_id")

        if not is_authorized_tg_chat(chat_id):
            call("answerCallbackQuery", {"callback_query_id": cb_id, "text": "Unauthorized.", "show_alert": True})
            return

        call("answerCallbackQuery", {"callback_query_id": cb_id})

        def _edit_or_send(new_text, new_markup):
            last_id = _tg_last_msg_id.get(str(chat_id), 0)
            if not last_id:
                try:
                    last_id = int(get_setting(f"tg_last_msg_id_{chat_id}", "0") or 0)
                    if last_id:
                        _tg_last_msg_id[str(chat_id)] = last_id
                except Exception:
                    last_id = 0
            msg_date = msg.get("date") or 0
            is_old_untracked = bool(not last_id and msg_date and (time.time() - float(msg_date) > 300))
            is_stale = bool((msg_id and last_id and int(msg_id) < int(last_id)) or is_old_untracked)
            if msg.get("photo") or is_stale:
                call("sendMessage", {
                    "chat_id": chat_id,
                    "text": new_text,
                    "parse_mode": "HTML",
                    "reply_markup": new_markup
                })
                if is_stale and not msg.get("photo") and msg_id:
                    call("deleteMessage", {"chat_id": chat_id, "message_id": msg_id})
                return
            res = call("editMessageText", {
                "chat_id": chat_id,
                "message_id": msg_id,
                "text": new_text,
                "parse_mode": "HTML",
                "reply_markup": new_markup
            })
            if not res or not res.get("ok"):
                call("sendMessage", {
                    "chat_id": chat_id,
                    "text": new_text,
                    "parse_mode": "HTML",
                    "reply_markup": new_markup
                })

        if data == "main_menu":
            body, markup = build_tg_main_menu()
            _edit_or_send(body, markup)
        elif data == "upl_menu":
            body, markup = build_tg_browser_menu(chat_id, mode="upload", cwd="", page=0)
            _edit_or_send(body, markup)
        elif data == "shr_menu":
            body, markup = build_tg_browser_menu(chat_id, mode="share", cwd="", page=0)
            _edit_or_send(body, markup)
        elif data == "upl_back":
            st = _tg_browse_state.get(str(chat_id), {})
            body, markup = build_tg_browser_menu(chat_id, mode="upload", cwd=st.get("cwd", ""), page=st.get("page", 0))
            _edit_or_send(body, markup)
        elif data == "shr_back":
            st = _tg_browse_state.get(str(chat_id), {})
            body, markup = build_tg_browser_menu(chat_id, mode="share", cwd=st.get("cwd", ""), page=st.get("page", 0))
            _edit_or_send(body, markup)
        elif data == "br_up":
            st = _tg_browse_state.get(str(chat_id), {})
            cur_cwd = st.get("cwd", "")
            parent_cwd = "/".join(cur_cwd.split("/")[:-1]) if "/" in cur_cwd else ""
            body, markup = build_tg_browser_menu(chat_id, mode=st.get("mode", "upload"), cwd=parent_cwd, page=0)
            _edit_or_send(body, markup)
        elif data.startswith("br_pg:"):
            st = _tg_browse_state.get(str(chat_id), {})
            try:
                pg = int(data.split(":", 1)[1])
            except ValueError:
                pg = 0
            body, markup = build_tg_browser_menu(chat_id, mode=st.get("mode", "upload"), cwd=st.get("cwd", ""), page=pg)
            _edit_or_send(body, markup)
        elif data.startswith("br_cd:"):
            st = _tg_browse_state.get(str(chat_id), {})
            entries = st.get("entries", [])
            try:
                idx = int(data.split(":", 1)[1])
                target_cwd = entries[idx]["rel_path"] if 0 <= idx < len(entries) and entries[idx]["is_dir"] else st.get("cwd", "")
            except Exception:
                target_cwd = st.get("cwd", "")
            body, markup = build_tg_browser_menu(chat_id, mode=st.get("mode", "upload"), cwd=target_cwd, page=0)
            _edit_or_send(body, markup)
        elif data == "br_pick_dir":
            st = _tg_browse_state.get(str(chat_id), {})
            mode = st.get("mode", "upload")
            rel_path = st.get("cwd", "")
            _tg_selected_folder[str(chat_id)] = rel_path
            body, markup = build_tg_expiry_menu(rel_path, mode=mode)
            _edit_or_send(body, markup)
        elif data.startswith("br_pick_file:"):
            st = _tg_browse_state.get(str(chat_id), {})
            entries = st.get("entries", [])
            try:
                idx = int(data.split(":", 1)[1])
                rel_path = entries[idx]["rel_path"] if 0 <= idx < len(entries) else ""
            except Exception:
                rel_path = ""
            if rel_path:
                _tg_selected_folder[str(chat_id)] = rel_path
                body, markup = build_tg_expiry_menu(rel_path, mode="share")
                _edit_or_send(body, markup)
        elif data == "br_noop":
            pass
        elif data.startswith("upl_f:"):
            try:
                idx = int(data.split(":", 1)[1])
                folders = _tg_folder_cache.get(str(chat_id)) or get_bot_upload_folders()
                rel_path = folders[idx] if 0 <= idx < len(folders) else ""
            except Exception:
                rel_path = ""
            _tg_selected_folder[str(chat_id)] = rel_path
            body, markup = build_tg_expiry_menu(rel_path, mode="upload")
            _edit_or_send(body, markup)
        elif data.startswith("upl_e:"):
            dur_code = data.split(":", 1)[1]
            rel_path = _tg_selected_folder.get(str(chat_id), "")
            _send_upload_link_result(chat_id, rel_path, dur_code, call)
        elif data.startswith("shr_e:"):
            dur_code = data.split(":", 1)[1]
            rel_path = _tg_selected_folder.get(str(chat_id), "")
            _send_share_link_result(chat_id, rel_path, dur_code, call)
        elif data == "links_menu":
            body, markup = build_tg_links_menu()
            _edit_or_send(body, markup)
        elif data.startswith("rev_u:"):
            tok = data.split(":", 1)[1]
            links = load_shared_upload_links()
            if tok in links:
                del links[tok]
                save_shared_upload_links(links)
                call("sendMessage", {"chat_id": chat_id, "text": f"🚫 Upload Link <code>{html.escape(tok)}</code> berhasil dimatikan (revoked).", "parse_mode": "HTML"})
            body, markup = build_tg_links_menu()
            _edit_or_send(body, markup)
        elif data.startswith("rev_s:"):
            tok = data.split(":", 1)[1]
            links = load_shared_links()
            if tok in links:
                del links[tok]
                save_shared_links(links)
                call("sendMessage", {"chat_id": chat_id, "text": f"🚫 Share Link <code>{html.escape(tok)}</code> berhasil dimatikan (revoked).", "parse_mode": "HTML"})
            body, markup = build_tg_links_menu()
            _edit_or_send(body, markup)
        elif data == "purge_links":
            u_links = load_shared_upload_links()
            u_clean = {k: v for k, v in u_links.items() if not v.get("used") and not is_link_expired(v)}
            u_removed = len(u_links) - len(u_clean)
            if u_removed > 0:
                save_shared_upload_links(u_clean)

            s_links = load_shared_links()
            s_clean = {k: v for k, v in s_links.items() if not is_link_expired(v)}
            s_removed = len(s_links) - len(s_clean)
            if s_removed > 0:
                save_shared_links(s_clean)

            call("sendMessage", {
                "chat_id": chat_id,
                "text": f"🧹 Dibersihkan: <b>{u_removed}</b> upload link &amp; <b>{s_removed}</b> share link yang sudah expired/terpakai.",
                "parse_mode": "HTML"
            })
            body, markup = build_tg_links_menu()
            _edit_or_send(body, markup)
        elif data == "reset_all_confirm":
            u_count = len(load_shared_upload_links())
            s_count = len(load_shared_links())
            warn_text = (
                f"⚠️ <b>Konfirmasi Reset Semua Link</b>\n\n"
                f"Tindakan ini akan langsung mematikan &amp; menghapus <b>SEMUA</b> link (termasuk yang <b>Unlimited</b>):\n"
                f"• Upload Links: <b>{u_count}</b>\n"
                f"• Share Links: <b>{s_count}</b>\n\n"
                f"Lanjutkan?"
            )
            warn_markup = {
                "inline_keyboard": [
                    [
                        {"text": "✅ Ya, Reset Semua", "callback_data": "reset_all_exec"},
                        {"text": "❌ Batal", "callback_data": "links_menu"}
                    ]
                ]
            }
            _edit_or_send(warn_text, warn_markup)
        elif data == "reset_all_exec":
            u_total = len(load_shared_upload_links())
            s_total = len(load_shared_links())
            save_shared_upload_links({})
            save_shared_links({})
            call("sendMessage", {
                "chat_id": chat_id,
                "text": f"🔥 <b>Semua link berhasil di-reset!</b>\nDimatikan: <b>{u_total}</b> upload link &amp; <b>{s_total}</b> share link (termasuk Unlimited).",
                "parse_mode": "HTML"
            })
            body, markup = build_tg_links_menu()
            _edit_or_send(body, markup)
        elif data == "sys_status":
            body, markup = build_tg_status_text()
            _edit_or_send(body, markup)
        elif data == "cleanup_check":
            body, markup = build_tg_cleanup_menu()
            _edit_or_send(body, markup)
        elif data == "cleanup_run":
            temp_dir = os.path.join(directory, ".upload_temp")
            removed = 0
            if os.path.isdir(temp_dir):
                for item in os.listdir(temp_dir):
                    item_path = os.path.join(temp_dir, item)
                    try:
                        if os.path.isdir(item_path):
                            shutil.rmtree(item_path, ignore_errors=True)
                        else:
                            os.remove(item_path)
                        removed += 1
                    except Exception:
                        pass
            call("sendMessage", {
                "chat_id": chat_id,
                "text": f"✅ Pembersihan selesai! <b>{removed}</b> item di <code>.upload_temp</code> dihapus.",
                "parse_mode": "HTML"
            })
            body, markup = build_tg_cleanup_menu()
            _edit_or_send(body, markup)


def start_telegram_bot_poller():
    """Start background long-polling thread for interactive Telegram bot commands."""
    global _tg_bot_started
    with _tg_bot_lock:
        if _tg_bot_started:
            return
        _tg_bot_started = True

    def _poll_loop():
        offset = 0
        webhook_cleared_for = None
        logging.info("Telegram interactive bot poller thread initialized.")
        while True:
            try:
                if not tg_enabled or not tg_bot_token or not tg_chat_id:
                    time.sleep(5)
                    continue

                if webhook_cleared_for != tg_bot_token:
                    tg_api_call("deleteWebhook", {"drop_pending_updates": False}, timeout=10)
                    webhook_cleared_for = tg_bot_token
                    logging.info("Telegram interactive bot polling active.")

                resp = tg_api_call("getUpdates", {
                    "offset": offset,
                    "timeout": 25,
                    "allowed_updates": ["message", "callback_query"]
                }, timeout=35)

                if resp and resp.get("ok"):
                    for upd in resp.get("result", []):
                        offset = max(offset, upd.get("update_id", 0) + 1)
                        try:
                            process_telegram_update(upd)
                        except Exception as proc_err:
                            logging.error(f"Error processing Telegram update: {proc_err}")
                else:
                    time.sleep(5)
            except Exception as loop_err:
                logging.error(f"Telegram poller loop error: {loop_err}")
                time.sleep(5)

    def _health_alert_loop():
        """Proactively alert Telegram on power/battery loss, high CPU temp (>80C), or disk >= 85%."""
        ac_path = "/sys/class/power_supply/ADP1/online"
        bat_cap_path = "/sys/class/power_supply/BAT0/capacity"
        bat_status_path = "/sys/class/power_supply/BAT0/status"
        last_ac_state = None
        low_bat_alerted = False
        last_temp_alert = 0.0
        last_disk_alert = {}

        def _read_text(path):
            try:
                with open(path, "r", encoding="utf-8") as f:
                    return f.read().strip()
            except Exception:
                return None

        while True:
            try:
                time.sleep(60)
                if not tg_enabled or not tg_bot_token or not tg_chat_id:
                    continue
                now_ts = time.time()
                ts_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

                # 1. Power / Battery (Laptop Server Guard)
                ac_online = _read_text(ac_path)
                bat_cap_raw = _read_text(bat_cap_path)
                bat_status = _read_text(bat_status_path) or "Unknown"
                bat_cap = int(bat_cap_raw) if (bat_cap_raw and bat_cap_raw.isdigit()) else None

                if ac_online is not None:
                    if last_ac_state is not None and ac_online != last_ac_state:
                        if ac_online == "0":
                            cap_txt = f"{bat_cap}%" if bat_cap is not None else "N/A"
                            tg_api_call("sendMessage", {
                                "chat_id": tg_chat_id,
                                "text": (
                                    f"⚡ <b>Listrik / Charger Terputus!</b>\n\n"
                                    f"Server sekarang berjalan memakai baterai.\n"
                                    f"🔋 Baterai: <b>{cap_txt}</b> ({html.escape(bat_status)})\n"
                                    f"⏰ Waktu: {ts_str}\n"
                                    f"<i>Auto-shutdown aktif di ≤10%.</i>"
                                ),
                                "parse_mode": "HTML"
                            })
                        elif ac_online == "1":
                            cap_txt = f"{bat_cap}%" if bat_cap is not None else "N/A"
                            low_bat_alerted = False
                            tg_api_call("sendMessage", {
                                "chat_id": tg_chat_id,
                                "text": (
                                    f"🔌 <b>Listrik / Charger Kembali Menyala</b>\n\n"
                                    f"🔋 Baterai: <b>{cap_txt}</b> ({html.escape(bat_status)})\n"
                                    f"⏰ Waktu: {ts_str}"
                                ),
                                "parse_mode": "HTML"
                            })
                    last_ac_state = ac_online

                    if ac_online == "0" and bat_cap is not None and bat_cap <= 20 and not low_bat_alerted:
                        low_bat_alerted = True
                        tg_api_call("sendMessage", {
                            "chat_id": tg_chat_id,
                            "text": (
                                f"🪫 <b>PERINGATAN BATERAI RENDAH ({bat_cap}%)</b>\n\n"
                                f"Charger masih offline! Battery Guard akan melakukan auto-shutdown aman saat baterai menyentuh <b>≤10%</b>.\n"
                                f"⏰ Waktu: {ts_str}"
                            ),
                            "parse_mode": "HTML"
                        })

                # 2. High CPU Temperature (>= 80°C, cooldown 30 min)
                if hasattr(psutil, "sensors_temperatures") and (now_ts - last_temp_alert > 1800):
                    temps = psutil.sensors_temperatures() or {}
                    max_temp = 0.0
                    sensor_name = ""
                    for chip, entries in temps.items():
                        for entry in entries:
                            if entry.current and entry.current > max_temp:
                                max_temp = float(entry.current)
                                sensor_name = f"{chip}/{entry.label or 'temp'}"
                    if max_temp >= 80.0:
                        last_temp_alert = now_ts
                        tg_api_call("sendMessage", {
                            "chat_id": tg_chat_id,
                            "text": (
                                f"🌡️ <b>Peringatan Suhu Tinggi!</b>\n\n"
                                f"Suhu tertinggi: <b>{max_temp:.1f}°C</b> (<code>{html.escape(sensor_name)}</code>)\n"
                                f"⏰ Waktu: {ts_str}\n"
                                f"<i>Cek ventilasi / beban container di server.</i>"
                            ),
                            "parse_mode": "HTML"
                        })

                # 3. High Disk Usage (>= 85%, cooldown 6 hours per physical disk/mount)
                ignore_fs = {"squashfs", "tmpfs", "devtmpfs", "overlay", "proc", "sysfs", "cgroup2", "autofs", "nsfs"}
                ignore_pfx = ("/snap/", "/boot", "/run", "/sys", "/proc", "/dev", "/var/lib/docker")
                seen_dev_sigs = set()
                for part in sorted(psutil.disk_partitions(all=False), key=lambda p: len(p.mountpoint)):
                    if (part.fstype or "").lower() in ignore_fs:
                        continue
                    if any(part.mountpoint.startswith(p) for p in ignore_pfx):
                        continue
                    try:
                        du = psutil.disk_usage(part.mountpoint)
                        if du.total < 512 * 1024 * 1024:
                            continue
                        dev_sig = (part.device, round(du.total / (1024 ** 3), 1))
                        if dev_sig in seen_dev_sigs:
                            continue
                        seen_dev_sigs.add(dev_sig)
                        if now_ts - last_disk_alert.get(part.mountpoint, 0.0) < 21600:
                            continue
                        if du.percent >= 85.0:
                            last_disk_alert[part.mountpoint] = now_ts
                            free_gb = du.free / (1024 ** 3)
                            tg_api_call("sendMessage", {
                                "chat_id": tg_chat_id,
                                "text": (
                                    f"💾 <b>Peringatan Disk Hampir Penuh!</b>\n\n"
                                    f"Mount: <code>{html.escape(part.mountpoint)}</code>\n"
                                    f"Terpakai: <b>{du.percent:.1f}%</b> (sisa <b>{free_gb:.1f} GB</b>)\n"
                                    f"⏰ Waktu: {ts_str}"
                                ),
                                "parse_mode": "HTML"
                            })
                    except Exception:
                        pass
            except Exception as mon_err:
                logging.debug(f"Telegram health monitor error: {mon_err}")

    threading.Thread(target=_poll_loop, daemon=True, name="TelegramBotPoller").start()
    threading.Thread(target=_health_alert_loop, daemon=True, name="TelegramHealthAlertMonitor").start()


if "unittest" not in sys.modules and "pytest" not in sys.modules and not _IS_INIT_SETUP:
    start_telegram_bot_poller()


def _is_local_port_open(port_num):
    try:
        with socket.create_connection(("127.0.0.1", int(port_num)), timeout=0.35):
            return True
    except OSError:
        return False


if __name__ == "__main__":
    if _IS_INIT_SETUP:
        nas_dir = os.environ.get("WFS_INIT_DIR", "").strip() or os.path.join(APP_DIR, "NAS_Data")
        app_port = os.environ.get("WFS_INIT_PORT", "").strip() or "5000"
        admin_pw = os.environ.get("WFS_INIT_PW", "")
        is_fresh = os.environ.get("WFS_FRESH", "0") == "1"
        os.makedirs(nas_dir, exist_ok=True)
        set_setting("directory", nas_dir)
        set_setting("port", app_port)
        from nas_modules import database as _db_init
        _db_init.init_nas_tables(get_setting("login_pin", "4321"), nas_dir)
        if is_fresh and admin_pw:
            set_setting("login_pin", hash_pin_value(admin_pw))
            admin_u = _db_init.get_user_by_username("admin")
            if admin_u:
                _db_init.update_user(admin_u["id"], password=admin_pw)
        sys.exit(0)

    if platform.system() == "Windows":
        if os.environ.get("NORANAS_RESTARTING") == "1":
            for _ in range(25):
                if not _is_local_port_open(port):
                    break
                time.sleep(0.2)
        elif _is_local_port_open(port):
            logging.info(f"NoraNAS is already running on port {port}; skipping duplicate launch.")
            if os.environ.get("NORANAS_NO_BROWSER") != "1":
                try:
                    import webbrowser
                    webbrowser.open(f"http://127.0.0.1:{port}")
                except Exception:
                    pass
            sys.exit(0)

    start_telegram_bot_poller()
    if platform.system() == "Windows":
        server_thread = threading.Thread(target=run_server, daemon=True)
        server_thread.start()
        create_tray_icon()
    else:
        run_server()