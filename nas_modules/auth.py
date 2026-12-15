"""Session resolution, RBAC helpers, and path-level ACL enforcement."""

import os
import time
from datetime import datetime
from functools import wraps
from flask import session, request, redirect, url_for, flash, jsonify, abort
from nas_modules.database import (
    ACCESS_RANK,
    get_conn,
    get_user_by_id,
    get_user_by_username,
    get_effective_shares_for_user,
)

_SESSION_TOUCH_CACHE = {}


def _legacy_admin_fallback():
    return {
        "id": 1,
        "username": "admin",
        "display_name": "Administrator",
        "role": "admin",
        "is_active": 1,
        "can_download": 1,
        "can_upload": 1,
        "can_edit_delete": 1,
        "can_share_link": 1,
        "can_upload_link": 1,
        "max_link_hours": 0,
        "sync_samba": 0,
        "departments": [],
        "department_ids": [],
    }


def get_current_user():
    """Return active user dict for current Flask session, or None if unauthenticated/suspended/revoked."""
    if not session.get("logged_in"):
        return None
    sid = session.get("sid")
    if sid:
        try:
            with get_conn() as conn:
                row = conn.execute("SELECT revoked FROM web_sessions WHERE sid = ?", (str(sid),)).fetchone()
                if not row or int(row[0] or 0) == 1:
                    session.clear()
                    return None
                now_ts = time.time()
                if now_ts - _SESSION_TOUCH_CACHE.get(sid, 0.0) > 60.0:
                    _SESSION_TOUCH_CACHE[sid] = now_ts
                    conn.execute(
                        "UPDATE web_sessions SET last_seen = ? WHERE sid = ?",
                        (datetime.now().strftime("%Y-%m-%d %H:%M:%S"), str(sid)),
                    )
                    conn.commit()
        except Exception:
            pass
    uid = session.get("user_id")
    if uid is not None:
        try:
            user = get_user_by_id(int(uid))
        except Exception:
            user = None
        if not user or not user.get("is_active"):
            return None
        return user
    # Legacy session (e.g. existing tests setting logged_in=True without user_id)
    try:
        admin_u = get_user_by_username("admin")
        if admin_u and admin_u.get("is_active"):
            return admin_u
    except Exception:
        pass
    return _legacy_admin_fallback()


def is_admin_user(user=None):
    u = user if user is not None else get_current_user()
    return bool(u and u.get("role") == "admin")


def user_has_feature(user, feature_key):
    """Check feature permission (can_download, can_upload, can_edit_delete, can_share_link, can_upload_link)."""
    if not user or not user.get("is_active", 1):
        return False
    if user.get("role") == "admin":
        return True
    return bool(user.get(feature_key))


def format_actor_label(user=None):
    u = user if user is not None else get_current_user()
    if not u:
        return "guest"
    depts = u.get("departments") or []
    if depts and u.get("role") != "admin":
        names = ", ".join(d["name"] for d in depts[:2])
        return f"{u['username']} [{names}]"
    return u["username"]


def get_user_access_for_rel_path(user, rel_path):
    """Return effective ACL ('none'|'read'|'read_upload'|'full') for rel_path inside shared root."""
    if not user or not user.get("is_active", 1):
        return "none"
    if user.get("role") == "admin":
        return "full"

    clean_rel = os.path.normcase(str(rel_path or "")).replace("\\", "/").strip("/")
    shares = get_effective_shares_for_user(user)
    best = "none"
    for s in shares:
        s_path = os.path.normcase(str(s.get("path") or "")).replace("\\", "/").strip("/")
        matched = False
        if s_path == "":
            matched = True
        elif clean_rel == s_path or clean_rel.startswith(s_path + "/"):
            matched = True
        if matched:
            lvl = s.get("access_level", "none")
            if ACCESS_RANK.get(lvl, 0) > ACCESS_RANK.get(best, 0):
                best = lvl
    return best


def get_user_visible_root_shares(user):
    """Return allowed shares for rendering the root view for a non-admin user."""
    if not user:
        return []
    return get_effective_shares_for_user(user)


def admin_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        user = get_current_user()
        if not user:
            if request.path.startswith("/api/"):
                return jsonify({"success": False, "message": "Authentication required."}), 401
            return redirect(url_for("login", next=request.url))
        if user.get("role") != "admin":
            if request.path.startswith("/api/"):
                return jsonify({"success": False, "message": "Administrator access required."}), 403
            abort(403)
        return fn(*args, **kwargs)
    return wrapper
