"""Flask Blueprint for the 4-Grid Portal Home, User & Department RBAC, Shares, and Account."""

import io
import os
import re
import csv
import json
import time
import shutil
import zipfile
import tempfile
import platform
import sqlite3
import subprocess
import threading
import psutil
from flask import Blueprint, render_template, request, jsonify, redirect, url_for, session, flash, Response, send_file

from nas_modules.database import (
    get_conn,
    list_users,
    get_user_by_id,
    get_user_by_username,
    create_user,
    update_user,
    delete_user,
    verify_password,
    list_departments,
    create_department,
    update_department,
    delete_department,
    list_shares,
    create_share,
    update_share,
    delete_share,
    set_share_permission,
    get_effective_shares_for_user,
)
from nas_modules.auth import get_current_user, is_admin_user, admin_required
from nas_modules.samba_manager import (
    get_samba_environment,
    compute_share_smb_acl,
    render_managed_block,
    merge_managed_block,
    validate_smb_conf_text,
    apply_smb_config,
    sync_samba_user,
    remove_samba_user,
    control_samba_service,
    DEFAULT_SMB_CONF,
    _has_passwordless_sudo,
    _with_priv,
    _default_runner,
    _is_root_user,
    _detect_dir_owner_group,
)

nas_portal_bp = Blueprint("nas_portal", __name__)


def _is_root_admin_session(user=None):
    """Return True only when the logged-in user is the built-in root 'admin' account."""
    u = user if user is not None else get_current_user()
    return bool(u and str(u.get("username") or "").strip().lower() == "admin")


def _visible_users_for_viewer(users, viewer=None):
    """Root 'admin' sees everyone; delegated admins only see standard users and themselves."""
    v = viewer if viewer is not None else get_current_user()
    if _is_root_admin_session(v):
        return list(users or [])
    v_id = v.get("id") if v else None
    return [
        u for u in (users or [])
        if (str(u.get("role") or "").strip().lower() != "admin") or (v_id is not None and u.get("id") == v_id)
    ]


def _can_manage_target_user(target_u, viewer=None):
    """Return True if viewer is allowed to manage target_u (root admin manages all; delegated admins cannot touch other admins)."""
    if not target_u:
        return False
    v = viewer if viewer is not None else get_current_user()
    if _is_root_admin_session(v):
        return True
    if str(target_u.get("role") or "").strip().lower() != "admin":
        return True
    return bool(v and v.get("id") == target_u.get("id"))

_RUNTIME_HOOKS = {
    "get_directory": lambda: os.path.abspath("shared_files"),
    "is_safe_path": lambda base, p: True,
    "log_audit": lambda *a, **kw: None,
    "get_active_links_count": lambda: 0,
    "get_trash_count": lambda: 0,
    "get_cpu_temp": lambda: None,
    "get_tg_enabled": lambda: False,
    "get_server_port": lambda: 5000,
    "get_link_files": lambda: ("shared_links.json", "shared_upload_links.json"),
    "cleanup_temp": lambda: 0,
    "purge_expired_trash": lambda days=30: 0,
    "notify_admin_tg": lambda title, msg: None,
    "invalidate_search": lambda: None,
}

_TELEMETRY_LOCK = threading.Lock()
_NET_PREV = {"ts": 0.0, "sent": 0, "recv": 0}
_SLOW_CACHE = {"ts": 0.0, "samba": None, "firewall": None, "mounts": None, "mounts_base": None}
_STORAGE_CACHE = {"ts": 0.0, "base_dir": None, "data": None}


def _detect_storage_mounts(base_dir):
    """Return physical disks backing NAS storage with real SSD/HDD kind, mountpoint, and mapped folders."""
    disks, _ = _inspect_host_disks(base_dir)
    result = []
    for d in disks:
        subs = d.get("nas_subfolders") or []
        sub_txt = ""
        if subs:
            shown = ", ".join(subs[:3])
            extra = f" +{len(subs) - 3}" if len(subs) > 3 else ""
            sub_txt = f" ({shown}{extra})"
        label = f"{d['kind']} · {d['mountpoint']}{sub_txt}"
        result.append({
            "label": label,
            "kind": d["kind"],
            "mountpoint": d["mountpoint"],
            "device": d["device"],
            "is_root": d["is_nas_root"],
            "subfolders": subs,
            "percent": d["percent"],
            "used_gb": d["used_gb"],
            "free_gb": d["free_gb"],
            "total_gb": d["total_gb"],
        })
    return result


def _attach_disk_info_to_shares(shares, base_dir):
    """Attach real disk_kind, disk_mount, and disk_device to each share dict."""
    disks, _ = _inspect_host_disks(base_dir)
    dev_map = {}
    root_disk = None
    for d in disks:
        try:
            dev_map[os.stat(d["mountpoint"]).st_dev] = d
        except OSError:
            pass
        if d.get("is_nas_root"):
            root_disk = d
    if not root_disk and disks:
        root_disk = disks[0]

    out = []
    for sh in (shares or []):
        item = dict(sh)
        rel = str(sh.get("path") or "").replace("\\", "/").strip("/")
        abs_p = os.path.abspath(os.path.join(base_dir, rel)) if rel else base_dir
        matched = None
        try:
            check_p = abs_p if os.path.exists(abs_p) else base_dir
            matched = dev_map.get(os.stat(check_p).st_dev)
        except OSError:
            matched = None
        dk = matched or root_disk or {"kind": "Disk", "mountpoint": "/", "device": ""}
        item["disk_kind"] = dk["kind"]
        item["disk_mount"] = dk["mountpoint"]
        item["disk_device"] = dk["device"]
        out.append(item)
    return out


def _fmt_uptime(seconds):
    sec = max(0, int(seconds))
    days, rem = divmod(sec, 86400)
    hours, rem = divmod(rem, 3600)
    mins = rem // 60
    if days > 0:
        return f"{days}d {hours}h {mins}m"
    if hours > 0:
        return f"{hours}h {mins}m"
    return f"{mins}m"


def _detect_samba_status():
    sys_name = platform.system()
    if sys_name != "Linux":
        return {"state": "windows", "label": "Windows Host", "detail": "SMB managed via Windows"}
    if not shutil.which("smbd"):
        return {"state": "not_installed", "label": "Not Installed", "detail": "Install samba package"}
    try:
        r = subprocess.run(["systemctl", "is-active", "smbd"], capture_output=True, text=True, timeout=2)
        st = (r.stdout or "").strip().lower()
        if st == "active":
            return {"state": "active", "label": "Active", "detail": "smbd running"}
        return {"state": "inactive", "label": "Stopped", "detail": f"smbd {st or 'inactive'}"}
    except Exception:
        return {"state": "unknown", "label": "Installed", "detail": "smbd detected"}


def _detect_firewall_status():
    sys_name = platform.system()
    if sys_name == "Linux":
        if shutil.which("ufw"):
            try:
                r = subprocess.run(["ufw", "status"], capture_output=True, text=True, timeout=2)
                out = (r.stdout or "").lower()
                if "status: active" in out:
                    return {"active": True, "label": "Active", "detail": "UFW Active"}
                if "status: inactive" in out:
                    return {"active": False, "label": "Disabled", "detail": "UFW Inactive"}
            except Exception:
                pass
            # Fallback readable config check when running without root privileges
            try:
                if os.path.exists("/etc/ufw/ufw.conf"):
                    with open("/etc/ufw/ufw.conf", "r", encoding="utf-8", errors="replace") as f:
                        txt = f.read().lower()
                    if "enabled=yes" in txt:
                        return {"active": True, "label": "Active", "detail": "UFW Enabled"}
                    return {"active": False, "label": "Disabled", "detail": "UFW Inactive"}
            except Exception:
                pass
        return {"active": False, "label": "Disabled", "detail": "UFW Not Configured"}
    elif sys_name == "Windows":
        try:
            flags = subprocess.CREATE_NO_WINDOW if hasattr(subprocess, "CREATE_NO_WINDOW") else 0
            r = subprocess.run(
                ["netsh", "advfirewall", "show", "allprofiles", "state"],
                capture_output=True, text=True, timeout=2, creationflags=flags
            )
            out = (r.stdout or "").upper()
            if "ON" in out:
                return {"active": True, "label": "Active", "detail": "Windows Firewall On"}
            return {"active": False, "label": "Disabled", "detail": "Windows Firewall Off"}
        except Exception:
            return {"active": True, "label": "Managed", "detail": "Windows Host"}
    return {"active": False, "label": "Unknown", "detail": sys_name}

USERNAME_RE = re.compile(r"^[a-z][a-z0-9._-]{1,31}$")
SHARE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 _.-]{0,47}$")


def configure_runtime_hooks(**hooks):
    _RUNTIME_HOOKS.update(hooks)


def _portal_login_guard():
    user = get_current_user()
    if not user:
        return None, redirect(url_for("login", next=request.url))
    return user, None


@nas_portal_bp.route("/portal")
def portal_home():
    user, redir = _portal_login_guard()
    if redir:
        return redir

    base_dir = os.path.abspath(_RUNTIME_HOOKS["get_directory"]())
    disk_pct = 0
    disk_free_gb = 0.0
    disk_total_gb = 0.0
    try:
        du = psutil.disk_usage(base_dir if os.path.exists(base_dir) else os.getcwd())
        disk_pct = round(du.percent, 1)
        disk_free_gb = round(du.free / (1024 ** 3), 1)
        disk_total_gb = round(du.total / (1024 ** 3), 1)
    except Exception:
        pass

    admin = is_admin_user(user)
    all_users = _visible_users_for_viewer(list_users(), user) if admin else []
    all_depts = list_departments() if admin else []
    all_shares = list_shares() if admin else get_effective_shares_for_user(user)
    active_links_count = _RUNTIME_HOOKS["get_active_links_count"]() if admin else 0
    trash_count = _RUNTIME_HOOKS["get_trash_count"]() if admin else 0

    return render_template(
        "portal_home.html",
        current_user=user,
        is_admin=admin,
        stats={
            "users_total": len(all_users),
            "users_active": sum(1 for u in all_users if u.get("is_active")),
            "depts_total": len(all_depts),
            "shares_total": len(all_shares),
            "samba_shares": sum(1 for s in all_shares if s.get("enable_samba")),
            "active_links": active_links_count,
            "trash_count": trash_count,
            "tg_enabled": bool(_RUNTIME_HOOKS["get_tg_enabled"]()),
            "server_port": _RUNTIME_HOOKS["get_server_port"](),
            "disk_pct": disk_pct,
            "disk_free_gb": disk_free_gb,
            "disk_total_gb": disk_total_gb,
            "os_name": platform.system(),
        },
        user_shares=all_shares if not admin else [],
    )


@nas_portal_bp.route("/api/nas/telemetry", methods=["GET"])
@admin_required
def api_nas_telemetry():
    """Lightweight live system metrics & NAS service status for the /portal bento dashboard."""
    now = time.time()
    gb = 1024 ** 3

    cpu_pct = round(psutil.cpu_percent(interval=None), 1)
    phys_cores = psutil.cpu_count(logical=False) or psutil.cpu_count(logical=True) or 1
    log_cores = psutil.cpu_count(logical=True) or phys_cores
    cpu_temp = None
    try:
        cpu_temp = _RUNTIME_HOOKS["get_cpu_temp"]()
    except Exception:
        cpu_temp = None
    load_1m = None
    try:
        if hasattr(os, "getloadavg"):
            load_1m = round(os.getloadavg()[0], 2)
    except OSError:
        load_1m = None

    ram = psutil.virtual_memory()
    ram_pct = round(ram.percent, 1)
    ram_used_gb = round(ram.used / gb, 1)
    ram_total_gb = round(ram.total / gb, 1)

    base_dir = os.path.abspath(_RUNTIME_HOOKS["get_directory"]())
    disk_pct = 0.0
    disk_used_gb = 0.0
    disk_total_gb = 0.0
    try:
        du = psutil.disk_usage(base_dir if os.path.exists(base_dir) else os.getcwd())
        disk_pct = round(du.percent, 1)
        disk_used_gb = round(du.used / gb, 1)
        disk_total_gb = round(du.total / gb, 1)
    except Exception:
        pass

    up_bps = 0.0
    down_bps = 0.0
    total_recv = 0
    total_sent = 0
    try:
        nio = psutil.net_io_counters()
        total_recv = int(nio.bytes_recv)
        total_sent = int(nio.bytes_sent)
        with _TELEMETRY_LOCK:
            prev_ts = _NET_PREV["ts"]
            if prev_ts > 0 and now > prev_ts:
                dt = now - prev_ts
                up_bps = max(0.0, (total_sent - _NET_PREV["sent"]) / dt)
                down_bps = max(0.0, (total_recv - _NET_PREV["recv"]) / dt)
            _NET_PREV["ts"] = now
            _NET_PREV["sent"] = total_sent
            _NET_PREV["recv"] = total_recv
    except Exception:
        pass

    with _TELEMETRY_LOCK:
        if now - _SLOW_CACHE["ts"] > 10.0 or _SLOW_CACHE["samba"] is None or _SLOW_CACHE["mounts_base"] != base_dir:
            _SLOW_CACHE["samba"] = _detect_samba_status()
            _SLOW_CACHE["firewall"] = _detect_firewall_status()
            _SLOW_CACHE["mounts"] = _detect_storage_mounts(base_dir)
            _SLOW_CACHE["mounts_base"] = base_dir
            _SLOW_CACHE["ts"] = now
        samba_info = dict(_SLOW_CACHE["samba"])
        fw_info = dict(_SLOW_CACHE["firewall"])
        mounts_info = [dict(m) for m in (_SLOW_CACHE["mounts"] or [])]

    uptime_str = "-"
    try:
        uptime_str = _fmt_uptime(now - psutil.boot_time())
    except Exception:
        pass

    power_info = None
    try:
        ac_p = "/sys/class/power_supply/ADP1/online"
        bat_p = "/sys/class/power_supply/BAT0/capacity"
        bat_s = "/sys/class/power_supply/BAT0/status"
        if os.path.exists(bat_p) or os.path.exists(ac_p):
            ac_val = None
            if os.path.exists(ac_p):
                with open(ac_p, "r", encoding="utf-8") as f:
                    ac_val = f.read().strip() == "1"
            bat_pct = None
            if os.path.exists(bat_p):
                with open(bat_p, "r", encoding="utf-8") as f:
                    raw = f.read().strip()
                    if raw.isdigit():
                        bat_pct = int(raw)
            bat_st = ""
            if os.path.exists(bat_s):
                with open(bat_s, "r", encoding="utf-8") as f:
                    bat_st = f.read().strip()
            power_info = {"ac_online": ac_val, "battery_pct": bat_pct, "status": bat_st}
    except Exception:
        power_info = None

    return jsonify({
        "success": True,
        "cpu": {
            "percent": cpu_pct,
            "physical_cores": phys_cores,
            "logical_cores": log_cores,
            "temp": cpu_temp,
            "load_1m": load_1m,
        },
        "ram": {
            "percent": ram_pct,
            "used_gb": ram_used_gb,
            "total_gb": ram_total_gb,
        },
        "storage": {
            "percent": disk_pct,
            "used_gb": disk_used_gb,
            "total_gb": disk_total_gb,
            "mounts": mounts_info,
        },
        "network": {
            "up_bps": round(up_bps, 1),
            "down_bps": round(down_bps, 1),
            "total_recv_bytes": total_recv,
            "total_sent_bytes": total_sent,
        },
        "services": {
            "uptime": uptime_str,
            "samba": samba_info,
            "telegram_enabled": bool(_RUNTIME_HOOKS["get_tg_enabled"]()),
            "active_links": _RUNTIME_HOOKS["get_active_links_count"](),
            "trash_count": _RUNTIME_HOOKS["get_trash_count"](),
        },
        "power": power_info,
        "firewall": fw_info,
        "updated_at": time.strftime("%H:%M:%S"),
    })


@nas_portal_bp.route("/api/nas/top-processes", methods=["GET"])
@admin_required
def api_nas_top_processes():
    """Return top processes sorted by CPU or RAM for the mini Task Manager modal."""
    sort_by = (request.args.get("sort") or "cpu").strip().lower()
    procs = []
    for p in psutil.process_iter(["pid", "name", "username", "cpu_percent", "memory_info", "memory_percent"]):
        try:
            info = p.info
            mem_mb = round((info["memory_info"].rss / (1024 * 1024)), 1) if info.get("memory_info") else 0.0
            procs.append({
                "pid": info.get("pid"),
                "name": (info.get("name") or "unknown")[:48],
                "user": (info.get("username") or "")[:24],
                "cpu_pct": round(float(info.get("cpu_percent") or 0.0), 1),
                "mem_mb": mem_mb,
                "mem_pct": round(float(info.get("memory_percent") or 0.0), 1),
            })
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue
    key_fn = (lambda x: (x["mem_mb"], x["cpu_pct"])) if sort_by == "ram" else (lambda x: (x["cpu_pct"], x["mem_mb"]))
    procs.sort(key=key_fn, reverse=True)
    return jsonify({"success": True, "sort": sort_by, "processes": procs[:10], "updated_at": time.strftime("%H:%M:%S")})


@nas_portal_bp.route("/api/nas/recent-activity", methods=["GET"])
@admin_required
def api_nas_recent_activity():
    """Return latest audit log events for the header Activity drawer."""
    limit = max(1, min(30, int(request.args.get("limit", 12) or 12)))
    rows = []
    try:
        from nas_modules.database import get_conn
        with get_conn() as conn:
            cur = conn.execute(
                "SELECT id, ts, action, actor, ip, target, details FROM audit_logs ORDER BY id DESC LIMIT ?",
                (limit,),
            )
            for r in cur.fetchall():
                rows.append({
                    "id": r[0],
                    "ts": r[1] or "",
                    "action": r[2] or "",
                    "actor": r[3] or "system",
                    "ip": r[4] or "",
                    "target": r[5] or "",
                    "details": r[6] or "",
                })
    except Exception as e:
        return jsonify({"success": False, "message": str(e), "events": []}), 500
    return jsonify({"success": True, "events": rows})


@nas_portal_bp.route("/api/nas/network-details", methods=["GET"])
@admin_required
def api_nas_network_details():
    """Return clean NAS-focused network info: Quick Connect endpoints, physical/VPN interfaces, and active SMB clients."""
    import ipaddress
    import socket

    virtual_prefixes = (
        "lo", "docker", "br-", "veth", "virbr", "cni", "flannel",
        "podman", "kube", "dummy", "tunl", "sit", "ip6tnl",
    )
    virtual_substrings = ("loopback", "vethernet", "vmware", "virtualbox", "wsl", "hyper-v")

    addrs_map = psutil.net_if_addrs() or {}
    stats_map = psutil.net_if_stats() or {}
    io_map = psutil.net_io_counters(pernic=True) or {}

    interfaces = []
    lan_ip = ""
    vpn_ip = ""

    for name, addr_list in addrs_map.items():
        low = name.lower()
        if any(low == p or low.startswith(p) for p in virtual_prefixes):
            continue
        if any(sub in low for sub in virtual_substrings):
            continue

        ipv4 = ""
        mac = ""
        for a in addr_list:
            fam_name = getattr(a.family, "name", str(a.family))
            if fam_name == "AF_INET" and a.address and not a.address.startswith("127."):
                if not ipv4:
                    ipv4 = a.address
            elif fam_name in ("AF_LINK", "AF_PACKET") and a.address and a.address != "00:00:00:00:00:00":
                if not mac:
                    mac = a.address

        st = stats_map.get(name)
        is_up = bool(st.isup) if st else False
        speed_mbps = int(st.speed) if (st and st.speed) else 0
        io_c = io_map.get(name)
        sent_b = int(io_c.bytes_sent) if io_c else 0
        recv_b = int(io_c.bytes_recv) if io_c else 0
        errors = int((io_c.errin + io_c.errout + io_c.dropin + io_c.dropout)) if io_c else 0

        # Skip completely empty/down interfaces with no IP and no traffic
        if not ipv4 and not is_up and sent_b == 0 and recv_b == 0:
            continue

        # Classify interface type
        is_vpn = any(k in low for k in ("tailscale", "wg", "tun", "tap", "zt", "vpn", "nord", "wireguard"))
        if not is_vpn and ipv4:
            try:
                if ipaddress.ip_address(ipv4) in ipaddress.ip_network("100.64.0.0/10"):
                    is_vpn = True
            except ValueError:
                pass
        is_wifi = any(k in low for k in ("wl", "wi-fi", "wifi", "wlan"))
        kind = "VPN" if is_vpn else ("Wi-Fi" if is_wifi else "Ethernet")

        if ipv4 and is_up:
            if is_vpn and not vpn_ip:
                vpn_ip = ipv4
            elif not is_vpn and not lan_ip:
                lan_ip = ipv4

        warning = ""
        if is_up and kind == "Ethernet" and 0 < speed_mbps < 1000:
            warning = f"{speed_mbps} Mbps link (check cable/port)"
        elif errors > 0:
            warning = f"{errors} packet errors/drops"

        interfaces.append({
            "name": name,
            "kind": kind,
            "is_up": is_up,
            "speed_mbps": speed_mbps,
            "ipv4": ipv4,
            "mac": mac,
            "bytes_sent": sent_b,
            "bytes_recv": recv_b,
            "errors": errors,
            "warning": warning,
        })

    kind_rank = {"Ethernet": 0, "Wi-Fi": 1, "VPN": 2}
    interfaces.sort(key=lambda x: (0 if (x["is_up"] and x["ipv4"]) else 1, kind_rank.get(x["kind"], 3), x["name"]))

    port = _RUNTIME_HOOKS["get_server_port"]()
    hostname = socket.gethostname()
    quick_connect = []
    if lan_ip:
        quick_connect.append({"label": "LAN Web Portal", "value": f"http://{lan_ip}:{port}", "kind": "lan"})
        quick_connect.append({"label": "LAN SMB Share", "value": f"\\\\{lan_ip}", "kind": "smb"})
    if vpn_ip:
        quick_connect.append({"label": "VPN / Tailscale Web", "value": f"http://{vpn_ip}:{port}", "kind": "vpn"})
        quick_connect.append({"label": "VPN / Tailscale SMB", "value": f"\\\\{vpn_ip}", "kind": "vpn"})

    smb_available = False
    smb_clients = []
    try:
        env = get_samba_environment()
        smb_available = bool(env.get("is_linux") and env.get("smbd_status") == "active")
        smb_clients = env.get("connections") or []
    except Exception:
        smb_available = False
        smb_clients = []

    return jsonify({
        "success": True,
        "hostname": hostname,
        "quick_connect": quick_connect,
        "interfaces": interfaces,
        "smb_available": smb_available,
        "smb_clients": smb_clients,
        "updated_at": time.strftime("%H:%M:%S"),
    })


@nas_portal_bp.route("/api/nas/storage-details", methods=["GET"])
@admin_required
def api_nas_storage_details():
    """Return real mounted filesystems and physical disk info (with optional SMART health/temp)."""
    ignore_fs = {"squashfs", "tmpfs", "devtmpfs", "overlay", "proc", "sysfs", "cgroup2", "autofs", "fuse.lxcfs", "nsfs"}
    ignore_mnt_prefixes = ("/snap/", "/boot", "/run", "/sys", "/proc", "/dev", "/var/lib/docker")

    seen_devs = set()
    mounts = []
    for part in psutil.disk_partitions(all=False):
        if (part.fstype or "").lower() in ignore_fs:
            continue
        if any(part.mountpoint.startswith(p) for p in ignore_mnt_prefixes):
            continue
        # Deduplicate bind mounts pointing to the same device unless distinct top-level mount
        dev_key = (part.device, part.mountpoint)
        if dev_key in seen_devs:
            continue
        try:
            u = psutil.disk_usage(part.mountpoint)
            if u.total < 512 * 1024 * 1024:
                continue
            seen_devs.add(dev_key)
            mounts.append({
                "mountpoint": part.mountpoint,
                "device": part.device,
                "fstype": part.fstype or "unknown",
                "total_gb": round(u.total / (1024 ** 3), 1),
                "used_gb": round(u.used / (1024 ** 3), 1),
                "free_gb": round(u.free / (1024 ** 3), 1),
                "percent": round(float(u.percent), 1),
            })
        except (PermissionError, OSError):
            continue
    # Deduplicate same device+total+used bind mounts (keep shortest mountpoint path)
    dedup_map = {}
    for m in sorted(mounts, key=lambda x: len(x["mountpoint"])):
        sig = (m["device"], m["total_gb"])
        if sig not in dedup_map:
            dedup_map[sig] = m
    mounts = list(dedup_map.values())

    disks = []
    if platform.system() == "Linux" and shutil.which("lsblk"):
        rc, out, _ = _default_runner(["lsblk", "-J", "-d", "-o", "NAME,MODEL,SIZE,ROTA,TRAN,TYPE"], timeout=4)
        if rc == 0 and out:
            try:
                parsed = json.loads(out)
                smart_bin = shutil.which("smartctl")
                can_smart = bool(smart_bin and (_is_root_user() or _has_passwordless_sudo()))
                for bd in (parsed.get("blockdevices") or []):
                    if bd.get("type") != "disk":
                        continue
                    dname = bd.get("name") or ""
                    if dname.startswith(("loop", "ram", "zram")):
                        continue
                    rota = bd.get("rota")
                    is_hdd = bool(rota in (True, 1, "1"))
                    disk_rec = {
                        "device": f"/dev/{dname}",
                        "model": (bd.get("model") or dname).strip(),
                        "size": bd.get("size") or "",
                        "media": "HDD" if is_hdd else "SSD",
                        "transport": (bd.get("tran") or "").upper(),
                        "smart_status": None,
                        "temp_c": None,
                    }
                    if can_smart:
                        cmd = _with_priv([smart_bin, "-H", "-A", "-j", f"/dev/{dname}"], not _is_root_user())
                        rc_s, out_s, _ = _default_runner(cmd, timeout=4)
                        if out_s:
                            try:
                                sj = json.loads(out_s)
                                st_obj = sj.get("smart_status") or {}
                                if "passed" in st_obj:
                                    disk_rec["smart_status"] = "PASSED" if st_obj["passed"] else "FAILED"
                                t_obj = sj.get("temperature") or {}
                                if t_obj.get("current") is not None:
                                    disk_rec["temp_c"] = int(t_obj["current"])
                            except Exception:
                                pass
                    disks.append(disk_rec)
            except Exception:
                pass

    return jsonify({
        "success": True,
        "base_dir": os.path.abspath(_RUNTIME_HOOKS["get_directory"]()),
        "mounts": mounts,
        "disks": disks,
        "updated_at": time.strftime("%H:%M:%S"),
    })


@nas_portal_bp.route("/api/nas/storage-top-folders", methods=["GET"])
@admin_required
def api_nas_storage_top_folders():
    """On-demand scan of top largest folders under the NAS base directory."""
    base_dir = os.path.abspath(_RUNTIME_HOOKS["get_directory"]())
    if not os.path.isdir(base_dir):
        return jsonify({"success": False, "message": "Base NAS directory not found.", "folders": []}), 404

    folders = []
    try:
        entries = [e for e in os.scandir(base_dir) if e.is_dir(follow_symlinks=True) and not e.name.startswith(".")]
    except OSError as e:
        return jsonify({"success": False, "message": str(e), "folders": []}), 500

    # Expand 1 level deeper if base_dir only holds 1-3 top bind-mount roots (e.g. /srv/nas -> NAS-SSD, NAS-Indra)
    scan_targets = []
    for e in entries:
        scan_targets.append((e.name, e.path))
        if len(entries) <= 4:
            try:
                for sub in os.scandir(e.path):
                    if sub.is_dir(follow_symlinks=False) and not sub.name.startswith("."):
                        scan_targets.append((f"{e.name}/{sub.name}", sub.path))
            except OSError:
                pass

    use_du = platform.system() == "Linux" and bool(shutil.which("du"))
    for label, fpath in scan_targets[:40]:
        size_b = 0
        if use_du:
            rc, out, _ = _default_runner(["du", "-sb", fpath], timeout=6)
            if rc == 0 and out:
                try:
                    size_b = int(out.split()[0])
                except (ValueError, IndexError):
                    size_b = 0
        else:
            # Bounded walk on Windows so UI never hangs
            count = 0
            for root, _, fnames in os.walk(fpath):
                for fn in fnames:
                    count += 1
                    if count > 15000:
                        break
                    try:
                        size_b += os.path.getsize(os.path.join(root, fn))
                    except OSError:
                        pass
                if count > 15000:
                    break
        folders.append({"name": label, "path": fpath, "bytes": size_b})

    # Keep only sub-folders if deeper level existed, otherwise top-level
    deeper = [f for f in folders if "/" in f["name"]]
    result = deeper if len(deeper) >= 3 else [f for f in folders if "/" not in f["name"]]
    result.sort(key=lambda x: x["bytes"], reverse=True)
    return jsonify({
        "success": True,
        "base_dir": base_dir,
        "folders": result[:8],
        "updated_at": time.strftime("%H:%M:%S"),
    })


@nas_portal_bp.route("/users")
@admin_required
def users_page():
    user = get_current_user()
    return render_template(
        "users_manager.html",
        current_user=user,
        is_admin=True,
        os_name=platform.system(),
        base_directory=_RUNTIME_HOOKS["get_directory"](),
    )


@nas_portal_bp.route("/samba")
@admin_required
def samba_page():
    user = get_current_user()
    return render_template(
        "samba_manager.html",
        current_user=user,
        is_admin=True,
        os_name=platform.system(),
        base_directory=_RUNTIME_HOOKS["get_directory"](),
    )


def _list_immediate_root_folders():
    base_dir = os.path.abspath(_RUNTIME_HOOKS["get_directory"]())
    folders = []
    try:
        if os.path.isdir(base_dir):
            with os.scandir(base_dir) as it:
                for de in it:
                    if not de.name.startswith(".") and de.is_dir(follow_symlinks=False):
                        folders.append(de.name)
            folders.sort(key=lambda x: x.lower())
    except Exception:
        pass
    return folders


@nas_portal_bp.route("/api/samba/state", methods=["GET"])
@admin_required
def api_samba_state():
    base_dir = os.path.abspath(_RUNTIME_HOOKS["get_directory"]())
    env = get_samba_environment()
    users = _visible_users_for_viewer(list_users())
    shares = _attach_disk_info_to_shares(list_shares(), base_dir)
    smb_user_set = set(env.get("smb_users") or [])
    primary_ip = (env.get("lan_ips") or ["<SERVER-IP>"])[0]

    enriched_shares = []
    for sh in shares:
        item = dict(sh)
        valid_u, write_u = compute_share_smb_acl(sh, users)
        item["valid_users"] = valid_u
        item["write_users"] = write_u
        item["unc_windows"] = f"\\\\{primary_ip}\\{sh['name']}"
        item["unc_macos"] = f"smb://{primary_ip}/{sh['name']}"
        enriched_shares.append(item)

    enriched_users = []
    for u in users:
        item = dict(u)
        item.pop("password_hash", None)
        item["in_samba"] = (u["username"].lower() in smb_user_set)
        enriched_users.append(item)

    managed_preview = render_managed_block(
        shares, users, base_dir, is_safe_path_fn=_RUNTIME_HOOKS["is_safe_path"]
    )
    live_smb_conf = ""
    if os.path.exists(DEFAULT_SMB_CONF):
        try:
            with open(DEFAULT_SMB_CONF, "r", encoding="utf-8", errors="replace") as f:
                live_smb_conf = f.read()
        except Exception:
            live_smb_conf = ""

    return jsonify({
        "success": True,
        "env": env,
        "shares": enriched_shares,
        "users": enriched_users,
        "managed_preview": managed_preview,
        "live_smb_conf": live_smb_conf,
        "root_folders": _list_immediate_root_folders(),
        "base_directory": base_dir,
    })


def _auto_apply_samba_if_ready(force_restart=False):
    """Automatically validate, update /etc/samba/smb.conf, and reload/restart smbd on Linux when Samba is ready."""
    if platform.system() != "Linux":
        return False, ""
    if not shutil.which("smbd") or not shutil.which("testparm"):
        return False, ""
    try:
        base_dir = os.path.abspath(_RUNTIME_HOOKS["get_directory"]())
        res = apply_smb_config(
            list_shares(),
            list_users(),
            base_dir,
            is_safe_path_fn=_RUNTIME_HOOKS["is_safe_path"],
            force_restart=force_restart,
        )
        if res.get("success"):
            with _TELEMETRY_LOCK:
                _SLOW_CACHE["ts"] = 0.0
            _RUNTIME_HOOKS["log_audit"]("SAMBA_AUTO_APPLY", target="/etc/samba/smb.conf", details="Auto-synced smb.conf & reloaded smbd")
            return True, "Auto-synced to /etc/samba/smb.conf & updated smbd."
        return False, res.get("message", "")
    except Exception as e:
        return False, str(e)


@nas_portal_bp.route("/api/samba/validate", methods=["POST"])
@admin_required
def api_samba_validate():
    base_dir = os.path.abspath(_RUNTIME_HOOKS["get_directory"]())
    shares = list_shares()
    users = list_users()
    existing_txt = ""
    if os.path.exists(DEFAULT_SMB_CONF):
        try:
            with open(DEFAULT_SMB_CONF, "r", encoding="utf-8", errors="replace") as f:
                existing_txt = f.read()
        except Exception:
            pass
    managed = render_managed_block(shares, users, base_dir, is_safe_path_fn=_RUNTIME_HOOKS["is_safe_path"])
    merged = merge_managed_block(existing_txt, managed)
    ok, out = validate_smb_conf_text(merged)
    return jsonify({"success": ok, "output": out, "managed_block": managed}), (200 if ok else 400)


@nas_portal_bp.route("/api/samba/apply", methods=["POST"])
@admin_required
def api_samba_apply():
    base_dir = os.path.abspath(_RUNTIME_HOOKS["get_directory"]())
    shares = list_shares()
    users = list_users()
    res = apply_smb_config(shares, users, base_dir, is_safe_path_fn=_RUNTIME_HOOKS["is_safe_path"])
    if res.get("success"):
        with _TELEMETRY_LOCK:
            _SLOW_CACHE["ts"] = 0.0
        _RUNTIME_HOOKS["log_audit"]("SAMBA_APPLY", target="/etc/samba/smb.conf", details="Applied managed shares & reloaded smbd")
        return jsonify(res)
    return jsonify(res), 400


@nas_portal_bp.route("/api/samba/service", methods=["POST"])
@admin_required
def api_samba_service():
    data = request.get_json(silent=True) or {}
    action = (data.get("action") or "").strip().lower()
    res = control_samba_service(action)
    if res.get("success"):
        with _TELEMETRY_LOCK:
            _SLOW_CACHE["ts"] = 0.0
        _RUNTIME_HOOKS["log_audit"]("SAMBA_SERVICE", target="smbd", details=f"Service action: {action}")
        return jsonify(res)
    return jsonify(res), 400


@nas_portal_bp.route("/api/samba/sync_user", methods=["POST"])
@admin_required
def api_samba_sync_user():
    data = request.get_json(silent=True) or {}
    username = str(data.get("username") or "").strip().lower()
    password = data.get("password")
    enabled = bool(data.get("enabled", True))
    u = get_user_by_username(username)
    if not u:
        return jsonify({"success": False, "message": "User not found in NAS database."}), 404
    if not _can_manage_target_user(u):
        return jsonify({"success": False, "message": "Only the root admin account can manage other administrator accounts."}), 403
    res = sync_samba_user(username, password=password if password else None, enabled=enabled)
    if res.get("success"):
        update_user(u["id"], sync_samba=True)
        _RUNTIME_HOOKS["log_audit"]("SAMBA_USER_SYNC", target=username, details="Synchronized smbpasswd")
        return jsonify(res)
    return jsonify(res), 400


@nas_portal_bp.route("/api/samba/remove_user", methods=["POST"])
@admin_required
def api_samba_remove_user():
    data = request.get_json(silent=True) or {}
    username = str(data.get("username") or "").strip().lower()
    u = get_user_by_username(username)
    if (username == "admin" and not _is_root_admin_session()) or (u and not _can_manage_target_user(u)):
        return jsonify({"success": False, "message": "Only the root admin account can manage other administrator accounts."}), 403
    res = remove_samba_user(username)
    if res.get("success"):
        if u:
            update_user(u["id"], sync_samba=False)
        _RUNTIME_HOOKS["log_audit"]("SAMBA_USER_REMOVE", target=username, details="Removed smbpasswd entry")
        return jsonify(res)
    return jsonify(res), 400


_PW_RATE_LOCK = threading.Lock()
_PW_RATE_BUCKETS = {}  # key -> {"fails": [ts], "locked_until": float}


def _check_pw_rate_limit(key):
    now = time.time()
    with _PW_RATE_LOCK:
        rec = _PW_RATE_BUCKETS.get(key)
        if not rec:
            return True, 0
        if rec.get("locked_until", 0) > now:
            return False, max(1, int(rec["locked_until"] - now))
        return True, 0


def _record_pw_failure(key):
    now = time.time()
    with _PW_RATE_LOCK:
        rec = _PW_RATE_BUCKETS.setdefault(key, {"fails": [], "locked_until": 0.0})
        rec["fails"] = [t for t in rec["fails"] if (now - t) < 300]
        rec["fails"].append(now)
        if len(rec["fails"]) >= 5:
            rec["locked_until"] = now + 300
            rec["fails"] = []
            return True
    return False


def _clear_pw_failures(key):
    with _PW_RATE_LOCK:
        _PW_RATE_BUCKETS.pop(key, None)


@nas_portal_bp.route("/api/account/password", methods=["POST"])
def api_change_own_password():
    user = get_current_user()
    if not user:
        return jsonify({"success": False, "message": "Authentication required."}), 401
    rate_key = f"uid:{user['id']}:{request.remote_addr or ''}"
    allowed, retry_after = _check_pw_rate_limit(rate_key)
    if not allowed:
        return jsonify({"success": False, "message": f"Too many failed password attempts. Please wait {retry_after} seconds."}), 429
    data = request.get_json(silent=True) or {}
    current_pw = str(data.get("current_password") or "")
    new_pw = str(data.get("new_password") or "").strip()
    if len(new_pw) < 4:
        return jsonify({"success": False, "message": "New password must be at least 4 characters."}), 400
    fresh_user = get_user_by_id(user["id"])
    if not fresh_user or not verify_password(current_pw, fresh_user["password_hash"]):
        _record_pw_failure(rate_key)
        return jsonify({"success": False, "message": "Current password is incorrect."}), 403
    _clear_pw_failures(rate_key)
    update_user(user["id"], password=new_pw)
    _RUNTIME_HOOKS["log_audit"]("PASSWORD", target=f"user:{user['username']}", details="User changed own password")
    return jsonify({"success": True, "message": "Password updated successfully."})


# ==============================================================================
# ADMIN API: OVERVIEW, DEPARTMENTS, USERS, SHARES & PERMISSIONS
# ==============================================================================
@nas_portal_bp.route("/api/nas/state", methods=["GET"])
@admin_required
def api_nas_state():
    base_dir = os.path.abspath(_RUNTIME_HOOKS["get_directory"]())
    root_folders = []
    try:
        if os.path.isdir(base_dir):
            with os.scandir(base_dir) as it:
                for de in it:
                    if not de.name.startswith(".") and not de.is_symlink() and de.is_dir(follow_symlinks=False):
                        root_folders.append(de.name)
            root_folders.sort(key=lambda s: s.lower())
    except OSError:
        pass
    return jsonify({
        "success": True,
        "users": _visible_users_for_viewer(list_users()),
        "departments": list_departments(),
        "shares": _attach_disk_info_to_shares(list_shares(), base_dir),
        "root_folders": root_folders,
    })


@nas_portal_bp.route("/api/departments", methods=["GET", "POST"])
@admin_required
def api_departments():
    if request.method == "GET":
        return jsonify({"success": True, "departments": list_departments()})
    data = request.get_json(silent=True) or {}
    name = str(data.get("name") or "").strip()
    desc = str(data.get("description") or "").strip()
    if not name or len(name) > 50:
        return jsonify({"success": False, "message": "Department name is required (max 50 chars)."}), 400
    try:
        dept = create_department(name, desc)
        _RUNTIME_HOOKS["log_audit"]("DEPT_CREATE", target=name, details=desc or "Department created")
        return jsonify({"success": True, "department": dept})
    except sqlite3.IntegrityError:
        return jsonify({"success": False, "message": f"Department '{name}' already exists."}), 409


@nas_portal_bp.route("/api/departments/<int:dept_id>", methods=["PUT", "DELETE"])
@admin_required
def api_department_item(dept_id):
    if request.method == "DELETE":
        if delete_department(dept_id):
            _RUNTIME_HOOKS["log_audit"]("DEPT_DELETE", target=f"dept:{dept_id}", details="Department deleted")
            return jsonify({"success": True, "message": "Department deleted."})
        return jsonify({"success": False, "message": "Department not found."}), 404

    data = request.get_json(silent=True) or {}
    name = str(data.get("name") or "").strip()
    desc = str(data.get("description") or "").strip()
    if not name:
        return jsonify({"success": False, "message": "Department name is required."}), 400
    try:
        dept = update_department(dept_id, name, desc)
        if not dept:
            return jsonify({"success": False, "message": "Department not found."}), 404
        return jsonify({"success": True, "department": dept})
    except sqlite3.IntegrityError:
        return jsonify({"success": False, "message": f"Department '{name}' already exists."}), 409


@nas_portal_bp.route("/api/users", methods=["GET", "POST"])
@admin_required
def api_users():
    if request.method == "GET":
        return jsonify({"success": True, "users": _visible_users_for_viewer(list_users())})
    data = request.get_json(silent=True) or {}
    username = str(data.get("username") or "").strip().lower()
    password = str(data.get("password") or "").strip()
    if not USERNAME_RE.match(username):
        return jsonify({
            "success": False,
            "message": "Username must start with a letter and use 2-32 lowercase letters, numbers, '.', '_', or '-'.",
        }), 400
    if len(password) < 4:
        return jsonify({"success": False, "message": "Password must be at least 4 characters."}), 400
    try:
        user = create_user(
            username=username,
            password=password,
            display_name=data.get("display_name") or username,
            role=data.get("role", "user"),
            is_active=data.get("is_active", True),
            can_download=data.get("can_download", True),
            can_upload=data.get("can_upload", False),
            can_edit_delete=data.get("can_edit_delete", False),
            can_share_link=data.get("can_share_link", False),
            can_upload_link=data.get("can_upload_link", False),
            max_link_hours=data.get("max_link_hours", 0),
            sync_samba=data.get("sync_samba", False),
            department_ids=data.get("department_ids") or [],
        )
        _RUNTIME_HOOKS["log_audit"]("USER_CREATE", target=username, details=f"Role: {user['role']}")
        samba_note = ""
        if user.get("sync_samba") and platform.system() == "Linux" and shutil.which("smbpasswd"):
            sres = sync_samba_user(username, password=password, enabled=bool(user.get("is_active")))
            samba_note = sres.get("message", "")
        smb_ok, smb_msg = _auto_apply_samba_if_ready()
        user.pop("password_hash", None)
        return jsonify({"success": True, "user": user, "samba_sync": samba_note, "samba_applied": smb_ok, "samba_message": smb_msg})
    except sqlite3.IntegrityError:
        return jsonify({"success": False, "message": f"Username '{username}' already exists."}), 409


@nas_portal_bp.route("/api/users/<int:user_id>", methods=["PUT", "DELETE"])
@admin_required
def api_user_item(user_id):
    target_u = get_user_by_id(user_id)
    if not target_u:
        return jsonify({"success": False, "message": "User not found."}), 404
    if not _can_manage_target_user(target_u):
        return jsonify({"success": False, "message": "Only the root admin account can view or modify other administrator accounts."}), 403

    if request.method == "DELETE":
        if target_u["username"].lower() == "admin":
            return jsonify({"success": False, "message": "Default admin account cannot be deleted."}), 400
        if target_u.get("sync_samba") and platform.system() == "Linux" and shutil.which("smbpasswd"):
            remove_samba_user(target_u["username"])
        if delete_user(user_id):
            _RUNTIME_HOOKS["log_audit"]("USER_DELETE", target=target_u["username"], details="User account deleted")
            smb_ok, smb_msg = _auto_apply_samba_if_ready()
            return jsonify({"success": True, "message": "User deleted.", "samba_applied": smb_ok, "samba_message": smb_msg})
        return jsonify({"success": False, "message": "Failed to delete user."}), 400

    data = request.get_json(silent=True) or {}
    new_pw = str(data.get("password") or "").strip()
    if new_pw and len(new_pw) < 4:
        return jsonify({"success": False, "message": "New password must be at least 4 characters."}), 400
    updated = update_user(
        user_id,
        display_name=data.get("display_name"),
        password=new_pw if new_pw else None,
        role=data.get("role"),
        is_active=data.get("is_active"),
        can_download=data.get("can_download"),
        can_upload=data.get("can_upload"),
        can_edit_delete=data.get("can_edit_delete"),
        can_share_link=data.get("can_share_link"),
        can_upload_link=data.get("can_upload_link"),
        max_link_hours=data.get("max_link_hours"),
        sync_samba=data.get("sync_samba"),
        department_ids=data.get("department_ids") if "department_ids" in data else None,
    )
    if not updated:
        return jsonify({"success": False, "message": "User not found."}), 404
    _RUNTIME_HOOKS["log_audit"]("USER_UPDATE", target=updated["username"], details=f"Active={updated['is_active']}, Role={updated['role']}")
    samba_note = ""
    if updated.get("sync_samba") and platform.system() == "Linux" and shutil.which("smbpasswd"):
        sres = sync_samba_user(updated["username"], password=new_pw if new_pw else None, enabled=bool(updated.get("is_active")))
        samba_note = sres.get("message", "")
    smb_ok, smb_msg = _auto_apply_samba_if_ready(force_restart=True)
    updated.pop("password_hash", None)
    return jsonify({"success": True, "user": updated, "samba_sync": samba_note, "samba_applied": smb_ok, "samba_message": smb_msg})


@nas_portal_bp.route("/api/shares", methods=["GET", "POST"])
@admin_required
def api_shares():
    if request.method == "GET":
        return jsonify({"success": True, "shares": list_shares()})
    data = request.get_json(silent=True) or {}
    name = str(data.get("name") or "").strip()
    rel_path = str(data.get("path") or "").replace("\\", "/").strip("/")
    if not SHARE_NAME_RE.match(name):
        return jsonify({"success": False, "message": "Invalid share name (1-48 alphanumeric, space, _, ., -)."}), 400
    if ".." in rel_path.split("/") or rel_path.startswith("."):
        return jsonify({"success": False, "message": "Invalid share folder path."}), 400

    base_dir = os.path.abspath(_RUNTIME_HOOKS["get_directory"]())
    target_abs = os.path.abspath(os.path.join(base_dir, rel_path)) if rel_path else base_dir
    if not _RUNTIME_HOOKS["is_safe_path"](base_dir, target_abs):
        return jsonify({"success": False, "message": "Share path must stay inside the NAS storage directory."}), 403

    try:
        os.makedirs(target_abs, exist_ok=True)
        share = create_share(
            name=name,
            rel_path=rel_path,
            description=data.get("description", ""),
            enable_samba=data.get("enable_samba", False),
            enable_web=data.get("enable_web", True),
            read_only=data.get("read_only", False),
            browseable=data.get("browseable", True),
            recycle_bin=data.get("recycle_bin", True),
        )
        _RUNTIME_HOOKS["invalidate_search"]()
        _RUNTIME_HOOKS["log_audit"]("SHARE_CREATE", target="/" + rel_path, details=f"Share '{name}'")
        smb_ok, smb_msg = _auto_apply_samba_if_ready() if share.get("enable_samba") else (False, "")
        return jsonify({"success": True, "share": share, "samba_applied": smb_ok, "samba_message": smb_msg})
    except sqlite3.IntegrityError:
        return jsonify({"success": False, "message": f"Share '{name}' already exists."}), 409
    except OSError as e:
        return jsonify({"success": False, "message": f"Failed to prepare folder: {e}"}), 500


@nas_portal_bp.route("/api/shares/<int:share_id>", methods=["PUT", "DELETE"])
@admin_required
def api_share_item(share_id):
    if request.method == "DELETE":
        existing = next((s for s in list_shares() if s.get("id") == share_id), None)
        if not existing:
            return jsonify({"success": False, "message": "Share not found."}), 404
        if not (existing.get("path") or "").strip("/"):
            return jsonify({"success": False, "message": "Default Shared Root cannot be deleted."}), 400
        if delete_share(share_id):
            _RUNTIME_HOOKS["invalidate_search"]()
            _RUNTIME_HOOKS["log_audit"]("SHARE_DELETE", target=f"share:{share_id}", details="Share entry removed (files preserved)")
            smb_ok, smb_msg = _auto_apply_samba_if_ready(force_restart=True)
            return jsonify({"success": True, "message": "Share removed (disk files kept safe).", "samba_applied": smb_ok, "samba_message": smb_msg})
        return jsonify({"success": False, "message": "Share not found."}), 404

    data = request.get_json(silent=True) or {}
    if "name" in data:
        cleaned_name = str(data.get("name") or "").strip()
        if not SHARE_NAME_RE.match(cleaned_name):
            return jsonify({"success": False, "message": "Share name must be 1-48 alphanumeric characters."}), 400
        data["name"] = cleaned_name
    rel_path = str(data.get("path", "")).replace("\\", "/").strip("/")
    if ".." in rel_path.split("/"):
        return jsonify({"success": False, "message": "Invalid share path."}), 400
    data["path"] = rel_path
    base_dir = os.path.abspath(_RUNTIME_HOOKS["get_directory"]())
    target_abs = os.path.abspath(os.path.join(base_dir, rel_path)) if rel_path else base_dir
    if not _RUNTIME_HOOKS["is_safe_path"](base_dir, target_abs):
        return jsonify({"success": False, "message": "Unauthorized share path."}), 403
    os.makedirs(target_abs, exist_ok=True)
    try:
        updated = update_share(share_id, **data)
        if not updated:
            return jsonify({"success": False, "message": "Share not found."}), 404
        _RUNTIME_HOOKS["log_audit"]("SHARE_UPDATE", target="/" + rel_path, details=f"Updated share '{updated['name']}'")
        smb_ok, smb_msg = _auto_apply_samba_if_ready()
        return jsonify({"success": True, "share": updated, "samba_applied": smb_ok, "samba_message": smb_msg})
    except sqlite3.IntegrityError:
        return jsonify({"success": False, "message": "Share name already exists."}), 409


@nas_portal_bp.route("/api/permissions", methods=["POST"])
@admin_required
def api_set_permission():
    data = request.get_json(silent=True) or {}
    share_id = data.get("share_id")
    subject_type = data.get("subject_type")
    subject_id = data.get("subject_id")
    access_level = data.get("access_level", "none")
    try:
        if subject_type == "user":
            target_u = get_user_by_id(int(subject_id))
            if target_u and len(target_u.get("department_ids") or []) > 0:
                dept_names = ", ".join(d["name"] for d in (target_u.get("departments") or []))
                return jsonify({
                    "success": False,
                    "message": f"User '@{target_u['username']}' is assigned to department ({dept_names}). Manage access via Department Access Matrix (direct ACL bypass is disabled).",
                }), 400
        set_share_permission(int(share_id), subject_type, int(subject_id), access_level)
        _RUNTIME_HOOKS["log_audit"](
            "ACL_UPDATE",
            target=f"share:{share_id}",
            details=f"{subject_type}:{subject_id} -> {access_level}",
        )
        smb_ok, smb_msg = _auto_apply_samba_if_ready(force_restart=True)
        return jsonify({"success": True, "message": "Permission saved.", "samba_applied": smb_ok, "samba_message": smb_msg})
    except (ValueError, TypeError) as e:
        return jsonify({"success": False, "message": str(e)}), 400


# ==============================================================================
# PHASE 4: STORAGE USAGE & QUOTAS, AUDIT CSV/JSON EXPORT, BACKUP & MAINTENANCE
# ==============================================================================
def _scan_dir_usage(abs_path, max_seconds=3.0, skip_hidden_root=False):
    """Fast iterative os.scandir size & file counter with time guard."""
    if not abs_path or not os.path.isdir(abs_path):
        return 0, 0, False
    total_bytes = 0
    file_count = 0
    partial = False
    deadline = time.monotonic() + max_seconds
    stack = [(abs_path, True)]
    while stack:
        if time.monotonic() > deadline:
            partial = True
            break
        cur, is_top = stack.pop()
        try:
            with os.scandir(cur) as it:
                for de in it:
                    if is_top and skip_hidden_root and de.name.startswith("."):
                        continue
                    if de.is_symlink():
                        continue
                    try:
                        if de.is_dir(follow_symlinks=False):
                            stack.append((de.path, False))
                        elif de.is_file(follow_symlinks=False):
                            total_bytes += de.stat(follow_symlinks=False).st_size
                            file_count += 1
                    except OSError:
                        continue
        except OSError:
            continue
    return total_bytes, file_count, partial


def _fmt_size_short(num_bytes):
    v = float(num_bytes or 0)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if v < 1024.0 or unit == "TB":
            return f"{v:.2f} {unit}" if unit != "B" else f"{int(v)} B"
        v /= 1024.0
    return "0 B"


@nas_portal_bp.route("/api/nas/storage_usage", methods=["GET"])
@admin_required
def api_nas_storage_usage():
    force = request.args.get("refresh") == "1"
    base_dir = os.path.abspath(_RUNTIME_HOOKS["get_directory"]())
    now = time.time()

    with _TELEMETRY_LOCK:
        if (
            not force
            and _STORAGE_CACHE["data"] is not None
            and _STORAGE_CACHE["base_dir"] == base_dir
            and (now - _STORAGE_CACHE["ts"]) < 60.0
        ):
            return jsonify(_STORAGE_CACHE["data"])

    gb = 1024 ** 3
    disk_total = disk_used = disk_free = 0
    disk_pct = 0.0
    try:
        du = psutil.disk_usage(base_dir if os.path.exists(base_dir) else os.getcwd())
        disk_total = int(du.total)
        disk_used = int(du.used)
        disk_free = int(du.free)
        disk_pct = round(du.percent, 1)
    except Exception:
        pass

    shares_out = []
    for sh in list_shares():
        rel = str(sh.get("path") or "").replace("\\", "/").strip("/")
        target_abs = os.path.abspath(os.path.join(base_dir, rel)) if rel else base_dir
        if not _RUNTIME_HOOKS["is_safe_path"](base_dir, target_abs):
            continue
        used_b, f_cnt, partial = _scan_dir_usage(target_abs, max_seconds=2.5, skip_hidden_root=(rel == ""))
        quota_gb = float(sh.get("quota_gb") or 0)
        quota_bytes = int(quota_gb * gb) if quota_gb > 0 else 0
        quota_pct = round(min(100.0, (used_b / quota_bytes) * 100.0), 1) if quota_bytes > 0 else 0.0
        disk_share_pct = round((used_b / disk_total) * 100.0, 2) if disk_total > 0 else 0.0
        shares_out.append({
            "id": sh["id"],
            "name": sh["name"],
            "path": "/" + rel if rel else "/",
            "bytes": used_b,
            "size_label": _fmt_size_short(used_b),
            "file_count": f_cnt,
            "partial": partial,
            "quota_gb": quota_gb,
            "quota_pct": quota_pct,
            "over_quota": bool(quota_bytes > 0 and used_b >= quota_bytes),
            "disk_share_pct": disk_share_pct,
            "enable_samba": bool(sh.get("enable_samba")),
        })

    temp_b, temp_cnt, _ = _scan_dir_usage(os.path.join(base_dir, ".upload_temp"), max_seconds=1.5)
    trash_b, trash_cnt, _ = _scan_dir_usage(os.path.join(base_dir, ".trash"), max_seconds=1.5)

    payload = {
        "success": True,
        "base_directory": base_dir,
        "disk": {
            "total_bytes": disk_total,
            "used_bytes": disk_used,
            "free_bytes": disk_free,
            "total_label": _fmt_size_short(disk_total),
            "used_label": _fmt_size_short(disk_used),
            "free_label": _fmt_size_short(disk_free),
            "percent": disk_pct,
        },
        "shares": shares_out,
        "maintenance": {
            "temp_bytes": temp_b,
            "temp_label": _fmt_size_short(temp_b),
            "temp_files": temp_cnt,
            "trash_bytes": trash_b,
            "trash_label": _fmt_size_short(trash_b),
            "trash_items": _RUNTIME_HOOKS["get_trash_count"](),
        },
        "scanned_at": time.strftime("%H:%M:%S"),
    }
    with _TELEMETRY_LOCK:
        _STORAGE_CACHE["ts"] = now
        _STORAGE_CACHE["base_dir"] = base_dir
        _STORAGE_CACHE["data"] = payload
    return jsonify(payload)


@nas_portal_bp.route("/api/shares/<int:share_id>/quota", methods=["POST"])
@admin_required
def api_set_share_quota(share_id):
    data = request.get_json(silent=True) or {}
    try:
        q_gb = float(data.get("quota_gb", 0))
        if q_gb < 0 or q_gb > 1000000:
            return jsonify({"success": False, "message": "Quota must be 0 (unlimited) or a positive GB value."}), 400
    except (ValueError, TypeError):
        return jsonify({"success": False, "message": "Invalid quota value."}), 400

    updated = update_share(share_id, quota_gb=round(q_gb, 2))
    if not updated:
        return jsonify({"success": False, "message": "Share not found."}), 404
    with _TELEMETRY_LOCK:
        _STORAGE_CACHE["ts"] = 0.0
    _RUNTIME_HOOKS["log_audit"]("QUOTA_UPDATE", target=updated["name"], details=f"Quota set to {q_gb} GB")
    return jsonify({
        "success": True,
        "share": updated,
        "message": f"Quota for '{updated['name']}' set to {q_gb} GB." if q_gb > 0 else f"Quota for '{updated['name']}' set to Unlimited.",
    })


@nas_portal_bp.route("/api/audit_logs/export", methods=["GET"])
@admin_required
def api_export_audit_logs():
    fmt = (request.args.get("format") or "csv").strip().lower()
    action_filter = (request.args.get("action") or "all").strip().upper()
    query = (request.args.get("q") or "").strip().lower()

    conn = get_conn()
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
    rows = conn.execute(
        f"SELECT id, ts, action, actor, ip, target, details, status FROM audit_logs{where_sql} ORDER BY id DESC LIMIT 2000",
        params,
    ).fetchall()
    conn.close()
    records = [dict(r) for r in rows]

    ts_tag = time.strftime("%Y%m%d_%H%M%S")
    _RUNTIME_HOOKS["log_audit"]("AUDIT_EXPORT", target=f"audit_logs.{fmt}", details=f"Exported {len(records)} rows")

    if fmt == "json":
        body = json.dumps({"exported_at": time.strftime("%Y-%m-%d %H:%M:%S"), "count": len(records), "logs": records}, indent=2)
        return Response(
            body,
            mimetype="application/json",
            headers={"Content-Disposition": f'attachment; filename="nas_audit_logs_{ts_tag}.json"'},
        )

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["ID", "Timestamp", "Action", "Actor", "Client IP", "Target", "Details", "Status"])
    for r in records:
        writer.writerow([r["id"], r["ts"], r["action"], r["actor"], r["ip"], r["target"], r["details"], r["status"]])
    return Response(
        buf.getvalue(),
        mimetype="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="nas_audit_logs_{ts_tag}.csv"'},
    )


@nas_portal_bp.route("/api/nas/backup", methods=["GET"])
@admin_required
def api_download_nas_backup():
    """Create a crash-safe SQLite snapshot + share links JSON inside a downloadable ZIP."""
    ts_tag = time.strftime("%Y%m%d_%H%M%S")
    tmp_db = None
    try:
        with tempfile.NamedTemporaryFile(suffix=".db", prefix="wfs_bak_", delete=False) as tf:
            tmp_db = tf.name
        src_conn = get_conn()
        dst_conn = sqlite3.connect(tmp_db)
        try:
            src_conn.backup(dst_conn)
        finally:
            dst_conn.close()
            src_conn.close()

        mem_zip = io.BytesIO()
        share_f, upload_f = _RUNTIME_HOOKS["get_link_files"]()
        with zipfile.ZipFile(mem_zip, "w", zipfile.ZIP_DEFLATED) as zf:
            zf.write(tmp_db, arcname="settings.db")
            for fpath, arc in ((share_f, "shared_links.json"), (upload_f, "shared_upload_links.json")):
                if fpath and os.path.isfile(fpath):
                    zf.write(fpath, arcname=arc)
            zf.writestr(
                "backup_manifest.json",
                json.dumps({
                    "created_at": time.strftime("%Y-%m-%d %H:%M:%S"),
                    "host_os": platform.system(),
                    "contents": ["settings.db", "shared_links.json", "shared_upload_links.json"],
                }, indent=2),
            )
        mem_zip.seek(0)
        _RUNTIME_HOOKS["log_audit"]("BACKUP", target=f"nas_backup_{ts_tag}.zip", details="Downloaded SQLite & links backup")
        _RUNTIME_HOOKS["notify_admin_tg"]("Backup Downloaded", f"Admin downloaded <code>nas_backup_{ts_tag}.zip</code>")
        return send_file(
            mem_zip,
            mimetype="application/zip",
            as_attachment=True,
            download_name=f"nas_backup_{ts_tag}.zip",
        )
    except Exception as e:
        return jsonify({"success": False, "message": f"Backup failed: {e}"}), 500
    finally:
        if tmp_db and os.path.exists(tmp_db):
            try:
                os.unlink(tmp_db)
            except OSError:
                pass


@nas_portal_bp.route("/api/nas/maintenance/cleanup", methods=["POST"])
@admin_required
def api_maintenance_cleanup():
    data = request.get_json(silent=True) or {}
    target = (data.get("target") or "temp").strip().lower()
    msgs = []
    if target in ("temp", "all"):
        cleaned = _RUNTIME_HOOKS["cleanup_temp"]()
        msgs.append(f"Cleaned {cleaned} temp upload folder(s)")
    if target in ("trash_expired", "all"):
        purged = _RUNTIME_HOOKS["purge_expired_trash"](30)
        msgs.append(f"Purged {purged} expired Recycle Bin item(s) (>30d)")
    with _TELEMETRY_LOCK:
        _STORAGE_CACHE["ts"] = 0.0
    summary = "; ".join(msgs) if msgs else "Nothing to clean."
    _RUNTIME_HOOKS["log_audit"]("MAINTENANCE", target=target, details=summary)
    return jsonify({"success": True, "message": summary})


@nas_portal_bp.route("/api/portal/quick_search", methods=["GET"])
def api_portal_quick_search():
    """Unified Quick Switcher (Ctrl+K) index across NAS modules, allowed folders, and admin entities."""
    user = get_current_user()
    if not user:
        return jsonify({"success": False, "message": "Authentication required."}), 401

    q = (request.args.get("q") or "").strip().lower()
    admin = is_admin_user(user)

    modules = [
        {"title": "Portal Dashboard", "subtitle": "Live telemetry & NAS modules", "url": "/portal", "icon": "bi-grid-1x2-fill", "tone": "indigo", "keywords": "home dashboard portal telemetry cpu ram"},
        {"title": "File Station", "subtitle": "Browse, upload, and share files", "url": "/", "icon": "bi-folder2-open", "tone": "amber", "keywords": "files explorer folders upload download"},
    ]
    if admin:
        modules.extend([
            {"title": "Samba Shares (SMB)", "subtitle": "Manage Linux SMB shares & active clients", "url": "/samba", "icon": "bi-hdd-network-fill", "tone": "sky", "keywords": "smb samba windows network share"},
            {"title": "User Management & ACL", "subtitle": "Users, departments, and folder permissions", "url": "/users", "icon": "bi-people-fill", "tone": "teal", "keywords": "users roles departments permissions acl"},
            {"title": "Settings: Server & Wallpaper", "subtitle": "Host, PINs, Telegram, and appearance", "url": "/settings", "icon": "bi-sliders", "tone": "indigo", "keywords": "settings config pin telegram wallpaper theme"},
            {"title": "Settings: Storage & Quotas", "subtitle": "Per-share disk usage & quota limits", "url": "/settings#storage", "icon": "bi-hdd-stack", "tone": "amber", "keywords": "storage disk quota capacity"},
            {"title": "Settings: Activity Log & Export", "subtitle": "Audit trail with CSV/JSON export", "url": "/settings#audit", "icon": "bi-journal-text", "tone": "emerald", "keywords": "audit logs activity csv export"},
            {"title": "Settings: Backup & Maintenance", "subtitle": "SQLite ZIP backup & temp/trash cleanup", "url": "/settings#backup", "icon": "bi-cloud-download", "tone": "sky", "keywords": "backup zip maintenance cleanup trash"},
        ])

    if q:
        modules = [
            m for m in modules
            if q in m["title"].lower() or q in m["subtitle"].lower() or q in m["keywords"]
        ]

    raw_shares = list_shares() if admin else get_effective_shares_for_user(user)
    shares_out = []
    for sh in raw_shares:
        rel = str(sh.get("path") or "").strip("/")
        label = sh.get("name") or ("Shared Root" if not rel else rel)
        if not q or q in label.lower() or q in rel.lower():
            shares_out.append({
                "title": label,
                "subtitle": "/" + rel if rel else "/ (Shared Root)",
                "url": "/" + rel if rel else "/",
                "icon": "bi-folder-fill",
                "tone": "amber",
            })

    users_out = []
    depts_out = []
    if admin and q:
        for u in _visible_users_for_viewer(list_users(), user):
            uname = str(u.get("username") or "")
            dname = str(u.get("display_name") or "")
            if q in uname.lower() or q in dname.lower():
                users_out.append({
                    "title": dname or uname,
                    "subtitle": f"@{uname} ({u.get('role', 'user')})",
                    "url": "/users",
                    "icon": "bi-person-circle",
                    "tone": "teal",
                })
        for d in list_departments():
            dname = str(d.get("name") or "")
            if q in dname.lower():
                depts_out.append({
                    "title": dname,
                    "subtitle": f"Department ({d.get('member_count', 0)} members)",
                    "url": "/users",
                    "icon": "bi-diagram-3-fill",
                    "tone": "indigo",
                })

    return jsonify({
        "success": True,
        "modules": modules[:8],
        "shares": shares_out[:8],
        "users": users_out[:6],
        "departments": depts_out[:6],
    })


# ==============================================================================
# STORAGE DISK INSPECTOR & MULTI-DISK BIND-MOUNT HELPER
# ==============================================================================
_SAFE_DISK_FOLDER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 _.-]{0,63}$")
_LINUX_SKIP_FSTYPES = {"squashfs", "tmpfs", "devtmpfs", "overlay", "proc", "sysfs", "cgroup", "cgroup2", "autofs", "mqueue", "hugetlbfs", "debugfs", "tracefs", "fusectl", "configfs", "pstore"}
_LINUX_SKIP_PREFIXES = ("/snap", "/boot", "/run", "/sys", "/proc", "/dev", "/var/lib/docker")


def _read_rotational_kind(dev_name):
    if not dev_name:
        return None
    if dev_name.startswith("nvme"):
        return "NVMe SSD"
    base_dev = re.sub(r"p?\d+$", "", dev_name)
    if base_dev.startswith("mmcblk"):
        return "Flash / eMMC"
    rot_file = f"/sys/block/{base_dev}/queue/rotational"
    try:
        with open(rot_file, "r", encoding="utf-8") as f:
            val = f.read().strip()
        if val == "0":
            return "SSD"
        if val == "1":
            return "HDD"
    except OSError:
        pass
    return None


def _detect_linux_disk_kind(device_path):
    """Return 'NVMe SSD', 'SSD', 'HDD', or 'Disk' using Linux sysfs rotational flag (including LVM dm-* slaves)."""
    if platform.system() != "Linux":
        return "Drive"
    real_path = os.path.realpath(str(device_path or ""))
    dev = os.path.basename(real_path)
    if not dev:
        return "Disk"
    direct = _read_rotational_kind(dev)
    if direct:
        return direct
    # Resolve LVM / device-mapper (e.g. /dev/dm-0 -> /sys/block/dm-0/slaves/sda3 -> sda)
    slaves_dir = f"/sys/block/{dev}/slaves"
    try:
        if os.path.isdir(slaves_dir):
            for slave in sorted(os.listdir(slaves_dir)):
                kind = _read_rotational_kind(slave)
                if kind:
                    return kind
    except OSError:
        pass
    return "Disk"


def _inspect_host_disks(base_dir):
    """Enumerate real physical disks/partitions and map existing NAS subfolders to each disk."""
    gb = 1024 ** 3
    root_abs = os.path.abspath(base_dir if (base_dir and os.path.exists(base_dir)) else os.getcwd())
    root_st_dev = None
    try:
        root_st_dev = os.stat(root_abs).st_dev
    except OSError:
        pass

    # Map st_dev -> top-level NAS subfolders inside base_dir
    subfolders_by_dev = {}
    if os.path.isdir(root_abs):
        try:
            with os.scandir(root_abs) as it:
                for de in sorted(it, key=lambda e: e.name.lower()):
                    if de.name.startswith(".") or not de.is_dir(follow_symlinks=True):
                        continue
                    try:
                        d_dev = os.stat(de.path).st_dev
                        subfolders_by_dev.setdefault(d_dev, []).append(de.name)
                    except OSError:
                        continue
        except OSError:
            pass

    disks = []
    seen_devs = set()
    is_linux = platform.system() == "Linux"
    try:
        parts = psutil.disk_partitions(all=False)
    except Exception:
        parts = []

    for p in parts:
        mp = p.mountpoint
        fstype = (p.fstype or "").lower()
        if is_linux:
            if fstype in _LINUX_SKIP_FSTYPES:
                continue
            if any(mp == pref or mp.startswith(pref + "/") for pref in _LINUX_SKIP_PREFIXES):
                continue
            if p.device.startswith("/dev/loop"):
                continue
        try:
            st = os.stat(mp)
            du = psutil.disk_usage(mp)
        except OSError:
            continue
        if du.total <= 0:
            continue
        dev_sig = (getattr(st, "st_dev", 0), int(du.total))
        if dev_sig in seen_devs:
            continue
        seen_devs.add(dev_sig)

        is_nas_root = bool(root_st_dev is not None and getattr(st, "st_dev", None) == root_st_dev)
        mapped_subs = list(subfolders_by_dev.get(getattr(st, "st_dev", None), []))
        kind = _detect_linux_disk_kind(p.device)
        disks.append({
            "device": p.device,
            "mountpoint": mp,
            "fstype": p.fstype or "-",
            "kind": kind,
            "is_nas_root": is_nas_root,
            "total_gb": round(du.total / gb, 1),
            "used_gb": round(du.used / gb, 1),
            "free_gb": round(du.free / gb, 1),
            "percent": round(du.percent, 1),
            "nas_subfolders": mapped_subs,
        })

    # Sort: NAS Root first, then by free space descending
    disks.sort(key=lambda d: (0 if d["is_nas_root"] else 1, -d["free_gb"]))

    # Build clean 1-per-physical-disk target options for "Add Shared Folder" dropdown
    targets = []
    for d in disks:
        if d["is_nas_root"]:
            targets.append({
                "id": "root",
                "mode": "direct",
                "prefix": "",
                "disk_mount": d["mountpoint"],
                "device": d["device"],
                "kind": d["kind"],
                "free_gb": d["free_gb"],
                "total_gb": d["total_gb"],
                "label": f"{d['kind']} - NAS Root ({d['device']} - {d['free_gb']} GB free)",
            })
        elif is_linux:
            targets.append({
                "id": f"bind:{d['mountpoint']}",
                "mode": "bind",
                "prefix": "",
                "disk_mount": d["mountpoint"],
                "device": d["device"],
                "kind": d["kind"],
                "free_gb": d["free_gb"],
                "total_gb": d["total_gb"],
                "label": f"{d['kind']} - {d['mountpoint']} ({d['device']} - {d['free_gb']} GB free)",
            })
    return disks, targets


def _fstab_escape(path):
    """Escape spaces in /etc/fstab paths using standard octal \\040 notation."""
    return str(path or "").replace(" ", "\\040")


def _fstab_unescape(path):
    """Decode /etc/fstab octal \\040 spaces back to real filesystem path spaces."""
    return str(path or "").replace("\\040", " ")


def _build_bind_mount_snippet(disk_mount, base_dir, folder_name, run_user="indra"):
    clean_mount = str(disk_mount or "/").rstrip("/") or "/"
    source_path = f"{clean_mount}/{folder_name}" if clean_mount != "/" else f"/DATA/{folder_name}"
    target_path = os.path.join(base_dir, folder_name).replace("\\", "/")

    if clean_mount != "/":
        unit_name = clean_mount.lstrip("/").replace("/", "-") + ".mount"
        opts = f"bind,x-systemd.requires={unit_name},x-systemd.after={unit_name}"
    else:
        opts = "bind"

    fstab_line = f"{_fstab_escape(source_path)} {_fstab_escape(target_path)} none {opts} 0 0"
    commands = "\n".join([
        f"sudo mkdir -p '{source_path}' '{target_path}'",
        f"sudo chown -R {run_user}:{run_user} '{source_path}' '{target_path}'",
        f"echo '{fstab_line}' | sudo tee -a /etc/fstab",
        "sudo systemctl daemon-reload && sudo mount -a",
    ])
    return source_path, target_path, fstab_line, commands


def _can_auto_bind_mount():
    if platform.system() != "Linux":
        return False, False
    if _is_root_user():
        return True, False
    if _has_passwordless_sudo(_default_runner):
        return True, True
    # Also support scoped sudoers where `sudo -n true` is not listed but `sudo -n mount` is allowed
    if shutil.which("sudo"):
        rc, _, _ = _default_runner(["sudo", "-n", "mount", "--version"], timeout=3)
        if rc == 0:
            return True, True
    return False, False


@nas_portal_bp.route("/api/nas/disks", methods=["GET"])
@admin_required
def api_nas_disks():
    """Return physical host disks (SSD/HDD), mount points, and share target options."""
    base_dir = os.path.abspath(_RUNTIME_HOOKS["get_directory"]())
    disks, targets = _inspect_host_disks(base_dir)
    owner, _ = _detect_dir_owner_group(base_dir)
    run_user = owner or os.environ.get("USER") or os.environ.get("USERNAME") or "root"
    can_auto_mount, _ = _can_auto_bind_mount()
    return jsonify({
        "success": True,
        "base_directory": base_dir,
        "host_os": platform.system(),
        "run_user": run_user,
        "can_auto_mount": can_auto_mount,
        "disks": disks,
        "targets": targets,
    })


@nas_portal_bp.route("/api/nas/disks/bind_helper", methods=["POST"])
@admin_required
def api_nas_disk_bind_helper():
    """Generate safe Linux bind-mount + /etc/fstab setup commands for placing a NAS folder on a chosen disk."""
    data = request.get_json(silent=True) or {}
    folder_name = str(data.get("folder_name") or "").strip()
    disk_mount = str(data.get("disk_mount") or "").strip()
    if not _SAFE_DISK_FOLDER_RE.match(folder_name) or ".." in folder_name:
        return jsonify({"success": False, "message": "Folder name must use letters, numbers, spaces, '_', '-', or '.'."}), 400

    base_dir = os.path.abspath(_RUNTIME_HOOKS["get_directory"]())
    disks, _ = _inspect_host_disks(base_dir)
    valid_mounts = {d["mountpoint"] for d in disks}
    if disk_mount not in valid_mounts:
        return jsonify({"success": False, "message": "Selected disk mount point was not found on this host."}), 400

    owner, _ = _detect_dir_owner_group(base_dir)
    run_user = owner or os.environ.get("USER") or "indra"
    source_path, target_path, fstab_line, commands = _build_bind_mount_snippet(disk_mount, base_dir, folder_name, run_user=run_user)
    can_auto_mount, _ = _can_auto_bind_mount()
    return jsonify({
        "success": True,
        "folder_name": folder_name,
        "disk_mount": disk_mount,
        "source_path": source_path,
        "target_path": target_path,
        "fstab_line": fstab_line,
        "commands": commands,
        "can_auto_mount": can_auto_mount,
    })


@nas_portal_bp.route("/api/nas/disks/bind_apply", methods=["POST"])
@admin_required
def api_nas_disk_bind_apply():
    """Apply a bind mount directly on Linux via root or passwordless sudo (otherwise returns copyable commands)."""
    data = request.get_json(silent=True) or {}
    folder_name = str(data.get("folder_name") or "").strip()
    disk_mount = str(data.get("disk_mount") or "").strip()
    if not _SAFE_DISK_FOLDER_RE.match(folder_name) or ".." in folder_name:
        return jsonify({"success": False, "message": "Invalid folder name."}), 400

    base_dir = os.path.abspath(_RUNTIME_HOOKS["get_directory"]())
    disks, _ = _inspect_host_disks(base_dir)
    valid_mounts = {d["mountpoint"] for d in disks}
    if disk_mount not in valid_mounts:
        return jsonify({"success": False, "message": "Selected disk mount point was not found on this host."}), 400

    owner, group = _detect_dir_owner_group(base_dir)
    run_user = owner or os.environ.get("USER") or "indra"
    run_group = group or run_user
    source_path, target_path, fstab_line, commands = _build_bind_mount_snippet(disk_mount, base_dir, folder_name, run_user=run_user)

    can_auto, use_sudo = _can_auto_bind_mount()
    if not can_auto:
        return jsonify({
            "success": False,
            "needs_sudo": True,
            "message": "Automatic mount requires root or passwordless sudo. Run these commands once in Ubuntu SSH to attach the folder permanently:",
            "source_path": source_path,
            "target_path": target_path,
            "fstab_line": fstab_line,
            "commands": commands,
        }), 200

    try:
        rc_mk, _, err_mk = _default_runner(_with_priv(["mkdir", "-p", source_path, target_path], use_sudo), timeout=10)
        if rc_mk != 0:
            return jsonify({"success": False, "needs_sudo": True, "message": f"mkdir failed ({err_mk.strip()}). Run these commands manually in SSH:", "commands": commands}), 200

        _default_runner(_with_priv(["chown", "-R", f"{run_user}:{run_group}", source_path, target_path], use_sudo), timeout=10)

        fstab_path = "/etc/fstab"
        existing = ""
        if os.path.exists(fstab_path):
            with open(fstab_path, "r", encoding="utf-8", errors="replace") as f:
                existing = f.read()

        if f" {_fstab_escape(target_path)} " not in existing:
            if use_sudo:
                _default_runner(_with_priv(["cp", "-f", fstab_path, fstab_path + ".wfs.bak"], True), timeout=5)
                tmp_fstab = None
                try:
                    new_fstab = (existing.rstrip("\n") + "\n" if existing else "") + fstab_line + "\n"
                    with tempfile.NamedTemporaryFile("w", suffix=".fstab", prefix="wfs_fstab_", delete=False, encoding="utf-8") as tf:
                        tf.write(new_fstab)
                        tmp_fstab = tf.name
                    rc_cp, _, err_cp = _default_runner(_with_priv(["cp", "-f", tmp_fstab, fstab_path], True), timeout=5)
                    if rc_cp != 0:
                        return jsonify({"success": False, "needs_sudo": True, "message": f"Could not update /etc/fstab ({err_cp.strip()}). Run these commands in SSH:", "commands": commands}), 200
                finally:
                    if tmp_fstab and os.path.exists(tmp_fstab):
                        try:
                            os.unlink(tmp_fstab)
                        except OSError:
                            pass
            else:
                shutil.copy2(fstab_path, fstab_path + ".wfs.bak")
                with open(fstab_path, "a", encoding="utf-8") as f:
                    if existing and not existing.endswith("\n"):
                        f.write("\n")
                    f.write(fstab_line + "\n")

        _default_runner(_with_priv(["systemctl", "daemon-reload"], use_sudo), timeout=10)
        rc_m, out_m, err_m = _default_runner(_with_priv(["mount", "-a"], use_sudo), timeout=15)

        # Verify target_path is now on the same device as source_path; fallback to explicit mount --bind
        mounted_ok = False
        try:
            mounted_ok = os.stat(target_path).st_dev == os.stat(source_path).st_dev
        except OSError:
            mounted_ok = False

        if not mounted_ok:
            rc_b, out_b, err_b = _default_runner(_with_priv(["mount", "--bind", source_path, target_path], use_sudo), timeout=15)
            try:
                mounted_ok = os.stat(target_path).st_dev == os.stat(source_path).st_dev
            except OSError:
                mounted_ok = False
            if not mounted_ok:
                err_msg = (err_b or err_m or out_b or out_m or "mount failed").strip()
                return jsonify({"success": False, "needs_sudo": True, "message": f"Auto-mount could not attach disk ({err_msg}). Run these commands once in Ubuntu SSH:", "commands": commands}), 200

        with _TELEMETRY_LOCK:
            _SLOW_CACHE["ts"] = 0.0
            _STORAGE_CACHE["ts"] = 0.0
        _RUNTIME_HOOKS["log_audit"]("DISK_BIND", target=target_path, details=f"Bind-mounted {source_path} -> {target_path}")
        return jsonify({
            "success": True,
            "message": f"Mounted {source_path} -> {target_path} permanently on {disk_mount}!",
            "source_path": source_path,
            "target_path": target_path,
        })
    except Exception as e:
        return jsonify({"success": False, "needs_sudo": True, "message": f"Bind mount error ({e}). Run these commands in SSH:", "commands": commands}), 200


# ==============================================================================
# SAFE DISK MIGRATION WITH LIVE PROGRESS (SSD -> HDD WITHOUT MASKING FILES)
# ==============================================================================
_MIGRATION_LOCK = threading.Lock()
_MIGRATION_JOBS = {}


def _dir_has_entries(abs_path):
    if not abs_path or not os.path.isdir(abs_path):
        return False
    try:
        with os.scandir(abs_path) as it:
            for _ in it:
                return True
    except OSError:
        pass
    return False


def _build_safe_migrate_commands(disk_mount, base_dir, folder_name, run_user="indra"):
    source_path, target_path, fstab_line, _ = _build_bind_mount_snippet(disk_mount, base_dir, folder_name, run_user=run_user)
    return "\n".join([
        f"sudo mkdir -p '{source_path}' '{target_path}'",
        f"sudo chown -R {run_user}:{run_user} '{source_path}' '{target_path}'",
        f"sudo rsync -avh '{target_path}/' '{source_path}/'",
        f"sudo find '{target_path}' -mindepth 1 -delete",
        f"echo '{fstab_line}' | sudo tee -a /etc/fstab",
        "sudo systemctl daemon-reload && sudo mount -a",
    ])


def _run_migration_worker(job_id, disk_mount, base_dir, folder_name, run_user, run_group, use_sudo):
    source_path, target_path, fstab_line, _ = _build_bind_mount_snippet(disk_mount, base_dir, folder_name, run_user=run_user)
    safe_cmds = _build_safe_migrate_commands(disk_mount, base_dir, folder_name, run_user=run_user)

    def _upd(**kw):
        with _MIGRATION_LOCK:
            if job_id in _MIGRATION_JOBS:
                _MIGRATION_JOBS[job_id].update(kw)

    try:
        _upd(stage="scanning", message="Scanning existing files...", percent=5)

        # Ensure source folder exists on target disk
        rc_mk, _, err_mk = _default_runner(_with_priv(["mkdir", "-p", source_path, target_path], use_sudo), timeout=10)
        if rc_mk != 0:
            _upd(status="needs_sudo", stage="error", message=f"Cannot create folder on {disk_mount} ({err_mk.strip()}). Run these commands in SSH:", commands=safe_cmds)
            return
        _default_runner(_with_priv(["chown", "-R", f"{run_user}:{run_group}", source_path, target_path], use_sudo), timeout=10)

        # Check if already mounted on the target disk
        try:
            if os.stat(target_path).st_dev == os.stat(source_path).st_dev:
                _upd(status="done", stage="done", percent=100, message=f"/{folder_name} is already stored on {disk_mount}!")
                return
        except OSError:
            pass

        # Collect all files & dirs to copy safely
        files_to_copy = []
        dirs_to_create = []
        total_bytes = 0
        if os.path.isdir(target_path):
            for root, dirs, files in os.walk(target_path):
                rel_root = os.path.relpath(root, target_path)
                for dname in dirs:
                    d_rel = dname if rel_root == "." else os.path.join(rel_root, dname)
                    dirs_to_create.append(d_rel)
                for fname in files:
                    src_f = os.path.join(root, fname)
                    f_rel = fname if rel_root == "." else os.path.join(rel_root, fname)
                    try:
                        sz = os.path.getsize(src_f)
                    except OSError:
                        sz = 0
                    files_to_copy.append((src_f, os.path.join(source_path, f_rel), f_rel, sz))
                    total_bytes += sz

        total_files = len(files_to_copy)
        _upd(
            stage="copying" if total_files > 0 else "mounting",
            files_total=total_files,
            bytes_total=total_bytes,
            files_done=0,
            bytes_done=0,
            percent=15 if total_files > 0 else 70,
            message=f"Copying {total_files} file(s) ({_fmt_size_short(total_bytes)}) to {disk_mount}..." if total_files > 0 else "Folder is empty, preparing bind mount...",
        )

        # Create subdirectories first
        for d_rel in dirs_to_create:
            os.makedirs(os.path.join(source_path, d_rel), exist_ok=True)

        # Copy files one by one with live progress and size verification
        done_files = 0
        done_bytes = 0
        for src_f, dst_f, f_rel, sz in files_to_copy:
            os.makedirs(os.path.dirname(dst_f), exist_ok=True)
            _upd(current_file=f_rel, message=f"Copying {f_rel}...")
            shutil.copy2(src_f, dst_f)
            if not os.path.isfile(dst_f) or os.path.getsize(dst_f) != sz:
                raise IOError(f"Verification failed for '{f_rel}' (size mismatch). Original files kept untouched.")
            done_files += 1
            done_bytes += sz
            pct = 15 + int((done_bytes / max(1, total_bytes)) * 60) if total_bytes > 0 else (15 + int((done_files / max(1, total_files)) * 60))
            _upd(files_done=done_files, bytes_done=done_bytes, percent=min(75, pct))

        # Step 3: Clean old directory ONLY after 100% verified copy
        if total_files > 0 or dirs_to_create:
            _upd(stage="cleaning", percent=80, current_file="", message="Verified all files on target disk. Cleaning old mount point...")
            with os.scandir(target_path) as it:
                for entry in it:
                    if entry.is_dir(follow_symlinks=False):
                        shutil.rmtree(entry.path)
                    else:
                        os.unlink(entry.path)

        # Step 4: Write /etc/fstab & bind mount
        _upd(stage="mounting", percent=88, message=f"Mounting {source_path} -> {target_path}...")
        _default_runner(_with_priv(["chown", "-R", f"{run_user}:{run_group}", source_path, target_path], use_sudo), timeout=15)

        fstab_path = "/etc/fstab"
        existing = ""
        if os.path.exists(fstab_path):
            with open(fstab_path, "r", encoding="utf-8", errors="replace") as f:
                existing = f.read()
        if f" {_fstab_escape(target_path)} " not in existing:
            if use_sudo:
                _default_runner(_with_priv(["cp", "-f", fstab_path, fstab_path + ".wfs.bak"], True), timeout=5)
                tmp_fstab = None
                try:
                    new_fstab = (existing.rstrip("\n") + "\n" if existing else "") + fstab_line + "\n"
                    with tempfile.NamedTemporaryFile("w", suffix=".fstab", prefix="wfs_fstab_", delete=False, encoding="utf-8") as tf:
                        tf.write(new_fstab)
                        tmp_fstab = tf.name
                    rc_cp, _, err_cp = _default_runner(_with_priv(["cp", "-f", tmp_fstab, fstab_path], True), timeout=5)
                    if rc_cp != 0:
                        _upd(status="needs_sudo", stage="error", message=f"Files copied to {source_path}, but could not update /etc/fstab ({err_cp.strip()}). Finish mount in SSH:", commands=safe_cmds)
                        return
                finally:
                    if tmp_fstab and os.path.exists(tmp_fstab):
                        try:
                            os.unlink(tmp_fstab)
                        except OSError:
                            pass
            else:
                shutil.copy2(fstab_path, fstab_path + ".wfs.bak")
                with open(fstab_path, "a", encoding="utf-8") as f:
                    if existing and not existing.endswith("\n"):
                        f.write("\n")
                    f.write(fstab_line + "\n")

        _default_runner(_with_priv(["systemctl", "daemon-reload"], use_sudo), timeout=10)
        _default_runner(_with_priv(["mount", "-a"], use_sudo), timeout=15)

        mounted_ok = False
        try:
            mounted_ok = os.stat(target_path).st_dev == os.stat(source_path).st_dev
        except OSError:
            mounted_ok = False
        if not mounted_ok:
            _default_runner(_with_priv(["mount", "--bind", source_path, target_path], use_sudo), timeout=15)
            try:
                mounted_ok = os.stat(target_path).st_dev == os.stat(source_path).st_dev
            except OSError:
                mounted_ok = False

        if not mounted_ok:
            _upd(status="needs_sudo", stage="error", message=f"Files are safe in {source_path}, but auto-mount could not attach {target_path}. Finish with:", commands=safe_cmds)
            return

        with _TELEMETRY_LOCK:
            _SLOW_CACHE["ts"] = 0.0
            _STORAGE_CACHE["ts"] = 0.0
        _RUNTIME_HOOKS["log_audit"]("DISK_MIGRATE", target=target_path, details=f"Migrated {done_files} file(s) ({_fmt_size_short(done_bytes)}) & bind-mounted to {source_path}")
        _upd(
            status="done",
            stage="done",
            percent=100,
            current_file="",
            message=f"Successfully moved {done_files} file(s) ({_fmt_size_short(done_bytes)}) & mounted /{folder_name} on {disk_mount}!" if done_files > 0 else f"Mounted /{folder_name} permanently on {disk_mount}!",
        )
    except Exception as e:
        _upd(status="error", stage="error", message=f"Migration halted safely (original files untouched): {e}", commands=safe_cmds)


def _find_fstab_source_for_target(target_path):
    """Find source path in /etc/fstab for a bind-mounted target_path."""
    fstab_path = "/etc/fstab"
    if not os.path.exists(fstab_path):
        return None
    try:
        with open(fstab_path, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                s = line.strip()
                if not s or s.startswith("#"):
                    continue
                parts = s.split()
                if len(parts) >= 2 and _fstab_unescape(parts[1]).rstrip("/") == target_path.rstrip("/"):
                    return _fstab_unescape(parts[0])
    except OSError:
        pass
    return None


def _build_reverse_migrate_commands(source_path, target_path, run_user="indra"):
    src = source_path or f"/mnt/hdd/{os.path.basename(target_path)}"
    esc_target = _fstab_escape(target_path)
    return "\n".join([
        f"sudo umount '{target_path}'",
        f"sudo cp -f /etc/fstab /etc/fstab.wfs.bak && sudo grep -v ' {esc_target} ' /etc/fstab.wfs.bak | sudo tee /etc/fstab > /dev/null",
        "sudo systemctl daemon-reload",
        f"sudo mkdir -p '{target_path}'",
        f"sudo rsync -avh '{src}/' '{target_path}/'",
        f"sudo chown -R {run_user}:{run_user} '{target_path}'",
        f"# Backup copy preserved safely in '{src}'",
    ])


def _run_reverse_migration_worker(job_id, base_dir, folder_name, run_user, run_group, use_sudo):
    target_path = os.path.join(base_dir, folder_name).replace("\\", "/")
    source_path = _find_fstab_source_for_target(target_path) or f"/mnt/hdd/{folder_name}"
    safe_cmds = _build_reverse_migrate_commands(source_path, target_path, run_user=run_user)

    def _upd(**kw):
        with _MIGRATION_LOCK:
            if job_id in _MIGRATION_JOBS:
                _MIGRATION_JOBS[job_id].update(kw)

    try:
        _upd(stage="scanning", percent=8, message=f"Checking current mount for /{folder_name}...")
        try:
            if os.path.exists(target_path) and os.stat(target_path).st_dev == os.stat(base_dir).st_dev:
                _upd(status="done", stage="done", percent=100, message=f"/{folder_name} is already stored on NAS Root (SSD)!")
                return
        except OSError:
            pass

        # Step 1: Scan files before unmounting
        files_to_copy = []
        dirs_to_create = []
        total_bytes = 0
        if os.path.isdir(source_path):
            for root, dirs, files in os.walk(source_path):
                rel_root = os.path.relpath(root, source_path)
                for dname in dirs:
                    dirs_to_create.append(dname if rel_root == "." else os.path.join(rel_root, dname))
                for fname in files:
                    src_f = os.path.join(root, fname)
                    f_rel = fname if rel_root == "." else os.path.join(rel_root, fname)
                    try:
                        sz = os.path.getsize(src_f)
                    except OSError:
                        sz = 0
                    files_to_copy.append((src_f, os.path.join(target_path, f_rel), f_rel, sz))
                    total_bytes += sz

        # Step 2: Unmount bind mount & remove from /etc/fstab (keeping backup copy in source_path untouched!)
        _upd(stage="mounting", percent=20, message=f"Unmounting {target_path} from external disk...")
        rc_um, _, err_um = _default_runner(_with_priv(["umount", target_path], use_sudo), timeout=15)
        if rc_um != 0:
            _upd(
                status="needs_sudo",
                stage="error",
                message=f"Could not unmount {target_path} ({err_um.strip() or 'busy or sudo umount required'}). Close open files or run in SSH:",
                commands=safe_cmds,
            )
            return

        # Remove target_path bind line from /etc/fstab safely with backup
        fstab_path = "/etc/fstab"
        if os.path.exists(fstab_path):
            with open(fstab_path, "r", encoding="utf-8", errors="replace") as f:
                orig_lines = f.readlines()
            filtered_lines = []
            for ln in orig_lines:
                parts = ln.strip().split()
                if len(parts) >= 2 and not ln.strip().startswith("#") and _fstab_unescape(parts[1]).rstrip("/") == target_path.rstrip("/"):
                    continue
                filtered_lines.append(ln)
            new_fstab = "".join(filtered_lines)
            if use_sudo:
                _default_runner(_with_priv(["cp", "-f", fstab_path, fstab_path + ".wfs.bak"], True), timeout=5)
                tmp_fstab = None
                try:
                    with tempfile.NamedTemporaryFile("w", suffix=".fstab", prefix="wfs_fstab_", delete=False, encoding="utf-8") as tf:
                        tf.write(new_fstab)
                        tmp_fstab = tf.name
                    _default_runner(_with_priv(["cp", "-f", tmp_fstab, fstab_path], True), timeout=5)
                finally:
                    if tmp_fstab and os.path.exists(tmp_fstab):
                        try:
                            os.unlink(tmp_fstab)
                        except OSError:
                            pass
            else:
                shutil.copy2(fstab_path, fstab_path + ".wfs.bak")
                with open(fstab_path, "w", encoding="utf-8") as f:
                    f.write(new_fstab)
        _default_runner(_with_priv(["systemctl", "daemon-reload"], use_sudo), timeout=10)

        # Step 3: Copy verified files back to SSD NAS Root (keep source_path intact as safe backup!)
        os.makedirs(target_path, exist_ok=True)
        total_files = len(files_to_copy)
        _upd(
            stage="copying" if total_files > 0 else "cleaning",
            files_total=total_files,
            bytes_total=total_bytes,
            files_done=0,
            bytes_done=0,
            percent=35 if total_files > 0 else 85,
            message=f"Copying {total_files} file(s) ({_fmt_size_short(total_bytes)}) to NAS Root (SSD)..." if total_files > 0 else "Finalizing folder on NAS Root (SSD)...",
        )

        for d_rel in dirs_to_create:
            os.makedirs(os.path.join(target_path, d_rel), exist_ok=True)

        done_files = 0
        done_bytes = 0
        for src_f, dst_f, f_rel, sz in files_to_copy:
            os.makedirs(os.path.dirname(dst_f), exist_ok=True)
            _upd(current_file=f_rel, message=f"Copying {f_rel} to SSD...")
            shutil.copy2(src_f, dst_f)
            if not os.path.isfile(dst_f) or os.path.getsize(dst_f) != sz:
                raise IOError(f"Verification failed for '{f_rel}'. Backup remains safely in {source_path}.")
            done_files += 1
            done_bytes += sz
            pct = 35 + int((done_bytes / max(1, total_bytes)) * 55) if total_bytes > 0 else (35 + int((done_files / max(1, total_files)) * 55))
            _upd(files_done=done_files, bytes_done=done_bytes, percent=min(92, pct))

        _upd(stage="cleaning", percent=95, current_file="", message="Setting ownership & refreshing disk state...")
        _default_runner(_with_priv(["chown", "-R", f"{run_user}:{run_group}", target_path], use_sudo), timeout=15)

        with _TELEMETRY_LOCK:
            _SLOW_CACHE["ts"] = 0.0
            _STORAGE_CACHE["ts"] = 0.0
        _RUNTIME_HOOKS["log_audit"]("DISK_MIGRATE_ROOT", target=target_path, details=f"Moved {done_files} file(s) back to SSD NAS Root (backup kept in {source_path})")
        _upd(
            status="done",
            stage="done",
            percent=100,
            current_file="",
            message=f"Moved {done_files} file(s) ({_fmt_size_short(done_bytes)}) to NAS Root (SSD)! Backup copy kept safely in {source_path}." if done_files > 0 else f"Switched /{folder_name} back to NAS Root (SSD)! Original folder kept in {source_path}.",
        )
    except Exception as e:
        _upd(status="error", stage="error", message=f"Reverse migration stopped safely (backup kept in {source_path}): {e}", commands=safe_cmds)


@nas_portal_bp.route("/api/nas/disks/migrate_start", methods=["POST"])
@admin_required
def api_nas_disk_migrate_start():
    """Start a safe background disk migration + bind mount (or unmount back to SSD root) job with live progress."""
    data = request.get_json(silent=True) or {}
    folder_name = str(data.get("folder_name") or "").strip()
    disk_mount = str(data.get("disk_mount") or "").strip()
    direction = str(data.get("direction") or "to_disk").strip().lower()
    if not _SAFE_DISK_FOLDER_RE.match(folder_name) or ".." in folder_name:
        return jsonify({"success": False, "message": "Invalid folder name."}), 400

    base_dir = os.path.abspath(_RUNTIME_HOOKS["get_directory"]())
    owner, group = _detect_dir_owner_group(base_dir)
    run_user = owner or os.environ.get("USER") or "indra"
    run_group = group or run_user

    if direction == "to_root":
        target_path = os.path.join(base_dir, folder_name).replace("\\", "/")
        source_path = _find_fstab_source_for_target(target_path) or f"/mnt/hdd/{folder_name}"
        safe_cmds = _build_reverse_migrate_commands(source_path, target_path, run_user=run_user)
    else:
        disks, _ = _inspect_host_disks(base_dir)
        valid_mounts = {d["mountpoint"] for d in disks}
        if disk_mount not in valid_mounts:
            return jsonify({"success": False, "message": "Selected disk mount point not found on host."}), 400
        safe_cmds = _build_safe_migrate_commands(disk_mount, base_dir, folder_name, run_user=run_user)

    can_auto, use_sudo = _can_auto_bind_mount()
    if not can_auto:
        return jsonify({
            "success": False,
            "needs_sudo": True,
            "message": "Automatic disk mount requires root or passwordless sudo. Run these safe migration commands in Ubuntu SSH:",
            "commands": safe_cmds,
        }), 200

    job_id = f"mig_{int(time.time() * 1000)}"
    with _MIGRATION_LOCK:
        if len(_MIGRATION_JOBS) > 20:
            for old_k in list(_MIGRATION_JOBS.keys())[:-10]:
                _MIGRATION_JOBS.pop(old_k, None)
        _MIGRATION_JOBS[job_id] = {
            "job_id": job_id,
            "status": "running",
            "stage": "scanning",
            "folder_name": folder_name,
            "disk_mount": disk_mount or "/",
            "percent": 0,
            "files_done": 0,
            "files_total": 0,
            "bytes_done": 0,
            "bytes_total": 0,
            "current_file": "",
            "message": "Starting safe disk migration...",
            "commands": "",
        }

    if direction == "to_root":
        t = threading.Thread(
            target=_run_reverse_migration_worker,
            args=(job_id, base_dir, folder_name, run_user, run_group, use_sudo),
            daemon=True,
        )
    else:
        t = threading.Thread(
            target=_run_migration_worker,
            args=(job_id, disk_mount, base_dir, folder_name, run_user, run_group, use_sudo),
            daemon=True,
        )
    t.start()
    return jsonify({"success": True, "job_id": job_id})


@nas_portal_bp.route("/api/nas/disks/migrate_status/<job_id>", methods=["GET"])
@admin_required
def api_nas_disk_migrate_status(job_id):
    with _MIGRATION_LOCK:
        job = _MIGRATION_JOBS.get(job_id)
        if not job:
            return jsonify({"success": False, "message": "Migration job not found."}), 404
        snap = dict(job)
    snap["success"] = True
    snap["bytes_done_label"] = _fmt_size_short(snap.get("bytes_done", 0))
    snap["bytes_total_label"] = _fmt_size_short(snap.get("bytes_total", 0))
    return jsonify(snap)
