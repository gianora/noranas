"""Linux Samba (SMB) share manager: safe smb.conf generation, testparm validation, smbpasswd sync, and service control."""

import os
import re
import shutil
import socket
import platform
import tempfile
import subprocess
import psutil

from nas_modules.database import get_effective_shares_for_user

MANAGED_BEGIN = "# BEGIN WAN-FILE-STATION MANAGED SHARES"
MANAGED_END = "# END WAN-FILE-STATION MANAGED SHARES"
DEFAULT_SMB_CONF = "/etc/samba/smb.conf"

SAFE_USERNAME_RE = re.compile(r"^[a-z][a-z0-9._-]{1,31}$")
SAFE_SHARE_SECTION_RE = re.compile(r"[^A-Za-z0-9 _.-]+")

DEFAULT_GLOBAL_SECTION = """[global]
   workgroup = WORKGROUP
   server string = NoraNAS Server
   server role = standalone server
   log file = /var/log/samba/log.%m
   max log size = 1000
   logging = file
   map to guest = never
   min protocol = SMB2
   usershare allow guests = no
"""


def _is_linux_host():
    return platform.system() == "Linux"


def _is_root_user():
    if not _is_linux_host():
        return False
    try:
        return os.geteuid() == 0
    except AttributeError:
        return False


def _default_runner(cmd, input_text=None, timeout=10):
    """Execute a command safely without shell=True."""
    try:
        r = subprocess.run(
            cmd,
            input=input_text,
            capture_output=True,
            text=True,
            timeout=timeout,
            shell=False,
        )
        return r.returncode, (r.stdout or ""), (r.stderr or "")
    except FileNotFoundError:
        return 127, "", f"Command not found: {cmd[0]}"
    except subprocess.TimeoutExpired:
        return 124, "", f"Command timed out: {cmd[0]}"
    except Exception as e:
        return 1, "", str(e)


def _with_priv(cmd, use_sudo=False):
    if use_sudo and not _is_root_user():
        return ["sudo", "-n"] + list(cmd)
    return list(cmd)


def get_lan_ips():
    """Return list of non-loopback IPv4 addresses for SMB UNC connection hints."""
    ips = []
    try:
        for _, addrs in psutil.net_if_addrs().items():
            for a in addrs:
                if a.family == socket.AF_INET and a.address and not a.address.startswith("127."):
                    if a.address not in ips:
                        ips.append(a.address)
    except Exception:
        pass
    return ips


def _has_passwordless_sudo(runner=None):
    if not _is_linux_host() or _is_root_user():
        return False
    if not shutil.which("sudo"):
        return False
    run = runner or _default_runner
    rc, _, _ = run(["sudo", "-n", "true"], timeout=3)
    return rc == 0


def parse_pdbedit_users(stdout_text):
    """Parse `pdbedit -L` output (`username:uid:fullname`) into a sorted list of usernames."""
    users = []
    for line in (stdout_text or "").splitlines():
        line = line.strip()
        if not line or ":" not in line:
            continue
        uname = line.split(":", 1)[0].strip().lower()
        if uname and SAFE_USERNAME_RE.match(uname) and uname not in users:
            users.append(uname)
    users.sort()
    return users


def parse_smbstatus_connections(stdout_text):
    """Parse `smbstatus -b` brief output into active SMB client connection dicts."""
    conns = []
    in_table = False
    for raw_line in (stdout_text or "").splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if line.startswith("----"):
            in_table = True
            continue
        if not in_table:
            continue
        if line.lower().startswith("service") or line.lower().startswith("no locked"):
            break
        parts = line.split()
        if len(parts) >= 5 and parts[0].isdigit():
            pid = parts[0]
            username = parts[1]
            group = parts[2]
            machine = parts[3]
            ip_tok = ""
            proto = ""
            for tok in parts[4:]:
                if tok.startswith("(ipv4:") or tok.startswith("(ipv6:"):
                    ip_tok = tok.strip("()").replace("ipv4:", "").replace("ipv6:", "").split(":")[0]
                elif tok.upper().startswith("SMB"):
                    proto = tok
            conns.append({
                "pid": pid,
                "username": username,
                "group": group,
                "machine": machine,
                "ip": ip_tok or machine,
                "protocol": proto or "SMB",
            })
    return conns


def get_samba_environment(conf_path=DEFAULT_SMB_CONF, runner=None):
    """Inspect host OS, installed Samba binaries, service status, SMB users, and active clients."""
    run = runner or _default_runner
    is_linux = _is_linux_host()
    is_root = _is_root_user()
    has_sudo = _has_passwordless_sudo(run) if (is_linux and not is_root) else False
    use_sudo = is_linux and (not is_root) and has_sudo

    bins = {
        name: bool(shutil.which(name))
        for name in ("smbd", "testparm", "smbpasswd", "pdbedit", "smbstatus", "useradd")
    }

    smbd_status = "windows" if not is_linux else "not_installed"
    samba_version = ""
    smb_users = []
    connections = []

    if is_linux and bins["smbd"]:
        rc_v, out_v, _ = run(["smbd", "--version"], timeout=3)
        if rc_v == 0:
            samba_version = out_v.strip()

        rc_s, out_s, _ = run(["systemctl", "is-active", "smbd"], timeout=3)
        st = out_s.strip().lower()
        smbd_status = st if st in ("active", "inactive", "failed", "activating") else ("active" if rc_s == 0 else "inactive")

        if bins["pdbedit"] and (is_root or has_sudo):
            rc_u, out_u, _ = run(_with_priv(["pdbedit", "-L"], use_sudo), timeout=5)
            if rc_u == 0:
                smb_users = parse_pdbedit_users(out_u)

        if bins["smbstatus"] and smbd_status == "active" and (is_root or has_sudo):
            rc_c, out_c, _ = run(_with_priv(["smbstatus", "-b"], use_sudo), timeout=5)
            if rc_c == 0:
                connections = parse_smbstatus_connections(out_c)

    conf_exists = os.path.exists(conf_path)
    has_managed = False
    if conf_exists:
        try:
            with open(conf_path, "r", encoding="utf-8", errors="replace") as f:
                txt = f.read()
                has_managed = (MANAGED_BEGIN in txt and MANAGED_END in txt)
        except Exception:
            pass

    return {
        "os": platform.system(),
        "is_linux": is_linux,
        "is_root": is_root,
        "has_sudo": has_sudo,
        "can_manage": bool(is_linux and bins["smbd"] and (is_root or has_sudo)),
        "binaries": bins,
        "smbd_status": smbd_status,
        "samba_version": samba_version,
        "lan_ips": get_lan_ips(),
        "smb_users": smb_users,
        "connections": connections,
        "smb_conf_path": conf_path,
        "smb_conf_exists": conf_exists,
        "has_managed_block": has_managed,
    }


def _sanitize_section_name(name):
    cleaned = SAFE_SHARE_SECTION_RE.sub("", str(name or "").strip())
    return cleaned[:48] or "Share"


def compute_share_smb_acl(share, users):
    """Return (valid_users: list[str], write_users: list[str]) for a given share dict."""
    share_id = share.get("id")
    share_ro = bool(share.get("read_only"))
    valid = []
    writers = []

    for u in (users or []):
        if not u.get("is_active"):
            continue
        uname = str(u.get("username") or "").strip().lower()
        if not SAFE_USERNAME_RE.match(uname):
            continue

        if u.get("role") == "admin":
            if uname not in valid:
                valid.append(uname)
            if not share_ro and uname not in writers:
                writers.append(uname)
            continue

        eff = get_effective_shares_for_user(u)
        matched = next((s for s in eff if s.get("id") == share_id), None)
        if not matched:
            continue
        lvl = matched.get("access_level", "none")
        if lvl in ("read", "read_upload", "full"):
            if uname not in valid:
                valid.append(uname)
            can_write_feat = bool(u.get("can_upload") or u.get("can_edit_delete"))
            if not share_ro and lvl in ("read_upload", "full") and can_write_feat:
                if uname not in writers:
                    writers.append(uname)

    valid.sort()
    writers.sort()
    return valid, writers


def _detect_dir_owner_group(abs_path):
    """Return (owner_name, group_name) of abs_path on Linux so Samba & Web File Station share the same UID/GID."""
    if not _is_linux_host():
        return None, None
    try:
        import pwd
        import grp
        st = os.stat(abs_path)
        owner = pwd.getpwuid(st.st_uid).pw_name
        group = grp.getgrgid(st.st_gid).gr_name
        if owner and SAFE_USERNAME_RE.match(owner):
            return owner, (group if (group and SAFE_USERNAME_RE.match(group)) else owner)
    except Exception:
        pass
    return None, None


def render_managed_block(shares, users, base_dir, is_safe_path_fn=None):
    """Render the managed smb.conf block for all Samba-enabled shares."""
    abs_base = os.path.abspath(base_dir)
    force_owner, force_group = _detect_dir_owner_group(abs_base)
    lines = [
        MANAGED_BEGIN,
        "# Auto-generated by NoraNAS. Do not edit inside this block manually.",
        "",
    ]

    samba_shares = [s for s in (shares or []) if s.get("enable_samba")]
    if not samba_shares:
        lines.append("# No Samba-enabled shares configured yet.")
        lines.append(MANAGED_END)
        return "\n".join(lines) + "\n"

    for sh in samba_shares:
        sec_name = _sanitize_section_name(sh.get("name"))
        rel_path = str(sh.get("path") or "").replace("\\", "/").strip("/")
        abs_path = os.path.abspath(os.path.join(abs_base, rel_path)) if rel_path else abs_base
        if is_safe_path_fn and not is_safe_path_fn(abs_base, abs_path):
            continue

        valid_users, write_users = compute_share_smb_acl(sh, users)
        comment = str(sh.get("description") or f"Managed share: {sec_name}").replace("\n", " ").replace("\r", " ").strip()
        browseable = "yes" if sh.get("browseable", 1) else "no"
        share_ro = bool(sh.get("read_only"))

        lines.append(f"[{sec_name}]")
        lines.append(f"   comment = {comment}")
        lines.append(f"   path = {abs_path}")
        lines.append(f"   browseable = {browseable}")
        lines.append("   guest ok = no")
        if valid_users:
            lines.append(f"   valid users = {' '.join(valid_users)}")
        if share_ro or not write_users:
            lines.append("   read only = yes")
        else:
            lines.append("   read only = yes")
            lines.append(f"   write list = {' '.join(write_users)}")
        lines.append("   create mask = 0664")
        lines.append("   directory mask = 0775")
        if force_owner:
            lines.append(f"   force user = {force_owner}")
            lines.append(f"   force group = {force_group or force_owner}")
        lines.append("   veto files = /.trash/.upload_temp/.trash_smb/")
        if sh.get("recycle_bin"):
            lines.append("   vfs objects = recycle")
            lines.append("   recycle:repository = .trash_smb")
            lines.append("   recycle:keeptree = yes")
            lines.append("   recycle:versions = yes")
            lines.append("   recycle:touch = yes")
        lines.append("")

    lines.append(MANAGED_END)
    return "\n".join(lines) + "\n"


def merge_managed_block(existing_text, managed_block):
    """Safely replace or append ONLY the managed block while preserving all user config outside it."""
    base_txt = (existing_text or "").strip()
    if not base_txt:
        return DEFAULT_GLOBAL_SECTION.rstrip() + "\n\n" + managed_block.strip() + "\n"

    pattern = re.compile(
        re.escape(MANAGED_BEGIN) + r".*?" + re.escape(MANAGED_END),
        re.DOTALL,
    )
    if pattern.search(base_txt):
        merged = pattern.sub(lambda _: managed_block.strip(), base_txt, count=1)
        return merged.rstrip() + "\n"

    return base_txt.rstrip() + "\n\n" + managed_block.strip() + "\n"


def validate_smb_conf_text(conf_text, runner=None):
    """Validate candidate smb.conf via `testparm -s` on Linux (or structural check when unavailable)."""
    run = runner or _default_runner
    if not conf_text or "[global]" not in conf_text.lower():
        return False, "Missing [global] section in smb.conf."

    if _is_linux_host() and shutil.which("testparm"):
        tmp_path = None
        try:
            with tempfile.NamedTemporaryFile("w", suffix=".conf", prefix="wfs_smb_", delete=False, encoding="utf-8") as tf:
                tf.write(conf_text)
                tmp_path = tf.name
            rc, out, err = run(["testparm", "-s", tmp_path], timeout=10)
            if rc != 0:
                return False, (err or out or "testparm validation failed.").strip()
            return True, (out or "testparm validation passed.").strip()
        finally:
            if tmp_path and os.path.exists(tmp_path):
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass
    elif runner is not None:
        # Allow unit tests to exercise testparm path with a mocked runner
        tmp_path = None
        try:
            with tempfile.NamedTemporaryFile("w", suffix=".conf", prefix="wfs_smb_", delete=False, encoding="utf-8") as tf:
                tf.write(conf_text)
                tmp_path = tf.name
            rc, out, err = run(["testparm", "-s", tmp_path], timeout=10)
            if rc != 0:
                return False, (err or out or "testparm validation failed.").strip()
            return True, (out or "testparm validation passed.").strip()
        finally:
            if tmp_path and os.path.exists(tmp_path):
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass

    return True, "Structural syntax valid (install Samba on Linux for live testparm verification)."


def apply_smb_config(shares, users, base_dir, is_safe_path_fn=None, conf_path=DEFAULT_SMB_CONF, runner=None, force_restart=False):
    """Generate, validate with testparm, atomically install smb.conf (preserving existing config), and reload/restart smbd."""
    run = runner or _default_runner
    is_mocked = runner is not None

    if not is_mocked:
        if not _is_linux_host():
            return {"success": False, "message": "Applying smb.conf is only supported on Linux servers."}
        if not shutil.which("smbd") or not shutil.which("testparm"):
            return {"success": False, "message": "Samba is not installed. Run: sudo apt install samba"}

    use_sudo = (not is_mocked) and (not _is_root_user()) and _has_passwordless_sudo(run)
    if not is_mocked and not _is_root_user() and not use_sudo:
        return {"success": False, "message": "Insufficient privileges to write /etc/samba/smb.conf (run service as root or allow sudo)."}

    # Ensure share directories exist on disk
    abs_base = os.path.abspath(base_dir)
    for sh in (shares or []):
        if not sh.get("enable_samba"):
            continue
        rel = str(sh.get("path") or "").replace("\\", "/").strip("/")
        target_abs = os.path.abspath(os.path.join(abs_base, rel)) if rel else abs_base
        if is_safe_path_fn and not is_safe_path_fn(abs_base, target_abs):
            continue
        try:
            os.makedirs(target_abs, exist_ok=True)
        except OSError:
            pass

    existing_txt = ""
    if os.path.exists(conf_path):
        try:
            with open(conf_path, "r", encoding="utf-8", errors="replace") as f:
                existing_txt = f.read()
        except Exception as e:
            return {"success": False, "message": f"Failed to read {conf_path}: {e}"}

    managed = render_managed_block(shares, users, base_dir, is_safe_path_fn=is_safe_path_fn)
    merged = merge_managed_block(existing_txt, managed)

    valid_ok, val_output = validate_smb_conf_text(merged, runner=run if (is_mocked or _is_linux_host()) else None)
    if not valid_ok:
        return {"success": False, "message": f"Configuration rejected by testparm: {val_output}", "testparm_output": val_output}

    # Backup existing smb.conf before replacing
    backup_path = conf_path + ".wfs.bak"
    tmp_stage = None
    try:
        with tempfile.NamedTemporaryFile("w", suffix=".conf", prefix="wfs_apply_", delete=False, encoding="utf-8") as tf:
            tf.write(merged)
            tmp_stage = tf.name

        if use_sudo:
            if os.path.exists(conf_path):
                run(_with_priv(["cp", "-f", conf_path, backup_path], True), timeout=5)
            rc_cp, _, err_cp = run(_with_priv(["cp", "-f", tmp_stage, conf_path], True), timeout=5)
            if rc_cp != 0:
                return {"success": False, "message": f"Failed to install {conf_path}: {err_cp}"}
        else:
            if os.path.exists(conf_path):
                try:
                    shutil.copy2(conf_path, backup_path)
                except Exception:
                    pass
            os.makedirs(os.path.dirname(os.path.abspath(conf_path)), exist_ok=True)
            with open(conf_path, "w", encoding="utf-8") as f:
                f.write(merged)
    except Exception as e:
        return {"success": False, "message": f"Failed to write {conf_path}: {e}"}
    finally:
        if tmp_stage and os.path.exists(tmp_stage):
            try:
                os.unlink(tmp_stage)
            except OSError:
                pass

    # Restart smbd when shares were removed (so dropped shares vanish immediately on Windows), otherwise reload
    if force_restart:
        rc_res, _, err_res = run(_with_priv(["systemctl", "restart", "smbd"], use_sudo), timeout=15)
        if rc_res != 0:
            rc_rel, _, err_rel = run(_with_priv(["systemctl", "reload", "smbd"], use_sudo), timeout=10)
            if rc_rel != 0:
                return {
                    "success": False,
                    "message": f"smb.conf saved (validated), but smbd restart/reload failed: {err_res or err_rel}",
                    "managed_block": managed,
                }
    else:
        rc_rel, _, err_rel = run(_with_priv(["systemctl", "reload", "smbd"], use_sudo), timeout=10)
        if rc_rel != 0:
            rc_res, _, err_res = run(_with_priv(["systemctl", "restart", "smbd"], use_sudo), timeout=15)
            if rc_res != 0:
                return {
                    "success": False,
                    "message": f"smb.conf saved (validated), but smbd reload/restart failed: {err_res or err_rel}",
                    "managed_block": managed,
                }

    return {
        "success": True,
        "message": "Samba configuration validated with testparm, applied to smb.conf, and smbd reloaded.",
        "managed_block": managed,
        "backup_path": backup_path,
    }


def sync_samba_user(username, password=None, enabled=True, runner=None):
    """Create Linux nologin user (if needed) and synchronize smbpasswd account & enable/disable state."""
    uname = str(username or "").strip().lower()
    if not SAFE_USERNAME_RE.match(uname) or uname == "root":
        return {"success": False, "message": "Invalid Samba username."}

    run = runner or _default_runner
    is_mocked = runner is not None
    if not is_mocked:
        if not _is_linux_host():
            return {"success": False, "message": "Samba user sync is only available on Linux servers."}
        if not shutil.which("smbpasswd"):
            return {"success": False, "message": "smbpasswd not found. Install Samba first."}

    use_sudo = (not is_mocked) and (not _is_root_user()) and _has_passwordless_sudo(run)
    if not is_mocked and not _is_root_user() and not use_sudo:
        return {"success": False, "message": "Insufficient privileges to run smbpasswd."}

    # Ensure Linux system user exists (nologin, no home dir)
    rc_id, _, _ = run(["id", "-u", uname], timeout=3)
    if rc_id != 0:
        rc_add, _, err_add = run(
            _with_priv(["useradd", "-M", "-s", "/usr/sbin/nologin", uname], use_sudo),
            timeout=5,
        )
        if rc_add != 0:
            return {"success": False, "message": f"Failed to create system user '{uname}': {err_add.strip()}"}

    if password:
        if len(str(password)) < 4:
            return {"success": False, "message": "Samba password must be at least 4 characters."}
        pw_input = f"{password}\n{password}\n"
        rc_pw, _, err_pw = run(
            _with_priv(["smbpasswd", "-a", "-s", uname], use_sudo),
            input_text=pw_input,
            timeout=8,
        )
        if rc_pw != 0:
            return {"success": False, "message": f"smbpasswd failed for '{uname}': {err_pw.strip()}"}

    flag = "-e" if enabled else "-d"
    rc_st, _, err_st = run(_with_priv(["smbpasswd", flag, uname], use_sudo), timeout=5)
    if rc_st != 0 and password is None:
        return {"success": False, "message": f"Failed to update Samba status for '{uname}': {err_st.strip()}"}

    state_lbl = "enabled" if enabled else "disabled"
    return {"success": True, "message": f"Samba account '{uname}' synchronized ({state_lbl})."}


def remove_samba_user(username, runner=None):
    """Remove a user from Samba password database (keeps files intact)."""
    uname = str(username or "").strip().lower()
    if not SAFE_USERNAME_RE.match(uname) or uname == "root":
        return {"success": False, "message": "Invalid username."}

    run = runner or _default_runner
    is_mocked = runner is not None
    if not is_mocked:
        if not _is_linux_host() or not shutil.which("smbpasswd"):
            return {"success": False, "message": "Samba not available on this host."}

    use_sudo = (not is_mocked) and (not _is_root_user()) and _has_passwordless_sudo(run)
    rc, _, err = run(_with_priv(["smbpasswd", "-x", uname], use_sudo), timeout=5)
    if rc != 0:
        return {"success": False, "message": err.strip() or "Failed to remove Samba user."}
    return {"success": True, "message": f"Samba user '{uname}' removed."}


def control_samba_service(action, runner=None):
    """Start, stop, restart, or reload smbd via systemd."""
    act = str(action or "").strip().lower()
    if act not in ("start", "stop", "restart", "reload"):
        return {"success": False, "message": "Invalid service action."}

    run = runner or _default_runner
    is_mocked = runner is not None
    if not is_mocked:
        if not _is_linux_host():
            return {"success": False, "message": "Samba service control is only available on Linux."}
        if not shutil.which("smbd"):
            return {"success": False, "message": "Samba (smbd) is not installed."}

    use_sudo = (not is_mocked) and (not _is_root_user()) and _has_passwordless_sudo(run)
    if not is_mocked and not _is_root_user() and not use_sudo:
        return {"success": False, "message": "Insufficient privileges to control smbd service."}

    rc, _, err = run(_with_priv(["systemctl", act, "smbd"], use_sudo), timeout=15)
    if rc != 0:
        return {"success": False, "message": f"systemctl {act} smbd failed: {err.strip()}"}
    return {"success": True, "message": f"Samba service (smbd) {act} completed."}
