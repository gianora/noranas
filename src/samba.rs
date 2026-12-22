//! Cross-platform Linux Samba (SMB) share manager — 1:1 port of `nas_modules/samba_manager.py`.
//!
//! - Safe `smb.conf` managed block generation (with `force user/group`, `veto files`, `vfs objects = recycle`)
//! - `testparm -s` validation (Linux) + structural validation (Windows/dev)
//! - Atomic `smb.conf` install with `.wfs.bak` backup & `systemctl reload/restart smbd`
//! - `useradd -M -s /usr/sbin/nologin` + `smbpasswd` user sync/removal
//! - `pdbedit -L` and `smbstatus -b` parsers

#![allow(dead_code)]

use serde_json::{json, Value};
use std::collections::HashSet;
use std::io::Write;
#[cfg(windows)]
use std::os::windows::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

use crate::db::{Database, Share, User};

pub const MANAGED_BEGIN: &str = "# BEGIN NoraNAS MANAGED SHARES";
pub const MANAGED_END: &str = "# END NoraNAS MANAGED SHARES";
pub const DEFAULT_SMB_CONF: &str = "/etc/samba/smb.conf";

const DEFAULT_GLOBAL_SECTION: &str = "[global]
   workgroup = WORKGROUP
   server string = NoraNAS Server
   server role = standalone server
   log file = /var/log/samba/log.%m
   max log size = 1000
   logging = file
   map to guest = never
   min protocol = SMB2
   usershare allow guests = no
";

pub fn is_linux_host() -> bool {
    cfg!(target_os = "linux")
}

pub fn is_root_user() -> bool {
    #[cfg(target_os = "linux")]
    {
        run_cmd("id", &["-u"], None)
            .map(|(rc, out, _)| rc == 0 && out.trim() == "0")
            .unwrap_or(false)
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

pub fn which_bin(name: &str) -> bool {
    let checker = if cfg!(windows) { "where" } else { "which" };
    let mut cmd = Command::new(checker);
    cmd.arg(name).stdout(Stdio::null()).stderr(Stdio::null());
    #[cfg(windows)]
    {
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd.status().map(|s| s.success()).unwrap_or(false)
}

pub fn run_cmd(program: &str, args: &[&str], stdin_data: Option<&str>) -> Result<(i32, String, String), String> {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(windows)]
    {
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    if stdin_data.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    let mut child = cmd.spawn().map_err(|e| format!("{}: {}", program, e))?;
    if let Some(input) = stdin_data {
        if let Some(mut sin) = child.stdin.take() {
            let _ = sin.write_all(input.as_bytes());
        }
    }
    let out = child.wait_with_output().map_err(|e| e.to_string())?;
    let rc = out.status.code().unwrap_or(1);
    Ok((
        rc,
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    ))
}

pub fn has_passwordless_sudo() -> bool {
    if !is_linux_host() || is_root_user() || !which_bin("sudo") {
        return false;
    }
    run_cmd("sudo", &["-n", "true"], None)
        .map(|(rc, _, _)| rc == 0)
        .unwrap_or(false)
}

pub fn run_priv(use_sudo: bool, program: &str, args: &[&str], stdin_data: Option<&str>) -> Result<(i32, String, String), String> {
    if use_sudo && !is_root_user() {
        let mut full = Vec::with_capacity(args.len() + 2);
        full.push("-n");
        full.push(program);
        full.extend_from_slice(args);
        run_cmd("sudo", &full, stdin_data)
    } else {
        run_cmd(program, args, stdin_data)
    }
}

pub fn is_safe_username(u: &str) -> bool {
    let b = u.as_bytes();
    b.len() >= 2
        && b.len() <= 32
        && b[0].is_ascii_lowercase()
        && b.iter()
            .all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'.' | b'_' | b'-'))
}

pub fn sanitize_section_name(name: &str) -> String {
    let cleaned: String = name
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, ' ' | '_' | '.' | '-'))
        .take(48)
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        "Share".to_string()
    } else if trimmed.eq_ignore_ascii_case("global")
        || trimmed.eq_ignore_ascii_case("printers")
        || trimmed.eq_ignore_ascii_case("print$")
        || trimmed.eq_ignore_ascii_case("homes")
    {
        format!("Share_{}", trimmed)
    } else {
        trimmed.to_string()
    }
}

/// True when `conf_text` already defines a Samba section with this name
/// (case-insensitive, ignoring commented lines and built-in sections).
pub fn smb_conf_has_section(conf_text: &str, name: &str) -> bool {
    let target = name.trim();
    if target.is_empty() {
        return false;
    }
    for raw in conf_text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if let Some(inner) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            let sec = inner.trim();
            if sec.eq_ignore_ascii_case("global")
                || sec.eq_ignore_ascii_case("printers")
                || sec.eq_ignore_ascii_case("print$")
            {
                continue;
            }
            if sec.eq_ignore_ascii_case(target) {
                return true;
            }
        }
    }
    false
}

/// Read /etc/samba/smb.conf (when present) and report an existing section
/// that would collide with a new share name (legacy manual shares included).
pub fn find_smb_section_conflict(conf_path: &str, name: &str) -> Option<String> {
    let text = std::fs::read_to_string(conf_path).ok()?;
    if smb_conf_has_section(&text, name) {
        Some(name.trim().to_string())
    } else {
        None
    }
}

pub fn parse_pdbedit_users(stdout_text: &str) -> Vec<String> {
    let mut set = HashSet::new();
    let mut out = Vec::new();
    for raw in stdout_text.lines() {
        let line = raw.trim();
        if let Some((uname_raw, _)) = line.split_once(':') {
            let uname = uname_raw.trim().to_lowercase();
            if is_safe_username(&uname) && set.insert(uname.clone()) {
                out.push(uname);
            }
        }
    }
    out.sort();
    out
}

pub fn parse_smbstatus_connections(stdout_text: &str) -> Vec<Value> {
    let mut conns = Vec::new();
    let mut in_table = false;
    for raw in stdout_text.lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with("----") {
            in_table = true;
            continue;
        }
        if !in_table {
            continue;
        }
        let low = line.to_lowercase();
        if low.starts_with("service") || low.starts_with("no locked") {
            break;
        }
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() >= 5 && parts[0].chars().all(|c| c.is_ascii_digit()) {
            let mut ip_tok = String::new();
            let mut proto = String::new();
            for &tok in &parts[4..] {
                if tok.starts_with("(ipv4:") || tok.starts_with("(ipv6:") {
                    let inner = tok
                        .trim_matches(|c| c == '(' || c == ')')
                        .strip_prefix("ipv4:")
                        .or_else(|| tok.trim_matches(|c| c == '(' || c == ')').strip_prefix("ipv6:"))
                        .unwrap_or("");
                    let addr_only = inner
                        .rsplit_once(':')
                        .map(|(addr, _port)| addr)
                        .unwrap_or(inner)
                        .trim_matches(|c| c == '[' || c == ']');
                    ip_tok = addr_only.to_string();
                } else if tok.to_uppercase().starts_with("SMB") {
                    proto = tok.to_string();
                }
            }
            conns.push(json!({
                "pid": parts[0],
                "username": parts[1],
                "group": parts[2],
                "machine": parts[3],
                "ip": if ip_tok.is_empty() { parts[3].to_string() } else { ip_tok },
                "protocol": if proto.is_empty() { "SMB".to_string() } else { proto },
            }));
        }
    }
    conns
}

pub fn detect_lan_ips() -> Vec<String> {
    let mut ips = Vec::new();
    if let Ok(sock) = std::net::UdpSocket::bind("0.0.0.0:0") {
        if sock.connect("8.8.8.8:80").is_ok() {
            if let Ok(addr) = sock.local_addr() {
                let ip = addr.ip().to_string();
                if !ip.starts_with("127.") {
                    ips.push(ip);
                }
            }
        }
    }
    if ips.is_empty() {
        ips.push("127.0.0.1".to_string());
    }
    ips
}

pub fn detect_dir_owner_group(abs_path: &Path) -> (Option<String>, Option<String>) {
    if !is_linux_host() {
        return (None, None);
    }
    let path_str = abs_path.to_string_lossy();
    if let Ok((0, out, _)) = run_cmd("stat", &["-c", "%U:%G", &path_str], None) {
        if let Some((u, g)) = out.trim().split_once(':') {
            if is_safe_username(u) {
                let grp = if is_safe_username(g) { g } else { u };
                return (Some(u.to_string()), Some(grp.to_string()));
            }
        }
    }
    (None, None)
}

pub fn compute_share_smb_acl(db: &Database, share: &Share, users: &[User]) -> (Vec<String>, Vec<String>) {
    let mut valid = HashSet::new();
    let mut writers = HashSet::new();

    for u in users {
        if !u.is_active {
            continue;
        }
        let uname = u.username.trim().to_lowercase();
        if !is_safe_username(&uname) {
            continue;
        }
        if u.role == "admin" {
            valid.insert(uname.clone());
            if !share.read_only {
                writers.insert(uname);
            }
            continue;
        }
        if let Ok(eff) = db.get_effective_shares_for_user(u) {
            if let Some(matched) = eff.into_iter().find(|es| es.share.id == share.id) {
                let lvl = matched.access_level.as_str();
                if matches!(lvl, "read" | "read_upload" | "full") {
                    valid.insert(uname.clone());
                    // Strict SMB write rule: because SMB grants full Modify/Delete rights
                    // on write-enabled shares, require BOTH User Edit/Delete AND Folder Full Access.
                    if !share.read_only && lvl == "full" && u.can_edit_delete {
                        writers.insert(uname);
                    }
                }
            }
        }
    }

    let mut v: Vec<String> = valid.into_iter().collect();
    let mut w: Vec<String> = writers.into_iter().collect();
    v.sort();
    w.sort();
    (v, w)
}

/// Check whether a Samba VFS module (e.g. `recycle`) is installed on Linux.
/// On Debian/Ubuntu the module ships in the `samba-vfs-modules` package.
#[cfg(not(windows))]
pub fn vfs_module_available(module: &str) -> bool {
    if !is_linux_host() {
        return true;
    }
    let mut modules_dir: Option<String> = None;
    let mut ext = "so".to_string();
    if let Ok((0, out, _)) = run_cmd("smbd", &["-b"], None) {
        for line in out.lines() {
            let line = line.trim();
            if let Some(rest) = line.strip_prefix("MODULESDIR:") {
                modules_dir = Some(rest.trim().to_string());
            } else if let Some(rest) = line.strip_prefix("SHLIBEXT:") {
                let e = rest.trim();
                if !e.is_empty() {
                    ext = e.to_string();
                }
            }
        }
    }
    if let Some(dir) = modules_dir {
        if Path::new(&dir)
            .join("vfs")
            .join(format!("{}.{}", module, ext))
            .is_file()
        {
            return true;
        }
    }
    const CANDIDATE_VFS_DIRS: &[&str] = &[
        "/usr/lib/x86_64-linux-gnu/samba/vfs",
        "/usr/lib/aarch64-linux-gnu/samba/vfs",
        "/usr/lib/arm-linux-gnueabihf/samba/vfs",
        "/usr/lib/samba/vfs",
        "/usr/lib64/samba/vfs",
    ];
    CANDIDATE_VFS_DIRS
        .iter()
        .any(|d| Path::new(d).join(format!("{}.{}", module, ext)).is_file())
}

pub fn render_managed_block(db: &Database, shares: &[Share], users: &[User], base_dir: &Path) -> String {
    let abs_base = std::fs::canonicalize(base_dir).unwrap_or_else(|_| base_dir.to_path_buf());
    let (force_owner, force_group) = detect_dir_owner_group(&abs_base);

    let mut lines = vec![
        MANAGED_BEGIN.to_string(),
        "# Auto-generated by NoraNAS. Do not edit inside this block manually.".to_string(),
        String::new(),
    ];

    #[cfg(windows)]
    let recycle_vfs_ok = true;
    #[cfg(not(windows))]
    let recycle_vfs_ok = vfs_module_available("recycle");

    let samba_shares: Vec<&Share> = shares.iter().filter(|s| s.enable_samba).collect();
    if samba_shares.is_empty() {
        lines.push("# No Samba-enabled shares configured yet.".to_string());
        lines.push(MANAGED_END.to_string());
        return format!("{}\n", lines.join("\n"));
    }

    for sh in samba_shares {
        let sec_name = sanitize_section_name(&sh.name);
        let rel = sh.path.replace('\\', "/").trim_matches('/').to_string();
        let abs_path = if rel.is_empty() {
            abs_base.clone()
        } else {
            abs_base.join(&rel)
        };
        if !crate::auth::is_safe_path(&abs_base, &abs_path) {
            continue;
        }
        let (valid_users, write_users) = compute_share_smb_acl(db, sh, users);
        let comment = if sh.description.trim().is_empty() {
            format!("Managed share: {}", sec_name)
        } else {
            sh.description.replace(['\n', '\r'], " ").trim().to_string()
        };

        let clean_path = abs_path
            .display()
            .to_string()
            .replace(['\n', '\r'], "");
        lines.push(format!("[{}]", sec_name));
        lines.push(format!("   comment = {}", comment));
        lines.push(format!("   path = {}", clean_path));
        lines.push(format!(
            "   browseable = {}",
            if sh.browseable { "yes" } else { "no" }
        ));
        lines.push("   guest ok = no".to_string());
        if valid_users.is_empty() {
            lines.push("   invalid users = *".to_string());
        } else {
            lines.push(format!("   valid users = {}", valid_users.join(" ")));
        }
        lines.push("   read only = yes".to_string());
        if !sh.read_only && !write_users.is_empty() {
            lines.push(format!("   write list = {}", write_users.join(" ")));
        }
        lines.push("   create mask = 0664".to_string());
        lines.push("   directory mask = 0775".to_string());
        if let Some(ref owner) = force_owner {
            lines.push(format!("   force user = {}", owner));
            lines.push(format!(
                "   force group = {}",
                force_group.as_deref().unwrap_or(owner)
            ));
        }
        lines.push("   veto files = /.trash/.upload_temp/.trash_smb/".to_string());
        if sh.recycle_bin && recycle_vfs_ok {
            lines.push("   vfs objects = recycle".to_string());
            lines.push("   recycle:repository = .trash_smb".to_string());
            lines.push("   recycle:keeptree = yes".to_string());
            lines.push("   recycle:versions = yes".to_string());
            lines.push("   recycle:touch = yes".to_string());
        }
        lines.push(String::new());
    }

    lines.push(MANAGED_END.to_string());
    format!("{}\n", lines.join("\n"))
}

pub fn merge_managed_block(existing_text: &str, managed_block: &str) -> String {
    let base_txt = existing_text.trim();
    if base_txt.is_empty() {
        return format!(
            "{}\n\n{}\n",
            DEFAULT_GLOBAL_SECTION.trim_end(),
            managed_block.trim()
        );
    }

    if let (Some(start), Some(end_idx)) = (base_txt.find(MANAGED_BEGIN), base_txt.find(MANAGED_END))
    {
        if end_idx >= start {
            let end_pos = end_idx + MANAGED_END.len();
            let before = &base_txt[..start];
            let after = &base_txt[end_pos..];
            return format!("{}{}{}\n", before, managed_block.trim(), after).trim_end().to_string() + "\n";
        }
    }

    format!("{}\n\n{}\n", base_txt, managed_block.trim())
}

pub fn validate_smb_conf_text(conf_text: &str) -> (bool, String) {
    if !conf_text.to_lowercase().contains("[global]") {
        return (false, "Missing [global] section in smb.conf.".to_string());
    }
    if is_linux_host() && which_bin("testparm") {
        let tmp = std::env::temp_dir().join(format!("wfs_smb_{}.conf", uuid::Uuid::new_v4().simple()));
        if std::fs::write(&tmp, conf_text).is_ok() {
            let res = run_cmd("testparm", &["-s", &tmp.to_string_lossy()], None);
            let _ = std::fs::remove_file(&tmp);
            return match res {
                Ok((0, out, _)) => (true, if out.trim().is_empty() { "testparm validation passed.".into() } else { out.trim().into() }),
                Ok((_, out, err)) => (false, if !err.trim().is_empty() { err.trim().into() } else { out.trim().into() }),
                Err(e) => (false, e),
            };
        }
    }
    (
        true,
        "Structural syntax valid (install Samba on Linux for live testparm verification)."
            .to_string(),
    )
}

/// Returns `true` when the current process has native privileges to auto-sync SMB
/// silently without prompting UAC (elevated Administrator on Windows, or root/sudo on Linux).
/// Automatically disabled during `cargo test` or when `NORANAS_DISABLE_OS_SMB=1` is set
/// so automated tests NEVER touch the host OS's real SMB shares or local accounts.
pub fn can_auto_sync_silently() -> bool {
    if cfg!(test) {
        return false;
    }
    if std::env::var("NORANAS_DISABLE_OS_SMB")
        .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
        .unwrap_or(false)
    {
        return false;
    }
    #[cfg(windows)]
    {
        crate::windows_smb::is_windows_admin()
    }
    #[cfg(not(windows))]
    {
        is_linux_host() && which_bin("smbd") && (is_root_user() || has_passwordless_sudo())
    }
}

/// Fast status check for `/api/system/metrics` polling (0 subprocesses on Windows!).
pub fn get_samba_quick_status() -> String {
    #[cfg(windows)]
    {
        crate::windows_smb::lanmanserver_status()
    }
    #[cfg(not(windows))]
    {
        if is_linux_host() && which_bin("smbd") {
            if let Ok((rc, out, _)) = run_cmd("systemctl", &["is-active", "smbd"], None) {
                let st = out.trim().to_lowercase();
                return if matches!(st.as_str(), "active" | "inactive" | "failed" | "activating") {
                    st
                } else if rc == 0 {
                    "active".into()
                } else {
                    "inactive".into()
                };
            }
            "inactive".into()
        } else {
            "not_installed".into()
        }
    }
}

/// Build structured share + ACL payload for Windows Native SMB apply & preview.
pub fn build_windows_shares_payload(
    db: &Database,
    shares: &[Share],
    users: &[User],
    base_dir: &Path,
) -> Vec<Value> {
    let mut out = Vec::new();
    for sh in shares.iter().filter(|s| s.enable_samba) {
        let rel = sh.path.replace('\\', "/").trim_matches('/').to_string();
        let target = if rel.is_empty() {
            base_dir.to_path_buf()
        } else {
            base_dir.join(&rel)
        };
        if !crate::auth::is_safe_path(base_dir, &target) {
            continue;
        }
        let canon_str = std::fs::canonicalize(&target)
            .unwrap_or(target)
            .to_string_lossy()
            .into_owned();
        let abs_str = if let Some(rest) = canon_str.strip_prefix(r"\\?\UNC\") {
            format!(r"\\{}", rest)
        } else if let Some(rest) = canon_str.strip_prefix(r"\\?\") {
            rest.to_string()
        } else {
            canon_str
        };
        let (valid_u, write_u) = compute_share_smb_acl(db, sh, users);
        out.push(json!({
            "name": sanitize_section_name(&sh.name),
            "path": abs_str,
            "description": sh.description,
            "read_only": sh.read_only,
            "valid_users": valid_u,
            "write_users": write_u,
        }));
    }
    out
}

pub fn get_samba_environment(conf_path: &str) -> Value {
    #[cfg(windows)]
    {
        let _ = conf_path;
        let is_admin = crate::windows_smb::is_windows_admin();
        let svc_status = crate::windows_smb::lanmanserver_status();
        let smb_users = crate::windows_smb::list_managed_windows_users();
        let connections = crate::windows_smb::list_active_smb_sessions();
        json!({
            "os": std::env::consts::OS,
            "is_linux": false,
            "is_windows": true,
            "is_root": is_admin,
            "has_sudo": true,
            "needs_uac": !is_admin,
            "can_manage": true,
            "binaries": {
                "smbd": true,
                "testparm": false,
                "smbpasswd": true,
                "pdbedit": true,
                "smbstatus": is_admin,
                "useradd": true,
            },
            "smbd_status": svc_status,
            "samba_version": "Windows Native SMB (LanmanServer)",
            "lan_ips": detect_lan_ips(),
            "smb_users": smb_users,
            "connections": connections,
            "smb_conf_path": "Windows SMB Shares (Get-SmbShare)",
            "smb_conf_exists": true,
            "has_managed_block": true,
            "vfs_recycle_available": true,
        })
    }

    #[cfg(not(windows))]
    {
    let is_linux = is_linux_host();
    let is_root = is_root_user();
    let has_sudo = if is_linux && !is_root {
        has_passwordless_sudo()
    } else {
        false
    };
    let use_sudo = is_linux && !is_root && has_sudo;

    let bins = if is_linux {
        json!({
            "smbd": which_bin("smbd"),
            "testparm": which_bin("testparm"),
            "smbpasswd": which_bin("smbpasswd"),
            "pdbedit": which_bin("pdbedit"),
            "smbstatus": which_bin("smbstatus"),
            "useradd": which_bin("useradd"),
        })
    } else {
        json!({
            "smbd": false,
            "testparm": false,
            "smbpasswd": false,
            "pdbedit": false,
            "smbstatus": false,
            "useradd": false,
        })
    };

    let mut smbd_status = if !is_linux {
        "windows".to_string()
    } else {
        "not_installed".to_string()
    };
    let mut samba_version = String::new();
    let mut smb_users: Vec<String> = Vec::new();
    let mut connections: Vec<Value> = Vec::new();

    if is_linux && bins["smbd"].as_bool().unwrap_or(false) {
        if let Ok((0, out, _)) = run_cmd("smbd", &["--version"], None) {
            samba_version = out.trim().to_string();
        }
        if let Ok((rc, out, _)) = run_cmd("systemctl", &["is-active", "smbd"], None) {
            let st = out.trim().to_lowercase();
            smbd_status = if matches!(st.as_str(), "active" | "inactive" | "failed" | "activating") {
                st
            } else if rc == 0 {
                "active".into()
            } else {
                "inactive".into()
            };
        }
        if bins["pdbedit"].as_bool().unwrap_or(false) && (is_root || has_sudo) {
            if let Ok((0, out, _)) = run_priv(use_sudo, "pdbedit", &["-L"], None) {
                smb_users = parse_pdbedit_users(&out);
            }
        }
        if bins["smbstatus"].as_bool().unwrap_or(false) && smbd_status == "active" && (is_root || has_sudo) {
            if let Ok((0, out, _)) = run_priv(use_sudo, "smbstatus", &["-b"], None) {
                connections = parse_smbstatus_connections(&out);
            }
        }
    }

    let conf_exists = Path::new(conf_path).exists();
    let has_managed = std::fs::read_to_string(conf_path)
        .map(|t| t.contains(MANAGED_BEGIN) && t.contains(MANAGED_END))
        .unwrap_or(false);

    json!({
        "os": std::env::consts::OS,
        "is_linux": is_linux,
        "is_root": is_root,
        "has_sudo": has_sudo,
        "can_manage": is_linux && bins["smbd"].as_bool().unwrap_or(false) && (is_root || has_sudo),
        "binaries": bins,
        "smbd_status": smbd_status,
        "samba_version": samba_version,
        "lan_ips": detect_lan_ips(),
        "smb_users": smb_users,
        "connections": connections,
        "smb_conf_path": conf_path,
        "smb_conf_exists": conf_exists,
        "has_managed_block": has_managed,
        "vfs_recycle_available": if is_linux && bins["smbd"].as_bool().unwrap_or(false) {
            vfs_module_available("recycle")
        } else {
            false
        },
    })
    }
}

pub fn apply_smb_config(
    db: &Database,
    shares: &[Share],
    users: &[User],
    base_dir: &Path,
    conf_path: &str,
    force_restart: bool,
) -> Value {
    #[cfg(windows)]
    {
        let _ = (conf_path, force_restart);
        let payload = build_windows_shares_payload(db, shares, users, base_dir);
        let web_port: u16 = db
            .get_setting("port", "5000")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(5000);
        crate::windows_smb::apply_windows_smb_shares(&payload, web_port, base_dir)
    }

    #[cfg(not(windows))]
    {
    if !is_linux_host() {
        return json!({"success": false, "message": "Applying smb.conf is only supported on Linux servers."});
    }
    if !which_bin("smbd") || !which_bin("testparm") {
        return json!({"success": false, "message": "Samba is not installed. Run: sudo apt install samba"});
    }
    let is_root = is_root_user();
    let use_sudo = !is_root && has_passwordless_sudo();
    if !is_root && !use_sudo {
        return json!({"success": false, "message": "Insufficient privileges to write /etc/samba/smb.conf."});
    }

    for sh in shares.iter().filter(|s| s.enable_samba) {
        let rel = sh.path.replace('\\', "/").trim_matches('/').to_string();
        let target = if rel.is_empty() {
            base_dir.to_path_buf()
        } else {
            base_dir.join(&rel)
        };
        if crate::auth::is_safe_path(base_dir, &target) {
            let _ = std::fs::create_dir_all(&target);
        }
    }

    let existing = std::fs::read_to_string(conf_path).unwrap_or_default();
    let recycle_module_missing = shares.iter().any(|s| s.enable_samba && s.recycle_bin)
        && !vfs_module_available("recycle");
    let managed = render_managed_block(db, shares, users, base_dir);
    let merged = merge_managed_block(&existing, &managed);

    let (ok, val_out) = validate_smb_conf_text(&merged);
    if !ok {
        return json!({"success": false, "message": format!("Configuration rejected by testparm: {}", val_out), "testparm_output": val_out});
    }

    let backup_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let backup_path = format!("{}.noranas-{}.bak", conf_path, backup_secs);
    let tmp_stage = std::env::temp_dir().join(format!("wfs_apply_{}.conf", uuid::Uuid::new_v4().simple()));
    if let Err(e) = std::fs::write(&tmp_stage, &merged) {
        return json!({"success": false, "message": format!("Failed to stage smb.conf: {}", e)});
    }
    let tmp_str = tmp_stage.to_string_lossy().to_string();

    if use_sudo {
        if Path::new(conf_path).exists() {
            let _ = run_priv(true, "cp", &["-f", conf_path, &backup_path], None);
        }
        let cp_res = run_priv(true, "cp", &["-f", &tmp_str, conf_path], None);
        let _ = std::fs::remove_file(&tmp_stage);
        match cp_res {
            Ok((0, _, _)) => {}
            Ok((_, _, err)) => return json!({"success": false, "message": format!("Failed to install smb.conf: {}", err)}),
            Err(e) => return json!({"success": false, "message": e}),
        }
    } else {
        if Path::new(conf_path).exists() {
            let _ = std::fs::copy(conf_path, &backup_path);
        }
        let wr = std::fs::write(conf_path, &merged);
        let _ = std::fs::remove_file(&tmp_stage);
        if let Err(e) = wr {
            return json!({"success": false, "message": format!("Failed to write {}: {}", conf_path, e)});
        }
    }

    let primary = if force_restart { "restart" } else { "reload" };
    let fallback = if force_restart { "reload" } else { "restart" };
    let svc_ok = matches!(run_priv(use_sudo, "systemctl", &[primary, "smbd"], None), Ok((0, _, _)))
        || matches!(run_priv(use_sudo, "systemctl", &[fallback, "smbd"], None), Ok((0, _, _)));

    if !svc_ok {
        return json!({
            "success": false,
            "message": "smb.conf saved (validated), but smbd reload/restart failed.",
            "managed_block": managed,
        });
    }

    let success_message = if recycle_module_missing {
        "Samba configuration validated with testparm, applied to smb.conf, and smbd reloaded. Note: Samba VFS module 'recycle' is not installed, so Samba Recycle Bin was skipped; install samba-vfs-modules and re-apply to enable it.".to_string()
    } else {
        "Samba configuration validated with testparm, applied to smb.conf, and smbd reloaded.".to_string()
    };
    json!({
        "success": true,
        "message": success_message,
        "managed_block": managed,
        "backup_path": backup_path,
        "vfs_recycle_available": !recycle_module_missing,
    })
    }
}

pub fn sync_samba_user(username: &str, password: Option<&str>, enabled: bool) -> Value {
    #[cfg(windows)]
    {
        crate::windows_smb::sync_windows_smb_user(username, password, enabled)
    }

    #[cfg(not(windows))]
    {
    let uname = username.trim().to_lowercase();
    if !is_safe_username(&uname) || uname == "root" {
        return json!({"success": false, "message": "Invalid Samba username."});
    }
    if !is_linux_host() {
        return json!({"success": false, "message": "Samba user sync is only available on Linux servers."});
    }
    if !which_bin("smbpasswd") {
        return json!({"success": false, "message": "smbpasswd not found. Install Samba first."});
    }
    let is_root = is_root_user();
    let use_sudo = !is_root && has_passwordless_sudo();
    if !is_root && !use_sudo {
        return json!({"success": false, "message": "Insufficient privileges to run smbpasswd."});
    }

    if !matches!(run_cmd("id", &["-u", &uname], None), Ok((0, _, _))) {
        match run_priv(use_sudo, "useradd", &["-M", "-s", "/usr/sbin/nologin", &uname], None) {
            Ok((0, _, _)) => {}
            Ok((_, _, err)) => return json!({"success": false, "message": format!("useradd failed: {}", err.trim())}),
            Err(e) => return json!({"success": false, "message": e}),
        }
    }

    let pw_opt = password.map(str::trim).filter(|p| !p.is_empty());
    if let Some(pw) = pw_opt {
        if pw.contains('\n') || pw.contains('\r') {
            return json!({"success": false, "message": "Samba password cannot contain newline characters."});
        }
        if pw.chars().count() < 8 {
            return json!({"success": false, "message": "Samba password must be at least 8 characters."});
        }
        let pw_in = format!("{}\n{}\n", pw, pw);
        match run_priv(use_sudo, "smbpasswd", &["-a", "-s", &uname], Some(&pw_in)) {
            Ok((0, _, _)) => {}
            Ok((_, _, err)) => return json!({"success": false, "message": format!("smbpasswd failed: {}", err.trim())}),
            Err(e) => return json!({"success": false, "message": e}),
        }
    }

    let flag = if enabled { "-e" } else { "-d" };
    match run_priv(use_sudo, "smbpasswd", &[flag, &uname], None) {
        Ok((0, _, _)) => {}
        Ok((_, _, err)) => {
            return json!({"success": false, "message": format!("Failed to update Samba status: {}", err.trim())});
        }
        Err(e) => {
            return json!({"success": false, "message": e});
        }
    }

    json!({
        "success": true,
        "message": format!("Samba account '{}' synchronized ({}).", uname, if enabled { "enabled" } else { "disabled" }),
    })
    }
}

pub fn remove_samba_user(username: &str) -> Value {
    #[cfg(windows)]
    {
        crate::windows_smb::remove_windows_smb_user(username)
    }

    #[cfg(not(windows))]
    {
    let uname = username.trim().to_lowercase();
    if !is_safe_username(&uname) || uname == "root" {
        return json!({"success": false, "message": "Invalid username."});
    }
    if !is_linux_host() || !which_bin("smbpasswd") {
        return json!({"success": false, "message": "Samba not available on this host."});
    }
    let is_root = is_root_user();
    let use_sudo = !is_root && has_passwordless_sudo();
    if !is_root && !use_sudo {
        return json!({"success": false, "message": "Insufficient privileges to remove Samba user."});
    }
    match run_priv(use_sudo, "smbpasswd", &["-x", &uname], None) {
        Ok((0, _, _)) => json!({"success": true, "message": format!("Samba user '{}' removed.", uname)}),
        Ok((_, _, err)) => json!({"success": false, "message": err.trim()}),
        Err(e) => json!({"success": false, "message": e}),
    }
    }
}

pub fn control_samba_service(action: &str) -> Value {
    #[cfg(windows)]
    {
        crate::windows_smb::control_windows_smb_service(action)
    }

    #[cfg(not(windows))]
    {
    let act = action.trim().to_lowercase();
    if !matches!(act.as_str(), "start" | "stop" | "restart" | "reload") {
        return json!({"success": false, "message": "Invalid service action."});
    }
    if !is_linux_host() {
        return json!({"success": false, "message": "Samba service control is only available on Linux."});
    }
    if !which_bin("smbd") {
        return json!({"success": false, "message": "Samba (smbd) is not installed."});
    }
    let is_root = is_root_user();
    let use_sudo = !is_root && has_passwordless_sudo();
    if !is_root && !use_sudo {
        return json!({"success": false, "message": "Insufficient privileges to control smbd service."});
    }
    match run_priv(use_sudo, "systemctl", &[&act, "smbd"], None) {
        Ok((0, _, _)) => json!({"success": true, "message": format!("Samba service (smbd) {} completed.", act)}),
        Ok((_, _, err)) => json!({"success": false, "message": format!("systemctl {} smbd failed: {}", act, err.trim())}),
        Err(e) => json!({"success": false, "message": e}),
    }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_pdbedit_and_smbstatus() {
        let pdb = "indra:1000:Indra\nalice:1001:Alice\ninvalid_line\n";
        assert_eq!(parse_pdbedit_users(pdb), vec!["alice", "indra"]);

        let st = "Samba version 4.19\nPID Username Group Machine Protocol\n--------------------------------------\n1234 indra indra 192.168.1.50 (ipv4:192.168.1.50:52341) SMB3_11\n";
        let conns = parse_smbstatus_connections(st);
        assert_eq!(conns.len(), 1);
        assert_eq!(conns[0]["username"], "indra");
        assert_eq!(conns[0]["ip"], "192.168.1.50");
        assert_eq!(conns[0]["protocol"], "SMB3_11");
    }

    #[test]
    fn renders_and_merges_managed_block_cleanly() {
        let db = Database::open_in_memory().unwrap();
        db.init_and_migrate("shared_files", "5001").unwrap();
        let sh = db.create_share("NAS-SSD", "NAS-SSD", "Fast SSD", true, false).unwrap();
        let _ = db.update_share(sh.id, None, None, None, Some(true), None, None, None, None, None);

        let shares = db.list_shares().unwrap();
        let users = db.list_users().unwrap();
        let block = render_managed_block(&db, &shares, &users, Path::new("."));
        assert!(block.contains("[NAS-SSD]"));
        assert!(block.contains("valid users = admin"));
        assert!(block.contains("veto files = /.trash/.upload_temp/.trash_smb/"));

        let existing = "[global]\n   workgroup = CUSTOM\n\n[ManualShare]\n   path = /tmp\n";
        let merged = merge_managed_block(existing, &block);
        assert!(merged.contains("[ManualShare]"));
        assert!(merged.contains(MANAGED_BEGIN));
        assert!(validate_smb_conf_text(&merged).0);

        // Applying again replaces only the managed block and keeps legacy sections intact.
        let block2 = render_managed_block(&db, &shares, &users, Path::new("."));
        let merged2 = merge_managed_block(&merged, &block2);
        assert_eq!(merged2.matches(MANAGED_BEGIN).count(), 1);
        assert!(merged2.contains("[ManualShare]"));
        assert!(merged2.contains("workgroup = CUSTOM"));
    }

    #[test]
    fn detects_samba_section_name_conflicts() {
        let conf = "[global]\n  workgroup = WORKGROUP\n\n[NAS-Indra]\n  path = /mnt/hdd/NAS-Indra\n; [NAS-SSD]\n";
        assert!(smb_conf_has_section(conf, "nas-indra"));
        assert!(smb_conf_has_section(conf, "NAS-Indra"));
        assert!(!smb_conf_has_section(conf, "NAS-SSD"));
        assert!(!smb_conf_has_section(conf, "global"));
        assert!(!smb_conf_has_section(conf, "Media"));
    }

    #[test]
    fn strict_smb_write_requires_edit_delete_and_full_acl() {
        let db = Database::open_in_memory().unwrap();
        db.init_and_migrate("shared_files", "5001").unwrap();
        let sh = db.create_share("IT", "IT", "IT Share", true, false).unwrap();

        // 1. Upload-only user (can_edit_delete = false) with Full folder ACL -> SMB Read-Only
        let uploader = db
            .create_user_full(
                "uploader", "pass1234", "Uploader", "user", true,
                true, true, false, false, false, 0, true, &[],
            )
            .unwrap();
        db.set_share_permission(sh.id, "user", uploader.id, "full").unwrap();

        // 2. Editor user (can_edit_delete = true) with read_upload folder ACL -> SMB Read-Only
        let limited = db
            .create_user_full(
                "limited", "pass1234", "Limited", "user", true,
                true, true, true, false, false, 0, true, &[],
            )
            .unwrap();
        db.set_share_permission(sh.id, "user", limited.id, "read_upload").unwrap();

        // 3. Full editor user (can_edit_delete = true) with Full folder ACL -> SMB Read/Write
        let editor = db
            .create_user_full(
                "editor", "pass1234", "Editor", "user", true,
                true, true, true, false, false, 0, true, &[],
            )
            .unwrap();
        db.set_share_permission(sh.id, "user", editor.id, "full").unwrap();

        let fresh_share = db.list_shares().unwrap().into_iter().find(|s| s.id == sh.id).unwrap();
        let users = db.list_users().unwrap();
        let (valid, writers) = compute_share_smb_acl(&db, &fresh_share, &users);

        assert!(valid.contains(&"uploader".to_string()));
        assert!(valid.contains(&"limited".to_string()));
        assert!(valid.contains(&"editor".to_string()));

        assert!(!writers.contains(&"uploader".to_string()), "upload-only user must NOT get SMB write");
        assert!(!writers.contains(&"limited".to_string()), "read_upload ACL must NOT get SMB write");
        assert!(writers.contains(&"editor".to_string()), "can_edit_delete + full ACL must get SMB write");
    }
}
