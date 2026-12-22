//! Cross-platform Storage Disk Inspector, Linux SSD/HDD Bind Mount Helper,
//! 2-Way Multi-Disk Migration Engine (SSD <-> HDD), and Linux Hardware Telemetry
//! (CPU thermal sensors + Laptop Battery/AC status).

#![allow(dead_code)]

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::{Arc, Mutex};
use sysinfo::Disks;

use crate::samba::{detect_dir_owner_group, has_passwordless_sudo, is_linux_host, is_root_user, run_priv};

#[derive(Debug, Clone)]
struct MountEntry {
    mount_point: String,
    root: String,
    source: String,
    fstype: String,
    major_minor: String,
}

fn decode_mountinfo_field(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\'
            && i + 3 < bytes.len()
            && (b'0'..=b'7').contains(&bytes[i + 1])
            && (b'0'..=b'7').contains(&bytes[i + 2])
            && (b'0'..=b'7').contains(&bytes[i + 3])
        {
            let value = ((bytes[i + 1] - b'0') << 6)
                | ((bytes[i + 2] - b'0') << 3)
                | (bytes[i + 3] - b'0');
            out.push(value);
            i += 4;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn read_mountinfo() -> Vec<MountEntry> {
    #[cfg(target_os = "linux")]
    {
        if let Ok(text) = std::fs::read_to_string("/proc/self/mountinfo") {
            let mut entries = Vec::new();
            for line in text.lines() {
                let Some((left, right)) = line.split_once(" - ") else {
                    continue;
                };
                let lf: Vec<&str> = left.split_whitespace().collect();
                let rf: Vec<&str> = right.split_whitespace().collect();
                if lf.len() < 5 || rf.len() < 2 {
                    continue;
                }
                entries.push(MountEntry {
                    major_minor: lf[2].to_string(),
                    root: decode_mountinfo_field(lf[3]),
                    mount_point: decode_mountinfo_field(lf[4]),
                    fstype: rf[0].to_string(),
                    source: decode_mountinfo_field(rf[1]),
                });
            }
            return entries;
        }
    }
    Vec::new()
}

/// Returns true when `path` is itself a Linux mount point (for example a
/// bind-mounted NAS share folder). Renaming or deleting such a directory
/// without unmounting fails with EBUSY and can partially delete mounted data.
pub fn is_linux_mount_point(path: &Path) -> bool {
    if !is_linux_host() {
        return false;
    }
    let canon = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let target = clean_abs_path(&canon.to_string_lossy());
    read_mountinfo()
        .iter()
        .any(|e| clean_abs_path(&e.mount_point) == target)
}

pub fn clean_abs_path(path: &str) -> String {
    let trimmed = path.trim();
    if trimmed == "/" {
        "/".to_string()
    } else {
        trimmed.trim_end_matches('/').to_string()
    }
}

fn strip_windows_verbatim(path: &str) -> String {
    if let Some(rest) = path.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{}", rest)
    } else if let Some(rest) = path.strip_prefix(r"\\?\") {
        rest.to_string()
    } else {
        path.to_string()
    }
}

fn path_is_under(path: &str, base: &str) -> bool {
    let p = clean_abs_path(path);
    let b = clean_abs_path(base);
    if b == "/" {
        return p.starts_with('/');
    }
    if !p.starts_with('/') || !b.starts_with('/') {
        return false;
    }
    p == b || p.starts_with(&format!("{}/", b))
}

fn nas_subfolders_for_key(base: &str, dev_key: &str, mounts: &[MountEntry]) -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    let clean_base = clean_abs_path(base);
    let prefix = if clean_base == "/" {
        "/".to_string()
    } else {
        format!("{}/", clean_base)
    };
    for entry in mounts {
        if entry.major_minor != dev_key {
            continue;
        }
        let Some(rest) = entry.mount_point.strip_prefix(&prefix) else {
            continue;
        };
        let first = rest.split('/').next().unwrap_or("");
        if !first.is_empty() && !names.iter().any(|n| n == first) {
            names.push(first.to_string());
        }
    }
    names.sort();
    names
}

fn systemd_mount_unit_name(mount: &str) -> String {
    let trimmed = mount.trim().trim_matches('/');
    if trimmed.is_empty() {
        return "-.mount".to_string();
    }
    let escaped: Vec<String> = trimmed
        .split('/')
        .map(|segment| {
            let mut s = String::new();
            for ch in segment.chars() {
                if ch.is_ascii_alphanumeric() || matches!(ch, ':' | '_' | '.' | '-') {
                    s.push(ch);
                } else {
                    for b in ch.to_string().as_bytes() {
                        s.push_str(&format!("\\x{:02x}", b));
                    }
                }
            }
            s
        })
        .collect();
    format!("{}.mount", escaped.join("-"))
}

struct NewBindPlan {
    clean_mount: String,
    src_dir: String,
    dst_dir: String,
    fstab_line: String,
    mount_unit: String,
}

fn base_dir_canonical(base_dir: &Path) -> String {
    let canon = std::fs::canonicalize(base_dir).unwrap_or_else(|_| base_dir.to_path_buf());
    clean_abs_path(&canon.to_string_lossy())
}

fn validate_linux_target_mount(disk_mount: &str, base_dir: &Path) -> Result<(String, String, Vec<MountEntry>), String> {
    let mount_raw = disk_mount.trim();
    if mount_raw.is_empty()
        || !mount_raw.starts_with('/')
        || mount_raw.chars().any(|c| c.is_control())
    {
        return Err("Target disk mount must be a valid absolute path.".to_string());
    }
    let mount_canon = std::fs::canonicalize(mount_raw)
        .map_err(|_| format!("Target disk mount '{}' does not exist.", mount_raw))?;
    let clean_mount = clean_abs_path(&mount_canon.to_string_lossy());
    let base_str = base_dir_canonical(base_dir);
    if clean_mount == base_str
        || path_is_under(&base_str, &clean_mount)
        || path_is_under(&clean_mount, &base_str)
    {
        return Err("Target storage must be a separate mounted disk outside the NAS root.".to_string());
    }

    let mounts = read_mountinfo();
    let Some(target_entry) = mounts.iter().find(|e| e.mount_point == clean_mount) else {
        return Err(format!("Target disk '{}' is not an active mount point.", clean_mount));
    };
    if !target_entry.source.starts_with("/dev/") {
        return Err(format!(
            "Target '{}' is not a local block-device mount (source: {}).",
            clean_mount, target_entry.source
        ));
    }
    if let Some(base_entry) = mounts
        .iter()
        .filter(|e| path_is_under(&base_str, &e.mount_point))
        .max_by_key(|e| e.mount_point.len())
    {
        if base_entry.major_minor == target_entry.major_minor {
            return Err("Target disk is on the same filesystem as NAS Root; use NAS Root instead.".to_string());
        }
    }
    Ok((clean_mount, base_str, mounts))
}

fn build_new_bind_plan(disk_mount: &str, base_dir: &Path, folder_name: &str) -> Result<NewBindPlan, String> {
    if !is_linux_host() {
        return Err("Multi-disk share placement is only supported on Linux hosts.".to_string());
    }
    if !is_safe_disk_folder(folder_name) || folder_name.contains('/') || folder_name.contains('\\') {
        return Err("Invalid folder name.".to_string());
    }
    let (clean_mount, base_str, mounts) = validate_linux_target_mount(disk_mount, base_dir)?;

    let src_dir = format!("{}/{}", clean_mount, folder_name);
    let dst_dir = format!("{}/{}", base_str, folder_name);
    if std::fs::symlink_metadata(&src_dir).is_ok() {
        return Err(format!(
            "Folder '{}' already exists on the target disk. Refusing to reuse an existing folder.",
            src_dir
        ));
    }
    if std::fs::symlink_metadata(&dst_dir).is_ok()
        || mounts.iter().any(|e| e.mount_point == dst_dir)
    {
        return Err(format!(
            "Folder '{}' already exists in the NAS root. Refusing to overwrite or reuse it.",
            dst_dir
        ));
    }

    let escaped_dst = fstab_escape(&dst_dir);
    let cur_fstab = std::fs::read_to_string("/etc/fstab").unwrap_or_default();
    if cur_fstab.lines().any(|line| {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            return false;
        }
        t.split_whitespace().nth(1) == Some(escaped_dst.as_str())
    }) {
        return Err(format!("/etc/fstab already has an entry for '{}'.", dst_dir));
    }

    let mount_unit = systemd_mount_unit_name(&clean_mount);
    let fstab_line = format!(
        "{} {} none bind,nofail,x-systemd.requires={},x-systemd.after={} 0 0",
        fstab_escape(&src_dir),
        escaped_dst,
        mount_unit,
        mount_unit
    );

    Ok(NewBindPlan {
        clean_mount,
        src_dir,
        dst_dir,
        fstab_line,
        mount_unit,
    })
}

pub fn preview_new_share_on_disk(disk_mount: &str, base_dir: &Path, folder_name: &str) -> Result<Value, String> {
    let plan = build_new_bind_plan(disk_mount, base_dir, folder_name)?;
    Ok(json!({
        "mode": "bind",
        "folder_name": folder_name,
        "disk_mount": plan.clean_mount,
        "physical_path": plan.src_dir,
        "nas_path": plan.dst_dir,
        "mount_unit": plan.mount_unit,
        "fstab_line": plan.fstab_line,
    }))
}

fn append_fstab_line(use_sudo: bool, line: &str) -> Result<String, String> {
    let cur = std::fs::read_to_string("/etc/fstab").map_err(|e| format!("Cannot read /etc/fstab: {}", e))?;
    if cur.lines().any(|l| l.trim() == line) {
        return Ok(String::new());
    }
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let backup = format!("/etc/fstab.noranas-{}.bak", secs);
    let _ = run_priv(use_sudo, "cp", &["-f", "/etc/fstab", &backup], None);
    let new_content = format!("{}\n{}\n", cur.trim_end(), line);
    let tmp = std::env::temp_dir().join(format!("noranas_fstab_{}", uuid::Uuid::new_v4().simple()));
    std::fs::write(&tmp, new_content).map_err(|e| format!("Cannot stage /etc/fstab: {}", e))?;
    let tmp_str = tmp.to_string_lossy().to_string();
    let cp_res = run_priv(use_sudo, "cp", &["-f", &tmp_str, "/etc/fstab"], None);
    let _ = std::fs::remove_file(&tmp);
    match cp_res {
        Ok((0, _, _)) => {}
        Ok((_, _, err)) => return Err(format!("Failed to update /etc/fstab: {}", err.trim())),
        Err(e) => return Err(e),
    }
    let verified = std::fs::read_to_string("/etc/fstab")
        .map(|t| t.lines().any(|l| l.trim() == line))
        .unwrap_or(false);
    if !verified {
        return Err("Failed to verify the /etc/fstab update.".to_string());
    }
    Ok(backup)
}

fn restore_fstab(use_sudo: bool, original: &str) {
    let tmp = std::env::temp_dir().join(format!("noranas_fstab_restore_{}", uuid::Uuid::new_v4().simple()));
    if std::fs::write(&tmp, original).is_ok() {
        let _ = run_priv(use_sudo, "cp", &["-f", &tmp.to_string_lossy(), "/etc/fstab"], None);
        let _ = std::fs::remove_file(&tmp);
    }
}

fn remove_fstab_line(use_sudo: bool, line: &str) {
    if line.trim().is_empty() {
        return;
    }
    let Ok(cur) = std::fs::read_to_string("/etc/fstab") else {
        return;
    };
    let filtered: Vec<&str> = cur.lines().filter(|l| l.trim() != line.trim()).collect();
    if filtered.len() == cur.lines().count() {
        return;
    }
    let tmp = std::env::temp_dir().join(format!("noranas_fstab_remove_{}", uuid::Uuid::new_v4().simple()));
    let new_content = format!("{}\n", filtered.join("\n").trim_end());
    if std::fs::write(&tmp, new_content).is_ok() {
        let _ = run_priv(use_sudo, "cp", &["-f", &tmp.to_string_lossy(), "/etc/fstab"], None);
        let _ = std::fs::remove_file(&tmp);
    }
}

fn cleanup_new_bind_dirs(use_sudo: bool, src: &str, dst: &str) {
    for p in [dst, src] {
        if std::fs::remove_dir(p).is_err() && use_sudo {
            let _ = run_priv(true, "rmdir", &[p], None);
        }
    }
}

pub fn create_new_share_on_disk(disk_mount: &str, base_dir: &Path, folder_name: &str) -> Result<Value, String> {
    if !is_linux_host() {
        return Err("Multi-disk share placement is only supported on Linux hosts.".to_string());
    }
    let plan = build_new_bind_plan(disk_mount, base_dir, folder_name)?;
    let is_root = is_root_user();
    let use_sudo = !is_root && has_passwordless_sudo();
    if !is_root && !use_sudo {
        return Err("Requires root or passwordless sudo for mkdir, chown, mount, and fstab updates.".to_string());
    }

    let base_str = base_dir_canonical(base_dir);
    let (owner_opt, group_opt) = detect_dir_owner_group(Path::new(&base_str));
    let owner = owner_opt.unwrap_or_else(|| "root".into());
    let group = group_opt.unwrap_or_else(|| owner.clone());
    let chown_spec = format!("{}:{}", owner, group);

    match run_priv(use_sudo, "mkdir", &[&plan.src_dir], None) {
        Ok((0, _, _)) => {}
        Ok((_, _, err)) => return Err(format!("mkdir '{}' failed: {}", plan.src_dir, err.trim())),
        Err(e) => return Err(e),
    }
    match run_priv(use_sudo, "mkdir", &[&plan.dst_dir], None) {
        Ok((0, _, _)) => {}
        Ok((_, _, err)) => {
            cleanup_new_bind_dirs(use_sudo, &plan.src_dir, &plan.dst_dir);
            return Err(format!("mkdir '{}' failed: {}", plan.dst_dir, err.trim()));
        }
        Err(e) => {
            cleanup_new_bind_dirs(use_sudo, &plan.src_dir, &plan.dst_dir);
            return Err(e);
        }
    }

    if let Ok((0, _, _)) = run_priv(use_sudo, "chown", &["-R", &chown_spec, &plan.src_dir, &plan.dst_dir], None) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for p in [&plan.src_dir, &plan.dst_dir] {
                if std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o775)).is_err() && use_sudo {
                    let _ = run_priv(true, "chmod", &["775", p], None);
                }
            }
        }
    } else {
        cleanup_new_bind_dirs(use_sudo, &plan.src_dir, &plan.dst_dir);
        return Err(format!("chown '{}:{}' failed.", owner, group));
    }

    match run_priv(use_sudo, "mount", &["--bind", &plan.src_dir, &plan.dst_dir], None) {
        Ok((0, _, _)) => {}
        Ok((_, _, err)) => {
            cleanup_new_bind_dirs(use_sudo, &plan.src_dir, &plan.dst_dir);
            return Err(format!("mount --bind failed: {}", err.trim()));
        }
        Err(e) => {
            cleanup_new_bind_dirs(use_sudo, &plan.src_dir, &plan.dst_dir);
            return Err(e);
        }
    }

    let mounts_after = read_mountinfo();
    if !mounts_after.iter().any(|e| e.mount_point == plan.dst_dir) {
        let _ = run_priv(use_sudo, "umount", &[&plan.dst_dir], None);
        cleanup_new_bind_dirs(use_sudo, &plan.src_dir, &plan.dst_dir);
        return Err(format!("Bind mount verification failed for '{}'.", plan.dst_dir));
    }

    let original_fstab = std::fs::read_to_string("/etc/fstab").ok();
    let backup_path = match append_fstab_line(use_sudo, &plan.fstab_line) {
        Ok(b) => b,
        Err(e) => {
            if let Some(ref orig) = original_fstab {
                restore_fstab(use_sudo, orig);
            }
            let _ = run_priv(use_sudo, "umount", &[&plan.dst_dir], None);
            cleanup_new_bind_dirs(use_sudo, &plan.src_dir, &plan.dst_dir);
            return Err(e);
        }
    };

    Ok(json!({
        "success": true,
        "mode": "bind",
        "folder_name": folder_name,
        "disk_mount": plan.clean_mount,
        "physical_path": plan.src_dir,
        "nas_path": plan.dst_dir,
        "mount_unit": plan.mount_unit,
        "fstab_line": plan.fstab_line,
        "fstab_backup": backup_path,
    }))
}

pub fn rollback_new_share_on_disk(
    disk_mount: &str,
    base_dir: &Path,
    folder_name: &str,
    fstab_line: &str,
) {
    if !is_linux_host() {
        return;
    }
    let is_root = is_root_user();
    let use_sudo = !is_root && has_passwordless_sudo();
    let mount_canon = std::fs::canonicalize(disk_mount).unwrap_or_else(|_| std::path::PathBuf::from(disk_mount));
    let clean_mount = clean_abs_path(&mount_canon.to_string_lossy());
    let base_str = base_dir_canonical(base_dir);
    let src_dir = format!("{}/{}", clean_mount, folder_name);
    let dst_dir = format!("{}/{}", base_str, folder_name);
    let _ = run_priv(use_sudo, "umount", &[&dst_dir], None);
    remove_fstab_line(use_sudo, fstab_line);
    cleanup_new_bind_dirs(use_sudo, &src_dir, &dst_dir);
}

/// Resolve which canonical storage disk/mount backs a share path.
pub fn resolve_share_disk(base_dir: &Path, rel_path: &str) -> (String, String, String) {
    let (disk_list, _) = inspect_host_disks(base_dir);
    let base_canon = std::fs::canonicalize(base_dir).unwrap_or_else(|_| base_dir.to_path_buf());
    let base_str = if is_linux_host() {
        clean_abs_path(&base_canon.to_string_lossy())
    } else {
        strip_windows_verbatim(&base_canon.to_string_lossy())
    };
    let rel = rel_path.replace('\\', "/").trim_matches('/').to_string();
    let abs = if rel.is_empty() {
        base_dir.to_path_buf()
    } else {
        base_dir.join(&rel)
    };
    let canon = std::fs::canonicalize(&abs).unwrap_or(abs);
    let canon_str = if is_linux_host() {
        clean_abs_path(&canon.to_string_lossy())
    } else {
        strip_windows_verbatim(&canon.to_string_lossy())
    };

    if is_linux_host() {
        let mounts = read_mountinfo();
        if let Some(entry) = mounts
            .iter()
            .filter(|e| path_is_under(&canon_str, &e.mount_point))
            .max_by_key(|e| e.mount_point.len())
        {
            if let Some(d) = disk_list
                .iter()
                .find(|d| d["device_key"].as_str() == Some(entry.major_minor.as_str()))
            {
                let kind = d["kind"].as_str().unwrap_or("Disk").to_string();
                let is_root = d["is_nas_root"].as_bool().unwrap_or(false);
                let mount = if is_root {
                    base_str.clone()
                } else {
                    d["mountpoint"].as_str().unwrap_or("/").to_string()
                };
                return (kind, mount, d["device"].as_str().unwrap_or("").to_string());
            }
        }
    }

    let canon_low = canon_str.to_lowercase();
    let mut best: Option<(usize, String, String, String)> = None;
    for d in &disk_list {
        let mp = d["mountpoint"].as_str().unwrap_or("");
        if mp.is_empty() {
            continue;
        }
        let mp_low = mp.to_lowercase();
        let matches_mp = canon_low == mp_low
            || (canon_low.starts_with(&mp_low)
                && (mp_low.ends_with('/')
                    || mp_low.ends_with('\\')
                    || canon_low
                        .as_bytes()
                        .get(mp_low.len())
                        .is_some_and(|&b| b == b'/' || b == b'\\')));
        if matches_mp && best.as_ref().is_none_or(|b| mp.len() > b.0) {
            best = Some((
                mp.len(),
                d["kind"].as_str().unwrap_or("Disk").to_string(),
                mp.to_string(),
                d["device"].as_str().unwrap_or("").to_string(),
            ));
        }
    }
    if let Some((_, k, m, dev)) = best {
        (k, m, dev)
    } else if let Some(root_d) = disk_list.iter().find(|d| d["is_nas_root"].as_bool() == Some(true)) {
        (
            root_d["kind"].as_str().unwrap_or("Disk").to_string(),
            base_str,
            root_d["device"].as_str().unwrap_or("").to_string(),
        )
    } else {
        ("Disk".to_string(), base_str, String::new())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MigrationJob {
    pub id: String,
    pub direction: String,
    pub folder_name: String,
    pub disk_mount: String,
    pub state: String,
    pub step: String,
    pub percent: u8,
    pub copied_bytes: u64,
    pub total_bytes: u64,
    pub message: String,
    pub error: Option<String>,
}

#[derive(Clone, Default)]
pub struct DiskMigrationManager {
    jobs: Arc<Mutex<HashMap<String, MigrationJob>>>,
}

impl DiskMigrationManager {
    pub fn get(&self, id: &str) -> Option<MigrationJob> {
        self.jobs.lock().ok()?.get(id).cloned()
    }

    pub fn insert(&self, job: MigrationJob) {
        if let Ok(mut map) = self.jobs.lock() {
            map.insert(job.id.clone(), job);
        }
    }

    pub fn update<F: FnOnce(&mut MigrationJob)>(&self, id: &str, f: F) {
        if let Ok(mut map) = self.jobs.lock() {
            if let Some(job) = map.get_mut(id) {
                f(job);
            }
        }
    }

    pub fn has_active_job_for_folder(&self, folder_name: &str) -> bool {
        if let Ok(map) = self.jobs.lock() {
            return map.values().any(|j| {
                j.state == "running" && j.folder_name.eq_ignore_ascii_case(folder_name)
            });
        }
        false
    }
}

pub fn is_safe_disk_folder(name: &str) -> bool {
    let b = name.as_bytes();
    !b.is_empty()
        && b.len() <= 64
        && !name.contains("..")
        && b[0].is_ascii_alphanumeric()
        && b.iter()
            .all(|&c| c.is_ascii_alphanumeric() || matches!(c, b' ' | b'_' | b'.' | b'-'))
}

pub fn fstab_escape(path: &str) -> String {
    path.replace('\\', "\\134")
        .replace(' ', "\\040")
        .replace('\t', "\\011")
        .replace('\n', "\\012")
        .replace('\r', "\\015")
}

pub fn build_bind_mount_snippet(disk_mount: &str, base_dir: &Path, folder_name: &str, run_user: &str) -> Value {
    let clean_mount = disk_mount.trim_end_matches('/');
    let src_dir = format!("{}/{}", clean_mount, folder_name);
    let dst_dir = format!("{}/{}", base_dir.to_string_lossy().trim_end_matches('/'), folder_name);
    let fstab_line = format!(
        "{} {} none bind,nofail 0 0",
        fstab_escape(&src_dir),
        fstab_escape(&dst_dir)
    );
    let commands = vec![
        format!("sudo mkdir -p \"{}\" \"{}\"", src_dir, dst_dir),
        format!("sudo chown -R {}:{} \"{}\" \"{}\"", run_user, run_user, src_dir, dst_dir),
        format!("sudo mount --bind \"{}\" \"{}\"", src_dir, dst_dir),
        format!("echo '{}' | sudo tee -a /etc/fstab", fstab_line),
    ];
    json!({
        "success": true,
        "source_path": src_dir,
        "target_path": dst_dir,
        "fstab_line": fstab_line,
        "commands": commands,
        "script": commands.join("\n"),
    })
}

/// Read Linux CPU thermal sensor (`/sys/class/thermal/thermal_zone*/temp`), returning °C.
pub fn read_linux_cpu_temp() -> Option<f64> {
    if !is_linux_host() {
        return None;
    }
    for i in 0..8 {
        let p = format!("/sys/class/thermal/thermal_zone{}/temp", i);
        if let Ok(raw) = std::fs::read_to_string(&p) {
            if let Ok(milli) = raw.trim().parse::<f64>() {
                let c = if milli > 200.0 { milli / 1000.0 } else { milli };
                if (5.0..=120.0).contains(&c) {
                    return Some((c * 10.0).round() / 10.0);
                }
            }
        }
    }
    None
}

/// Read Linux laptop AC/Battery state (`/sys/class/power_supply/ADP1` & `BAT0`).
pub fn read_linux_power_info() -> Option<Value> {
    if !is_linux_host() {
        return None;
    }
    let ac_p = Path::new("/sys/class/power_supply/ADP1/online");
    let bat_p = Path::new("/sys/class/power_supply/BAT0/capacity");
    let bat_s = Path::new("/sys/class/power_supply/BAT0/status");
    if !ac_p.exists() && !bat_p.exists() {
        return None;
    }
    let ac_online = std::fs::read_to_string(ac_p)
        .ok()
        .map(|s| s.trim() == "1");
    let battery_pct = std::fs::read_to_string(bat_p)
        .ok()
        .and_then(|s| s.trim().parse::<i64>().ok());
    let status = std::fs::read_to_string(bat_s)
        .ok()
        .map(|s| s.trim().to_string())
        .unwrap_or_default();

    Some(json!({
        "ac_online": ac_online,
        "battery_pct": battery_pct,
        "status": status,
    }))
}

/// Detect SSD vs HDD on Linux via `/sys/block/<dev>/queue/rotational`.
fn detect_disk_kind_label(device: &str, sysinfo_kind: sysinfo::DiskKind) -> String {
    if is_linux_host() {
        if let Some(dev_name) = device.strip_prefix("/dev/") {
            let mut candidates: Vec<String> = Vec::with_capacity(2);
            candidates.push(dev_name.to_string());
            if dev_name.starts_with("nvme") || dev_name.starts_with("mmcblk") || dev_name.starts_with("loop") {
                let stripped = dev_name.trim_end_matches(|c: char| c.is_ascii_digit());
                if stripped.len() < dev_name.len() && stripped.ends_with('p') {
                    candidates.push(stripped[..stripped.len() - 1].to_string());
                }
            } else {
                let stripped = dev_name.trim_end_matches(|c: char| c.is_ascii_digit());
                if !stripped.is_empty() && stripped != dev_name {
                    candidates.push(stripped.to_string());
                }
            }
            for base_dev in candidates {
                let rota_path = format!("/sys/block/{}/queue/rotational", base_dev);
                if let Ok(raw) = std::fs::read_to_string(&rota_path) {
                    return if raw.trim() == "1" {
                        "HDD".to_string()
                    } else {
                        "SSD".to_string()
                    };
                }
            }
        }
    }
    match sysinfo_kind {
        sysinfo::DiskKind::SSD => "SSD".to_string(),
        sysinfo::DiskKind::HDD => "HDD".to_string(),
        _ => "Disk".to_string(),
    }
}

pub fn inspect_host_disks(base_dir: &Path) -> (Vec<Value>, Vec<Value>) {
    let disks = Disks::new_with_refreshed_list();
    let gb = 1024.0 * 1024.0 * 1024.0;
    let canon_base = std::fs::canonicalize(base_dir).unwrap_or_else(|_| base_dir.to_path_buf());
    let canon_base_win = strip_windows_verbatim(&canon_base.to_string_lossy());
    let base_str = clean_abs_path(&canon_base.to_string_lossy());
    let skip_prefixes = ["/snap", "/boot", "/run", "/sys", "/proc", "/dev", "/var/lib/docker"];
    let mounts = if is_linux_host() { read_mountinfo() } else { Vec::new() };

    let mut disk_list = Vec::new();
    let mut targets = vec![json!({
        "id": "root",
        "label": format!("NAS Root ({})", base_dir.display()),
        "mount": base_dir.to_string_lossy(),
        "disk_mount": base_dir.to_string_lossy(),
        "mode": "direct",
        "kind": "SSD",
    })];
    let mut seen_devices: HashSet<String> = HashSet::new();
    let mut root_kind: Option<String> = None;
    // (kind, canonical mountpoint, total_gb, used_gb, free_gb, percent)
    let mut root_stats: Option<(String, String, f64, f64, f64, f64)> = None;

    for d in disks.list() {
        let total = d.total_space();
        if total < 512 * 1024 * 1024 {
            continue;
        }
        let mp_raw = d.mount_point().to_string_lossy().to_string();
        if mp_raw.trim().is_empty() {
            continue;
        }
        let mp = clean_abs_path(&mp_raw);
        if is_linux_host() && skip_prefixes.iter().any(|p| mp == *p || mp.starts_with(&format!("{}/", p))) {
            continue;
        }
        let dev = d.name().to_string_lossy().to_string();
        let mount_entry = mounts.iter().find(|e| e.mount_point == mp);
        if is_linux_host() {
            let Some(entry) = mount_entry else {
                continue;
            };
            // Only real local block-device filesystems (skip overlay/tmpfs/9p/network pseudo mounts).
            if !entry.source.starts_with("/dev/") {
                continue;
            }
            // Hide bind mounts / aliases that live inside the NAS root (e.g. /srv/nas/NAS-SSD).
            if path_is_under(&mp, &base_str) {
                continue;
            }
        }
        let dev_key = mount_entry
            .map(|e| e.major_minor.clone())
            .unwrap_or_else(|| dev.clone());
        if !seen_devices.insert(dev_key.clone()) {
            continue;
        }

        let free = d.available_space();
        let used = total.saturating_sub(free);
        let pct = ((used as f64 / total as f64) * 1000.0).round() / 10.0;
        let kind = detect_disk_kind_label(&dev, d.kind());
        let mp_canon = std::fs::canonicalize(&mp)
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_else(|_| mp.clone());
        let is_root = if is_linux_host() {
            path_is_under(&base_str, &clean_abs_path(&mp_canon))
        } else {
            Path::new(&canon_base_win).starts_with(d.mount_point())
        };
        let nas_subfolders = if is_linux_host() {
            nas_subfolders_for_key(&base_str, &dev_key, &mounts)
        } else {
            Vec::new()
        };
        let total_gb = ((total as f64 / gb) * 10.0).round() / 10.0;
        let used_gb = ((used as f64 / gb) * 10.0).round() / 10.0;
        let free_gb = ((free as f64 / gb) * 10.0).round() / 10.0;
        if is_root && root_kind.is_none() {
            root_kind = Some(kind.clone());
            root_stats = Some((
                kind.clone(),
                mp.clone(),
                total_gb,
                used_gb,
                free_gb,
                pct,
            ));
        }

        if is_linux_host() && !is_root && mp != "/" {
            targets.push(json!({
                "id": mp,
                "label": format!("{} ({}) ({:.0} GB free)", kind, mp, free as f64 / gb),
                "mount": mp,
                "disk_mount": mp,
                "mode": "bind",
                "kind": kind,
                "total_gb": total_gb,
                "used_gb": used_gb,
                "free_gb": free_gb,
                "percent": pct,
            }));
        }

        disk_list.push(json!({
            "id": mp,
            "device": dev,
            "device_key": dev_key,
            "mountpoint": mp,
            "fstype": d.file_system().to_string_lossy(),
            "kind": kind,
            "total_gb": total_gb,
            "used_gb": used_gb,
            "free_gb": free_gb,
            "percent": pct,
            "is_nas_root": is_root,
            "nas_subfolders": nas_subfolders,
        }));
    }

    if let Some(kind) = root_kind {
        if let Some(obj) = targets[0].as_object_mut() {
            obj.insert("kind".to_string(), json!(kind));
        }
    }
    if let Some((_, root_mp, total_gb, used_gb, free_gb, pct)) = root_stats {
        if let Some(obj) = targets[0].as_object_mut() {
            obj.insert(
                "label".to_string(),
                json!(format!("NAS Root ({}) ({:.0} GB free)", root_mp, free_gb)),
            );
            obj.insert("total_gb".to_string(), json!(total_gb));
            obj.insert("used_gb".to_string(), json!(used_gb));
            obj.insert("free_gb".to_string(), json!(free_gb));
            obj.insert("percent".to_string(), json!(pct));
        }
    }

    (disk_list, targets)
}

pub fn apply_linux_bind_mount(disk_mount: &str, base_dir: &Path, folder_name: &str) -> Value {
    if !is_linux_host() {
        return json!({"success": false, "message": "Bind mount apply is only supported on Linux hosts."});
    }
    if !is_safe_disk_folder(folder_name) || folder_name.contains('/') || folder_name.contains('\\') {
        return json!({"success": false, "message": "Invalid folder name."});
    }
    let (clean_mount, base_str, _) = match validate_linux_target_mount(disk_mount, base_dir) {
        Ok(v) => v,
        Err(msg) => return json!({"success": false, "message": msg}),
    };
    let is_root = is_root_user();
    let use_sudo = !is_root && has_passwordless_sudo();
    if !is_root && !use_sudo {
        return json!({"success": false, "message": "Requires root or passwordless sudo for mount/mkdir/chown."});
    }

    let (owner_opt, group_opt) = detect_dir_owner_group(Path::new(&base_str));
    let owner = owner_opt.unwrap_or_else(|| "root".into());
    let group = group_opt.unwrap_or_else(|| owner.clone());
    let src_dir = format!("{}/{}", clean_mount, folder_name);
    let dst_dir = format!("{}/{}", base_str, folder_name);

    match run_priv(use_sudo, "mkdir", &["-p", &src_dir, &dst_dir], None) {
        Ok((0, _, _)) => {}
        Ok((_, _, err)) => return json!({"success": false, "message": format!("mkdir failed: {}", err.trim())}),
        Err(e) => return json!({"success": false, "message": e}),
    }
    let chown_spec = format!("{}:{}", owner, group);
    match run_priv(use_sudo, "chown", &["-R", &chown_spec, &src_dir, &dst_dir], None) {
        Ok((0, _, _)) => {}
        Ok((_, _, err)) => return json!({"success": false, "message": format!("chown failed: {}", err.trim())}),
        Err(e) => return json!({"success": false, "message": e}),
    }

    match run_priv(use_sudo, "mount", &["--bind", &src_dir, &dst_dir], None) {
        Ok((0, _, _)) => {}
        Ok((_, _, err)) => return json!({"success": false, "message": format!("mount --bind failed: {}", err.trim())}),
        Err(e) => return json!({"success": false, "message": e}),
    }

    let fstab_line = format!("{} {} none bind,nofail 0 0", fstab_escape(&src_dir), fstab_escape(&dst_dir));
    let cur_fstab = match std::fs::read_to_string("/etc/fstab") {
        Ok(s) => s,
        Err(e) => {
            let _ = run_priv(use_sudo, "umount", &[&dst_dir], None);
            return json!({"success": false, "message": format!("Cannot read /etc/fstab: {}", e)});
        }
    };
    if !cur_fstab.lines().any(|l| l.trim() == fstab_line) {
        let _ = run_priv(use_sudo, "cp", &["-f", "/etc/fstab", "/etc/fstab.wfs.bak"], None);
        let new_fstab = if cur_fstab.trim_end().is_empty() {
            format!("{}\n", fstab_line)
        } else {
            format!("{}\n{}\n", cur_fstab.trim_end(), fstab_line)
        };
        let tmp = std::env::temp_dir().join(format!("wfs_fstab_{}", uuid::Uuid::new_v4().simple()));
        if let Err(e) = std::fs::write(&tmp, &new_fstab) {
            return json!({"success": false, "message": format!("Failed to stage /etc/fstab: {}", e)});
        }
        let cp_res = run_priv(use_sudo, "cp", &["-f", &tmp.to_string_lossy(), "/etc/fstab"], None);
        let _ = std::fs::remove_file(&tmp);
        match cp_res {
            Ok((0, _, _)) => {}
            Ok((_, _, err)) => return json!({"success": false, "message": format!("Failed to update /etc/fstab: {}", err.trim())}),
            Err(e) => return json!({"success": false, "message": e}),
        }
    }

    json!({
        "success": true,
        "message": format!("Bind mounted '{}' to '{}' and updated /etc/fstab (backup at /etc/fstab.wfs.bak).", src_dir, dst_dir),
        "fstab_line": fstab_line,
    })
}

/// Start async 2-way migration job (`to_disk`: SSD -> HDD, `to_root`: HDD -> SSD).
pub fn start_migration_job(
    manager: DiskMigrationManager,
    direction: String,
    disk_mount: String,
    base_dir: std::path::PathBuf,
    folder_name: String,
) -> Value {
    if direction != "to_disk" && direction != "to_root" {
        return json!({"success": false, "message": "Invalid migration direction (expected 'to_disk' or 'to_root')."});
    }
    if !is_safe_disk_folder(&folder_name) || folder_name.contains('/') || folder_name.contains('\\') {
        return json!({"success": false, "message": "Invalid folder name."});
    }
    if !is_linux_host() {
        return json!({"success": false, "message": "Multi-disk bind-mount migration is only supported on Linux hosts."});
    }
    let clean_mount = if direction == "to_disk" {
        match validate_linux_target_mount(&disk_mount, &base_dir) {
            Ok((m, _, _)) => m,
            Err(msg) => return json!({"success": false, "message": msg}),
        }
    } else {
        let mount_raw = disk_mount.trim();
        if mount_raw.is_empty() || !mount_raw.starts_with('/') || mount_raw.chars().any(|c| c.is_control()) {
            return json!({"success": false, "message": "Target disk mount must be a valid absolute path."});
        }
        let Ok(mount_canon) = std::fs::canonicalize(mount_raw) else {
            return json!({"success": false, "message": format!("Target disk mount '{}' does not exist.", mount_raw)});
        };
        let cm = clean_abs_path(&mount_canon.to_string_lossy());
        let bs = base_dir_canonical(&base_dir);
        if cm == bs || path_is_under(&bs, &cm) || path_is_under(&cm, &bs) {
            return json!({"success": false, "message": "Target disk mount must be outside the NAS root."});
        }
        cm
    };
    let is_root = is_root_user();
    let use_sudo = !is_root && has_passwordless_sudo();
    if !is_root && !use_sudo {
        return json!({"success": false, "message": "Passwordless sudo or root privileges required for disk migration."});
    }
    if manager.has_active_job_for_folder(&folder_name) {
        return json!({"success": false, "message": format!("A migration job for '{}' is already running.", folder_name)});
    }

    let job_id = uuid::Uuid::new_v4().simple().to_string()[..12].to_string();
    manager.insert(MigrationJob {
        id: job_id.clone(),
        direction: direction.clone(),
        folder_name: folder_name.clone(),
        disk_mount: clean_mount.clone(),
        state: "running".into(),
        step: "Initializing migration...".into(),
        percent: 5,
        copied_bytes: 0,
        total_bytes: 0,
        message: "Starting background migration worker...".into(),
        error: None,
    });

    let mgr_c = manager.clone();
    let jid_c = job_id.clone();
    tokio::task::spawn_blocking(move || {
        let base_str = base_dir_canonical(&base_dir);
        let dst_in_nas = format!("{}/{}", base_str, folder_name);
        let hdd_path = format!("{}/{}", clean_mount, folder_name);

        if direction == "to_root" {
            // HDD -> SSD: unmount -> remove fstab line -> copy back -> keep HDD backup safe!
            mgr_c.update(&jid_c, |j| {
                j.step = "Unmounting bind mount...".into();
                j.percent = 25;
            });
            if is_linux_mount_point(Path::new(&dst_in_nas)) {
                match run_priv(use_sudo, "umount", &[&dst_in_nas], None) {
                    Ok((0, _, _)) => {}
                    Ok((_, _, err)) => {
                        mgr_c.update(&jid_c, |j| {
                            j.state = "error".into();
                            j.error = Some(err.trim().to_string());
                            j.message = "Failed to unmount bind mount (share may be busy).".into();
                        });
                        return;
                    }
                    Err(e) => {
                        mgr_c.update(&jid_c, |j| {
                            j.state = "error".into();
                            j.error = Some(e);
                            j.message = "Failed to unmount bind mount.".into();
                        });
                        return;
                    }
                }
            }
            let escaped_dst = fstab_escape(&dst_in_nas);
            let cur_fstab = match std::fs::read_to_string("/etc/fstab") {
                Ok(s) => s,
                Err(e) => {
                    mgr_c.update(&jid_c, |j| {
                        j.state = "error".into();
                        j.error = Some(e.to_string());
                        j.message = "Cannot read /etc/fstab.".into();
                    });
                    return;
                }
            };
            let filtered: Vec<&str> = cur_fstab
                .lines()
                .filter(|l| {
                    let t = l.trim();
                    if t.is_empty() || t.starts_with('#') {
                        return true;
                    }
                    t.split_whitespace().nth(1) != Some(escaped_dst.as_str())
                })
                .collect();
            if filtered.len() != cur_fstab.lines().count() {
                let _ = run_priv(use_sudo, "cp", &["-f", "/etc/fstab", "/etc/fstab.wfs.bak"], None);
                let tmp = std::env::temp_dir().join(format!("wfs_fstab_rev_{}", jid_c));
                if std::fs::write(&tmp, format!("{}\n", filtered.join("\n").trim_end())).is_ok() {
                    let _ = run_priv(use_sudo, "cp", &["-f", &tmp.to_string_lossy(), "/etc/fstab"], None);
                    let _ = std::fs::remove_file(&tmp);
                }
            }

            mgr_c.update(&jid_c, |j| {
                j.step = "Copying files back to SSD NAS root (HDD backup preserved)...".into();
                j.percent = 60;
            });
            if let Ok((rc, _, err)) = run_priv(use_sudo, "mkdir", &["-p", &dst_in_nas], None) {
                if rc != 0 {
                    mgr_c.update(&jid_c, |j| {
                        j.state = "error".into();
                        j.error = Some(err.trim().to_string());
                        j.message = "Failed to create destination folder in NAS root.".into();
                    });
                    return;
                }
            }
            match run_priv(use_sudo, "cp", &["-a", &format!("{}/.", hdd_path), &dst_in_nas], None) {
                Ok((0, _, _)) => mgr_c.update(&jid_c, |j| {
                    j.state = "done".into();
                    j.step = "Completed".into();
                    j.percent = 100;
                    j.message = format!(
                        "Migrated '{}' back to SSD NAS root. Original copy kept safely at '{}'.",
                        folder_name, hdd_path
                    );
                }),
                Ok((_, _, err)) => mgr_c.update(&jid_c, |j| {
                    j.state = "error".into();
                    j.error = Some(err.trim().to_string());
                    j.message = "Copy back to SSD failed.".into();
                }),
                Err(e) => mgr_c.update(&jid_c, |j| {
                    j.state = "error".into();
                    j.error = Some(e);
                    j.message = "Copy back to SSD failed.".into();
                }),
            }
        } else {
            // SSD -> HDD: safe copy -> verify -> bind mount + fstab
            if is_linux_mount_point(Path::new(&dst_in_nas)) {
                mgr_c.update(&jid_c, |j| {
                    j.state = "error".into();
                    j.error = Some(format!("'{}' is already a bind mount.", dst_in_nas));
                    j.message = "Folder is already bind-mounted to an external disk.".into();
                });
                return;
            }
            mgr_c.update(&jid_c, |j| {
                j.step = "Copying data from SSD to target disk...".into();
                j.percent = 40;
            });
            match run_priv(use_sudo, "mkdir", &["-p", &hdd_path], None) {
                Ok((0, _, _)) => {}
                Ok((_, _, err)) => {
                    mgr_c.update(&jid_c, |j| {
                        j.state = "error".into();
                        j.error = Some(err.trim().to_string());
                        j.message = "Failed to prepare target disk directory.".into();
                    });
                    return;
                }
                Err(e) => {
                    mgr_c.update(&jid_c, |j| {
                        j.state = "error".into();
                        j.error = Some(e);
                        j.message = "Failed to prepare target disk directory.".into();
                    });
                    return;
                }
            }
            if Path::new(&dst_in_nas).is_dir() {
                match run_priv(use_sudo, "cp", &["-a", &format!("{}/.", dst_in_nas), &hdd_path], None) {
                    Ok((0, _, _)) => {}
                    Ok((_, _, err)) => {
                        mgr_c.update(&jid_c, |j| {
                            j.state = "error".into();
                            j.error = Some(err.trim().to_string());
                            j.message = "Copy to target disk failed.".into();
                        });
                        return;
                    }
                    Err(e) => {
                        mgr_c.update(&jid_c, |j| {
                            j.state = "error".into();
                            j.error = Some(e);
                            j.message = "Copy to target disk failed.".into();
                        });
                        return;
                    }
                }
            }
            mgr_c.update(&jid_c, |j| {
                j.step = "Binding disk folder into NAS root & updating /etc/fstab...".into();
                j.percent = 80;
            });
            let res = apply_linux_bind_mount(&clean_mount, &base_dir, &folder_name);
            if res["success"].as_bool().unwrap_or(false) {
                mgr_c.update(&jid_c, |j| {
                    j.state = "done".into();
                    j.step = "Completed".into();
                    j.percent = 100;
                    j.message = res["message"].as_str().unwrap_or("Migration completed.").into();
                });
            } else {
                mgr_c.update(&jid_c, |j| {
                    j.state = "error".into();
                    j.error = res["message"].as_str().map(|s| s.to_string());
                    j.message = "Bind mount failed after copy.".into();
                });
            }
        }
    });

    json!({
        "success": true,
        "job_id": job_id,
        "message": "Migration job started.",
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bind_mount_snippet_escapes_spaces() {
        let sn = build_bind_mount_snippet("/mnt/hdd", Path::new("/srv/nas"), "My Photos", "indra");
        assert_eq!(sn["success"], true);
        assert!(sn["fstab_line"]
            .as_str()
            .unwrap()
            .contains("/mnt/hdd/My\\040Photos /srv/nas/My\\040Photos none bind,nofail 0 0"));
    }

    #[test]
    fn inspects_host_disks_cross_platform() {
        let (disks, targets) = inspect_host_disks(Path::new("."));
        assert!(!targets.is_empty());
        assert!(!disks.is_empty());
        assert_eq!(targets[0]["mode"], "direct");
        assert!(targets[0]["disk_mount"].as_str().is_some());
    }

    #[test]
    fn decodes_mountinfo_escaped_paths_and_systemd_units() {
        assert_eq!(decode_mountinfo_field("/mnt/hdd\\040NAS"), "/mnt/hdd NAS");
        assert_eq!(decode_mountinfo_field("/srv/nas\\134name"), "/srv/nas\\name");
        assert_eq!(systemd_mount_unit_name("/mnt/hdd"), "mnt-hdd.mount");
        assert_eq!(systemd_mount_unit_name("/mnt/hdd/"), "mnt-hdd.mount");
        assert_eq!(systemd_mount_unit_name("/"), "-.mount");
    }

    #[test]
    fn new_share_on_disk_requires_linux_and_safe_single_folder() {
        assert!(preview_new_share_on_disk("/mnt/hdd", Path::new("."), "../escape").is_err());
        assert!(preview_new_share_on_disk("/mnt/hdd", Path::new("."), "a/b").is_err());
        assert!(preview_new_share_on_disk("relative", Path::new("."), "Media").is_err());
    }
}
