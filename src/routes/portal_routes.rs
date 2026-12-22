//! Portal Home (`/portal`) and live system telemetry APIs powered by `sysinfo`.

use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::Json;
use chrono::{Datelike, Local};
use minijinja::context;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Instant;
use sysinfo::{Disks, Networks, ProcessesToUpdate, System, ThreadKind};

use crate::auth::{is_admin_user, resolve_current_user};
use crate::AppState;

const GB: f64 = 1024.0 * 1024.0 * 1024.0;

/// Persistent cross-platform CPU, RAM, Process & Network throughput sampler.
/// Keeping `System` and `Networks` alive across requests ensures `sysinfo` computes
/// accurate time-delta CPU% and live bytes/sec upload/download speeds on Windows & Linux.
#[derive(Clone)]
pub struct TelemetryMonitor {
    inner: Arc<Mutex<TelemetryInner>>,
}

struct TelemetryInner {
    sys: System,
    /// Dedicated sampler for the process list. Keeping it separate from `sys`
    /// guarantees CPU totals and per-process CPU deltas cover the same interval
    /// (telemetry polling refreshes `sys` independently).
    proc_sys: System,
    networks: Networks,
    last_cpu_refresh: Instant,
    last_net_refresh: Instant,
    last_proc_refresh: Instant,
    cached_cpu_pct: f64,
    cached_up_bps: f64,
    cached_down_bps: f64,
    total_recv: u64,
    total_sent: u64,
}

pub struct TelemetrySnapshot {
    pub cpu_pct: f64,
    pub logical_cores: usize,
    pub physical_cores: usize,
    pub processor_model: String,
    pub ram_total: u64,
    pub ram_used: u64,
    pub ram_avail: u64,
    pub ram_pct: f64,
    pub up_bps: f64,
    pub down_bps: f64,
    pub total_recv: u64,
    pub total_sent: u64,
}

impl Default for TelemetryMonitor {
    fn default() -> Self {
        let mut sys = System::new();
        sys.refresh_cpu_usage();
        sys.refresh_memory();
        let mut proc_sys = System::new();
        proc_sys.refresh_memory();
        proc_sys.refresh_processes(ProcessesToUpdate::All, true);
        let networks = Networks::new_with_refreshed_list();
        let (mut total_recv, mut total_sent) = (0u64, 0u64);
        for (name, data) in networks.list() {
            let low = name.to_lowercase();
            if low == "lo" || low.contains("loopback") {
                continue;
            }
            total_recv = total_recv.saturating_add(data.total_received());
            total_sent = total_sent.saturating_add(data.total_transmitted());
        }
        let now = Instant::now();
        Self {
            inner: Arc::new(Mutex::new(TelemetryInner {
                sys,
                proc_sys,
                networks,
                last_cpu_refresh: now,
                last_net_refresh: now,
                last_proc_refresh: now,
                cached_cpu_pct: 0.0,
                cached_up_bps: 0.0,
                cached_down_bps: 0.0,
                total_recv,
                total_sent,
            })),
        }
    }
}

impl TelemetryMonitor {
    pub fn sample(&self) -> TelemetrySnapshot {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();

        let cpu_elapsed = now.duration_since(g.last_cpu_refresh).as_secs_f64();
        if cpu_elapsed >= 0.35 {
            g.sys.refresh_cpu_usage();
            g.sys.refresh_memory();
            let raw_cpu = g.sys.global_cpu_usage() as f64;
            if raw_cpu.is_finite() {
                g.cached_cpu_pct = round1(raw_cpu.clamp(0.0, 100.0));
            }
            g.last_cpu_refresh = now;
        }

        let net_elapsed = now.duration_since(g.last_net_refresh).as_secs_f64();
        if net_elapsed >= 0.35 {
            g.networks.refresh();
            let (mut delta_rx, mut delta_tx) = (0u64, 0u64);
            let (mut tot_rx, mut tot_tx) = (0u64, 0u64);
            for (name, data) in g.networks.list() {
                let low = name.to_lowercase();
                if low == "lo" || low.contains("loopback") {
                    continue;
                }
                delta_rx = delta_rx.saturating_add(data.received());
                delta_tx = delta_tx.saturating_add(data.transmitted());
                tot_rx = tot_rx.saturating_add(data.total_received());
                tot_tx = tot_tx.saturating_add(data.total_transmitted());
            }
            g.cached_down_bps = round1(delta_rx as f64 / net_elapsed);
            g.cached_up_bps = round1(delta_tx as f64 / net_elapsed);
            g.total_recv = tot_rx;
            g.total_sent = tot_tx;
            g.last_net_refresh = now;
        }

        let logical_cores = g.sys.cpus().len().max(1);
        let physical_cores = g.sys.physical_core_count().unwrap_or(logical_cores);
        let processor_model = g
            .sys
            .cpus()
            .first()
            .map(|c| c.brand().trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| std::env::consts::ARCH.to_string());
        let ram_total = g.sys.total_memory();
        let ram_used = g.sys.used_memory();
        let ram_avail = g.sys.available_memory();
        let ram_pct = if ram_total > 0 {
            round1((ram_used as f64 / ram_total as f64) * 100.0)
        } else {
            0.0
        };

        TelemetrySnapshot {
            cpu_pct: g.cached_cpu_pct,
            logical_cores,
            physical_cores,
            processor_model,
            ram_total,
            ram_used,
            ram_avail,
            ram_pct,
            up_bps: g.cached_up_bps,
            down_bps: g.cached_down_bps,
            total_recv: g.total_recv,
            total_sent: g.total_sent,
        }
    }

    pub fn sample_top_processes(&self, sort_by: &str) -> Vec<Value> {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        if now.duration_since(g.last_proc_refresh).as_secs_f64() >= 0.45
            || g.proc_sys.processes().is_empty()
        {
            g.proc_sys.refresh_memory();
            g.proc_sys.refresh_processes(ProcessesToUpdate::All, true);
            g.last_proc_refresh = now;
        }
        let cores = g.proc_sys.cpus().len().max(1) as f64;
        let total_mem = g.proc_sys.total_memory().max(1) as f64;

        let mut procs: Vec<(f64, f64, Value)> = g
            .proc_sys
            .processes()
            .values()
            // sysinfo on Linux also lists every user thread from /proc/<pid>/task
            // as a process; they share the parent's RSS and inflate the list.
            .filter(|p| p.thread_kind() != Some(ThreadKind::Userland))
            .map(|p| {
                let cpu = round1((p.cpu_usage() as f64 / cores).clamp(0.0, 100.0));
                let mem_bytes = p.memory() as f64;
                let mem_mb = round1(mem_bytes / (1024.0 * 1024.0));
                let mem_pct = round1((mem_bytes / total_mem) * 100.0);
                let name: String = p.name().to_string_lossy().chars().take(48).collect();
                (
                    cpu,
                    mem_mb,
                    json!({
                        "pid": p.pid().as_u32(),
                        "name": name,
                        "user": "",
                        "cpu_pct": cpu,
                        "mem_mb": mem_mb,
                        "mem_pct": mem_pct,
                    }),
                )
            })
            .collect();

        if sort_by == "ram" {
            procs.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| b.0.total_cmp(&a.0)));
        } else {
            procs.sort_by(|a, b| b.0.total_cmp(&a.0).then_with(|| b.1.total_cmp(&a.1)));
        }
        procs.into_iter().take(10).map(|(_, _, v)| v).collect()
    }

    pub fn sample_interfaces(&self) -> Vec<Value> {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.networks.refresh();
        let mut interfaces = Vec::new();
        for (name, data) in g.networks.list() {
            let low = name.to_lowercase();
            if low == "lo" || low.contains("loopback") {
                continue;
            }
            let ipv4 = data
                .ip_networks()
                .iter()
                .find(|ip| ip.addr.is_ipv4())
                .map(|ip| ip.addr.to_string())
                .unwrap_or_default();
            interfaces.push(json!({
                "name": name,
                "is_up": data.total_received() > 0 || data.total_transmitted() > 0 || !ipv4.is_empty(),
                "speed_mbps": 0,
                "rx_bytes": data.total_received(),
                "tx_bytes": data.total_transmitted(),
                "ipv4": ipv4,
            }));
        }
        interfaces
    }
}

fn share_folder_exists(base_dir: &Path, rel: &str) -> bool {
    let clean = rel.replace('\\', "/").trim_matches('/').to_string();
    if clean.is_empty() {
        return true;
    }
    base_dir.join(&clean).is_dir()
}

fn fmt_uptime(secs: u64) -> String {
    let days = secs / 86400;
    let rem = secs % 86400;
    let hours = rem / 3600;
    let mins = (rem % 3600) / 60;
    if days > 0 {
        format!("{}d {}h {}m", days, hours, mins)
    } else if hours > 0 {
        format!("{}h {}m", hours, mins)
    } else {
        format!("{}m", mins)
    }
}

fn round1(v: f64) -> f64 {
    (v * 10.0).round() / 10.0
}

fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

pub(crate) fn normalize_match_path(p: &Path) -> PathBuf {
    let s = p.to_string_lossy();
    if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
        PathBuf::from(format!(r"\\{}", rest))
    } else if let Some(rest) = s.strip_prefix(r"\\?\") {
        PathBuf::from(rest)
    } else {
        p.to_path_buf()
    }
}

fn find_disk_usage_for_path(disks: &Disks, target: &Path) -> (f64, f64, f64, f64) {
    let target_canon =
        normalize_match_path(&std::fs::canonicalize(target).unwrap_or_else(|_| target.to_path_buf()));
    let mut best_len = 0usize;
    let mut best: Option<(u64, u64)> = None;

    for d in disks.list() {
        let mp = normalize_match_path(d.mount_point());
        let mp_len = mp.as_os_str().len();
        if target_canon.starts_with(&mp) && mp_len >= best_len {
            best_len = mp_len;
            best = Some((d.total_space(), d.available_space()));
        } else if best.is_none() {
            best = Some((d.total_space(), d.available_space()));
        }
    }

    if let Some((total, avail)) = best {
        if total > 0 {
            let used = total.saturating_sub(avail);
            let pct = round1((used as f64 / total as f64) * 100.0);
            return (
                pct,
                round1(used as f64 / GB),
                round1(avail as f64 / GB),
                round1(total as f64 / GB),
            );
        }
    }
    (0.0, 0.0, 0.0, 0.0)
}

fn count_trash_items(base_dir: &Path) -> usize {
    let trash_dir = base_dir.join(".trash");
    std::fs::read_dir(trash_dir)
        .map(|rd| {
            rd.flatten()
                .filter(|e| e.file_name().to_string_lossy() != "index.json")
                .count()
        })
        .unwrap_or(0)
}

pub fn wallpaper_context(state: &AppState) -> (String, String) {
    let ver = state
        .db
        .get_setting("wallpaper_version", "1")
        .unwrap_or_else(|_| "1".to_string());
    let dim: i64 = state
        .db
        .get_setting("wallpaper_dim", "38")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(38)
        .clamp(0, 80);
    (ver, format!("{:.2}", dim as f64 / 100.0))
}

/// `GET /portal` — Renders the real `rush/templates/portal_home.html`.
pub async fn portal_home(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let Some((user, sid)) =
        resolve_current_user(&state.db, &state.secret_key, &state.touch_cache, &headers)
    else {
        return Redirect::to("/login?next=/portal").into_response();
    };

    let admin = is_admin_user(&user);
    let base_dir = state.effective_storage_dir();
    let disks = Disks::new_with_refreshed_list();
    let (disk_pct, _disk_used_gb, disk_free_gb, disk_total_gb) =
        find_disk_usage_for_path(&disks, &base_dir);

    let all_users = if admin {
        state.db.list_users().unwrap_or_default()
    } else {
        Vec::new()
    };
    let all_depts = if admin {
        state.db.list_departments().unwrap_or_default()
    } else {
        Vec::new()
    };
    let all_shares = if admin {
        state
            .db
            .list_shares()
            .unwrap_or_default()
            .into_iter()
            .filter(|s| share_folder_exists(&base_dir, &s.path))
            .collect::<Vec<_>>()
    } else {
        Vec::new()
    };
    let user_shares = if !admin {
        state
            .db
            .get_effective_shares_for_user(&user)
            .unwrap_or_default()
            .into_iter()
            .filter(|es| share_folder_exists(&base_dir, &es.share.path))
            .collect::<Vec<_>>()
    } else {
        Vec::new()
    };

    let shares_total = if admin {
        all_shares.len()
    } else {
        user_shares.len()
    };
    let samba_shares = all_shares.iter().filter(|s| s.enable_samba).count();
    let tg_enabled = state
        .db
        .get_setting("tg_enabled", "false")
        .unwrap_or_default()
        .eq_ignore_ascii_case("true");
    let server_port = state
        .db
        .get_setting("port", "5001")
        .unwrap_or_else(|_| "5001".to_string());
    let trash_count = if admin { count_trash_items(&base_dir) } else { 0 };
    let (wallpaper_version, wallpaper_dim_alpha) = wallpaper_context(&state);

    let mut session_map: HashMap<&str, Value> = HashMap::new();
    session_map.insert("logged_in", json!(true));
    session_map.insert("sid", json!(sid));
    session_map.insert("edit_mode_active", json!(state.edit_mode.is_active(&sid)));

    let request_ctx = json!({ "path": "/portal" });
    let stats_ctx = json!({
        "users_total": all_users.len(),
        "users_active": all_users.iter().filter(|u| u.is_active).count(),
        "depts_total": all_depts.len(),
        "shares_total": shares_total,
        "samba_shares": samba_shares,
        "active_links": crate::routes::links_routes::count_active_links(&state),
        "trash_count": trash_count,
        "tg_enabled": tg_enabled,
        "server_port": server_port,
        "disk_pct": disk_pct,
        "disk_free_gb": disk_free_gb,
        "disk_total_gb": disk_total_gb,
        "os_name": std::env::consts::OS,
    });

    match state.templates.get_template("portal_home.html") {
        Ok(tpl) => match tpl.render(context! {
            current_user => user,
            is_admin => admin,
            stats => stats_ctx,
            user_shares => user_shares,
            wallpaper_version => wallpaper_version,
            wallpaper_dim_alpha => wallpaper_dim_alpha,
            request => request_ctx,
            session => session_map,
            current_year => Local::now().year(),
            _flashes => Vec::<(String, String)>::new(),
        }) {
            Ok(html) => Html(html).into_response(),
            Err(err) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("Portal template render error: {}", err),
            )
                .into_response(),
        },
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("Portal template load error: {}", err),
        )
            .into_response(),
    }
}

/// `GET /api/nas/telemetry` — Live system metrics for `/portal` bento dashboard.
pub async fn api_nas_telemetry(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> (StatusCode, Json<Value>) {
    let Some((user, _)) =
        resolve_current_user(&state.db, &state.secret_key, &state.touch_cache, &headers)
    else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"success": false, "message": "Authentication required."})),
        );
    };
    if !is_admin_user(&user) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({"success": false, "message": "Administrator access required."})),
        );
    }

    let snap = state.telemetry.sample();

    let base_dir = state.effective_storage_dir();
    let disks = Disks::new_with_refreshed_list();
    let (disk_pct, disk_used_gb, _disk_free_gb, disk_total_gb) =
        find_disk_usage_for_path(&disks, &base_dir);

    // Use canonical, deduplicated physical mounts (no bind-mount aliases or tiny system partitions).
    let canonical_disks = crate::disks::inspect_host_disks(&base_dir).0;
    let mounts: Vec<Value> = canonical_disks
        .iter()
        .filter(|d| d["total_gb"].as_f64().unwrap_or(0.0) > 0.0)
        .take(6)
        .map(|d| {
            let mp = d["mountpoint"].as_str().unwrap_or("/");
            let is_root = d["is_nas_root"].as_bool().unwrap_or(false);
            let label = if is_root {
                format!("NAS Root ({})", mp)
            } else {
                format!("{} ({})", d["kind"].as_str().unwrap_or("Disk"), mp)
            };
            json!({
                "label": label,
                "mount": mp,
                "fstype": d["fstype"].as_str().unwrap_or(""),
                "percent": d["percent"].as_f64().unwrap_or(0.0),
                "used_gb": d["used_gb"].as_f64().unwrap_or(0.0),
                "total_gb": d["total_gb"].as_f64().unwrap_or(0.0),
            })
        })
        .collect();

    let tg_enabled = state
        .db
        .get_setting("tg_enabled", "false")
        .unwrap_or_default()
        .eq_ignore_ascii_case("true");
    let smbd_st = crate::samba::get_samba_quick_status();
    let samba_info = json!({
        "state": smbd_st,
        "label": match smbd_st.as_str() {
            "active" => "Active",
            "windows" => "Windows SMB",
            "not_installed" => "Not Installed",
            _ => "Stopped",
        },
        "detail": if cfg!(target_os = "linux") {
            format!("smbd {}", smbd_st)
        } else {
            format!("Windows SMB ({})", smbd_st)
        },
    });
    let cpu_temp = crate::disks::read_linux_cpu_temp();
    let power_info = crate::disks::read_linux_power_info();

    (
        StatusCode::OK,
        Json(json!({
            "success": true,
            "cpu": {
                "percent": snap.cpu_pct,
                "physical_cores": snap.physical_cores,
                "logical_cores": snap.logical_cores,
                "temp": cpu_temp,
                "load_1m": Value::Null,
            },
            "ram": {
                "percent": snap.ram_pct,
                "used_gb": round1(snap.ram_used as f64 / GB),
                "total_gb": round1(snap.ram_total as f64 / GB),
            },
            "storage": {
                "percent": disk_pct,
                "used_gb": disk_used_gb,
                "total_gb": disk_total_gb,
                "mounts": mounts,
            },
            "network": {
                "up_bps": snap.up_bps,
                "down_bps": snap.down_bps,
                "total_recv_bytes": snap.total_recv,
                "total_sent_bytes": snap.total_sent,
            },
            "services": {
                "uptime": fmt_uptime(System::uptime()),
                "samba": samba_info,
                "telegram_enabled": tg_enabled,
                "active_links": crate::routes::links_routes::count_active_links(&state),
                "trash_count": count_trash_items(&base_dir),
            },
            "power": power_info,
            "firewall": {"active": true, "label": "Managed", "detail": std::env::consts::OS},
            "updated_at": Local::now().format("%H:%M:%S").to_string(),
        })),
    )
}

#[derive(Debug, Deserialize)]
pub struct TopProcQuery {
    pub sort: Option<String>,
}

/// `GET /api/nas/top-processes`
pub async fn api_nas_top_processes(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<TopProcQuery>,
) -> (StatusCode, Json<Value>) {
    let Some((user, _)) =
        resolve_current_user(&state.db, &state.secret_key, &state.touch_cache, &headers)
    else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"success": false, "message": "Authentication required."})),
        );
    };
    if !is_admin_user(&user) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({"success": false, "message": "Administrator access required."})),
        );
    }

    let sort_by = query.sort.unwrap_or_else(|| "cpu".to_string()).to_lowercase();
    let top = state.telemetry.sample_top_processes(&sort_by);
    (
        StatusCode::OK,
        Json(json!({
            "success": true,
            "sort": sort_by,
            "processes": top,
            "updated_at": Local::now().format("%H:%M:%S").to_string(),
        })),
    )
}

#[derive(Debug, Deserialize)]
pub struct RecentActivityQuery {
    pub limit: Option<i64>,
}

/// `GET /api/nas/recent-activity`
pub async fn api_nas_recent_activity(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<RecentActivityQuery>,
) -> (StatusCode, Json<Value>) {
    let Some((user, _)) =
        resolve_current_user(&state.db, &state.secret_key, &state.touch_cache, &headers)
    else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"success": false, "message": "Authentication required."})),
        );
    };
    if !is_admin_user(&user) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({"success": false, "message": "Administrator access required."})),
        );
    }

    let limit = query.limit.unwrap_or(12).clamp(1, 30);
    match state.db.list_recent_audit_logs(limit) {
        Ok(events) => (
            StatusCode::OK,
            Json(json!({ "success": true, "events": events })),
        ),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "success": false, "message": err.to_string(), "events": [] })),
        ),
    }
}

#[derive(Debug, Deserialize)]
pub struct QuickSearchQuery {
    pub q: Option<String>,
}

/// `GET /api/portal/quick_search` — Unified Ctrl+K Quick Switcher.
pub async fn api_portal_quick_search(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<QuickSearchQuery>,
) -> (StatusCode, Json<Value>) {
    let Some((user, _)) =
        resolve_current_user(&state.db, &state.secret_key, &state.touch_cache, &headers)
    else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"success": false, "message": "Authentication required."})),
        );
    };

    let q = query.q.unwrap_or_default().trim().to_lowercase();
    let admin = is_admin_user(&user);

    let mut modules = vec![
        ("Portal Dashboard", "Live telemetry & NAS modules", "/portal", "bi-grid-1x2-fill", "indigo", "home dashboard portal telemetry cpu ram"),
        ("File Station", "Browse, upload, and share files", "/files", "bi-folder2-open", "amber", "files explorer folders upload download"),
    ];
    if admin {
        modules.extend([
            ("Samba Shares (SMB)", "Manage Linux SMB shares & active clients", "/samba", "bi-hdd-network-fill", "sky", "smb samba windows network share"),
            ("User Management & ACL", "Users, departments, and folder permissions", "/users", "bi-people-fill", "teal", "users roles departments permissions acl"),
            ("Settings: Server & Wallpaper", "Host, PINs, Telegram, and appearance", "/settings", "bi-sliders", "indigo", "settings config pin telegram wallpaper theme"),
            ("Settings: Storage & Quotas", "Per-share disk usage & quota limits", "/settings#storage", "bi-hdd-stack", "amber", "storage disk quota capacity"),
            ("Settings: Activity Log & Export", "Audit trail with CSV/JSON export", "/settings#audit", "bi-journal-text", "emerald", "audit logs activity csv export"),
            ("Settings: Backup & Maintenance", "SQLite ZIP backup & temp/trash cleanup", "/settings#backup", "bi-cloud-download", "sky", "backup zip maintenance cleanup trash"),
        ]);
    }

    let modules_out: Vec<Value> = modules
        .into_iter()
        .filter(|(t, s, _, _, _, kw)| {
            q.is_empty()
                || t.to_lowercase().contains(&q)
                || s.to_lowercase().contains(&q)
                || kw.contains(&q)
        })
        .take(8)
        .map(|(t, s, u, i, tone, _)| {
            json!({"title": t, "subtitle": s, "url": u, "icon": i, "tone": tone})
        })
        .collect();

    let base_dir = state.effective_storage_dir();
    let shares_out: Vec<Value> = if admin {
        state
            .db
            .list_shares()
            .unwrap_or_default()
            .into_iter()
            .filter(|sh| {
                share_folder_exists(&base_dir, &sh.path)
                    && (q.is_empty()
                        || sh.name.to_lowercase().contains(&q)
                        || sh.path.to_lowercase().contains(&q))
            })
            .take(8)
            .map(|sh| {
                let rel = sh.path.trim_matches('/');
                let encoded_rel = rel
                    .split('/')
                    .filter(|s| !s.is_empty())
                    .map(|s| urlencoding::encode(s).into_owned())
                    .collect::<Vec<_>>()
                    .join("/");
                json!({
                    "title": sh.name,
                    "subtitle": if rel.is_empty() { "/ (Shared Root)".to_string() } else { format!("/{}", rel) },
                    "url": if rel.is_empty() { "/files".to_string() } else { format!("/files/{}", encoded_rel) },
                    "icon": "bi-folder-fill",
                    "tone": "amber",
                })
            })
            .collect()
    } else {
        state
            .db
            .get_effective_shares_for_user(&user)
            .unwrap_or_default()
            .into_iter()
            .filter(|es| {
                share_folder_exists(&base_dir, &es.share.path)
                    && (q.is_empty()
                        || es.share.name.to_lowercase().contains(&q)
                        || es.share.path.to_lowercase().contains(&q))
            })
            .take(8)
            .map(|es| {
                let rel = es.share.path.trim_matches('/');
                let encoded_rel = rel
                    .split('/')
                    .filter(|s| !s.is_empty())
                    .map(|s| urlencoding::encode(s).into_owned())
                    .collect::<Vec<_>>()
                    .join("/");
                json!({
                    "title": es.share.name,
                    "subtitle": if rel.is_empty() { "/ (Shared Root)".to_string() } else { format!("/{}", rel) },
                    "url": if rel.is_empty() { "/files".to_string() } else { format!("/files/{}", encoded_rel) },
                    "icon": "bi-folder-fill",
                    "tone": "amber",
                })
            })
            .collect()
    };

    let mut users_out = Vec::new();
    let mut depts_out = Vec::new();
    if admin && !q.is_empty() {
        for u in state.db.list_users().unwrap_or_default() {
            if u.username.to_lowercase().contains(&q) || u.display_name.to_lowercase().contains(&q) {
                users_out.push(json!({
                    "title": u.display_name,
                    "subtitle": format!("@{} ({})", u.username, u.role),
                    "url": "/users",
                    "icon": "bi-person-circle",
                    "tone": "teal",
                }));
            }
        }
        for d in state.db.list_departments().unwrap_or_default() {
            if d.name.to_lowercase().contains(&q) {
                depts_out.push(json!({
                    "title": d.name,
                    "subtitle": format!("Department ({} members)", d.member_count),
                    "url": "/users",
                    "icon": "bi-diagram-3-fill",
                    "tone": "indigo",
                }));
            }
        }
    }

    (
        StatusCode::OK,
        Json(json!({
            "success": true,
            "modules": modules_out,
            "shares": shares_out,
            "users": users_out.into_iter().take(6).collect::<Vec<_>>(),
            "departments": depts_out.into_iter().take(6).collect::<Vec<_>>(),
        })),
    )
}

/// `GET /system_stats` — Detailed system stats JSON used by File Station monitor modal.
pub async fn system_stats(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> (StatusCode, Json<Value>) {
    let Some((user, _)) =
        resolve_current_user(&state.db, &state.secret_key, &state.touch_cache, &headers)
    else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"error": "Authentication required."})),
        );
    };
    if !is_admin_user(&user) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({"error": "Administrator privileges required."})),
        );
    }

    let snap = state.telemetry.sample();
    let os_version = System::long_os_version().unwrap_or_else(|| std::env::consts::OS.to_string());

    let disks = Disks::new_with_refreshed_list();
    let disk_partitions: Vec<Value> = disks
        .list()
        .iter()
        .filter(|d| d.total_space() > 0)
        .map(|d| {
            let total = d.total_space();
            let free = d.available_space();
            let used = total.saturating_sub(free);
            let pct = round2((used as f64 / total as f64) * 100.0);
            json!({
                "device": d.name().to_string_lossy(),
                "mountpoint": d.mount_point().to_string_lossy(),
                "fstype": d.file_system().to_string_lossy(),
                "disk_total_gb": round2(total as f64 / GB),
                "disk_used_gb": round2(used as f64 / GB),
                "disk_free_gb": round2(free as f64 / GB),
                "disk_used_percent": pct,
            })
        })
        .collect();

    (
        StatusCode::OK,
        Json(json!({
            "processor_model": snap.processor_model,
            "os_version": os_version,
            "cpu_percent": snap.cpu_pct,
            "cpu_cores": snap.logical_cores,
            "cpu_temp": crate::disks::read_linux_cpu_temp(),
            "load_avg": Value::Null,
            "updated_at": Local::now().format("%H:%M:%S").to_string(),
            "ram_total_gb": round2(snap.ram_total as f64 / GB),
            "ram_available_gb": round2(snap.ram_avail as f64 / GB),
            "ram_used_gb": round2(snap.ram_used as f64 / GB),
            "ram_percent": snap.ram_pct,
            "disk_partitions": disk_partitions,
            "active_connections": [],
        })),
    )
}

/// `GET /api/nas/network-details` — Clean network interfaces & Quick Connect endpoints.
pub async fn api_nas_network_details(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> (StatusCode, Json<Value>) {
    let Some((user, _)) =
        resolve_current_user(&state.db, &state.secret_key, &state.touch_cache, &headers)
    else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"success": false, "message": "Authentication required."})),
        );
    };
    if !is_admin_user(&user) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({"success": false, "message": "Administrator access required."})),
        );
    }

    let interfaces = state.telemetry.sample_interfaces();
    let lan_ip = crate::samba::detect_lan_ips()
        .into_iter()
        .next()
        .unwrap_or_else(|| "127.0.0.1".to_string());

    let port = state
        .db
        .get_setting("port", "5000")
        .unwrap_or_else(|_| "5000".into());
    let public_base = state
        .db
        .get_setting("public_base_url", "")
        .unwrap_or_default();
    let smb_clients: Vec<Value> = Vec::new();
    let smb_available = matches!(
        crate::samba::get_samba_quick_status().as_str(),
        "active" | "windows"
    ) || !smb_clients.is_empty();

    (
        StatusCode::OK,
        Json(json!({
            "success": true,
            "hostname": System::host_name().unwrap_or_else(|| "noranas".into()),
            "port": port,
            "lan_ip": lan_ip,
            "vpn_ip": "",
            "public_url": public_base,
            "interfaces": interfaces,
            "smb_available": smb_available,
            "smb_clients": smb_clients,
            "updated_at": Local::now().format("%H:%M:%S").to_string(),
        })),
    )
}

fn prefix_to_ipv4_netmask(prefix: u8) -> String {
    let mask: u32 = if prefix == 0 {
        0
    } else if prefix >= 32 {
        u32::MAX
    } else {
        u32::MAX << (32 - prefix)
    };
    format!(
        "{}.{}.{}.{}",
        (mask >> 24) & 0xFF,
        (mask >> 16) & 0xFF,
        (mask >> 8) & 0xFF,
        mask & 0xFF
    )
}

fn collect_gateway_and_dns_map() -> HashMap<String, (String, String)> {
    let mut map: HashMap<String, (String, String)> = HashMap::new();
    #[cfg(windows)]
    {
        let ps = "try { $c = @(Get-NetIPConfiguration -ErrorAction Stop | ForEach-Object { $gw = if ($_.IPv4DefaultGateway) { $_.IPv4DefaultGateway.NextHop } else { '' }; $dns = @($_.DNSServer | Where-Object { $_.AddressFamily -eq 2 } | Select-Object -ExpandProperty ServerAddresses) -join ', '; [PSCustomObject]@{ name = $_.InterfaceAlias; gw = [string]$gw; dns = [string]$dns } }); $c | ConvertTo-Json -Compress } catch {}";
        if let Ok((0, out, _)) = crate::samba::run_cmd(
            "powershell.exe",
            &[
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                ps,
            ],
            None,
        ) {
            let trimmed = out.trim();
            if !trimmed.is_empty() {
                if let Ok(parsed) = serde_json::from_str::<Value>(trimmed) {
                    let items: Vec<Value> = match parsed {
                        Value::Array(a) => a,
                        Value::Object(_) => vec![parsed],
                        _ => Vec::new(),
                    };
                    for it in items {
                        let name = it["name"].as_str().unwrap_or("").trim().to_lowercase();
                        if name.is_empty() {
                            continue;
                        }
                        let gw = it["gw"].as_str().unwrap_or("").trim().to_string();
                        let dns = it["dns"].as_str().unwrap_or("").trim().to_string();
                        map.insert(name, (gw, dns));
                    }
                }
            }
        }
    }
    #[cfg(not(windows))]
    {
        let dns_list: Vec<String> = std::fs::read_to_string("/etc/resolv.conf")
            .unwrap_or_default()
            .lines()
            .filter_map(|line| {
                let t = line.trim();
                t.strip_prefix("nameserver ")
                    .map(|v| v.trim().to_string())
                    .filter(|v| !v.is_empty())
            })
            .collect();
        let dns_str = dns_list.join(", ");
        if let Ok(route_txt) = std::fs::read_to_string("/proc/net/route") {
            for line in route_txt.lines().skip(1) {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() >= 3 && parts[1] == "00000000" {
                    if let Ok(gw_u32) = u32::from_str_radix(parts[2], 16) {
                        let gw = format!(
                            "{}.{}.{}.{}",
                            gw_u32 & 0xFF,
                            (gw_u32 >> 8) & 0xFF,
                            (gw_u32 >> 16) & 0xFF,
                            (gw_u32 >> 24) & 0xFF
                        );
                        map.insert(parts[0].to_lowercase(), (gw, dns_str.clone()));
                    }
                }
            }
        }
        if !dns_str.is_empty() {
            map.entry("*".to_string()).or_insert((String::new(), dns_str));
        }
    }
    map
}

#[cfg(windows)]
fn collect_windows_network_configs() -> Vec<Value> {
    let ps = "try { $out = @(); $cfgs = @(Get-NetIPConfiguration -ErrorAction SilentlyContinue | Where-Object { $_.NetAdapter.Status -eq 'Up' -or $_.IPv4Address }); foreach ($c in $cfgs) { $alias = [string]$c.InterfaceAlias; $mac = ''; try { $mac = ([string]$c.NetAdapter.MacAddress).Replace('-', ':') } catch {}; if ($mac -eq '00:00:00:00:00:00') { $mac = '' }; $gw = ''; if ($c.IPv4DefaultGateway) { $gw = [string]$c.IPv4DefaultGateway.NextHop }; $dns = @($c.DNSServer | Where-Object { $_.AddressFamily -eq 2 } | ForEach-Object { $_.ServerAddresses }) -join ', '; $idx = $c.InterfaceIndex; $ips = @(Get-NetIPAddress -InterfaceIndex $idx -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress -ne '127.0.0.1' -and $_.IPAddress -notlike '169.254.*' }); foreach ($ip in $ips) { if ([string]$ip.IPAddress) { $out += [PSCustomObject]@{ interface = $alias; ip_address = [string]$ip.IPAddress; prefix = [int]$ip.PrefixLength; mac_address = $mac; gateway = $gw; dns = $dns } } } }; $out | ConvertTo-Json -Compress } catch {}";
    let parsed = match crate::samba::run_cmd(
        "powershell.exe",
        &[
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            ps,
        ],
        None,
    ) {
        Ok((0, out, _)) => serde_json::from_str::<Value>(out.trim()).ok(),
        _ => None,
    };
    let Some(val) = parsed else {
        return Vec::new();
    };
    let items: Vec<Value> = match val {
        Value::Array(a) => a,
        Value::Object(_) => vec![val],
        _ => Vec::new(),
    };
    items
        .into_iter()
        .filter_map(|it| {
            let iface = it["interface"].as_str().unwrap_or("").trim().to_string();
            let ip = it["ip_address"].as_str().unwrap_or("").trim().to_string();
            if iface.is_empty() || ip.is_empty() {
                return None;
            }
            let prefix = it["prefix"].as_u64().unwrap_or(24).min(32) as u8;
            let mac = it["mac_address"].as_str().unwrap_or("").trim().to_string();
            let gw = it["gateway"].as_str().unwrap_or("").trim().to_string();
            let dns = it["dns"].as_str().unwrap_or("").trim().to_string();
            Some(json!({
                "interface": iface,
                "status": "Up",
                "ip_address": ip,
                "cidr": format!("/{}", prefix),
                "netmask": prefix_to_ipv4_netmask(prefix),
                "mac_address": if mac.is_empty() { "-".to_string() } else { mac.to_uppercase() },
                "gateway": if gw.is_empty() { "-".to_string() } else { gw },
                "dns": if dns.is_empty() { "-".to_string() } else { dns },
            }))
        })
        .collect()
}

/// `GET /network_config` — File Station Network Configuration modal endpoint.
pub async fn network_config(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> (StatusCode, Json<Value>) {
    let Some((user, _)) =
        resolve_current_user(&state.db, &state.secret_key, &state.touch_cache, &headers)
    else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"error": "Authentication required."})),
        );
    };
    if !is_admin_user(&user) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({"error": "Administrator privileges required."})),
        );
    }

    let (interfaces, network_configs) = tokio::task::spawn_blocking(|| {
        let gw_dns = collect_gateway_and_dns_map();
        let default_dns = gw_dns
            .get("*")
            .map(|(_, d)| d.clone())
            .unwrap_or_default();
        let networks = Networks::new_with_refreshed_list();
        let mut interfaces: Vec<Value> = Vec::new();
        let mut configs: Vec<Value> = Vec::new();

        for (name, data) in networks.list() {
            interfaces.push(json!({
                "name": name,
                "rx_bytes": data.total_received(),
                "tx_bytes": data.total_transmitted(),
            }));

            let low = name.to_lowercase();
            if low == "lo" || low.contains("loopback") {
                continue;
            }
            let ipv4_nets: Vec<_> = data
                .ip_networks()
                .iter()
                .filter(|ip| ip.addr.is_ipv4() && !ip.addr.is_loopback())
                .collect();
            if ipv4_nets.is_empty() {
                continue;
            }
            let mac = data.mac_address().to_string();
            let mac_display = if mac.is_empty() || mac == "00:00:00:00:00:00" {
                "-".to_string()
            } else {
                mac.to_uppercase()
            };
            let (gw, dns) = gw_dns
                .get(&low)
                .cloned()
                .unwrap_or_else(|| (String::new(), default_dns.clone()));

            for ipn in ipv4_nets {
                let ip_str = ipn.addr.to_string();
                if ip_str.starts_with("169.254.") {
                    continue;
                }
                configs.push(json!({
                    "interface": name,
                    "status": "Up",
                    "ip_address": ip_str,
                    "cidr": format!("/{}", ipn.prefix),
                    "netmask": prefix_to_ipv4_netmask(ipn.prefix),
                    "mac_address": mac_display,
                    "gateway": if gw.is_empty() { "-".to_string() } else { gw.clone() },
                    "dns": if dns.is_empty() { "-".to_string() } else { dns.clone() },
                }));
            }
        }
        #[cfg(windows)]
        if configs.is_empty() {
            configs = collect_windows_network_configs();
        }
        configs.sort_by(|a, b| {
            let ga = a["gateway"].as_str().unwrap_or("-") == "-";
            let gb = b["gateway"].as_str().unwrap_or("-") == "-";
            ga.cmp(&gb).then_with(|| {
                a["interface"]
                    .as_str()
                    .unwrap_or("")
                    .cmp(b["interface"].as_str().unwrap_or(""))
            })
        });
        (interfaces, configs)
    })
    .await
    .unwrap_or_default();

    (
        StatusCode::OK,
        Json(json!({
            "hostname": System::host_name().unwrap_or_else(|| "noranas".into()),
            "host": state.db.get_setting("host", "127.0.0.1").unwrap_or_else(|_| "127.0.0.1".into()),
            "port": state.db.get_setting("port", "5000").unwrap_or_else(|_| "5000".into()),
            "interfaces": interfaces,
            "network_configs": network_configs,
        })),
    )
}

/// `GET /api/nas/storage-details` — Mounted filesystems breakdown for `/portal` Storage card.
pub async fn api_nas_storage_details(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> (StatusCode, Json<Value>) {
    let Some((user, _)) =
        resolve_current_user(&state.db, &state.secret_key, &state.touch_cache, &headers)
    else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"success": false, "message": "Authentication required."})),
        );
    };
    if !is_admin_user(&user) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({"success": false, "message": "Administrator access required."})),
        );
    }

    let base_dir = state.effective_storage_dir();
    let canonical_disks = crate::disks::inspect_host_disks(&base_dir).0;
    let mounts: Vec<Value> = canonical_disks
        .iter()
        .map(|d| {
            json!({
                "mountpoint": d["mountpoint"].as_str().unwrap_or("/"),
                "device": d["device"].as_str().unwrap_or(""),
                "fstype": d["fstype"].as_str().unwrap_or(""),
                "total_gb": d["total_gb"].as_f64().unwrap_or(0.0),
                "used_gb": d["used_gb"].as_f64().unwrap_or(0.0),
                "free_gb": d["free_gb"].as_f64().unwrap_or(0.0),
                "percent": d["percent"].as_f64().unwrap_or(0.0),
            })
        })
        .collect();

    (
        StatusCode::OK,
        Json(json!({
            "success": true,
            "base_dir": base_dir.to_string_lossy(),
            "mounts": mounts,
            "disks": [],
            "updated_at": Local::now().format("%H:%M:%S").to_string(),
        })),
    )
}

fn bounded_dir_size(path: &Path, max_files: usize) -> (u64, usize, bool) {
    let mut total_bytes = 0u64;
    let mut file_count = 0usize;
    let mut partial = false;
    let mut stack = vec![path.to_path_buf()];

    while let Some(dir) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in rd.flatten() {
            if file_count >= max_files {
                partial = true;
                return (total_bytes, file_count, partial);
            }
            let Ok(ft) = entry.file_type() else { continue };
            if ft.is_symlink() {
                continue;
            }
            if ft.is_dir() {
                stack.push(entry.path());
            } else if ft.is_file() {
                file_count += 1;
                if let Ok(m) = entry.metadata() {
                    total_bytes = total_bytes.saturating_add(m.len());
                }
            }
        }
    }
    (total_bytes, file_count, partial)
}

/// `GET /api/nas/storage-top-folders` — Bounded top largest folders under NAS base directory.
pub async fn api_nas_storage_top_folders(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> (StatusCode, Json<Value>) {
    let Some((user, _)) =
        resolve_current_user(&state.db, &state.secret_key, &state.touch_cache, &headers)
    else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"success": false, "message": "Authentication required.", "folders": []})),
        );
    };
    if !is_admin_user(&user) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({"success": false, "message": "Administrator access required.", "folders": []})),
        );
    }

    let base_dir = state.effective_storage_dir();
    if !base_dir.is_dir() {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({"success": false, "message": "Base NAS directory not found.", "folders": []})),
        );
    }

    let out = tokio::task::spawn_blocking(move || {
        let mut folders: Vec<(u64, Value)> = Vec::new();
        if let Ok(rd) = std::fs::read_dir(&base_dir) {
            for entry in rd
                .flatten()
                .filter(|entry| {
                    let name = entry.file_name().to_string_lossy().to_string();
                    if name.starts_with('.') {
                        return false;
                    }
                    entry
                        .file_type()
                        .map(|ft| !ft.is_symlink() && ft.is_dir())
                        .unwrap_or(false)
                })
                .take(40)
            {
                let name = entry.file_name().to_string_lossy().to_string();
                let (sz, _, _) = bounded_dir_size(&entry.path(), 15_000);
                folders.push((
                    sz,
                    json!({
                        "name": name,
                        "path": entry.path().to_string_lossy(),
                        "bytes": sz,
                        "size_label": crate::routes::files_routes::format_bytes(sz),
                    }),
                ));
            }
        }
        folders.sort_by_key(|a| std::cmp::Reverse(a.0));
        folders
            .into_iter()
            .take(12)
            .map(|(_, v)| v)
            .collect::<Vec<Value>>()
    })
    .await
    .unwrap_or_default();

    (
        StatusCode::OK,
        Json(json!({
            "success": true,
            "folders": out,
            "updated_at": Local::now().format("%H:%M:%S").to_string(),
        })),
    )
}

/// `GET /event_log/1074` — Windows shutdown/restart Event Log (ID 1074), graceful fallback on Linux.
pub async fn event_log_1074(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> (StatusCode, Json<Value>) {
    let Some((user, _)) =
        resolve_current_user(&state.db, &state.secret_key, &state.touch_cache, &headers)
    else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"success": false, "error": "Authentication required."})),
        );
    };
    if !is_admin_user(&user) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({"success": false, "error": "Administrator privileges required."})),
        );
    }

    if !cfg!(windows) {
        return (
            StatusCode::OK,
            Json(json!({
                "success": false,
                "error": "Event Log (ID 1074) feature is only available on Windows.",
            })),
        );
    }

    let out = crate::samba::run_cmd(
        "wevtutil",
        &[
            "qe",
            "System",
            "/q:*[System[(EventID=1074)]]",
            "/c:25",
            "/rd:true",
            "/f:text",
        ],
        None,
    );
    match out {
        Ok((0, stdout, _)) => {
            let mut logs: Vec<Value> = Vec::new();
            let (mut time_created, mut process, mut reason) =
                (String::new(), String::new(), String::new());
            for line in stdout.lines() {
                let t = line.trim();
                if t.starts_with("Date:") || t.starts_with("Tanggal:") {
                    if !time_created.is_empty() {
                        logs.push(json!({
                            "TimeCreated": time_created,
                            "Process": if process.is_empty() { "N/A" } else { &process },
                            "Reason": if reason.is_empty() { "N/A" } else { &reason },
                        }));
                    }
                    time_created = t.split_once(':').map(|(_, v)| v.trim().to_string()).unwrap_or_default();
                    process.clear();
                    reason.clear();
                } else if t.contains("Process Name:") || t.contains("Nama Proses:") {
                    process = t.split_once(':').map(|(_, v)| v.trim().to_string()).unwrap_or_default();
                } else if t.contains("Reason:") || t.contains("Alasan:") || t.contains("Shutdown Type:") {
                    let r = t.split_once(':').map(|(_, v)| v.trim()).unwrap_or("");
                    if !r.is_empty() {
                        if !reason.is_empty() {
                            reason.push_str(" | ");
                        }
                        reason.push_str(r);
                    }
                }
            }
            if !time_created.is_empty() {
                logs.push(json!({
                    "TimeCreated": time_created,
                    "Process": if process.is_empty() { "N/A" } else { &process },
                    "Reason": if reason.is_empty() { "N/A" } else { &reason },
                }));
            }
            (
                StatusCode::OK,
                Json(json!({
                    "success": true,
                    "logs": logs,
                    "message": "Logs retrieved successfully.",
                })),
            )
        }
        Ok((_, _, err)) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"success": false, "error": err.trim()})),
        ),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"success": false, "error": e})),
        ),
    }
}
