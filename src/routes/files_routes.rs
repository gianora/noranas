//! Core File Station routes: directory browser, streaming download with HTTP Range,
//! fast JPEG thumbnails with ETag/LRU cache, metadata API, chunked upload, move/rename/delete
//! (Recycle Bin), ZIP compress/extract (Zip Slip & Zip Bomb hardened), and text save.

use axum::body::Body;
use axum::extract::{ConnectInfo, Multipart, Path as AxumPath, Query, State};
use axum::http::header::{
    ACCEPT, ACCEPT_RANGES, CACHE_CONTROL, CONTENT_DISPOSITION, CONTENT_LENGTH, CONTENT_RANGE,
    CONTENT_SECURITY_POLICY, CONTENT_TYPE, ETAG, IF_NONE_MATCH, RANGE,
};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::{Form, Json};
use chrono::{DateTime, Datelike, Local, NaiveDateTime, TimeZone};
use image::codecs::jpeg::JpegEncoder;
use image::ImageReader;
use minijinja::context;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{Cursor, Read, Write};
use std::net::SocketAddr;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};
use tokio_util::io::ReaderStream;
use uuid::Uuid;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

use crate::auth::{
    format_actor_label, get_user_access_for_rel_path, is_admin_user, is_safe_path,
    resolve_current_user, sanitize_filename, user_has_feature, verify_password,
};
use crate::db::User;
use crate::routes::portal_routes::wallpaper_context;
use crate::AppState;

pub(crate) const MAX_UPLOAD_BYTES: u64 = 2 * 1024 * 1024 * 1024; // 2 GB cap per file/extraction
const THUMB_CACHE_MAX: usize = 120;

// =============================================================================
// Thumbnail In-Memory LRU Cache
// =============================================================================

type ThumbCacheInner = (HashMap<String, Vec<u8>>, VecDeque<String>);

#[derive(Clone, Default)]
pub struct ThumbnailCache {
    inner: Arc<Mutex<ThumbCacheInner>>,
}

impl ThumbnailCache {
    pub fn get(&self, key: &str) -> Option<Vec<u8>> {
        self.inner.lock().ok()?.0.get(key).cloned()
    }

    pub fn insert(&self, key: String, bytes: Vec<u8>) {
        if let Ok(mut guard) = self.inner.lock() {
            if !guard.0.contains_key(&key) {
                if guard.1.len() >= THUMB_CACHE_MAX {
                    if let Some(old) = guard.1.pop_front() {
                        guard.0.remove(&old);
                    }
                }
                guard.1.push_back(key.clone());
            }
            guard.0.insert(key, bytes);
        }
    }
}

// =============================================================================
// Helpers
// =============================================================================

pub fn format_bytes(size: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut val = size as f64;
    let mut idx = 0usize;
    while val >= 1024.0 && idx < UNITS.len() - 1 {
        val /= 1024.0;
        idx += 1;
    }
    if idx == 0 {
        format!("{} B", size)
    } else {
        format!("{:.2} {}", val, UNITS[idx])
    }
}

fn fmt_system_time(st: SystemTime) -> String {
    let dt: DateTime<Local> = st.into();
    dt.format("%Y-%m-%d %H:%M:%S").to_string()
}

fn system_time_nanos(st: SystemTime) -> u128 {
    st.duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0)
}

fn clean_rel_path(raw: &str) -> String {
    raw.replace("&#x2f;", "/")
        .replace("&#x2F;", "/")
        .replace("&#47;", "/")
        .replace("&#x5c;", "\\")
        .replace("&amp;", "&")
        .replace('\\', "/")
        .trim_matches('/')
        .to_string()
}

/// Returns `true` if any path segment starts with `.` (blocks direct access to `.trash`, `.upload_temp`, `.git`, `.env`, etc.).
pub fn has_hidden_segment(rel: &str) -> bool {
    rel.replace('\\', "/")
        .split('/')
        .any(|seg| seg.starts_with('.'))
}

fn sanitize_subpath(raw: &str) -> Option<String> {
    let norm = raw.replace('\\', "/");
    let mut parts = Vec::new();
    for seg in norm.split('/') {
        let s = seg.trim();
        if s.is_empty() || s == "." {
            continue;
        }
        if s == ".." {
            return None;
        }
        let clean = sanitize_filename(s)?;
        parts.push(clean);
    }
    Some(parts.join("/"))
}

pub fn is_allowed_extension(state: &AppState, ext_with_dot: &str, allow_zip: bool) -> bool {
    let ext = ext_with_dot.trim().to_lowercase();
    if allow_zip && ext == ".zip" {
        return true;
    }
    let raw = state
        .db
        .get_setting(
            "allowed_extensions",
            ".txt,.jpg,.png,.pdf,.exe,.dll,.mp4,.7z,.zip,.rar,.xls,.xlsx,.docx",
        )
        .unwrap_or_default();
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "*" || trimmed == ".*" {
        return true;
    }
    trimmed
        .split(',')
        .map(|s| s.trim().to_lowercase())
        .any(|allowed| allowed == "*" || allowed == ".*" || allowed == ext)
}

fn check_edit_permission(
    state: &AppState,
    user: &User,
    sid: &str,
    rel_path: &str,
    pin: Option<&str>,
) -> Result<(), (StatusCode, String)> {
    if is_admin_user(user) {
        if state.edit_mode.is_active(sid) {
            return Ok(());
        }
        let edit_pin = state
            .db
            .get_setting("edit_pin", "")
            .unwrap_or_default();
        if let Some(p) = pin {
            if verify_password(p, &edit_pin) {
                return Ok(());
            }
        }
        return Err((
            StatusCode::FORBIDDEN,
            "Activate Edit Mode or provide valid Edit PIN.".to_string(),
        ));
    }

    if !user_has_feature(user, "can_edit_delete")
        || get_user_access_for_rel_path(&state.db, user, rel_path) != "full"
    {
        return Err((
            StatusCode::FORBIDDEN,
            "Insufficient permissions for this folder.".to_string(),
        ));
    }
    Ok(())
}

#[derive(Debug, Clone, serde::Serialize, Deserialize)]
pub struct TrashEntry {
    pub id: String,
    pub name: String,
    pub stored_name: String,
    pub original_rel_path: String,
    pub deleted_by: String,
    pub deleted_at: String,
    pub size_bytes: u64,
    pub is_dir: bool,
}

static TRASH_LOCK: OnceLock<Mutex<()>> = OnceLock::new();

fn with_trash_lock<R>(f: impl FnOnce() -> R) -> R {
    let lock = TRASH_LOCK.get_or_init(|| Mutex::new(()));
    let _guard = lock.lock().unwrap_or_else(|e| e.into_inner());
    f()
}

pub(crate) fn write_bytes_atomic(path: &Path, bytes: &[u8]) -> Result<(), std::io::Error> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let fname = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("file");
    let tmp_path = parent.join(format!(".{}.{}.tmp", fname, Uuid::new_v4().simple()));
    {
        let mut f = std::fs::File::create(&tmp_path)?;
        f.write_all(bytes)?;
        let _ = f.sync_all();
    }
    if let Err(e) = std::fs::rename(&tmp_path, path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e);
    }
    Ok(())
}

fn load_trash_index_unlocked(base_dir: &Path) -> Vec<TrashEntry> {
    let idx_path = base_dir.join(".trash").join("index.json");
    std::fs::read_to_string(idx_path)
        .ok()
        .and_then(|s| serde_json::from_str::<Vec<TrashEntry>>(&s).ok())
        .unwrap_or_default()
}

fn save_trash_index_unlocked(base_dir: &Path, items: &[TrashEntry]) {
    let trash_dir = base_dir.join(".trash");
    let _ = std::fs::create_dir_all(&trash_dir);
    let idx_path = trash_dir.join("index.json");
    if let Ok(json) = serde_json::to_string_pretty(items) {
        let _ = write_bytes_atomic(&idx_path, json.as_bytes());
    }
}

fn load_trash_index(base_dir: &Path) -> Vec<TrashEntry> {
    with_trash_lock(|| load_trash_index_unlocked(base_dir))
}

pub(crate) fn purge_expired_trash(base_dir: &Path, max_age_days: i64) -> usize {
    let trash_dir = base_dir.join(".trash");
    if !trash_dir.is_dir() {
        return 0;
    }
    let cutoff = Local::now() - chrono::Duration::days(max_age_days.max(1));
    let snapshot = with_trash_lock(|| load_trash_index_unlocked(base_dir));
    let mut removed_ids = HashSet::new();
    for it in snapshot {
        let Ok(ndt) = NaiveDateTime::parse_from_str(it.deleted_at.trim(), "%Y-%m-%d %H:%M:%S")
        else {
            continue;
        };
        let Some(dt) = Local.from_local_datetime(&ndt).earliest() else {
            continue;
        };
        if dt > cutoff {
            continue;
        }
        let stored_abs = trash_dir.join(&it.stored_name);
        let ok = if is_safe_path(&trash_dir, &stored_abs) && stored_abs.exists() {
            if stored_abs.is_dir() {
                std::fs::remove_dir_all(&stored_abs).is_ok()
            } else {
                std::fs::remove_file(&stored_abs).is_ok()
            }
        } else {
            true
        };
        if ok {
            removed_ids.insert(it.id);
        }
    }
    if removed_ids.is_empty() {
        return 0;
    }
    let count = removed_ids.len();
    with_trash_lock(|| {
        let cur = load_trash_index_unlocked(base_dir);
        let remaining: Vec<TrashEntry> = cur
            .into_iter()
            .filter(|it| !removed_ids.contains(&it.id))
            .collect();
        save_trash_index_unlocked(base_dir, &remaining);
    });
    count
}

fn calc_share_used_bytes(path: &Path, is_root: bool) -> u64 {
    if !path.is_dir() {
        return 0;
    }
    let mut total = 0u64;
    let mut stack = vec![(path.to_path_buf(), true)];
    let mut visited = 0usize;
    while let Some((d, top)) = stack.pop() {
        if let Ok(rd) = std::fs::read_dir(&d) {
            for e in rd.flatten() {
                visited += 1;
                if visited > 100_000 {
                    return total;
                }
                if top && is_root {
                    let name = e.file_name().to_string_lossy().to_string();
                    if name == ".trash" || name == ".upload_temp" || name == ".noranas" {
                        continue;
                    }
                }
                if let Ok(ft) = e.file_type() {
                    if ft.is_symlink() {
                        continue;
                    }
                    if ft.is_dir() {
                        stack.push((e.path(), false));
                    } else if ft.is_file() {
                        if let Ok(m) = e.metadata() {
                            total = total.saturating_add(m.len());
                        }
                    }
                }
            }
        }
    }
    total
}

pub(crate) fn check_share_quota(
    state: &AppState,
    rel_dir: &str,
    incoming_bytes: u64,
) -> Result<(), String> {
    let clean_target = clean_rel_path(rel_dir).to_lowercase();
    let shares = state.db.list_shares().unwrap_or_default();
    let base_dir = state.effective_storage_dir();
    let gb = 1024.0 * 1024.0 * 1024.0;

    for sh in shares {
        if sh.quota_gb <= 0.0 || !sh.quota_gb.is_finite() {
            continue;
        }
        let s_rel = clean_rel_path(&sh.path);
        let s_low = s_rel.to_lowercase();
        let matched = if s_low.is_empty() {
            true
        } else {
            clean_target == s_low || clean_target.starts_with(&format!("{}/", s_low))
        };
        if !matched {
            continue;
        }
        let share_abs = if s_rel.is_empty() {
            base_dir.clone()
        } else {
            base_dir.join(&s_rel)
        };
        if !is_safe_path(&base_dir, &share_abs) {
            continue;
        }
        let quota_bytes = (sh.quota_gb * gb) as u64;
        let used = calc_share_used_bytes(&share_abs, s_rel.is_empty());
        if used.saturating_add(incoming_bytes) > quota_bytes {
            return Err(format!(
                "Share '{}' quota ({:.2} GB) exceeded (used: {}).",
                sh.name,
                sh.quota_gb,
                format_bytes(used)
            ));
        }
    }
    Ok(())
}

fn path_is_same_or_descendant(parent: &Path, candidate: &Path) -> bool {
    let parent_real = std::fs::canonicalize(parent).unwrap_or_else(|_| parent.to_path_buf());
    if let Ok(cand_real) = std::fs::canonicalize(candidate) {
        return cand_real == parent_real || cand_real.starts_with(&parent_real);
    }
    candidate == parent || candidate.starts_with(parent)
}

fn calc_path_size(p: &Path) -> u64 {
    if p.is_file() {
        return std::fs::metadata(p).map(|m| m.len()).unwrap_or(0);
    }
    let mut total = 0u64;
    let mut stack = vec![p.to_path_buf()];
    let mut visited = 0usize;
    while let Some(d) = stack.pop() {
        if let Ok(rd) = std::fs::read_dir(&d) {
            for e in rd.flatten() {
                visited += 1;
                if visited > 10_000 {
                    return total;
                }
                if let Ok(ft) = e.file_type() {
                    if ft.is_symlink() {
                        continue;
                    }
                    if ft.is_dir() {
                        stack.push(e.path());
                    } else if let Ok(m) = e.metadata() {
                        total = total.saturating_add(m.len());
                    }
                }
            }
        }
    }
    total
}

fn move_to_trash(
    base_dir: &Path,
    abs_path: &Path,
    rel_path: &str,
    deleted_by: &str,
) -> Result<(String, String), std::io::Error> {
    if crate::disks::is_linux_mount_point(abs_path) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::Other,
            format!(
                "Folder '/{}' is a disk mount point (bind-mounted share) and cannot be moved to the Recycle Bin directly. Remove the bind mount first, then delete the folder.",
                clean_rel_path(rel_path)
            ),
        ));
    }
    let trash_dir = base_dir.join(".trash");
    std::fs::create_dir_all(&trash_dir)?;
    let full_id = Uuid::new_v4().simple().to_string();
    let short_id = full_id[..8].to_string();
    let orig_name = abs_path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| rel_path.to_string());
    let is_dir = abs_path.is_dir();
    let size_bytes = calc_path_size(abs_path);
    let stored_name = format!("{}_{}", short_id, orig_name);
    let dest = trash_dir.join(&stored_name);
    if std::fs::rename(abs_path, &dest).is_err() {
        // Cross-device fallback
        if is_dir {
            if let Err(e) = copy_dir_recursive(abs_path, &dest) {
                let _ = std::fs::remove_dir_all(&dest);
                return Err(e);
            }
            if let Err(e) = std::fs::remove_dir_all(abs_path) {
                let _ = std::fs::remove_dir_all(&dest);
                return Err(e);
            }
        } else {
            if let Err(e) = std::fs::copy(abs_path, &dest) {
                let _ = std::fs::remove_file(&dest);
                return Err(e);
            }
            if let Err(e) = std::fs::remove_file(abs_path) {
                let _ = std::fs::remove_file(&dest);
                return Err(e);
            }
        }
    }
    let entry = TrashEntry {
        id: short_id.clone(),
        name: orig_name.clone(),
        stored_name,
        original_rel_path: clean_rel_path(rel_path),
        deleted_by: deleted_by.to_string(),
        deleted_at: Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        size_bytes,
        is_dir,
    };
    with_trash_lock(|| {
        let mut items = load_trash_index_unlocked(base_dir);
        items.insert(0, entry);
        save_trash_index_unlocked(base_dir, &items);
    });
    Ok((short_id, orig_name))
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<(), std::io::Error> {
    std::fs::create_dir_all(dst)?;
    for entry in std::fs::read_dir(src)? {
        let entry = entry?;
        let ty = entry.file_type()?;
        if ty.is_symlink() {
            continue;
        }
        let target = dst.join(entry.file_name());
        if ty.is_dir() {
            copy_dir_recursive(&entry.path(), &target)?;
        } else {
            std::fs::copy(entry.path(), target)?;
        }
    }
    Ok(())
}

pub(crate) fn rename_with_cross_device_fallback(src: &Path, dst: &Path) -> Result<(), std::io::Error> {
    match std::fs::rename(src, dst) {
        Ok(()) => Ok(()),
        Err(rename_err) => {
            if src.is_dir() {
                if let Err(e) = copy_dir_recursive(src, dst) {
                    let _ = std::fs::remove_dir_all(dst);
                    return Err(if e.kind() == std::io::ErrorKind::Other {
                        rename_err
                    } else {
                        e
                    });
                }
                if let Err(e) = std::fs::remove_dir_all(src) {
                    let _ = std::fs::remove_dir_all(dst);
                    return Err(e);
                }
            } else {
                if let Err(e) = std::fs::copy(src, dst) {
                    let _ = std::fs::remove_file(dst);
                    return Err(if e.kind() == std::io::ErrorKind::Other {
                        rename_err
                    } else {
                        e
                    });
                }
                if let Err(e) = std::fs::remove_file(src) {
                    let _ = std::fs::remove_file(dst);
                    return Err(e);
                }
            }
            Ok(())
        }
    }
}

fn wants_json_response(headers: &HeaderMap) -> bool {
    headers
        .get("x-requested-with")
        .and_then(|v| v.to_str().ok())
        .map(|v| v == "XMLHttpRequest")
        .unwrap_or(false)
        || headers
            .get(ACCEPT)
            .and_then(|v| v.to_str().ok())
            .map(|v| v.contains("application/json"))
            .unwrap_or(false)
        || headers
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(|v| v.contains("application/json"))
            .unwrap_or(false)
}

fn purge_folder_shares(state: &AppState, rel: &str) {
    let removed = state.db.purge_shares_under_path(rel).unwrap_or(0);
    if removed > 0 {
        crate::routes::admin_routes::spawn_auto_smb_apply(state);
    }
}

fn redirect_to_folder(rel: &str) -> Response {
    let clean = clean_rel_path(rel);
    if clean.is_empty() {
        return Redirect::to("/files").into_response();
    }
    let encoded: Vec<String> = clean
        .split('/')
        .filter(|s| !s.is_empty())
        .map(|s| urlencoding::encode(s).into_owned())
        .collect();
    Redirect::to(&format!("/files/{}", encoded.join("/"))).into_response()
}

// =============================================================================
// GET / and GET /*req_path — Directory Browser & Streaming Download with Range
// =============================================================================

#[derive(Debug, Deserialize)]
pub struct FileGetQuery {
    pub preview: Option<String>,
}

pub async fn list_root(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<FileGetQuery>,
) -> Response {
    handle_list_or_download(state, headers, String::new(), query).await
}

pub async fn list_subpath(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(req_path): AxumPath<String>,
    Query(query): Query<FileGetQuery>,
) -> Response {
    handle_list_or_download(state, headers, req_path, query).await
}

async fn handle_list_or_download(
    state: AppState,
    headers: HeaderMap,
    raw_req: String,
    query: FileGetQuery,
) -> Response {
    let Some((user, sid)) =
        resolve_current_user(&state.db, &state.secret_key, &state.touch_cache, &headers)
    else {
        return Redirect::to("/login").into_response();
    };

    let base_dir = state.effective_storage_dir();
    let _ = std::fs::create_dir_all(&base_dir);

    let clean_req = clean_rel_path(&raw_req);
    if !clean_req.is_empty() && has_hidden_segment(&clean_req) {
        return (StatusCode::FORBIDDEN, "Access to hidden system path denied.").into_response();
    }
    let abs_path = if clean_req.is_empty() {
        base_dir.clone()
    } else {
        base_dir.join(&clean_req)
    };

    if !is_safe_path(&base_dir, &abs_path) {
        return (StatusCode::FORBIDDEN, "Access denied.").into_response();
    }

    let admin = is_admin_user(&user);
    let current_access = if admin {
        "full".to_string()
    } else {
        get_user_access_for_rel_path(&state.db, &user, &clean_req)
    };
    if !admin && !clean_req.is_empty() && current_access == "none" {
        return (StatusCode::FORBIDDEN, "Access denied.").into_response();
    }

    if abs_path.is_file() {
        let ext = abs_path
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| format!(".{}", e.to_lowercase()))
            .unwrap_or_default();
        if !is_allowed_extension(&state, &ext, true) {
            return (StatusCode::FORBIDDEN, "Disallowed file extension.").into_response();
        }
        let is_preview = query.preview.as_deref() == Some("1");
        if !is_preview && !user_has_feature(&user, "can_download") {
            return (StatusCode::FORBIDDEN, "Download permission denied.").into_response();
        }
        return stream_file_response(&abs_path, &ext, is_preview, &headers).await;
    }

    if !abs_path.is_dir() {
        return (StatusCode::NOT_FOUND, "Path not found.").into_response();
    }

    // Build directory listing matching `file_station.html` tuple:
    // (rel_path, size_label, version, created_date, raw_bytes)
    let mut file_list: Vec<(String, String, String, String, u64)> = Vec::new();

    if !admin && clean_req.is_empty() && current_access == "none" {
        let mut seen = HashSet::new();
        for es in state
            .db
            .get_effective_shares_for_user(&user)
            .unwrap_or_default()
        {
            let sp = clean_rel_path(&es.share.path);
            if !seen.insert(sp.clone()) {
                continue;
            }
            let sh_abs = if sp.is_empty() {
                base_dir.clone()
            } else {
                base_dir.join(&sp)
            };
            if is_safe_path(&base_dir, &sh_abs) && sh_abs.is_dir() {
                let ts = std::fs::metadata(&sh_abs)
                    .and_then(|m| m.modified())
                    .map(fmt_system_time)
                    .unwrap_or_else(|_| "-".to_string());
                file_list.push((format!("{}/", sp), "-".into(), "-".into(), ts, 0));
            }
        }
    } else if let Ok(entries) = std::fs::read_dir(&abs_path) {
        for entry in entries.flatten() {
            let fname = entry.file_name().to_string_lossy().to_string();
            if fname.starts_with('.') {
                continue;
            }
            let item_path = entry.path();
            let rel = if clean_req.is_empty() {
                fname.clone()
            } else {
                format!("{}/{}", clean_req, fname)
            };
            if !admin && get_user_access_for_rel_path(&state.db, &user, &rel) == "none" {
                continue;
            }
            if let Ok(meta) = entry.metadata() {
                let ts = meta
                    .modified()
                    .map(fmt_system_time)
                    .unwrap_or_else(|_| "-".to_string());
                if meta.is_dir() {
                    file_list.push((format!("{}/", rel), "-".into(), "-".into(), ts, 0));
                } else if meta.is_file() {
                    let ext = item_path
                        .extension()
                        .and_then(|e| e.to_str())
                        .map(|e| format!(".{}", e.to_lowercase()))
                        .unwrap_or_default();
                    if is_allowed_extension(&state, &ext, true) {
                        let sz = meta.len();
                        file_list.push((rel, format_bytes(sz), "-".into(), ts, sz));
                    }
                }
            }
        }
    }

    // Folders first, then case-insensitive alphabetical by basename
    file_list.sort_by(|a, b| {
        let a_dir = a.0.ends_with('/');
        let b_dir = b.0.ends_with('/');
        b_dir.cmp(&a_dir).then_with(|| {
            let an = a.0.trim_end_matches('/').rsplit('/').next().unwrap_or("");
            let bn = b.0.trim_end_matches('/').rsplit('/').next().unwrap_or("");
            an.to_lowercase().cmp(&bn.to_lowercase())
        })
    });

    let mut parent_path = clean_req
        .rsplit_once('/')
        .map(|(p, _)| p.to_string())
        .unwrap_or_default();
    if !admin
        && !parent_path.is_empty()
        && get_user_access_for_rel_path(&state.db, &user, &parent_path) == "none"
    {
        parent_path.clear();
    }

    let (wallpaper_version, wallpaper_dim_alpha) = wallpaper_context(&state);
    let mut session_map: HashMap<&str, Value> = HashMap::new();
    session_map.insert("logged_in", json!(true));
    session_map.insert("sid", json!(sid));
    session_map.insert("edit_mode_active", json!(state.edit_mode.is_active(&sid)));

    let request_ctx = json!({
        "path": if clean_req.is_empty() { "/".to_string() } else { format!("/{}", clean_req) }
    });

    let can_upload_here = admin
        || (user_has_feature(&user, "can_upload")
            && matches!(current_access.as_str(), "read_upload" | "full"));
    let can_edit_here =
        admin || (user_has_feature(&user, "can_edit_delete") && current_access == "full");
    let can_download_here = admin || user_has_feature(&user, "can_download");
    let can_share_here =
        admin || (user_has_feature(&user, "can_share_link") && current_access != "none");
    let can_upload_link_here = admin
        || (user_has_feature(&user, "can_upload_link")
            && matches!(current_access.as_str(), "read_upload" | "full"));

    match state.templates.get_template("file_station.html") {
        Ok(tpl) => match tpl.render(context! {
            files => file_list,
            directory => abs_path.to_string_lossy().to_string(),
            base_directory => base_dir.to_string_lossy().to_string(),
            parent_path => parent_path,
            req_path => clean_req,
            current_user => user,
            is_admin => admin,
            current_access => current_access,
            can_upload_here => can_upload_here,
            can_edit_here => can_edit_here,
            can_download_here => can_download_here,
            can_share_here => can_share_here,
            can_upload_link_here => can_upload_link_here,
            current_year => Local::now().year(),
            wallpaper_version => wallpaper_version,
            wallpaper_dim_alpha => wallpaper_dim_alpha,
            request => request_ctx,
            session => session_map,
            _flashes => Vec::<(String, String)>::new(),
        }) {
            Ok(html) => Html(html).into_response(),
            Err(err) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("File Station template render error: {}", err),
            )
                .into_response(),
        },
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("File Station template load error: {}", err),
        )
            .into_response(),
    }
}

/// Streams a file directly from disk with HTTP `Range` (206 Partial Content) support and
/// sandboxed CSP headers when previewing active web formats (`.html`, `.svg`, `.js`, `.xml`).
pub async fn stream_file_response(
    abs_path: &Path,
    ext: &str,
    is_preview: bool,
    req_headers: &HeaderMap,
) -> Response {
    let Ok(mut file) = tokio::fs::File::open(abs_path).await else {
        return (StatusCode::NOT_FOUND, "File not found.").into_response();
    };
    let Ok(meta) = file.metadata().await else {
        return (StatusCode::INTERNAL_SERVER_ERROR, "Failed to read metadata.").into_response();
    };
    let total_len = meta.len();
    let filename = abs_path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "download".to_string());

    let unsafe_inline = matches!(
        ext,
        ".html" | ".htm" | ".xhtml" | ".svg" | ".svgz" | ".xml" | ".xsl" | ".js" | ".mjs" | ".swf"
    );

    let mime_str = if is_preview && unsafe_inline {
        "text/plain; charset=utf-8".to_string()
    } else {
        mime_guess::from_path(abs_path)
            .first_or_octet_stream()
            .essence_str()
            .to_string()
    };

    // Parse single byte range header if provided (`Range: bytes=start-end` or `Range: bytes=-suffix`)
    let mut range_bounds: Option<(u64, u64)> = None;
    if let Some(range_val) = req_headers.get(RANGE).and_then(|v| v.to_str().ok()) {
        if let Some(spec) = range_val.trim().strip_prefix("bytes=") {
            let spec = spec.trim();
            if !spec.contains(',') {
                if let Some((start_s, end_s)) = spec.split_once('-') {
                    let start_t = start_s.trim();
                    let end_t = end_s.trim();
                    if start_t.is_empty() && !end_t.is_empty() {
                        if let Ok(suffix) = end_t.parse::<u64>() {
                            if suffix == 0 || total_len == 0 {
                                return range_not_satisfiable_response(total_len);
                            }
                            let take = suffix.min(total_len);
                            range_bounds = Some((total_len - take, total_len - 1));
                        }
                    } else if !start_t.is_empty() {
                        if let Ok(start) = start_t.parse::<u64>() {
                            let end_opt = if end_t.is_empty() {
                                Some(total_len.saturating_sub(1))
                            } else {
                                end_t.parse::<u64>().ok()
                            };
                            if let Some(raw_end) = end_opt {
                                if end_t.is_empty() || raw_end >= start {
                                    if total_len == 0 || start >= total_len {
                                        return range_not_satisfiable_response(total_len);
                                    }
                                    range_bounds = Some((start, raw_end.min(total_len - 1)));
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    let (status, body, content_len, content_range_hdr) = if let Some((start, end)) = range_bounds {
        let len = end - start + 1;
        if file.seek(std::io::SeekFrom::Start(start)).await.is_err() {
            return (StatusCode::INTERNAL_SERVER_ERROR, "Seek failed.").into_response();
        }
        let stream = ReaderStream::new(file.take(len));
        (
            StatusCode::PARTIAL_CONTENT,
            Body::from_stream(stream),
            len,
            Some(format!("bytes {}-{}/{}", start, end, total_len)),
        )
    } else {
        let stream = ReaderStream::new(file);
        (StatusCode::OK, Body::from_stream(stream), total_len, None)
    };

    let mut resp = Response::new(body);
    *resp.status_mut() = status;
    let headers = resp.headers_mut();
    headers.insert(ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    if let Ok(ct) = HeaderValue::from_str(&mime_str) {
        headers.insert(CONTENT_TYPE, ct);
    }
    if let Ok(cl) = HeaderValue::from_str(&content_len.to_string()) {
        headers.insert(CONTENT_LENGTH, cl);
    }
    if let Some(cr) = content_range_hdr {
        if let Ok(hv) = HeaderValue::from_str(&cr) {
            headers.insert(CONTENT_RANGE, hv);
        }
    }
    if !is_preview {
        let safe_name: String = filename
            .chars()
            .filter(|c| !c.is_control() && !matches!(c, '"' | '\\' | ';'))
            .collect();
        let safe_name = if safe_name.trim().is_empty() {
            "download"
        } else {
            &safe_name
        };
        let disp = format!("attachment; filename=\"{}\"", safe_name);
        if let Ok(hv) = HeaderValue::from_str(&disp) {
            headers.insert(CONTENT_DISPOSITION, hv);
        }
    } else if unsafe_inline {
        headers.insert(
            CONTENT_SECURITY_POLICY,
            HeaderValue::from_static("default-src 'none'; sandbox"),
        );
        headers.insert(
            "x-content-type-options",
            HeaderValue::from_static("nosniff"),
        );
    }
    resp
}

fn range_not_satisfiable_response(total_len: u64) -> Response {
    let mut resp = (StatusCode::RANGE_NOT_SATISFIABLE, "Range not satisfiable.").into_response();
    let h = resp.headers_mut();
    h.insert(ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    if let Ok(hv) = HeaderValue::from_str(&format!("bytes */{}", total_len)) {
        h.insert(CONTENT_RANGE, hv);
    }
    resp
}

// =============================================================================
// GET /api/file_info, GET /api/thumbnail, GET /get_folder_list
// =============================================================================

#[derive(Debug, Deserialize)]
pub struct PathQuery {
    pub path: Option<String>,
}

pub async fn api_file_info(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<PathQuery>,
) -> (StatusCode, Json<Value>) {
    let Some((user, _)) =
        resolve_current_user(&state.db, &state.secret_key, &state.touch_cache, &headers)
    else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"success": false, "message": "Authentication required."})),
        );
    };

    let raw_path = clean_rel_path(query.path.as_deref().unwrap_or(""));
    if raw_path.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"success": false, "message": "Path is required."})),
        );
    }
    if has_hidden_segment(&raw_path) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({"success": false, "message": "Access denied."})),
        );
    }

    let base_dir = state.effective_storage_dir();
    let abs_path = base_dir.join(&raw_path);
    if !is_safe_path(&base_dir, &abs_path) || !abs_path.exists() {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({"success": false, "message": "Item not found."})),
        );
    }

    let admin = is_admin_user(&user);
    let access_lvl = if admin {
        "full".to_string()
    } else {
        get_user_access_for_rel_path(&state.db, &user, &raw_path)
    };
    if !admin && access_lvl == "none" {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({"success": false, "message": "Access denied."})),
        );
    }

    let Ok(meta) = std::fs::metadata(&abs_path) else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({"success": false, "message": "Item not found."})),
        );
    };

    let is_dir = meta.is_dir();
    let name = abs_path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| raw_path.clone());
    let ext_upper = if is_dir {
        String::new()
    } else {
        abs_path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_uppercase()
    };
    let size_bytes = if is_dir { 0 } else { meta.len() };
    let item_count = if is_dir {
        Some(
            std::fs::read_dir(&abs_path)
                .map(|rd| {
                    rd.flatten()
                        .filter(|e| !e.file_name().to_string_lossy().starts_with('.'))
                        .count()
                })
                .unwrap_or(0),
        )
    } else {
        None
    };

    let lower = name.to_lowercase();
    let preview_kind = if is_dir {
        "none"
    } else if [".png", ".jpg", ".jpeg", ".gif", ".webp"]
        .iter()
        .any(|e| lower.ends_with(e))
    {
        "image"
    } else if lower.ends_with(".pdf") {
        "pdf"
    } else if [".mp4", ".mov", ".avi", ".mkv", ".webm"]
        .iter()
        .any(|e| lower.ends_with(e))
    {
        "video"
    } else if [".mp3", ".wav", ".ogg", ".flac", ".m4a", ".aac"]
        .iter()
        .any(|e| lower.ends_with(e))
    {
        "audio"
    } else if [
        ".txt", ".py", ".js", ".html", ".css", ".json", ".md", ".ini", ".yml", ".sh", ".conf",
        ".sql", ".sp", ".trigger", ".rs", ".toml",
    ]
    .iter()
    .any(|e| lower.ends_with(e))
    {
        "text"
    } else {
        "none"
    };

    let mime = if is_dir {
        "inode/directory".to_string()
    } else {
        mime_guess::from_path(&name)
            .first_or_octet_stream()
            .essence_str()
            .to_string()
    };
    let rel_with_slash = if is_dir {
        format!("{}/", raw_path)
    } else {
        raw_path.clone()
    };
    let file_url = format!("/{}", rel_with_slash);
    let last_event = state
        .db
        .last_audit_event_for_target(&raw_path)
        .ok()
        .flatten()
        .map(|ev| {
            json!({
                "ts": ev.ts,
                "action": ev.action,
                "actor": ev.actor,
                "details": ev.details,
            })
        });

    let modified = meta
        .modified()
        .map(fmt_system_time)
        .unwrap_or_else(|_| "-".to_string());
    let created = meta
        .created()
        .or_else(|_| meta.modified())
        .map(fmt_system_time)
        .unwrap_or_else(|_| "-".to_string());

    (
        StatusCode::OK,
        Json(json!({
            "success": true,
            "name": name,
            "path": format!("/{}", raw_path),
            "rel_path": rel_with_slash,
            "is_dir": is_dir,
            "type_label": if is_dir { "Folder" } else if ext_upper.is_empty() { "File" } else { &ext_upper },
            "mime": mime,
            "size_bytes": size_bytes,
            "size_label": if let Some(c) = item_count { format!("{} item(s)", c) } else { format_bytes(size_bytes) },
            "item_count": item_count,
            "modified": modified,
            "created": created,
            "preview_kind": preview_kind,
            "preview_url": if !is_dir && preview_kind != "none" { Some(format!("{}?preview=1", file_url)) } else { None },
            "file_url": file_url,
            "can_download": admin || user_has_feature(&user, "can_download"),
            "can_edit": admin || (user_has_feature(&user, "can_edit_delete") && access_lvl == "full"),
            "can_share": admin || (user_has_feature(&user, "can_share_link") && access_lvl != "none"),
            "last_event": last_event,
            "active_link": Value::Null,
        })),
    )
}

/// `GET /api/thumbnail?path=...` — Fast Rust JPEG thumbnail (360x270) with ETag + LRU cache.
pub async fn api_thumbnail(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<PathQuery>,
) -> Response {
    let Some((user, _)) =
        resolve_current_user(&state.db, &state.secret_key, &state.touch_cache, &headers)
    else {
        return StatusCode::UNAUTHORIZED.into_response();
    };

    let raw_path = clean_rel_path(query.path.as_deref().unwrap_or(""));
    if raw_path.is_empty() {
        return StatusCode::BAD_REQUEST.into_response();
    }
    if has_hidden_segment(&raw_path) {
        return StatusCode::FORBIDDEN.into_response();
    }

    let base_dir = state.effective_storage_dir();
    let abs_path = base_dir.join(&raw_path);
    if !is_safe_path(&base_dir, &abs_path) || !abs_path.is_file() {
        return StatusCode::NOT_FOUND.into_response();
    }
    if !is_admin_user(&user) && get_user_access_for_rel_path(&state.db, &user, &raw_path) == "none" {
        return StatusCode::FORBIDDEN.into_response();
    }

    let lower = abs_path.to_string_lossy().to_lowercase();
    if ![".png", ".jpg", ".jpeg", ".gif", ".webp"]
        .iter()
        .any(|e| lower.ends_with(e))
    {
        return StatusCode::UNSUPPORTED_MEDIA_TYPE.into_response();
    }

    let Ok(meta) = std::fs::metadata(&abs_path) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let mtime_ns = meta.modified().map(system_time_nanos).unwrap_or(0);
    let etag = format!("\"{}-{}\"", mtime_ns, meta.len());

    if headers
        .get(IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        .map(|v| v == etag)
        .unwrap_or(false)
    {
        let mut resp = StatusCode::NOT_MODIFIED.into_response();
        if let Ok(hv) = HeaderValue::from_str(&etag) {
            resp.headers_mut().insert(ETAG, hv);
        }
        resp.headers_mut()
            .insert(CACHE_CONTROL, HeaderValue::from_static("private, max-age=86400"));
        return resp;
    }

    let cache_key = format!("{}|{}|{}", abs_path.display(), mtime_ns, meta.len());
    if let Some(cached) = state.thumb_cache.get(&cache_key) {
        return jpeg_thumb_response(cached, &etag);
    }

    let path_clone = abs_path.clone();
    let thumb_res = tokio::task::spawn_blocking(move || -> Result<Vec<u8>, String> {
        let img = ImageReader::open(&path_clone)
            .map_err(|e| e.to_string())?
            .with_guessed_format()
            .map_err(|e| e.to_string())?
            .decode()
            .map_err(|e| e.to_string())?;
        let resized = img.thumbnail(360, 270).to_rgb8();
        let mut buf = Cursor::new(Vec::new());
        let mut enc = JpegEncoder::new_with_quality(&mut buf, 78);
        enc.encode_image(&resized).map_err(|e| e.to_string())?;
        Ok(buf.into_inner())
    })
    .await;

    match thumb_res {
        Ok(Ok(bytes)) => {
            state.thumb_cache.insert(cache_key, bytes.clone());
            jpeg_thumb_response(bytes, &etag)
        }
        _ => StatusCode::UNSUPPORTED_MEDIA_TYPE.into_response(),
    }
}

fn jpeg_thumb_response(bytes: Vec<u8>, etag: &str) -> Response {
    let mut resp = Response::new(Body::from(bytes));
    *resp.status_mut() = StatusCode::OK;
    resp.headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("image/jpeg"));
    if let Ok(hv) = HeaderValue::from_str(etag) {
        resp.headers_mut().insert(ETAG, hv);
    }
    resp.headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("private, max-age=86400"));
    resp
}

pub async fn get_folder_list(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<PathQuery>,
) -> (StatusCode, Json<Value>) {
    let Some((user, _)) =
        resolve_current_user(&state.db, &state.secret_key, &state.touch_cache, &headers)
    else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"error": "Authentication required."})),
        );
    };

    let admin = is_admin_user(&user);
    let base_dir = state.effective_storage_dir();
    let mut current_path = clean_rel_path(query.path.as_deref().unwrap_or(""));
    if current_path == "." {
        current_path.clear();
    }

    let mut target_abs = if current_path.is_empty() {
        base_dir.clone()
    } else {
        base_dir.join(&current_path)
    };
    if !is_safe_path(&base_dir, &target_abs) || !target_abs.is_dir() {
        current_path.clear();
        target_abs = base_dir.clone();
    }
    if !admin && !current_path.is_empty() && get_user_access_for_rel_path(&state.db, &user, &current_path) == "none" {
        current_path.clear();
        target_abs = base_dir.clone();
    }

    let mut parent_path = current_path
        .rsplit_once('/')
        .map(|(p, _)| p.to_string())
        .unwrap_or_default();
    if !admin
        && !parent_path.is_empty()
        && get_user_access_for_rel_path(&state.db, &user, &parent_path) == "none"
    {
        parent_path.clear();
    }

    let mut folders: Vec<(String, String)> = Vec::new();
    if !admin && current_path.is_empty() && get_user_access_for_rel_path(&state.db, &user, "") == "none" {
        let mut seen = HashSet::new();
        for es in state
            .db
            .get_effective_shares_for_user(&user)
            .unwrap_or_default()
        {
            let sp = clean_rel_path(&es.share.path);
            if sp.is_empty() || !seen.insert(sp.clone()) {
                continue;
            }
            let sh_abs = base_dir.join(&sp);
            if is_safe_path(&base_dir, &sh_abs) && sh_abs.is_dir() {
                folders.push((es.share.name, sp));
            }
        }
    } else if let Ok(rd) = std::fs::read_dir(&target_abs) {
        for de in rd.flatten() {
            let name = de.file_name().to_string_lossy().to_string();
            if name.starts_with('.') {
                continue;
            }
            let Ok(ft) = de.file_type() else { continue };
            if !ft.is_dir() || ft.is_symlink() {
                continue;
            }
            if !is_safe_path(&base_dir, &de.path()) {
                continue;
            }
            let rel = if current_path.is_empty() {
                name.clone()
            } else {
                format!("{}/{}", current_path, name)
            };
            if !admin && get_user_access_for_rel_path(&state.db, &user, &rel) == "none" {
                continue;
            }
            folders.push((name, rel));
        }
    }

    folders.sort_by_key(|a| a.0.to_lowercase());
    let out: Vec<Value> = folders
        .into_iter()
        .map(|(name, path)| json!({"name": name, "path": path}))
        .collect();

    (
        StatusCode::OK,
        Json(json!({
            "folders": out,
            "current_path": current_path,
            "parent_path": parent_path,
        })),
    )
}

// =============================================================================
// Write Operations: /new_folder, /rename, /move, /api/clipboard/paste, /delete, /bulk_delete
// =============================================================================

#[derive(Debug, Deserialize)]
pub struct NewFolderForm {
    pub folder_name: Option<String>,
    pub target_path: Option<String>,
    pub pin: Option<String>,
}

pub async fn new_folder(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Form(form): Form<NewFolderForm>,
) -> Response {
    let Some((user, sid)) =
        resolve_current_user(&state.db, &state.secret_key, &state.touch_cache, &headers)
    else {
        return Redirect::to("/login").into_response();
    };

    let target_rel = clean_rel_path(form.target_path.as_deref().unwrap_or(""));
    if !target_rel.is_empty() && has_hidden_segment(&target_rel) {
        return (StatusCode::FORBIDDEN, "Access to hidden system path denied.").into_response();
    }
    if let Err((code, msg)) =
        check_edit_permission(&state, &user, &sid, &target_rel, form.pin.as_deref())
    {
        return (code, msg).into_response();
    }

    let Some(folder_name) = form
        .folder_name
        .as_deref()
        .and_then(sanitize_filename)
    else {
        return (StatusCode::BAD_REQUEST, "Invalid folder name.").into_response();
    };

    let base_dir = state.effective_storage_dir();
    let parent_abs = if target_rel.is_empty() {
        base_dir.clone()
    } else {
        base_dir.join(&target_rel)
    };
    if !is_safe_path(&base_dir, &parent_abs) || !parent_abs.is_dir() {
        return (StatusCode::FORBIDDEN, "Operation not allowed.").into_response();
    }

    let dest_abs = parent_abs.join(&folder_name);
    if !is_safe_path(&parent_abs, &dest_abs) || !is_safe_path(&base_dir, &dest_abs) {
        return (StatusCode::FORBIDDEN, "Operation not allowed.").into_response();
    }
    if dest_abs.exists() {
        return (StatusCode::CONFLICT, "Folder already exists.").into_response();
    }

    if let Err(e) = std::fs::create_dir_all(&dest_abs) {
        return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response();
    }

    let created_rel = if target_rel.is_empty() {
        folder_name
    } else {
        format!("{}/{}", target_rel, folder_name)
    };
    let _ = state.db.log_audit_event(
        "CREATE_FOLDER",
        &format_actor_label(&user),
        &peer.ip().to_string(),
        &format!("/{}", created_rel),
        "Folder created [rush]",
        "success",
    );

    redirect_to_folder(&target_rel)
}

#[derive(Debug, Deserialize)]
pub struct RenameForm {
    pub file_path: Option<String>,
    pub new_name: Option<String>,
    pub pin: Option<String>,
}

pub async fn rename_file(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Form(form): Form<RenameForm>,
) -> Response {
    let Some((user, sid)) =
        resolve_current_user(&state.db, &state.secret_key, &state.touch_cache, &headers)
    else {
        return Redirect::to("/login").into_response();
    };

    let old_rel = clean_rel_path(form.file_path.as_deref().unwrap_or(""));
    let Some(new_base) = form.new_name.as_deref().and_then(sanitize_filename) else {
        return (StatusCode::BAD_REQUEST, "Invalid new name.").into_response();
    };
    if old_rel.is_empty() {
        return (StatusCode::BAD_REQUEST, "File path is required.").into_response();
    }
    if has_hidden_segment(&old_rel) {
        return (StatusCode::FORBIDDEN, "Access to hidden system path denied.").into_response();
    }
    if let Err((code, msg)) =
        check_edit_permission(&state, &user, &sid, &old_rel, form.pin.as_deref())
    {
        return (code, msg).into_response();
    }

    let base_dir = state.effective_storage_dir();
    let old_abs = base_dir.join(&old_rel);
    if old_abs == base_dir || !is_safe_path(&base_dir, &old_abs) || !old_abs.exists() {
        return (StatusCode::NOT_FOUND, "File or folder not found.").into_response();
    }
    if crate::disks::is_linux_mount_point(&old_abs) {
        return (
            StatusCode::FORBIDDEN,
            "Cannot rename an active disk mount point.",
        )
            .into_response();
    }

    let parent_dir = old_abs.parent().unwrap_or(&base_dir);
    let final_name = if old_abs.is_file() {
        let old_ext = old_abs
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| format!(".{}", e))
            .unwrap_or_default();
        if old_ext.is_empty() {
            new_base
        } else {
            let stem = Path::new(&new_base)
                .file_stem()
                .and_then(|s| s.to_str())
                .filter(|s| !s.is_empty())
                .unwrap_or(&new_base);
            format!("{}{}", stem, old_ext)
        }
    } else {
        new_base
    };

    let new_abs = parent_dir.join(&final_name);
    if !is_safe_path(parent_dir, &new_abs) || !is_safe_path(&base_dir, &new_abs) {
        return (StatusCode::FORBIDDEN, "Operation not allowed.").into_response();
    }
    if new_abs.exists() {
        return (StatusCode::CONFLICT, "Target name already exists.").into_response();
    }

    if let Err(e) = std::fs::rename(&old_abs, &new_abs) {
        return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response();
    }

    let _ = state.db.log_audit_event(
        "RENAME",
        &format_actor_label(&user),
        &peer.ip().to_string(),
        &format!("/{}", old_rel),
        &format!("Renamed to '{}' [rush]", final_name),
        "success",
    );

    let parent_rel = old_rel
        .rsplit_once('/')
        .map(|(p, _)| p)
        .unwrap_or("");
    let new_rel = if parent_rel.is_empty() {
        final_name.clone()
    } else {
        format!("{}/{}", parent_rel, final_name)
    };
    crate::routes::links_routes::sync_links_after_move(&state, &old_rel, &new_rel);
    redirect_to_folder(parent_rel)
}

#[derive(Debug, Deserialize)]
pub struct MovePayload {
    pub source_path: Option<String>,
    pub destination_folder: Option<String>,
    pub pin: Option<String>,
}

pub async fn move_file(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    let wants_json = wants_json_response(&headers);
    let Some((user, sid)) =
        resolve_current_user(&state.db, &state.secret_key, &state.touch_cache, &headers)
    else {
        return if wants_json {
            (
                StatusCode::UNAUTHORIZED,
                Json(json!({"success": false, "message": "Authentication required."})),
            )
                .into_response()
        } else {
            Redirect::to("/login").into_response()
        };
    };

    let payload: MovePayload = serde_json::from_slice(&body)
        .or_else(|_| serde_urlencoded::from_bytes(&body))
        .unwrap_or(MovePayload {
            source_path: None,
            destination_folder: None,
            pin: None,
        });

    let source_rel = clean_rel_path(payload.source_path.as_deref().unwrap_or(""));
    let dest_rel = clean_rel_path(payload.destination_folder.as_deref().unwrap_or(""));
    if source_rel.is_empty() {
        return move_resp(wants_json, false, "Source path is required.", "", StatusCode::BAD_REQUEST);
    }
    if has_hidden_segment(&source_rel) || (!dest_rel.is_empty() && has_hidden_segment(&dest_rel)) {
        return move_resp(
            wants_json,
            false,
            "Access to hidden system path denied.",
            "",
            StatusCode::FORBIDDEN,
        );
    }

    if let Err((code, msg)) =
        check_edit_permission(&state, &user, &sid, &source_rel, payload.pin.as_deref())
    {
        return move_resp(wants_json, false, &msg, "", code);
    }
    if !is_admin_user(&user) && get_user_access_for_rel_path(&state.db, &user, &dest_rel) != "full" {
        return move_resp(
            wants_json,
            false,
            "Permission denied for destination folder.",
            "",
            StatusCode::FORBIDDEN,
        );
    }

    let base_dir = state.effective_storage_dir();
    let src_abs = base_dir.join(&source_rel);
    let dst_dir_abs = if dest_rel.is_empty() {
        base_dir.clone()
    } else {
        base_dir.join(&dest_rel)
    };

    if src_abs == base_dir || !is_safe_path(&base_dir, &src_abs) || !src_abs.exists() {
        return move_resp(wants_json, false, "Source item not found.", "", StatusCode::NOT_FOUND);
    }
    if crate::disks::is_linux_mount_point(&src_abs) {
        return move_resp(
            wants_json,
            false,
            "Cannot move an active disk mount point.",
            "",
            StatusCode::FORBIDDEN,
        );
    }
    if !is_safe_path(&base_dir, &dst_dir_abs) || !dst_dir_abs.is_dir() {
        return move_resp(
            wants_json,
            false,
            "Destination folder not found or not allowed.",
            "",
            StatusCode::BAD_REQUEST,
        );
    }

    let Some(name) = src_abs.file_name() else {
        return move_resp(wants_json, false, "Invalid source item.", "", StatusCode::BAD_REQUEST);
    };
    let target_abs = dst_dir_abs.join(name);
    if !is_safe_path(&dst_dir_abs, &target_abs) || !is_safe_path(&base_dir, &target_abs) {
        return move_resp(wants_json, false, "Destination not allowed.", "", StatusCode::FORBIDDEN);
    }
    if target_abs == src_abs {
        return move_resp(wants_json, false, "Item is already in that folder.", "", StatusCode::BAD_REQUEST);
    }
    if target_abs.exists() {
        return move_resp(wants_json, false, "Target already exists in destination.", "", StatusCode::CONFLICT);
    }
    if src_abs.is_dir() && path_is_same_or_descendant(&src_abs, &dst_dir_abs) {
        return move_resp(
            wants_json,
            false,
            "Cannot move a folder into itself.",
            "",
            StatusCode::BAD_REQUEST,
        );
    }

    if let Err(e) = rename_with_cross_device_fallback(&src_abs, &target_abs) {
        return move_resp(
            wants_json,
            false,
            &format!("Move failed: {}", e),
            "",
            StatusCode::INTERNAL_SERVER_ERROR,
        );
    }

    let _ = state.db.log_audit_event(
        "MOVE",
        &format_actor_label(&user),
        &peer.ip().to_string(),
        &format!("/{}", source_rel),
        &format!("Moved to '/{}' [rush]", dest_rel),
        "success",
    );

    let parent_rel = source_rel.rsplit_once('/').map(|(p, _)| p).unwrap_or("");
    let name_str = name.to_string_lossy().to_string();
    let new_rel = if dest_rel.is_empty() {
        name_str
    } else {
        format!("{}/{}", dest_rel, name_str)
    };
    crate::routes::links_routes::sync_links_after_move(&state, &source_rel, &new_rel);
    move_resp(
        wants_json,
        true,
        "Item moved successfully.",
        parent_rel,
        StatusCode::OK,
    )
}

fn move_resp(
    wants_json: bool,
    ok: bool,
    msg: &str,
    redirect_rel: &str,
    status: StatusCode,
) -> Response {
    if wants_json {
        (status, Json(json!({"success": ok, "message": msg}))).into_response()
    } else if ok {
        redirect_to_folder(redirect_rel)
    } else {
        (status, msg.to_string()).into_response()
    }
}

#[derive(Debug, Deserialize)]
pub struct DeleteForm {
    pub file_path: Option<String>,
    pub pin: Option<String>,
}

pub async fn delete_file(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Form(form): Form<DeleteForm>,
) -> Response {
    let Some((user, sid)) =
        resolve_current_user(&state.db, &state.secret_key, &state.touch_cache, &headers)
    else {
        return Redirect::to("/login").into_response();
    };

    let rel = clean_rel_path(form.file_path.as_deref().unwrap_or(""));
    if rel.is_empty() || rel == "." {
        return (StatusCode::BAD_REQUEST, "Cannot delete root directory.").into_response();
    }
    if has_hidden_segment(&rel) {
        return (StatusCode::FORBIDDEN, "Access to hidden system path denied.").into_response();
    }
    if let Err((code, msg)) = check_edit_permission(&state, &user, &sid, &rel, form.pin.as_deref()) {
        return (code, msg).into_response();
    }

    let base_dir = state.effective_storage_dir();
    let abs = base_dir.join(&rel);
    if abs == base_dir || !is_safe_path(&base_dir, &abs) || !abs.exists() {
        return (StatusCode::NOT_FOUND, "File or folder not found.").into_response();
    }

    match move_to_trash(&base_dir, &abs, &rel, &user.username) {
        Ok((tid, _name)) => {
            purge_folder_shares(&state, &rel);
            let _ = state.db.log_audit_event(
                "DELETE",
                &format_actor_label(&user),
                &peer.ip().to_string(),
                &format!("/{}", rel),
                &format!("Moved to Recycle Bin ({}) [rush]", tid),
                "success",
            );
            let parent_rel = rel.rsplit_once('/').map(|(p, _)| p).unwrap_or("");
            redirect_to_folder(parent_rel)
        }
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}

#[derive(Debug, Deserialize)]
pub struct BulkDeleteForm {
    pub files: Option<String>,
    pub current_path: Option<String>,
    pub pin: Option<String>,
}

pub async fn bulk_delete(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Form(form): Form<BulkDeleteForm>,
) -> Response {
    let Some((user, sid)) =
        resolve_current_user(&state.db, &state.secret_key, &state.touch_cache, &headers)
    else {
        return Redirect::to("/login").into_response();
    };

    let current_rel = clean_rel_path(form.current_path.as_deref().unwrap_or(""));
    let files: Vec<String> = form
        .files
        .as_deref()
        .and_then(|s| serde_json::from_str(s).ok())
        .unwrap_or_default();

    let base_dir = state.effective_storage_dir();
    let mut moved = 0usize;
    for raw in files {
        let rel = clean_rel_path(&raw);
        if rel.is_empty() || rel == "." || has_hidden_segment(&rel) {
            continue;
        }
        if check_edit_permission(&state, &user, &sid, &rel, form.pin.as_deref()).is_err() {
            continue;
        }
        let abs = base_dir.join(&rel);
        if abs == base_dir || !is_safe_path(&base_dir, &abs) || !abs.exists() {
            continue;
        }
        if move_to_trash(&base_dir, &abs, &rel, &user.username).is_ok() {
            purge_folder_shares(&state, &rel);
            moved += 1;
        }
    }

    if moved > 0 {
        let _ = state.db.log_audit_event(
            "DELETE",
            &format_actor_label(&user),
            &peer.ip().to_string(),
            &format!("/{}", current_rel),
            &format!("Moved {} item(s) to Recycle Bin [rush]", moved),
            "success",
        );
    }

    redirect_to_folder(&current_rel)
}

#[derive(Debug, Deserialize)]
pub struct ClipboardPastePayload {
    pub mode: Option<String>,
    pub sources: Option<Vec<String>>,
    pub destination: Option<String>,
    pub pin: Option<String>,
}

pub async fn api_clipboard_paste(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(payload): Json<ClipboardPastePayload>,
) -> (StatusCode, Json<Value>) {
    let Some((user, sid)) =
        resolve_current_user(&state.db, &state.secret_key, &state.touch_cache, &headers)
    else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"success": false, "message": "Authentication required."})),
        );
    };

    let mode = payload
        .mode
        .unwrap_or_else(|| "copy".into())
        .trim()
        .to_lowercase();
    if mode != "copy" && mode != "cut" {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"success": false, "message": "Invalid mode. Use 'copy' or 'cut'."})),
        );
    }
    let sources = payload.sources.unwrap_or_default();
    if sources.is_empty() || sources.len() > 200 {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"success": false, "message": "Provide 1-200 source items."})),
        );
    }

    let dest_rel = clean_rel_path(payload.destination.as_deref().unwrap_or(""));
    if !dest_rel.is_empty() && has_hidden_segment(&dest_rel) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({"success": false, "message": "Access to hidden system path denied."})),
        );
    }
    if let Err((code, msg)) =
        check_edit_permission(&state, &user, &sid, &dest_rel, payload.pin.as_deref())
    {
        return (code, Json(json!({"success": false, "message": msg})));
    }

    let base_dir = state.effective_storage_dir();
    let dst_dir = if dest_rel.is_empty() {
        base_dir.clone()
    } else {
        base_dir.join(&dest_rel)
    };
    if !is_safe_path(&base_dir, &dst_dir) || !dst_dir.is_dir() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"success": false, "message": "Destination folder not found."})),
        );
    }

    let mut done = 0usize;
    let mut errors: Vec<String> = Vec::new();
    for raw_src in sources {
        let src_rel = clean_rel_path(&raw_src);
        if src_rel.is_empty() || has_hidden_segment(&src_rel) {
            continue;
        }
        if !is_admin_user(&user) {
            let acl = get_user_access_for_rel_path(&state.db, &user, &src_rel);
            if (mode == "cut" && acl != "full") || (mode == "copy" && acl == "none") {
                errors.push(format!("No permission for '{}'", src_rel));
                continue;
            }
        }
        let src_abs = base_dir.join(&src_rel);
        if src_abs == base_dir || !is_safe_path(&base_dir, &src_abs) || !src_abs.exists() {
            errors.push(format!("Not found: '{}'", src_rel));
            continue;
        }
        let Some(fname) = src_abs.file_name().map(|n| n.to_string_lossy().to_string()) else {
            continue;
        };
        if src_abs.is_dir() && path_is_same_or_descendant(&src_abs, &dst_dir) {
            errors.push(format!("Cannot {} '{}' into itself", mode, fname));
            continue;
        }

        if mode == "copy" {
            let target = unique_copy_target(&dst_dir, &fname);
            let res = if src_abs.is_dir() {
                copy_dir_recursive(&src_abs, &target)
            } else {
                std::fs::copy(&src_abs, &target).map(|_| ())
            };
            match res {
                Ok(_) => done += 1,
                Err(e) => errors.push(format!("Copy '{}' failed: {}", fname, e)),
            }
        } else {
            if crate::disks::is_linux_mount_point(&src_abs) {
                errors.push(format!("Cannot move active mount point '{}'", fname));
                continue;
            }
            let target = dst_dir.join(&fname);
            if target.exists() {
                errors.push(format!("'{}' already exists in destination", fname));
                continue;
            }
            match rename_with_cross_device_fallback(&src_abs, &target) {
                Ok(_) => {
                    let new_rel = if dest_rel.is_empty() {
                        fname.clone()
                    } else {
                        format!("{}/{}", dest_rel, fname)
                    };
                    crate::routes::links_routes::sync_links_after_move(&state, &src_rel, &new_rel);
                    done += 1;
                }
                Err(e) => errors.push(format!("Move '{}' failed: {}", fname, e)),
            }
        }
    }

    if done > 0 {
        let _ = state.db.log_audit_event(
            if mode == "copy" { "COPY" } else { "MOVE" },
            &format_actor_label(&user),
            &peer.ip().to_string(),
            &format!("/{}", dest_rel),
            &format!("{} {} item(s) via clipboard [rush]", mode, done),
            "success",
        );
        return (
            StatusCode::OK,
            Json(json!({
                "success": true,
                "count": done,
                "errors": errors,
                "message": format!("{} {} item(s).", if mode == "copy" { "Copied" } else { "Moved" }, done),
            })),
        );
    }

    (
        StatusCode::BAD_REQUEST,
        Json(json!({
            "success": false,
            "count": 0,
            "errors": errors,
            "message": "Nothing was pasted.",
        })),
    )
}

fn unique_copy_target(dst_dir: &Path, base_name: &str) -> PathBuf {
    let first = dst_dir.join(base_name);
    if !first.exists() {
        return first;
    }
    let p = Path::new(base_name);
    let (stem, ext) = if first.is_dir() {
        (base_name.to_string(), String::new())
    } else {
        let s = p
            .file_stem()
            .and_then(|v| v.to_str())
            .unwrap_or(base_name)
            .to_string();
        let e = p
            .extension()
            .and_then(|v| v.to_str())
            .map(|v| format!(".{}", v))
            .unwrap_or_default();
        (s, e)
    };
    let mut idx = 1usize;
    loop {
        let suffix = if idx == 1 {
            " (Copy)".to_string()
        } else {
            format!(" (Copy {})", idx)
        };
        let cand = dst_dir.join(format!("{}{}{}", stem, suffix, ext));
        if !cand.exists() {
            return cand;
        }
        idx += 1;
    }
}

// =============================================================================
// Chunked & Direct Streaming Upload (`/upload_chunk`, `/upload`)
// =============================================================================

pub async fn upload_chunk(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    mut multipart: Multipart,
) -> (StatusCode, Json<Value>) {
    let Some((user, _)) =
        resolve_current_user(&state.db, &state.secret_key, &state.touch_cache, &headers)
    else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"success": false, "message": "Authentication required."})),
        );
    };

    let client_ip = crate::routes::auth_routes::extract_client_ip(&headers, peer);
    let mut target_path = String::new();
    let mut relative_path = String::new();
    let mut pin = String::new();
    let mut raw_filename = String::new();
    let mut raw_upload_id = String::new();
    let mut chunk_index: usize = 0;
    let mut total_chunks: usize = 1;
    let mut bad_chunk_num = false;
    let mut chunk_bytes: Option<Vec<u8>> = None;

    loop {
        match multipart.next_field().await {
            Ok(Some(field)) => {
                let name = field.name().unwrap_or("").to_string();
                let res: Result<(), String> = match name.as_str() {
                    "target_path" => field.text().await.map(|v| target_path = v).map_err(|e| e.to_string()),
                    "relative_path" => field.text().await.map(|v| relative_path = v).map_err(|e| e.to_string()),
                    "pin" => field.text().await.map(|v| pin = v).map_err(|e| e.to_string()),
                    "filename" => field.text().await.map(|v| raw_filename = v).map_err(|e| e.to_string()),
                    "upload_id" => field.text().await.map(|v| raw_upload_id = v).map_err(|e| e.to_string()),
                    "chunk_index" => field
                        .text()
                        .await
                        .map(|v| match v.trim().parse::<usize>() {
                            Ok(n) => chunk_index = n,
                            Err(_) => bad_chunk_num = true,
                        })
                        .map_err(|e| e.to_string()),
                    "total_chunks" => field
                        .text()
                        .await
                        .map(|v| match v.trim().parse::<usize>() {
                            Ok(n) => total_chunks = n,
                            Err(_) => bad_chunk_num = true,
                        })
                        .map_err(|e| e.to_string()),
                    "file" => {
                        if raw_filename.is_empty() {
                            if let Some(fnm) = field.file_name() {
                                raw_filename = fnm.to_string();
                            }
                        }
                        match field.bytes().await {
                            Ok(b) => {
                                chunk_bytes = Some(b.to_vec());
                                Ok(())
                            }
                            Err(e) => Err(e.to_string()),
                        }
                    }
                    _ => {
                        let _ = field.bytes().await;
                        Ok(())
                    }
                };
                if let Err(e) = res {
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(json!({"success": false, "message": format!("Failed to read upload chunk: {}", e)})),
                    );
                }
            }
            Ok(None) => break,
            Err(e) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({"success": false, "message": format!("Invalid upload payload: {}", e)})),
                );
            }
        }
    }

    if bad_chunk_num {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"success": false, "message": "Invalid chunk_index or total_chunks."})),
        );
    }

    let target_rel = clean_rel_path(&target_path);
    if !target_rel.is_empty() && has_hidden_segment(&target_rel) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({"success": false, "message": "Access to hidden system path denied."})),
        );
    }
    if is_admin_user(&user) {
        if let Err(retry) = state.rate_limiter.check("upload_pin", &client_ip) {
            return (
                StatusCode::TOO_MANY_REQUESTS,
                Json(json!({"success": false, "message": format!("Too many failed PIN attempts. Retry in {}s.", retry)})),
            );
        }
        let upload_pin = state
            .db
            .get_setting("upload_pin", "")
            .unwrap_or_default();
        if !verify_password(&pin, &upload_pin) {
            state.rate_limiter.record_failure("upload_pin", &client_ip);
            return (
                StatusCode::FORBIDDEN,
                Json(json!({"success": false, "message": "Incorrect PIN! Access denied."})),
            );
        }
        state.rate_limiter.clear("upload_pin", &client_ip);
    } else if !user_has_feature(&user, "can_upload")
        || !matches!(
            get_user_access_for_rel_path(&state.db, &user, &target_rel).as_str(),
            "read_upload" | "full"
        )
    {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({"success": false, "message": "You do not have upload permission for this folder."})),
        );
    }

    let Some(bytes) = chunk_bytes else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"success": false, "message": "Missing file chunk."})),
        );
    };
    let Some(filename) = sanitize_filename(&raw_filename) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"success": false, "message": "Invalid filename."})),
        );
    };
    let upload_id: String = raw_upload_id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
        .take(64)
        .collect();
    if upload_id.is_empty()
        || total_chunks == 0
        || total_chunks > 10_000
        || chunk_index >= total_chunks
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"success": false, "message": "Invalid upload_id or chunk parameters."})),
        );
    }

    let ext = Path::new(&filename)
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| format!(".{}", e.to_lowercase()))
        .unwrap_or_default();
    if !is_allowed_extension(&state, &ext, true) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"success": false, "message": "File type is not allowed."})),
        );
    }

    let base_dir = state.effective_storage_dir();
    let target_abs = if target_rel.is_empty() {
        base_dir.clone()
    } else {
        base_dir.join(&target_rel)
    };
    if !is_safe_path(&base_dir, &target_abs) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({"success": false, "message": "Unauthorized upload path."})),
        );
    }

    let Some(sub_rel) = sanitize_subpath(&relative_path) else {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({"success": false, "message": "Unauthorized subdirectory path."})),
        );
    };
    let dest_abs = if sub_rel.is_empty() {
        target_abs.clone()
    } else {
        target_abs.join(&sub_rel)
    };
    if !is_safe_path(&target_abs, &dest_abs) || !is_safe_path(&base_dir, &dest_abs) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({"success": false, "message": "Unauthorized destination path."})),
        );
    }
    let _ = std::fs::create_dir_all(&dest_abs);

    let file_path = dest_abs.join(&filename);
    if !is_safe_path(&dest_abs, &file_path) || !is_safe_path(&base_dir, &file_path) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({"success": false, "message": "Unauthorized file path."})),
        );
    }

    let upload_temp_dir = base_dir.join(".upload_temp").join(&upload_id);
    if std::fs::create_dir_all(&upload_temp_dir).is_err() {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"success": false, "message": "Failed to prepare temp directory."})),
        );
    }
    let part_path = upload_temp_dir.join(format!("{}.part", chunk_index));
    if let Err(e) = tokio::fs::write(&part_path, &bytes).await {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"success": false, "message": e.to_string()})),
        );
    }

    if chunk_index + 1 < total_chunks {
        return (
            StatusCode::OK,
            Json(json!({
                "success": true,
                "message": format!("Chunk {}/{} received.", chunk_index + 1, total_chunks),
            })),
        );
    }

    // Final chunk: verify all chunks exist and assemble directly to disk
    let mut total_size = 0u64;
    for i in 0..total_chunks {
        let p = upload_temp_dir.join(format!("{}.part", i));
        let Ok(m) = std::fs::metadata(&p) else {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"success": false, "message": format!("Incomplete upload: missing chunk {}.", i)})),
            );
        };
        total_size = total_size.saturating_add(m.len());
    }
    if total_size > MAX_UPLOAD_BYTES {
        let _ = std::fs::remove_dir_all(&upload_temp_dir);
        return (
            StatusCode::PAYLOAD_TOO_LARGE,
            Json(json!({"success": false, "message": "File exceeds maximum allowed size."})),
        );
    }

    let quota_rel = if sub_rel.is_empty() {
        target_rel.clone()
    } else if target_rel.is_empty() {
        sub_rel.clone()
    } else {
        format!("{}/{}", target_rel, sub_rel)
    };
    if let Err(msg) = check_share_quota(&state, &quota_rel, total_size) {
        let _ = std::fs::remove_dir_all(&upload_temp_dir);
        return (
            StatusCode::PAYLOAD_TOO_LARGE,
            Json(json!({"success": false, "message": msg})),
        );
    }

    // Backup existing file before overwriting (matches app.py)
    if file_path.exists() {
        let ts = Local::now().format("%Y%m%d_%H%M%S").to_string();
        let stem = Path::new(&filename)
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or(&filename);
        let backup = dest_abs.join(format!("{}.BAK_{}{}", stem, ts, ext));
        let _ = std::fs::rename(&file_path, &backup);
    }

    match tokio::fs::File::create(&file_path).await {
        Ok(mut out) => {
            for i in 0..total_chunks {
                let p = upload_temp_dir.join(format!("{}.part", i));
                match tokio::fs::File::open(&p).await {
                    Ok(mut part) => {
                        if let Err(e) = tokio::io::copy(&mut part, &mut out).await {
                            let _ = std::fs::remove_file(&file_path);
                            let _ = std::fs::remove_dir_all(&upload_temp_dir);
                            return (
                                StatusCode::INTERNAL_SERVER_ERROR,
                                Json(json!({"success": false, "message": e.to_string()})),
                            );
                        }
                    }
                    Err(e) => {
                        let _ = std::fs::remove_dir_all(&upload_temp_dir);
                        return (
                            StatusCode::INTERNAL_SERVER_ERROR,
                            Json(json!({"success": false, "message": e.to_string()})),
                        );
                    }
                }
            }
            let _ = out.flush().await;
            let _ = std::fs::remove_dir_all(&upload_temp_dir);

            let rel_saved = file_path
                .strip_prefix(&base_dir)
                .map(|p| p.to_string_lossy().replace('\\', "/"))
                .unwrap_or_else(|_| filename.clone());
            let _ = state.db.log_audit_event(
                "UPLOAD",
                &format_actor_label(&user),
                &client_ip,
                &format!("/{}", rel_saved),
                &format!("Uploaded ({}) [rush]", format_bytes(total_size)),
                "success",
            );

            (
                StatusCode::OK,
                Json(json!({
                    "success": true,
                    "message": format!("File '{}' uploaded successfully.", filename),
                })),
            )
        }
        Err(e) => {
            let _ = std::fs::remove_dir_all(&upload_temp_dir);
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"success": false, "message": e.to_string()})),
            )
        }
    }
}

// =============================================================================
// Global Search (`GET /api/search`) & Recycle Bin APIs (`/api/trash*`)
// =============================================================================

#[derive(Debug, Deserialize)]
pub struct SearchQuery {
    pub q: Option<String>,
    pub limit: Option<usize>,
}

pub async fn api_global_search(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<SearchQuery>,
) -> (StatusCode, Json<Value>) {
    let Some((user, _)) =
        resolve_current_user(&state.db, &state.secret_key, &state.touch_cache, &headers)
    else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"success": false, "message": "Authentication required."})),
        );
    };

    let t0 = std::time::Instant::now();
    let q = query.q.unwrap_or_default().trim().to_string();
    if q.is_empty() {
        return (
            StatusCode::OK,
            Json(json!({
                "success": true,
                "query": "",
                "results": [],
                "total_found": 0,
                "truncated": false,
                "elapsed_ms": 0,
            })),
        );
    }

    let limit = query.limit.unwrap_or(100).clamp(1, 200);
    let q_lower = q.to_lowercase();
    let check_path = q_lower.contains('/');
    let admin = is_admin_user(&user);
    let base_dir = state.effective_storage_dir();
    let state_bg = state.clone();
    let user_bg = user.clone();

    let search_res = tokio::task::spawn_blocking(move || {
        let mut visited = 0usize;
        let mut total_found = 0usize;
        let mut truncated = false;
        let mut results: Vec<(bool, String, String, Value)> = Vec::new();
        let mut stack: Vec<(PathBuf, String)> = Vec::new();

        if !admin && get_user_access_for_rel_path(&state_bg.db, &user_bg, "") == "none" {
            let mut shares = state_bg
                .db
                .get_effective_shares_for_user(&user_bg)
                .unwrap_or_default();
            let mut share_rels: Vec<String> = shares
                .drain(..)
                .map(|es| clean_rel_path(&es.share.path))
                .filter(|sp| !sp.is_empty() && !has_hidden_segment(sp))
                .collect();
            share_rels.sort_by_key(|s| s.len());
            let mut kept: Vec<String> = Vec::new();
            for sp in share_rels {
                let sp_low = sp.to_lowercase();
                if kept.iter().any(|k| {
                    let k_low = k.to_lowercase();
                    sp_low == k_low || sp_low.starts_with(&format!("{}/", k_low))
                }) {
                    continue;
                }
                let sh_abs = base_dir.join(&sp);
                if is_safe_path(&base_dir, &sh_abs) && sh_abs.is_dir() {
                    let name = sh_abs
                        .file_name()
                        .map(|n| n.to_string_lossy().to_string())
                        .unwrap_or_else(|| sp.clone());
                    let name_lower = name.to_lowercase();
                    if name_lower.contains(&q_lower)
                        || (check_path && sp_low.contains(&q_lower))
                    {
                        let parent_path = sp
                            .rsplit_once('/')
                            .map(|(p, _)| p.to_string())
                            .unwrap_or_default();
                        total_found += 1;
                        if results.len() < limit {
                            results.push((
                                false,
                                name_lower,
                                sp_low,
                                json!({
                                    "name": name,
                                    "rel_path": sp,
                                    "parent_path": parent_path,
                                    "is_dir": true,
                                    "size_formatted": "-",
                                    "size_bytes": 0,
                                    "file_type": "Folder",
                                }),
                            ));
                        } else {
                            truncated = true;
                        }
                    }
                    kept.push(sp.clone());
                    stack.push((sh_abs, sp));
                }
            }
        } else {
            stack.push((base_dir, String::new()));
        }

        while let Some((curr_abs, curr_rel)) = stack.pop() {
            if visited >= 25_000 {
                break;
            }
            let Ok(rd) = std::fs::read_dir(&curr_abs) else {
                continue;
            };
            for de in rd.flatten() {
                visited += 1;
                if visited >= 25_000 {
                    break;
                }
                let name = de.file_name().to_string_lossy().to_string();
                if name.starts_with('.') {
                    continue;
                }
                let Ok(ft) = de.file_type() else { continue };
                if ft.is_symlink() {
                    continue;
                }
                let rel = if curr_rel.is_empty() {
                    name.clone()
                } else {
                    format!("{}/{}", curr_rel, name)
                };
                if !admin && get_user_access_for_rel_path(&state_bg.db, &user_bg, &rel) == "none" {
                    continue;
                }
                let name_lower = name.to_lowercase();
                let is_dir = ft.is_dir();
                if is_dir {
                    stack.push((de.path(), rel.clone()));
                } else {
                    let ext = de
                        .path()
                        .extension()
                        .and_then(|e| e.to_str())
                        .map(|e| format!(".{}", e.to_lowercase()))
                        .unwrap_or_default();
                    if !is_allowed_extension(&state_bg, &ext, true) {
                        continue;
                    }
                }

                if name_lower.contains(&q_lower)
                    || (check_path && rel.to_lowercase().contains(&q_lower))
                {
                    total_found += 1;
                    if results.len() < limit {
                        let raw_bytes = if is_dir {
                            0
                        } else {
                            de.metadata().map(|m| m.len()).unwrap_or(0)
                        };
                        let ftype = if is_dir {
                            "Folder".to_string()
                        } else {
                            de.path()
                                .extension()
                                .and_then(|e| e.to_str())
                                .map(|e| e.to_uppercase())
                                .unwrap_or_else(|| "FILE".to_string())
                        };
                        results.push((
                            !is_dir,
                            name_lower,
                            rel.to_lowercase(),
                            json!({
                                "name": name,
                                "rel_path": rel,
                                "parent_path": curr_rel,
                                "is_dir": is_dir,
                                "size_formatted": if is_dir { "-".to_string() } else { format_bytes(raw_bytes) },
                                "size_bytes": raw_bytes,
                                "file_type": ftype,
                            }),
                        ));
                    } else {
                        truncated = true;
                    }
                }
            }
        }

        results.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)).then_with(|| a.2.cmp(&b.2)));
        let items: Vec<Value> = results.into_iter().map(|(_, _, _, v)| v).collect();
        (items, total_found, truncated, visited >= 25_000)
    })
    .await;

    let (items, total_found, truncated, partial_index) = search_res.unwrap_or_default();

    (
        StatusCode::OK,
        Json(json!({
            "success": true,
            "query": q,
            "results": items,
            "total_found": total_found,
            "truncated": truncated,
            "partial_index": partial_index,
            "cache_hit": false,
            "elapsed_ms": t0.elapsed().as_millis() as u64,
        })),
    )
}

pub async fn api_list_trash(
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

    let admin = is_admin_user(&user);
    let base_dir = state.effective_storage_dir();
    let trash_dir = base_dir.join(".trash");
    let items = load_trash_index(&base_dir);
    let visible: Vec<Value> = items
        .into_iter()
        .filter(|it| {
            trash_dir.join(&it.stored_name).exists()
                && (admin || it.deleted_by.eq_ignore_ascii_case(&user.username))
        })
        .map(|it| {
            let sz_fmt = format_bytes(it.size_bytes);
            json!({
                "id": it.id,
                "name": it.name,
                "stored_name": it.stored_name,
                "orig_rel_path": it.original_rel_path,
                "original_rel_path": it.original_rel_path,
                "deleted_by": it.deleted_by,
                "deleted_at": it.deleted_at,
                "size_bytes": it.size_bytes,
                "size_label": sz_fmt,
                "size_formatted": sz_fmt,
                "is_dir": it.is_dir,
            })
        })
        .collect();

    (
        StatusCode::OK,
        Json(json!({
            "success": true,
            "count": visible.len(),
            "items": visible,
        })),
    )
}

#[derive(Debug, Deserialize)]
pub struct TrashIdPayload {
    pub id: Option<String>,
}

pub async fn api_restore_trash(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(payload): Json<TrashIdPayload>,
) -> (StatusCode, Json<Value>) {
    let Some((user, _)) =
        resolve_current_user(&state.db, &state.secret_key, &state.touch_cache, &headers)
    else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"success": false, "message": "Authentication required."})),
        );
    };
    let item_id = payload.id.unwrap_or_default().trim().to_string();
    if item_id.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"success": false, "message": "Item ID is required."})),
        );
    }

    let base_dir = state.effective_storage_dir();
    let trash_dir = base_dir.join(".trash");
    let items = load_trash_index(&base_dir);
    let Some(target) = items.iter().find(|it| it.id == item_id).cloned() else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({"success": false, "message": "Item not found in Recycle Bin."})),
        );
    };

    if !is_admin_user(&user)
        && (!target.deleted_by.eq_ignore_ascii_case(&user.username)
            || !user_has_feature(&user, "can_edit_delete")
            || get_user_access_for_rel_path(&state.db, &user, &target.original_rel_path) != "full")
    {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({"success": false, "message": "Permission denied to restore this item."})),
        );
    }

    let stored_abs = trash_dir.join(&target.stored_name);
    if !is_safe_path(&trash_dir, &stored_abs) || !stored_abs.exists() {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({"success": false, "message": "Trashed payload is missing."})),
        );
    }

    let orig_rel = clean_rel_path(&target.original_rel_path);
    let mut dest_abs = base_dir.join(&orig_rel);
    if !is_safe_path(&base_dir, &dest_abs) || dest_abs == base_dir {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({"success": false, "message": "Invalid restore destination."})),
        );
    }
    if let Some(p) = dest_abs.parent() {
        let _ = std::fs::create_dir_all(p);
    }
    if dest_abs.exists() {
        let stamp = Local::now().format("%Y%m%d_%H%M%S").to_string();
        let new_name = if target.is_dir {
            let name = dest_abs
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("restored");
            format!("{}_restored_{}", name, stamp)
        } else {
            let stem = dest_abs
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("restored");
            let ext = dest_abs
                .extension()
                .and_then(|e| e.to_str())
                .map(|e| format!(".{}", e))
                .unwrap_or_default();
            format!("{}_restored_{}{}", stem, stamp, ext)
        };
        dest_abs = dest_abs.parent().unwrap_or(&base_dir).join(new_name);
    }

    if let Err(e) = rename_with_cross_device_fallback(&stored_abs, &dest_abs) {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"success": false, "message": format!("Restore failed: {}", e)})),
        );
    }

    with_trash_lock(|| {
        let cur = load_trash_index_unlocked(&base_dir);
        let remaining: Vec<TrashEntry> = cur.into_iter().filter(|it| it.id != item_id).collect();
        save_trash_index_unlocked(&base_dir, &remaining);
    });
    let rel_restored = dest_abs
        .strip_prefix(&base_dir)
        .map(|p| p.to_string_lossy().replace('\\', "/"))
        .unwrap_or(orig_rel);
    let _ = state.db.log_audit_event(
        "RESTORE",
        &format_actor_label(&user),
        &peer.ip().to_string(),
        &format!("/{}", rel_restored),
        &format!("Restored from Recycle Bin ({}) [rush]", item_id),
        "success",
    );

    (
        StatusCode::OK,
        Json(json!({
            "success": true,
            "message": format!("Restored to /{}", rel_restored),
            "restored_path": format!("/{}", rel_restored),
        })),
    )
}

pub async fn api_delete_trash_item(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(payload): Json<TrashIdPayload>,
) -> (StatusCode, Json<Value>) {
    let Some((user, sid)) =
        resolve_current_user(&state.db, &state.secret_key, &state.touch_cache, &headers)
    else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"success": false, "message": "Authentication required."})),
        );
    };
    if !is_admin_user(&user) || !state.edit_mode.is_active(&sid) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({"success": false, "message": "Admin Edit Mode required."})),
        );
    }

    let item_id = payload.id.unwrap_or_default().trim().to_string();
    let base_dir = state.effective_storage_dir();
    let trash_dir = base_dir.join(".trash");
    let items = load_trash_index(&base_dir);
    let Some(target) = items.iter().find(|it| it.id == item_id).cloned() else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({"success": false, "message": "Item not found."})),
        );
    };

    let stored_abs = trash_dir.join(&target.stored_name);
    if is_safe_path(&trash_dir, &stored_abs) && stored_abs.exists() {
        let rm_res = if stored_abs.is_dir() {
            std::fs::remove_dir_all(&stored_abs)
        } else {
            std::fs::remove_file(&stored_abs)
        };
        if let Err(e) = rm_res {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"success": false, "message": format!("Failed to delete payload: {}", e)})),
            );
        }
    }
    with_trash_lock(|| {
        let cur = load_trash_index_unlocked(&base_dir);
        let remaining: Vec<TrashEntry> = cur.into_iter().filter(|it| it.id != item_id).collect();
        save_trash_index_unlocked(&base_dir, &remaining);
    });
    let _ = state.db.log_audit_event(
        "TRASH_PURGE",
        &format_actor_label(&user),
        &peer.ip().to_string(),
        &format!("/{}", target.original_rel_path),
        "Permanently deleted from Recycle Bin [rush]",
        "success",
    );

    (
        StatusCode::OK,
        Json(json!({"success": true, "message": "Item permanently deleted."})),
    )
}

pub async fn api_empty_trash(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> (StatusCode, Json<Value>) {
    let Some((user, sid)) =
        resolve_current_user(&state.db, &state.secret_key, &state.touch_cache, &headers)
    else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"success": false, "message": "Authentication required."})),
        );
    };
    if !is_admin_user(&user) || !state.edit_mode.is_active(&sid) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({"success": false, "message": "Admin Edit Mode required."})),
        );
    }

    let base_dir = state.effective_storage_dir();
    let trash_dir = base_dir.join(".trash");
    let items = load_trash_index(&base_dir);
    let mut removed = 0usize;
    let mut removed_ids = HashSet::new();
    for it in items {
        let stored_abs = trash_dir.join(&it.stored_name);
        if is_safe_path(&trash_dir, &stored_abs) {
            if stored_abs.exists() {
                let res = if stored_abs.is_dir() {
                    std::fs::remove_dir_all(&stored_abs)
                } else {
                    std::fs::remove_file(&stored_abs)
                };
                if res.is_ok() {
                    removed += 1;
                    removed_ids.insert(it.id);
                }
            } else {
                removed_ids.insert(it.id);
            }
        }
    }
    with_trash_lock(|| {
        let cur = load_trash_index_unlocked(&base_dir);
        let remaining: Vec<TrashEntry> = cur
            .into_iter()
            .filter(|it| !removed_ids.contains(&it.id))
            .collect();
        save_trash_index_unlocked(&base_dir, &remaining);
    });
    let _ = state.db.log_audit_event(
        "TRASH_EMPTY",
        &format_actor_label(&user),
        &peer.ip().to_string(),
        "/.trash",
        &format!("Emptied Recycle Bin ({} item(s)) [rush]", removed),
        "success",
    );

    (
        StatusCode::OK,
        Json(json!({
            "success": true,
            "removed": removed,
            "message": format!("Emptied Recycle Bin ({} item(s)).", removed),
        })),
    )
}

pub async fn upload_direct(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    mut multipart: Multipart,
) -> Response {
    let Some((user, _)) =
        resolve_current_user(&state.db, &state.secret_key, &state.touch_cache, &headers)
    else {
        return Redirect::to("/login").into_response();
    };

    let mut target_path = String::new();
    let mut pin = String::new();
    let mut files_buf: Vec<(String, Vec<u8>)> = Vec::new();

    while let Ok(Some(field)) = multipart.next_field().await {
        let name = field.name().unwrap_or("").to_string();
        match name.as_str() {
            "target_path" => target_path = field.text().await.unwrap_or_default(),
            "pin" => pin = field.text().await.unwrap_or_default(),
            "file" | "files" => {
                if let Some(raw_fn) = field.file_name().map(|s| s.to_string()) {
                    if let Ok(b) = field.bytes().await {
                        files_buf.push((raw_fn, b.to_vec()));
                    }
                }
            }
            _ => {}
        }
    }

    let target_rel = clean_rel_path(&target_path);
    if !target_rel.is_empty() && has_hidden_segment(&target_rel) {
        return (StatusCode::FORBIDDEN, "Access to hidden system path denied.").into_response();
    }
    let client_ip = crate::routes::auth_routes::extract_client_ip(&headers, peer);
    if is_admin_user(&user) {
        if let Err(retry) = state.rate_limiter.check("upload_pin", &client_ip) {
            return (
                StatusCode::TOO_MANY_REQUESTS,
                format!("Too many failed PIN attempts. Retry in {}s.", retry),
            )
                .into_response();
        }
        let upload_pin = state
            .db
            .get_setting("upload_pin", "")
            .unwrap_or_default();
        if !verify_password(&pin, &upload_pin) {
            state.rate_limiter.record_failure("upload_pin", &client_ip);
            return (StatusCode::FORBIDDEN, "Incorrect upload PIN.").into_response();
        }
        state.rate_limiter.clear("upload_pin", &client_ip);
    } else if !user_has_feature(&user, "can_upload")
        || !matches!(
            get_user_access_for_rel_path(&state.db, &user, &target_rel).as_str(),
            "read_upload" | "full"
        )
    {
        return (StatusCode::FORBIDDEN, "Upload permission denied.").into_response();
    }

    let base_dir = state.effective_storage_dir();
    let dest_abs = if target_rel.is_empty() {
        base_dir.clone()
    } else {
        base_dir.join(&target_rel)
    };
    if !is_safe_path(&base_dir, &dest_abs) {
        return (StatusCode::FORBIDDEN, "Unauthorized upload path.").into_response();
    }

    let mut valid_files: Vec<(String, PathBuf, Vec<u8>)> = Vec::new();
    let mut total_incoming: u64 = 0;
    for (raw_fn, data) in files_buf {
        let Some(fname) = sanitize_filename(&raw_fn) else {
            continue;
        };
        let ext = Path::new(&fname)
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| format!(".{}", e.to_lowercase()))
            .unwrap_or_default();
        if !is_allowed_extension(&state, &ext, true) {
            continue;
        }
        let target_file = dest_abs.join(&fname);
        if !is_safe_path(&dest_abs, &target_file) || !is_safe_path(&base_dir, &target_file) {
            continue;
        }
        total_incoming = total_incoming.saturating_add(data.len() as u64);
        valid_files.push((fname, target_file, data));
    }

    if let Err(msg) = check_share_quota(&state, &target_rel, total_incoming) {
        return (StatusCode::PAYLOAD_TOO_LARGE, msg).into_response();
    }

    let _ = std::fs::create_dir_all(&dest_abs);
    for (fname, target_file, data) in valid_files {
        if tokio::fs::write(&target_file, &data).await.is_ok() {
            let rel_saved = if target_rel.is_empty() {
                fname
            } else {
                format!("{}/{}", target_rel, fname)
            };
            let _ = state.db.log_audit_event(
                "UPLOAD",
                &format_actor_label(&user),
                &client_ip,
                &format!("/{}", rel_saved),
                &format!("Uploaded ({}) [rush]", format_bytes(data.len() as u64)),
                "success",
            );
        }
    }

    redirect_to_folder(&target_rel)
}

// =============================================================================
// ZIP Compress, Bulk Compress & Hardened Extract (`/compress`, `/bulk_compress`, `/extract`)
// =============================================================================

pub fn add_path_to_zip<W: Write + std::io::Seek>(
    zip: &mut ZipWriter<W>,
    src: &Path,
    strip_base: &Path,
) -> Result<(), String> {
    let options = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
    if src.is_file() {
        let rel = src
            .strip_prefix(strip_base)
            .map_err(|e| e.to_string())?
            .to_string_lossy()
            .replace('\\', "/");
        zip.start_file(rel, options).map_err(|e| e.to_string())?;
        let mut f = std::fs::File::open(src).map_err(|e| e.to_string())?;
        std::io::copy(&mut f, zip).map_err(|e| e.to_string())?;
    } else if src.is_dir() {
        let mut stack = vec![src.to_path_buf()];
        let mut entry_count = 0usize;
        while let Some(dir) = stack.pop() {
            let rel_dir = dir
                .strip_prefix(strip_base)
                .map_err(|e| e.to_string())?
                .to_string_lossy()
                .replace('\\', "/");
            if !rel_dir.is_empty() {
                let _ = zip.add_directory(format!("{}/", rel_dir.trim_end_matches('/')), options);
            }
            for entry in std::fs::read_dir(&dir).map_err(|e| e.to_string())? {
                let entry = entry.map_err(|e| e.to_string())?;
                // Never include hidden system directories/files (.trash, .upload_temp, .noranas) in ZIPs!
                if entry.file_name().to_string_lossy().starts_with('.') {
                    continue;
                }
                entry_count += 1;
                if entry_count > 10_000 {
                    return Err("Archive entry limit (10,000 items) exceeded.".into());
                }
                let ft = entry.file_type().map_err(|e| e.to_string())?;
                if ft.is_symlink() {
                    continue;
                }
                let p = entry.path();
                if ft.is_dir() {
                    stack.push(p);
                } else if ft.is_file() {
                    let rel = p
                        .strip_prefix(strip_base)
                        .map_err(|e| e.to_string())?
                        .to_string_lossy()
                        .replace('\\', "/");
                    zip.start_file(rel, options).map_err(|e| e.to_string())?;
                    let mut f = std::fs::File::open(&p).map_err(|e| e.to_string())?;
                    std::io::copy(&mut f, zip).map_err(|e| e.to_string())?;
                }
            }
        }
    }
    Ok(())
}

#[derive(Debug, Deserialize)]
pub struct CompressForm {
    pub target_path: Option<String>,
    pub output_name: Option<String>,
    pub pin: Option<String>,
}

pub async fn compress_file(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<CompressForm>,
) -> Response {
    let Some((user, sid)) =
        resolve_current_user(&state.db, &state.secret_key, &state.touch_cache, &headers)
    else {
        return Redirect::to("/login").into_response();
    };

    let target_rel = clean_rel_path(form.target_path.as_deref().unwrap_or(""));
    if !target_rel.is_empty() && has_hidden_segment(&target_rel) {
        return (StatusCode::FORBIDDEN, "Access to hidden system path denied.").into_response();
    }
    let Some(mut out_name) = form.output_name.as_deref().and_then(sanitize_filename) else {
        return (StatusCode::BAD_REQUEST, "Invalid output name.").into_response();
    };
    if !out_name.to_lowercase().ends_with(".zip") {
        out_name.push_str(".zip");
    }
    if target_rel.is_empty() {
        return (StatusCode::BAD_REQUEST, "Target path required.").into_response();
    }
    if has_hidden_segment(&target_rel) {
        return (StatusCode::FORBIDDEN, "Access to hidden system path denied.").into_response();
    }
    if let Err((code, msg)) =
        check_edit_permission(&state, &user, &sid, &target_rel, form.pin.as_deref())
    {
        return (code, msg).into_response();
    }
    let parent_rel = target_rel.rsplit_once('/').map(|(p, _)| p).unwrap_or("");
    if let Err((code, msg)) =
        check_edit_permission(&state, &user, &sid, parent_rel, form.pin.as_deref())
    {
        return (code, msg).into_response();
    }

    let base_dir = state.effective_storage_dir();
    let target_abs = base_dir.join(&target_rel);
    if target_abs == base_dir || !is_safe_path(&base_dir, &target_abs) || !target_abs.exists() {
        return (StatusCode::NOT_FOUND, "Target not found.").into_response();
    }
    let parent_dir = target_abs.parent().unwrap_or(&base_dir);
    let output_abs = parent_dir.join(&out_name);
    if !is_safe_path(parent_dir, &output_abs) || !is_safe_path(&base_dir, &output_abs) {
        return (StatusCode::FORBIDDEN, "Operation not allowed.").into_response();
    }
    if output_abs.exists() {
        return (StatusCode::CONFLICT, "Output archive already exists.").into_response();
    }

    let src_c = target_abs.clone();
    let base_c = parent_dir.to_path_buf();
    let out_c = output_abs.clone();
    let res = tokio::task::spawn_blocking(move || -> Result<(), String> {
        let f = std::fs::File::create(&out_c).map_err(|e| e.to_string())?;
        let mut zw = ZipWriter::new(f);
        add_path_to_zip(&mut zw, &src_c, &base_c)?;
        zw.finish().map_err(|e| e.to_string())?;
        Ok(())
    })
    .await;

    match res {
        Ok(Ok(())) => {
            let parent_rel = target_rel.rsplit_once('/').map(|(p, _)| p).unwrap_or("");
            redirect_to_folder(parent_rel)
        }
        _ => {
            let _ = std::fs::remove_file(&output_abs);
            (StatusCode::INTERNAL_SERVER_ERROR, "Compression failed.").into_response()
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct BulkCompressForm {
    pub files: Option<String>,
    pub output_name: Option<String>,
    pub current_path: Option<String>,
    pub pin: Option<String>,
}

pub async fn bulk_compress(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<BulkCompressForm>,
) -> Response {
    let Some((user, sid)) =
        resolve_current_user(&state.db, &state.secret_key, &state.touch_cache, &headers)
    else {
        return Redirect::to("/login").into_response();
    };

    let current_rel = clean_rel_path(form.current_path.as_deref().unwrap_or(""));
    if !current_rel.is_empty() && has_hidden_segment(&current_rel) {
        return (StatusCode::FORBIDDEN, "Access to hidden system path denied.").into_response();
    }
    if let Err((code, msg)) =
        check_edit_permission(&state, &user, &sid, &current_rel, form.pin.as_deref())
    {
        return (code, msg).into_response();
    }

    let Some(mut out_name) = form.output_name.as_deref().and_then(sanitize_filename) else {
        return (StatusCode::BAD_REQUEST, "Invalid output name.").into_response();
    };
    if !out_name.to_lowercase().ends_with(".zip") {
        out_name.push_str(".zip");
    }

    let files: Vec<String> = form
        .files
        .as_deref()
        .and_then(|s| serde_json::from_str(s).ok())
        .unwrap_or_default();
    if files.is_empty() {
        return (StatusCode::BAD_REQUEST, "No files selected.").into_response();
    }

    let base_dir = state.effective_storage_dir();
    let cur_dir = if current_rel.is_empty() {
        base_dir.clone()
    } else {
        base_dir.join(&current_rel)
    };
    let output_abs = cur_dir.join(&out_name);
    if !is_safe_path(&cur_dir, &output_abs) || !is_safe_path(&base_dir, &output_abs) {
        return (StatusCode::FORBIDDEN, "Operation not allowed.").into_response();
    }
    if output_abs.exists() {
        return (StatusCode::CONFLICT, "Output archive already exists.").into_response();
    }

    let admin = is_admin_user(&user);
    let mut targets: Vec<PathBuf> = Vec::new();
    for raw in files {
        let rel = clean_rel_path(&raw);
        if rel.is_empty() || has_hidden_segment(&rel) {
            continue;
        }
        if !admin && get_user_access_for_rel_path(&state.db, &user, &rel) == "none" {
            continue;
        }
        let abs = base_dir.join(&rel);
        if abs != output_abs && abs != base_dir && is_safe_path(&base_dir, &abs) && abs.exists() {
            targets.push(abs);
        }
    }
    if targets.is_empty() {
        return (StatusCode::BAD_REQUEST, "No accessible files selected.").into_response();
    }

    let out_c = output_abs.clone();
    let res = tokio::task::spawn_blocking(move || -> Result<(), String> {
        let f = std::fs::File::create(&out_c).map_err(|e| e.to_string())?;
        let mut zw = ZipWriter::new(f);
        for t in targets {
            let parent = t.parent().unwrap_or(&t);
            add_path_to_zip(&mut zw, &t, parent)?;
        }
        zw.finish().map_err(|e| e.to_string())?;
        Ok(())
    })
    .await;

    match res {
        Ok(Ok(())) => redirect_to_folder(&current_rel),
        _ => {
            let _ = std::fs::remove_file(&output_abs);
            (StatusCode::INTERNAL_SERVER_ERROR, "Bulk compression failed.").into_response()
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct ExtractForm {
    pub archive_path: Option<String>,
    pub destination_folder: Option<String>,
    pub pin: Option<String>,
}

/// Hardened ZIP extraction: blocks Zip Slip (`..`), symlinks, disallowed extensions, and Zip Bombs.
pub async fn extract_file(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<ExtractForm>,
) -> Response {
    let Some((user, sid)) =
        resolve_current_user(&state.db, &state.secret_key, &state.touch_cache, &headers)
    else {
        return Redirect::to("/login").into_response();
    };

    let archive_rel = clean_rel_path(form.archive_path.as_deref().unwrap_or(""));
    let dest_rel = clean_rel_path(form.destination_folder.as_deref().unwrap_or(""));
    if archive_rel.is_empty() || !archive_rel.to_lowercase().ends_with(".zip") {
        return (StatusCode::BAD_REQUEST, "Valid .zip archive path required.").into_response();
    }
    if has_hidden_segment(&archive_rel) || (!dest_rel.is_empty() && has_hidden_segment(&dest_rel)) {
        return (StatusCode::FORBIDDEN, "Access to hidden system path denied.").into_response();
    }

    if let Err((code, msg)) =
        check_edit_permission(&state, &user, &sid, &dest_rel, form.pin.as_deref())
    {
        return (code, msg).into_response();
    }
    if !is_admin_user(&user)
        && get_user_access_for_rel_path(&state.db, &user, &archive_rel) == "none"
    {
        return (StatusCode::FORBIDDEN, "No read access to archive.").into_response();
    }

    let base_dir = state.effective_storage_dir();
    let archive_abs = base_dir.join(&archive_rel);
    let dest_abs = if dest_rel.is_empty() {
        base_dir.clone()
    } else {
        base_dir.join(&dest_rel)
    };
    if !is_safe_path(&base_dir, &archive_abs) || !archive_abs.is_file() {
        return (StatusCode::NOT_FOUND, "Archive not found.").into_response();
    }
    if !is_safe_path(&base_dir, &dest_abs) {
        return (StatusCode::FORBIDDEN, "Destination folder not allowed.").into_response();
    }
    let _ = std::fs::create_dir_all(&dest_abs);

    let state_clone = state.clone();
    let base_c = base_dir.clone();
    let dest_c = dest_abs.clone();
    let arch_c = archive_abs.clone();

    let res = tokio::task::spawn_blocking(move || -> Result<(), (StatusCode, String)> {
        let f = std::fs::File::open(&arch_c)
            .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
        let mut archive =
            ZipArchive::new(f).map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;

        // Pass 1: Validate every entry before writing anything
        if archive.len() > 10_000 {
            return Err((
                StatusCode::PAYLOAD_TOO_LARGE,
                "Archive contains too many entries (max 10,000).".into(),
            ));
        }
        let mut declared_total: u64 = 0;
        for i in 0..archive.len() {
            let entry = archive
                .by_index(i)
                .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
            if let Some(mode) = entry.unix_mode() {
                if (mode & 0o170000) == 0o120000 {
                    return Err((
                        StatusCode::BAD_REQUEST,
                        "Archive contains symlinks (blocked for security).".into(),
                    ));
                }
            }
            let raw_name = entry.name().replace('\\', "/");
            let trimmed_name = raw_name.trim_matches('/');
            if trimmed_name.is_empty() || trimmed_name == "." {
                return Err((
                    StatusCode::BAD_REQUEST,
                    "Unsafe or empty entry path detected in archive.".into(),
                ));
            }
            if raw_name.contains(':') || has_hidden_segment(&raw_name) {
                return Err((
                    StatusCode::BAD_REQUEST,
                    "Unsafe or hidden path detected in archive.".into(),
                ));
            }
            let member_path = Path::new(&raw_name);
            for comp in member_path.components() {
                if matches!(
                    comp,
                    Component::ParentDir | Component::RootDir | Component::Prefix(_)
                ) {
                    return Err((
                        StatusCode::BAD_REQUEST,
                        "Path traversal (Zip Slip) detected in archive.".into(),
                    ));
                }
            }
            let out_path = dest_c.join(member_path);
            if !is_safe_path(&dest_c, &out_path) || !is_safe_path(&base_c, &out_path) {
                return Err((StatusCode::BAD_REQUEST, "Zip Slip blocked.".into()));
            }
            if !entry.is_dir() {
                let ext = out_path
                    .extension()
                    .and_then(|e| e.to_str())
                    .map(|e| format!(".{}", e.to_lowercase()))
                    .unwrap_or_default();
                if !is_allowed_extension(&state_clone, &ext, true) {
                    return Err((
                        StatusCode::BAD_REQUEST,
                        format!("Disallowed file type ({}) in archive.", ext),
                    ));
                }
            }
            declared_total = declared_total.saturating_add(entry.size());
            if declared_total > MAX_UPLOAD_BYTES {
                return Err((StatusCode::PAYLOAD_TOO_LARGE, "Zip bomb limit exceeded.".into()));
            }
        }

        // Pass 2: Stream extraction while tracking real written bytes
        let mut total_written: u64 = 0;
        for i in 0..archive.len() {
            let mut entry = archive
                .by_index(i)
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
            let raw_name = entry.name().replace('\\', "/");
            let out_path = dest_c.join(Path::new(&raw_name));
            if entry.is_dir() {
                std::fs::create_dir_all(&out_path)
                    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
                continue;
            }
            if let Some(p) = out_path.parent() {
                std::fs::create_dir_all(p)
                    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
            }
            let mut out_file = std::fs::File::create(&out_path)
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
            let mut buf = [0u8; 65536];
            loop {
                let n = entry
                    .read(&mut buf)
                    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
                if n == 0 {
                    break;
                }
                total_written = total_written.saturating_add(n as u64);
                if total_written > MAX_UPLOAD_BYTES {
                    drop(out_file);
                    let _ = std::fs::remove_file(&out_path);
                    return Err((
                        StatusCode::PAYLOAD_TOO_LARGE,
                        "Actual decompressed size exceeded limit.".into(),
                    ));
                }
                out_file
                    .write_all(&buf[..n])
                    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
            }
        }
        Ok(())
    })
    .await;

    match res {
        Ok(Ok(())) => {
            let parent_rel = archive_rel.rsplit_once('/').map(|(p, _)| p).unwrap_or("");
            redirect_to_folder(parent_rel)
        }
        Ok(Err((code, msg))) => (code, msg).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}

// =============================================================================
// Inline Text Editor Save (`POST /api/save_text`)
// =============================================================================

#[derive(Debug, Deserialize)]
pub struct SaveTextPayload {
    pub req_path: Option<String>,
    pub file_path: Option<String>,
    pub content: Option<String>,
}

pub async fn api_save_text(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(payload): Json<SaveTextPayload>,
) -> (StatusCode, Json<Value>) {
    let Some((user, sid)) =
        resolve_current_user(&state.db, &state.secret_key, &state.touch_cache, &headers)
    else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"success": false, "message": "Authentication required."})),
        );
    };

    let raw = payload.req_path.or(payload.file_path).unwrap_or_default();
    let clean_rel = clean_rel_path(&raw);
    if clean_rel.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"success": false, "message": "No path provided."})),
        );
    }
    if has_hidden_segment(&clean_rel) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({"success": false, "message": "Access to hidden system path denied."})),
        );
    }

    if is_admin_user(&user) {
        if !state.edit_mode.is_active(&sid) {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({"success": false, "message": "Edit mode is not active."})),
            );
        }
    } else if !user_has_feature(&user, "can_edit_delete")
        || get_user_access_for_rel_path(&state.db, &user, &clean_rel) != "full"
    {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({"success": false, "message": "Insufficient permissions to edit this file."})),
        );
    }

    let base_dir = state.effective_storage_dir();
    let abs_path = base_dir.join(&clean_rel);
    if abs_path == base_dir || !is_safe_path(&base_dir, &abs_path) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({"success": false, "message": "Unauthorized path."})),
        );
    }
    if abs_path.is_dir() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"success": false, "message": "Target path is a directory."})),
        );
    }
    let ext = abs_path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| format!(".{}", e.to_lowercase()))
        .unwrap_or_default();
    if !is_allowed_extension(&state, &ext, false) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({"success": false, "message": "File type is not allowed."})),
        );
    }

    let content = payload.content.unwrap_or_default();
    if content.len() > 10 * 1024 * 1024 {
        return (
            StatusCode::PAYLOAD_TOO_LARGE,
            Json(json!({"success": false, "message": "Text file exceeds maximum editor limit (10 MB)."})),
        );
    }
    match tokio::fs::write(&abs_path, content.as_bytes()).await {
        Ok(_) => {
            let _ = state.db.log_audit_event(
                "EDIT_TEXT",
                &format_actor_label(&user),
                &peer.ip().to_string(),
                &format!("/{}", clean_rel),
                "Saved via web editor [rush]",
                "success",
            );
            (
                StatusCode::OK,
                Json(json!({"success": true, "message": "File saved successfully."})),
            )
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"success": false, "message": e.to_string()})),
        ),
    }
}
