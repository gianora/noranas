//! Public Share Links, Guest Upload Links, and Active Links Manager APIs.
//!
//! Stores link registries in `rush_shared_links.json` and `rush_upload_links.json`
//! alongside the active SQLite database so dev/test runs stay completely isolated.

use axum::body::Body;
use axum::extract::{ConnectInfo, Multipart, Path as AxumPath, State};
use axum::http::header::{CONTENT_DISPOSITION, CONTENT_TYPE, SET_COOKIE};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use axum::{Form, Json};
use chrono::{DateTime, Duration, Local};
use minijinja::context;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::Cursor;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use subtle::ConstantTimeEq;
use tokio::io::AsyncWriteExt;
use uuid::Uuid;
use zip::ZipWriter;

use crate::auth::{
    extract_cookie, format_actor_label, get_user_access_for_rel_path, hash_password, is_admin_user,
    is_safe_path, resolve_current_user, sanitize_filename, sign_session_id, user_has_feature,
    verify_password,
};
use crate::routes::files_routes::{
    add_path_to_zip, check_share_quota, format_bytes, has_hidden_segment, is_allowed_extension,
    rename_with_cross_device_fallback, stream_file_response, write_bytes_atomic, MAX_UPLOAD_BYTES,
};
use crate::AppState;

fn link_unlock_cookie_name(kind: &str, token: &str) -> String {
    let clean_tok: String = token
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
        .take(32)
        .collect();
    format!("noranas_{}_{}", kind, clean_tok)
}

fn link_unlock_mac(secret: &[u8], kind: &str, token: &str, pw_hash: &str) -> String {
    let payload = format!("link-unlock:{}:{}:{}", kind, token, pw_hash);
    sign_session_id(secret, &payload)
        .rsplit_once('.')
        .map(|(_, sig)| sig.to_string())
        .unwrap_or_default()
}

fn has_valid_link_unlock(
    headers: &HeaderMap,
    secret: &[u8],
    kind: &str,
    token: &str,
    pw_hash: &str,
) -> bool {
    if pw_hash.is_empty() {
        return true;
    }
    let cname = link_unlock_cookie_name(kind, token);
    let Some(provided) = extract_cookie(headers, &cname) else {
        return false;
    };
    let expected = link_unlock_mac(secret, kind, token, pw_hash);
    !expected.is_empty() && bool::from(provided.as_bytes().ct_eq(expected.as_bytes()))
}

fn build_link_unlock_set_cookie(
    secret: &[u8],
    kind: &str,
    token: &str,
    pw_hash: &str,
) -> String {
    let cname = link_unlock_cookie_name(kind, token);
    let sig = link_unlock_mac(secret, kind, token, pw_hash);
    format!(
        "{}={}; Path=/; HttpOnly; SameSite=Lax; Max-Age=3600",
        cname, sig
    )
}

fn sanitize_disposition_filename(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|c| !c.is_control() && !matches!(c, '"' | '\\' | ';'))
        .collect();
    if cleaned.trim().is_empty() {
        "download".to_string()
    } else {
        cleaned
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShareLinkRecord {
    pub rel_path: String,
    pub is_dir: bool,
    pub created_at: String,
    /// `0` means Unlimited (never expires)
    pub expires_at: i64,
    pub password_hash: String,
    pub disabled: bool,
    pub max_downloads: i64,
    pub downloads: i64,
    pub created_by: String,
}

fn default_one_time() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UploadLinkRecord {
    pub target_folder: String,
    pub created_at: String,
    /// `0` means Unlimited (never expires)
    pub expires_at: i64,
    pub password_hash: String,
    pub disabled: bool,
    pub used: bool,
    #[serde(default = "default_one_time")]
    pub one_time: bool,
    #[serde(default)]
    pub uploads: i64,
    pub created_by: String,
}

fn links_dir(state: &AppState) -> PathBuf {
    state
        .db_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
}

fn share_links_path(state: &AppState) -> PathBuf {
    links_dir(state).join("rush_shared_links.json")
}

fn upload_links_path(state: &AppState) -> PathBuf {
    links_dir(state).join("rush_upload_links.json")
}

static SHARE_LINKS_LOCK: OnceLock<Mutex<()>> = OnceLock::new();
static UPLOAD_LINKS_LOCK: OnceLock<Mutex<()>> = OnceLock::new();

fn load_share_links_unlocked(state: &AppState) -> HashMap<String, ShareLinkRecord> {
    std::fs::read_to_string(share_links_path(state))
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn save_share_links_unlocked(state: &AppState, map: &HashMap<String, ShareLinkRecord>) {
    if let Ok(txt) = serde_json::to_string_pretty(map) {
        let _ = write_bytes_atomic(&share_links_path(state), txt.as_bytes());
    }
}

fn load_upload_links_unlocked(state: &AppState) -> HashMap<String, UploadLinkRecord> {
    std::fs::read_to_string(upload_links_path(state))
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn save_upload_links_unlocked(state: &AppState, map: &HashMap<String, UploadLinkRecord>) {
    if let Ok(txt) = serde_json::to_string_pretty(map) {
        let _ = write_bytes_atomic(&upload_links_path(state), txt.as_bytes());
    }
}

pub(crate) fn load_share_links(state: &AppState) -> HashMap<String, ShareLinkRecord> {
    let _g = SHARE_LINKS_LOCK
        .get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    load_share_links_unlocked(state)
}

#[cfg(test)]
pub(crate) fn save_share_links(state: &AppState, map: &HashMap<String, ShareLinkRecord>) {
    let _g = SHARE_LINKS_LOCK
        .get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    save_share_links_unlocked(state, map);
}

pub(crate) fn load_upload_links(state: &AppState) -> HashMap<String, UploadLinkRecord> {
    let _g = UPLOAD_LINKS_LOCK
        .get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    load_upload_links_unlocked(state)
}

#[cfg(test)]
pub(crate) fn save_upload_links(state: &AppState, map: &HashMap<String, UploadLinkRecord>) {
    let _g = UPLOAD_LINKS_LOCK
        .get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    save_upload_links_unlocked(state, map);
}

pub(crate) fn with_share_links_mut<R>(
    state: &AppState,
    f: impl FnOnce(&mut HashMap<String, ShareLinkRecord>) -> (bool, R),
) -> R {
    let _g = SHARE_LINKS_LOCK
        .get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let mut map = load_share_links_unlocked(state);
    let (dirty, res) = f(&mut map);
    if dirty {
        save_share_links_unlocked(state, &map);
    }
    res
}

pub(crate) fn with_upload_links_mut<R>(
    state: &AppState,
    f: impl FnOnce(&mut HashMap<String, UploadLinkRecord>) -> (bool, R),
) -> R {
    let _g = UPLOAD_LINKS_LOCK
        .get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let mut map = load_upload_links_unlocked(state);
    let (dirty, res) = f(&mut map);
    if dirty {
        save_upload_links_unlocked(state, &map);
    }
    res
}

pub(crate) fn count_active_links(state: &AppState) -> usize {
    let share_active = load_share_links(state)
        .values()
        .filter(|r| compute_share_status(r) == "active")
        .count();
    let upload_active = load_upload_links(state)
        .values()
        .filter(|r| compute_upload_status(r) == "active")
        .count();
    share_active + upload_active
}

pub fn sync_links_after_move(state: &AppState, old_rel: &str, new_rel: &str) {
    let old_rel = old_rel.trim_matches('/');
    let new_rel = new_rel.trim_matches('/');
    if old_rel.is_empty() || old_rel == new_rel {
        return;
    }

    let old_prefix = format!("{}/", old_rel);
    with_share_links_mut(state, |shares| {
        let mut shares_changed = false;
        for rec in shares.values_mut() {
            let rel = rec.rel_path.trim_matches('/').to_string();
            let updated = if rel == old_rel {
                Some(new_rel.to_string())
            } else if let Some(rest) = rel.strip_prefix(&old_prefix) {
                Some(format!("{}/{}", new_rel, rest))
            } else {
                None
            };
            if let Some(v) = updated {
                rec.rel_path = v;
                shares_changed = true;
            }
        }
        (shares_changed, ())
    });

    with_upload_links_mut(state, |uploads| {
        let mut uploads_changed = false;
        for rec in uploads.values_mut() {
            let target = rec.target_folder.trim_matches('/').to_string();
            let updated = if target == old_rel {
                Some(new_rel.to_string())
            } else if let Some(rest) = target.strip_prefix(&old_prefix) {
                Some(format!("{}/{}", new_rel, rest))
            } else {
                None
            };
            if let Some(v) = updated {
                rec.target_folder = v;
                uploads_changed = true;
            }
        }
        (uploads_changed, ())
    });
}

pub(crate) fn now_unix() -> i64 {
    Local::now().timestamp()
}

pub(crate) fn fmt_unix(ts: i64) -> String {
    DateTime::from_timestamp(ts, 0)
        .map(|dt| dt.with_timezone(&Local).format("%Y-%m-%d %H:%M:%S").to_string())
        .unwrap_or_else(|| "-".into())
}

pub(crate) fn compute_share_status(rec: &ShareLinkRecord) -> &'static str {
    if rec.disabled {
        "disabled"
    } else if (rec.max_downloads > 0 && rec.downloads >= rec.max_downloads)
        || (rec.expires_at > 0 && now_unix() > rec.expires_at)
    {
        "expired"
    } else {
        "active"
    }
}

pub(crate) fn compute_upload_status(rec: &UploadLinkRecord) -> &'static str {
    if rec.used {
        "used"
    } else if rec.disabled {
        "disabled"
    } else if rec.expires_at > 0 && now_unix() > rec.expires_at {
        "expired"
    } else {
        "active"
    }
}

fn parse_expiry_input(raw: Option<&str>, hours_fallback: Option<i64>) -> i64 {
    if let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) {
        for fmt in [
            "%Y-%m-%d %H:%M:%S",
            "%Y-%m-%dT%H:%M:%S",
            "%Y-%m-%dT%H:%M",
            "%Y-%m-%d %H:%M",
        ] {
            if let Ok(ndt) = chrono::NaiveDateTime::parse_from_str(s, fmt) {
                if let Some(dt) = ndt.and_local_timezone(Local).single() {
                    return dt.timestamp();
                }
            }
        }
        if let Ok(nd) = chrono::NaiveDate::parse_from_str(s, "%Y-%m-%d") {
            if let Some(ndt) = nd.and_hms_opt(23, 59, 59) {
                if let Some(dt) = ndt.and_local_timezone(Local).single() {
                    return dt.timestamp();
                }
            }
        }
    }
    if let Some(h) = hours_fallback {
        if h > 0 {
            return (Local::now() + Duration::hours(h.clamp(1, 24 * 365))).timestamp();
        }
    }
    0 // Unlimited when expiry_date is null/empty and no expiry_hours provided
}

fn expiry_json_val(ts: i64) -> Value {
    if ts <= 0 {
        Value::Null
    } else {
        Value::String(fmt_unix(ts))
    }
}

fn origin_base(state: &AppState, headers: &HeaderMap) -> String {
    let cfg = state
        .db
        .get_setting("public_base_url", "")
        .unwrap_or_default();
    if !cfg.trim().is_empty() {
        return cfg.trim().trim_end_matches('/').to_string();
    }
    let host = headers
        .get("host")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("127.0.0.1:5001");
    format!("http://{}", host)
}

fn render_tpl(state: &AppState, name: &str, status: StatusCode, ctx: minijinja::Value) -> Response {
    match state.templates.get_template(name) {
        Ok(tpl) => match tpl.render(ctx) {
            Ok(html) => (status, Html(html)).into_response(),
            Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, format!("Template error: {}", e)).into_response(),
        },
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, format!("Template missing: {}", e)).into_response(),
    }
}

// =============================================================================
// Generate Share & Upload Links
// =============================================================================

#[derive(Debug, Deserialize)]
pub struct GenerateSharePayload {
    pub file_path: Option<String>,
    pub path: Option<String>,
    pub expiry_date: Option<String>,
    pub expiry_hours: Option<i64>,
    pub duration_hours: Option<i64>,
    pub password: Option<String>,
    pub max_downloads: Option<i64>,
    pub update_token: Option<String>,
    pub force_new: Option<bool>,
}

pub async fn generate_share_link(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(payload): Json<GenerateSharePayload>,
) -> (StatusCode, Json<Value>) {
    let Some((user, _)) =
        resolve_current_user(&state.db, &state.secret_key, &state.touch_cache, &headers)
    else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"success": false, "message": "Authentication required."})),
        );
    };

    let rel = payload
        .file_path
        .or(payload.path)
        .unwrap_or_default()
        .replace("&#x2f;", "/")
        .replace("&#x2F;", "/")
        .replace("&#47;", "/")
        .replace("&#x5c;", "\\")
        .replace("&amp;", "&")
        .replace('\\', "/")
        .trim_matches('/')
        .to_string();
    if rel.is_empty() || has_hidden_segment(&rel) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"success": false, "message": "Valid file or folder path required."})),
        );
    }

    if !is_admin_user(&user)
        && (!user_has_feature(&user, "can_share_link")
            || get_user_access_for_rel_path(&state.db, &user, &rel) == "none")
    {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({"success": false, "message": "You do not have permission to share this item."})),
        );
    }

    let base_dir = state.effective_storage_dir();
    let abs = base_dir.join(&rel);
    if !is_safe_path(&base_dir, &abs) || !abs.exists() {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({"success": false, "message": "Target item not found."})),
        );
    }

    let mut expires_at = parse_expiry_input(
        payload.expiry_date.as_deref(),
        payload.expiry_hours.or(payload.duration_hours),
    );
    if !is_admin_user(&user) && user.max_link_hours > 0 {
        let cap_ts = (Local::now() + Duration::hours(user.max_link_hours)).timestamp();
        if expires_at == 0 || expires_at > cap_ts {
            expires_at = cap_ts;
        }
    }

    let pw_raw = payload.password.unwrap_or_default();
    let pw_trim = pw_raw.trim();
    if !pw_trim.is_empty() {
        if let Err(msg) = crate::auth::validate_password_strength(pw_trim, None) {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"success": false, "message": format!("Link password: {}", msg)})),
            );
        }
    }
    let pw_hash = if pw_trim.is_empty() {
        String::new()
    } else {
        hash_password(&pw_raw)
    };

    let update_tok = payload.update_token.unwrap_or_default().trim().to_string();
    let force_new = payload.force_new.unwrap_or(false);
    let rec = ShareLinkRecord {
        rel_path: rel.clone(),
        is_dir: abs.is_dir(),
        created_at: Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        expires_at,
        password_hash: pw_hash,
        disabled: false,
        max_downloads: payload.max_downloads.unwrap_or(0).max(0),
        downloads: 0,
        created_by: user.username.clone(),
    };

    let token = match with_share_links_mut(&state, |links| {
        let tok = if !force_new && !update_tok.is_empty() {
            if let Some(existing) = links.get(&update_tok) {
                if is_admin_user(&user) || existing.created_by == user.username {
                    update_tok.clone()
                } else {
                    return (
                        false,
                        Err((
                            StatusCode::FORBIDDEN,
                            Json(json!({"success": false, "message": "You cannot modify another user's share link."})),
                        )),
                    );
                }
            } else {
                Uuid::new_v4().simple().to_string()[..16].to_string()
            }
        } else {
            Uuid::new_v4().simple().to_string()[..16].to_string()
        };
        links.insert(tok.clone(), rec);
        (true, Ok(tok))
    }) {
        Ok(t) => t,
        Err(resp) => return resp,
    };

    let url = format!("{}/share/{}", origin_base(&state, &headers), token);
    let _ = state.db.log_audit_event(
        "LINK_SHARE",
        &format_actor_label(&user),
        &peer.ip().to_string(),
        &format!("/{}", rel),
        "Created/updated share link [rush]",
        "success",
    );

    (
        StatusCode::OK,
        Json(json!({
            "success": true,
            "token": token,
            "share_url": url,
            "url": url,
            "expiry": expiry_json_val(expires_at),
            "expires_at": if expires_at > 0 { fmt_unix(expires_at) } else { "Unlimited".to_string() },
        })),
    )
}

#[derive(Debug, Deserialize)]
pub struct GenerateUploadPayload {
    pub folder_path: Option<String>,
    pub target_folder: Option<String>,
    pub target_path: Option<String>,
    pub expiry_date: Option<String>,
    pub expiry_hours: Option<i64>,
    pub duration_hours: Option<i64>,
    pub password: Option<String>,
    pub one_time: Option<bool>,
    pub update_token: Option<String>,
    pub force_new: Option<bool>,
}

pub async fn generate_upload_link(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(payload): Json<GenerateUploadPayload>,
) -> (StatusCode, Json<Value>) {
    let Some((user, _)) =
        resolve_current_user(&state.db, &state.secret_key, &state.touch_cache, &headers)
    else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"success": false, "message": "Authentication required."})),
        );
    };

    let folder = payload
        .folder_path
        .or(payload.target_folder)
        .or(payload.target_path)
        .unwrap_or_default()
        .replace("&#x2f;", "/")
        .replace("&#x2F;", "/")
        .replace("&#47;", "/")
        .replace("&amp;", "&")
        .replace('\\', "/")
        .trim_matches('/')
        .to_string();
    if !folder.is_empty() && has_hidden_segment(&folder) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"success": false, "message": "Invalid target folder."})),
        );
    }

    if !is_admin_user(&user)
        && (!user_has_feature(&user, "can_upload_link")
            || !matches!(
                get_user_access_for_rel_path(&state.db, &user, &folder).as_str(),
                "read_upload" | "full"
            ))
    {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({"success": false, "message": "No permission to generate upload link here."})),
        );
    }

    let base_dir = state.effective_storage_dir();
    let abs = if folder.is_empty() {
        base_dir.clone()
    } else {
        base_dir.join(&folder)
    };
    if !is_safe_path(&base_dir, &abs) || !abs.is_dir() {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({"success": false, "message": "Target folder not found."})),
        );
    }

    let expires_at = parse_expiry_input(
        payload.expiry_date.as_deref(),
        payload.expiry_hours.or(payload.duration_hours),
    );

    let pw_raw = payload.password.unwrap_or_default();
    let pw_trim = pw_raw.trim();
    if !pw_trim.is_empty() {
        if let Err(msg) = crate::auth::validate_password_strength(pw_trim, None) {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"success": false, "message": format!("Link password: {}", msg)})),
            );
        }
    }
    let pw_hash = if pw_trim.is_empty() {
        String::new()
    } else {
        hash_password(&pw_raw)
    };

    let update_tok = payload.update_token.unwrap_or_default().trim().to_string();
    let force_new = payload.force_new.unwrap_or(false);
    let one_time = payload.one_time.unwrap_or(true);
    let mut rec = UploadLinkRecord {
        target_folder: folder.clone(),
        created_at: Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        expires_at,
        password_hash: pw_hash,
        disabled: false,
        used: false,
        one_time,
        uploads: 0,
        created_by: user.username.clone(),
    };

    let token = match with_upload_links_mut(&state, |links| {
        let tok = if !force_new && !update_tok.is_empty() {
            if let Some(existing) = links.get(&update_tok) {
                if is_admin_user(&user) || existing.created_by == user.username {
                    rec.uploads = existing.uploads;
                    update_tok.clone()
                } else {
                    return (
                        false,
                        Err((
                            StatusCode::FORBIDDEN,
                            Json(json!({"success": false, "message": "You cannot modify another user's upload link."})),
                        )),
                    );
                }
            } else {
                Uuid::new_v4().simple().to_string()[..16].to_string()
            }
        } else {
            Uuid::new_v4().simple().to_string()[..16].to_string()
        };
        links.insert(tok.clone(), rec);
        (true, Ok(tok))
    }) {
        Ok(t) => t,
        Err(resp) => return resp,
    };

    let url = format!("{}/upload_request/{}", origin_base(&state, &headers), token);
    let _ = state.db.log_audit_event(
        "LINK_UPLOAD",
        &format_actor_label(&user),
        &peer.ip().to_string(),
        &format!("/{}", folder),
        "Created/updated upload request link [rush]",
        "success",
    );

    (
        StatusCode::OK,
        Json(json!({
            "success": true,
            "token": token,
            "upload_url": url,
            "url": url,
            "expiry": expiry_json_val(expires_at),
            "expires_at": if expires_at > 0 { fmt_unix(expires_at) } else { "Unlimited".to_string() },
            "one_time": one_time,
        })),
    )
}

// =============================================================================
// Public Share View, Download & ZIP Folder
// =============================================================================

#[derive(Debug, Deserialize, Default)]
pub struct LinkPasswordForm {
    pub password: Option<String>,
    pub link_password: Option<String>,
}

pub async fn share_view_root(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    AxumPath(token): AxumPath<String>,
    form: Option<Form<LinkPasswordForm>>,
) -> Response {
    handle_share_view(state, peer, headers, token, String::new(), form.map(|f| f.0)).await
}

pub async fn share_view_subpath(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    AxumPath((token, subpath)): AxumPath<(String, String)>,
    form: Option<Form<LinkPasswordForm>>,
) -> Response {
    handle_share_view(state, peer, headers, token, subpath, form.map(|f| f.0)).await
}

async fn handle_share_view(
    state: AppState,
    peer: SocketAddr,
    headers: HeaderMap,
    token: String,
    subpath: String,
    form: Option<LinkPasswordForm>,
) -> Response {
    let links = load_share_links(&state);
    let Some(rec) = links.get(&token) else {
        return render_tpl(
            &state,
            "share_link_expired.html",
            StatusCode::NOT_FOUND,
            context! { error_message => "Shared link not found." },
        );
    };

    if rec.disabled {
        return render_tpl(
            &state,
            "share_link_expired.html",
            StatusCode::FORBIDDEN,
            context! { error_message => "This shared link has been disabled by the administrator." },
        );
    }
    if rec.max_downloads > 0 && rec.downloads >= rec.max_downloads {
        return render_tpl(
            &state,
            "share_link_expired.html",
            StatusCode::GONE,
            context! { error_message => "This shared link has reached its maximum download limit." },
        );
    }
    if rec.expires_at > 0 && now_unix() > rec.expires_at {
        return render_tpl(
            &state,
            "share_link_expired.html",
            StatusCode::GONE,
            context! { error_message => "This shared link has reached its expiration date and is no longer accessible." },
        );
    }

    let (wallpaper_version, _) = crate::routes::portal_routes::wallpaper_context(&state);
    let share_label = Path::new(&rec.rel_path)
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| rec.rel_path.clone());

    let mut unlock_cookie: Option<String> = None;
    if !rec.password_hash.is_empty()
        && !has_valid_link_unlock(&headers, &state.secret_key, "share", &token, &rec.password_hash)
    {
        let rate_key = format!(
            "share:{}:{}",
            token,
            crate::routes::auth_routes::extract_client_ip(&headers, peer)
        );
        if let Err(retry) = state.rate_limiter.check("link_pw", &rate_key) {
            let msg = format!("Too many failed password attempts. Please wait {} seconds.", retry);
            return render_tpl(
                &state,
                "link_password.html",
                StatusCode::TOO_MANY_REQUESTS,
                context! {
                    error => msg,
                    error_message => msg,
                    target_label => share_label,
                    wallpaper_version => wallpaper_version,
                },
            );
        }
        let provided = form
            .and_then(|f| f.password.or(f.link_password))
            .unwrap_or_default();
        if provided.is_empty() {
            return render_tpl(
                &state,
                "link_password.html",
                StatusCode::OK,
                context! {
                    error => "",
                    error_message => "",
                    target_label => share_label,
                    wallpaper_version => wallpaper_version,
                },
            );
        }
        if !verify_password(&provided, &rec.password_hash) {
            state.rate_limiter.record_failure("link_pw", &rate_key);
            return render_tpl(
                &state,
                "link_password.html",
                StatusCode::UNAUTHORIZED,
                context! {
                    error => "Incorrect password. Please try again.",
                    error_message => "Incorrect password. Please try again.",
                    target_label => share_label,
                    wallpaper_version => wallpaper_version,
                },
            );
        }
        state.rate_limiter.clear("link_pw", &rate_key);
        unlock_cookie = Some(build_link_unlock_set_cookie(
            &state.secret_key,
            "share",
            &token,
            &rec.password_hash,
        ));
    }

    let base_dir = state.effective_storage_dir();
    let root_abs = base_dir.join(&rec.rel_path);
    if !is_safe_path(&base_dir, &root_abs) || !root_abs.exists() {
        return render_tpl(
            &state,
            "share_link_expired.html",
            StatusCode::NOT_FOUND,
            context! { error_message => "Shared item no longer exists." },
        );
    }

    let expiry_label = if rec.expires_at <= 0 {
        "Unlimited".to_string()
    } else {
        fmt_unix(rec.expires_at)
    };

    if root_abs.is_file() {
        let fname = root_abs
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| rec.rel_path.clone());
        let size = std::fs::metadata(&root_abs).map(|m| m.len()).unwrap_or(0);
        let file_type = root_abs
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.trim().to_uppercase())
            .filter(|e| !e.is_empty())
            .unwrap_or_else(|| "FILE".to_string());
        let download_url = format!("/download/{}", token);
        let mut resp = render_tpl(
            &state,
            "download.html",
            StatusCode::OK,
            context! {
                token => token,
                filename => fname,
                file_size => format_bytes(size),
                file_type => file_type,
                expiry_date => expiry_label,
                expiry_time => expiry_label,
                download_url => download_url,
                wallpaper_version => wallpaper_version,
                downloads => rec.downloads,
                max_downloads => rec.max_downloads,
            },
        );
        if let Some(cookie) = unlock_cookie {
            if let Ok(hv) = HeaderValue::from_str(&cookie) {
                resp.headers_mut().insert(SET_COOKIE, hv);
            }
        }
        return resp;
    }

    let clean_sub = subpath.replace('\\', "/").trim_matches('/').to_string();
    if !clean_sub.is_empty() && has_hidden_segment(&clean_sub) {
        return (StatusCode::FORBIDDEN, "Access denied.").into_response();
    }
    let curr_abs = if clean_sub.is_empty() {
        root_abs.clone()
    } else {
        root_abs.join(&clean_sub)
    };
    if !is_safe_path(&root_abs, &curr_abs) || !curr_abs.is_dir() {
        return (StatusCode::NOT_FOUND, "Folder not found.").into_response();
    }

    let mut items = Vec::new();
    if let Ok(rd) = std::fs::read_dir(&curr_abs) {
        for de in rd.flatten() {
            let name = de.file_name().to_string_lossy().to_string();
            if name.starts_with('.') {
                continue;
            }
            let Ok(ft) = de.file_type() else { continue };
            if ft.is_symlink() {
                continue;
            }
            let Ok(meta) = de.metadata() else { continue };
            let rel_in_share = if clean_sub.is_empty() {
                name.clone()
            } else {
                format!("{}/{}", clean_sub, name)
            };
            items.push(json!({
                "name": name,
                "is_dir": meta.is_dir(),
                "rel_path": rel_in_share,
                "size": if meta.is_dir() { "-".to_string() } else { format_bytes(meta.len()) },
            }));
        }
    }

    let folder_name = root_abs
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "Shared Folder".into());
    let is_root = clean_sub.is_empty();
    let parent_subpath = match clean_sub.rsplit_once('/') {
        Some((p, _)) => p.to_string(),
        None => String::new(),
    };
    let mut resp = render_tpl(
        &state,
        "shared_folder.html",
        StatusCode::OK,
        context! {
            token => token,
            folder_name => folder_name,
            subpath => clean_sub,
            current_subpath => clean_sub,
            is_root => is_root,
            parent_subpath => parent_subpath,
            items => items,
            expiry_date => expiry_label,
            expiry_time => expiry_label,
            downloads => rec.downloads,
            max_downloads => rec.max_downloads,
            wallpaper_version => wallpaper_version,
        },
    );
    if let Some(cookie) = unlock_cookie {
        if let Ok(hv) = HeaderValue::from_str(&cookie) {
            resp.headers_mut().insert(SET_COOKIE, hv);
        }
    }
    resp
}

pub async fn download_shared_root(
    State(state): State<AppState>,
    AxumPath(token): AxumPath<String>,
    headers: HeaderMap,
) -> Response {
    handle_download_shared(state, token, None, headers).await
}

pub async fn download_shared_file(
    State(state): State<AppState>,
    AxumPath((token, filename)): AxumPath<(String, String)>,
    headers: HeaderMap,
) -> Response {
    handle_download_shared(state, token, Some(filename), headers).await
}

async fn handle_download_shared(
    state: AppState,
    token: String,
    filename: Option<String>,
    headers: HeaderMap,
) -> Response {
    let links = load_share_links(&state);
    let Some(rec) = links.get(&token) else {
        return (StatusCode::NOT_FOUND, "Link not found.").into_response();
    };
    if compute_share_status(rec) != "active" {
        return (StatusCode::GONE, "Link expired or disabled.").into_response();
    }
    if !has_valid_link_unlock(&headers, &state.secret_key, "share", &token, &rec.password_hash) {
        return (
            StatusCode::UNAUTHORIZED,
            "Password verification required. Open the share link page first.",
        )
            .into_response();
    }

    let base_dir = state.effective_storage_dir();
    let root_abs = base_dir.join(&rec.rel_path);
    let target_abs = match filename {
        Some(sub) => {
            let clean = sub.replace('\\', "/").trim_matches('/').to_string();
            if has_hidden_segment(&clean) {
                return (StatusCode::FORBIDDEN, "Access denied.").into_response();
            }
            root_abs.join(clean)
        }
        None => root_abs.clone(),
    };

    if !is_safe_path(&base_dir, &target_abs)
        || !is_safe_path(&root_abs, &target_abs)
        || !target_abs.is_file()
    {
        return (StatusCode::NOT_FOUND, "File not found.").into_response();
    }

    let claimed = with_share_links_mut(&state, |map| match map.get_mut(&token) {
        Some(r) if compute_share_status(r) == "active" => {
            r.downloads += 1;
            (true, Ok(()))
        }
        Some(_) => (false, Err((StatusCode::GONE, "Link expired or disabled."))),
        None => (false, Err((StatusCode::NOT_FOUND, "Link not found."))),
    });
    if let Err((code, msg)) = claimed {
        return (code, msg).into_response();
    }

    let ext = target_abs
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| format!(".{}", e.to_lowercase()))
        .unwrap_or_default();
    stream_file_response(&target_abs, &ext, false, &headers).await
}

pub async fn zip_shared_root(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(token): AxumPath<String>,
) -> Response {
    handle_zip_shared(state, headers, token, String::new()).await
}

pub async fn zip_shared_subpath(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath((token, subpath)): AxumPath<(String, String)>,
) -> Response {
    handle_zip_shared(state, headers, token, subpath).await
}

async fn handle_zip_shared(
    state: AppState,
    headers: HeaderMap,
    token: String,
    subpath: String,
) -> Response {
    let links = load_share_links(&state);
    let Some(rec) = links.get(&token) else {
        return (StatusCode::NOT_FOUND, "Link not found.").into_response();
    };
    if compute_share_status(rec) != "active" {
        return (StatusCode::GONE, "Link expired or disabled.").into_response();
    }
    if !has_valid_link_unlock(&headers, &state.secret_key, "share", &token, &rec.password_hash) {
        return (
            StatusCode::UNAUTHORIZED,
            "Password verification required. Open the share link page first.",
        )
            .into_response();
    }

    let base_dir = state.effective_storage_dir();
    let root_abs = base_dir.join(&rec.rel_path);
    let clean_sub = subpath.replace('\\', "/").trim_matches('/').to_string();
    if !clean_sub.is_empty() && has_hidden_segment(&clean_sub) {
        return (StatusCode::FORBIDDEN, "Access denied.").into_response();
    }
    let target_abs = if clean_sub.is_empty() {
        root_abs.clone()
    } else {
        root_abs.join(&clean_sub)
    };
    if !is_safe_path(&base_dir, &target_abs)
        || !is_safe_path(&root_abs, &target_abs)
        || !target_abs.is_dir()
    {
        return (StatusCode::NOT_FOUND, "Folder not found.").into_response();
    }

    let fname = target_abs
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "shared".into());

    let t_clone = target_abs.clone();
    let zipped = tokio::task::spawn_blocking(move || -> Result<Vec<u8>, String> {
        let mut cursor = Cursor::new(Vec::new());
        {
            let mut zw = ZipWriter::new(&mut cursor);
            let parent = t_clone.parent().unwrap_or(&t_clone);
            add_path_to_zip(&mut zw, &t_clone, parent)?;
            zw.finish().map_err(|e| e.to_string())?;
        }
        Ok(cursor.into_inner())
    })
    .await;

    match zipped {
        Ok(Ok(bytes)) => {
            let claimed = with_share_links_mut(&state, |map| match map.get_mut(&token) {
                Some(r) if compute_share_status(r) == "active" => {
                    r.downloads += 1;
                    (true, Ok(()))
                }
                Some(_) => (false, Err((StatusCode::GONE, "Link expired or disabled."))),
                None => (false, Err((StatusCode::NOT_FOUND, "Link not found."))),
            });
            if let Err((code, msg)) = claimed {
                return (code, msg).into_response();
            }
            let mut resp = Response::new(Body::from(bytes));
            resp.headers_mut()
                .insert(CONTENT_TYPE, HeaderValue::from_static("application/zip"));
            let safe_fname = sanitize_disposition_filename(&fname);
            if let Ok(hv) =
                HeaderValue::from_str(&format!("attachment; filename=\"{}.zip\"", safe_fname))
            {
                resp.headers_mut().insert(CONTENT_DISPOSITION, hv);
            }
            resp
        }
        _ => (StatusCode::INTERNAL_SERVER_ERROR, "ZIP creation failed.").into_response(),
    }
}

// =============================================================================
// Public Guest Upload Request View & Chunked Upload
// =============================================================================

pub async fn upload_request_view(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    AxumPath(token): AxumPath<String>,
    form: Option<Form<LinkPasswordForm>>,
) -> Response {
    let links = load_upload_links(&state);
    let Some(rec) = links.get(&token) else {
        return render_tpl(
            &state,
            "upload_link_expired.html",
            StatusCode::NOT_FOUND,
            context! { error_message => "Upload link not found." },
        );
    };
    if compute_upload_status(rec) != "active" {
        return render_tpl(
            &state,
            "upload_link_expired.html",
            StatusCode::GONE,
            context! { error_message => "This upload link has expired or been used." },
        );
    }
    let (wallpaper_version, _) = crate::routes::portal_routes::wallpaper_context(&state);
    let upload_folder_label = if rec.target_folder.is_empty() {
        "Shared Root".to_string()
    } else {
        rec.target_folder.clone()
    };
    let expiry_label = if rec.expires_at <= 0 {
        "Unlimited".to_string()
    } else {
        fmt_unix(rec.expires_at)
    };

    let mut unlock_cookie: Option<String> = None;
    if !rec.password_hash.is_empty()
        && !has_valid_link_unlock(&headers, &state.secret_key, "upload", &token, &rec.password_hash)
    {
        let rate_key = format!(
            "upload:{}:{}",
            token,
            crate::routes::auth_routes::extract_client_ip(&headers, peer)
        );
        if let Err(retry) = state.rate_limiter.check("link_pw", &rate_key) {
            let msg = format!("Too many failed password attempts. Please wait {} seconds.", retry);
            return render_tpl(
                &state,
                "link_password.html",
                StatusCode::TOO_MANY_REQUESTS,
                context! {
                    error => msg,
                    error_message => msg,
                    target_label => upload_folder_label,
                    wallpaper_version => wallpaper_version,
                },
            );
        }
        let provided = form
            .and_then(|f| f.0.password.or(f.0.link_password))
            .unwrap_or_default();
        if provided.is_empty() {
            return render_tpl(
                &state,
                "link_password.html",
                StatusCode::OK,
                context! {
                    error => "",
                    error_message => "",
                    target_label => upload_folder_label,
                    wallpaper_version => wallpaper_version,
                },
            );
        }
        if !verify_password(&provided, &rec.password_hash) {
            state.rate_limiter.record_failure("link_pw", &rate_key);
            return render_tpl(
                &state,
                "link_password.html",
                StatusCode::UNAUTHORIZED,
                context! {
                    error => "Incorrect password.",
                    error_message => "Incorrect password.",
                    target_label => upload_folder_label,
                    wallpaper_version => wallpaper_version,
                },
            );
        }
        state.rate_limiter.clear("link_pw", &rate_key);
        unlock_cookie = Some(build_link_unlock_set_cookie(
            &state.secret_key,
            "upload",
            &token,
            &rec.password_hash,
        ));
    }

    let mut resp = render_tpl(
        &state,
        "upload_request.html",
        StatusCode::OK,
        context! {
            token => token,
            folder_name => upload_folder_label,
            target_folder => upload_folder_label,
            expiry_date => expiry_label,
            expiry_time => expiry_label,
            one_time => rec.one_time,
            uploads => rec.uploads,
            wallpaper_version => wallpaper_version,
            max_file_size_mb => 2048,
        },
    );
    if let Some(cookie) = unlock_cookie {
        if let Ok(hv) = HeaderValue::from_str(&cookie) {
            resp.headers_mut().insert(SET_COOKIE, hv);
        }
    }
    resp
}

pub async fn upload_request_chunk(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(token): AxumPath<String>,
    mut multipart: Multipart,
) -> (StatusCode, Json<Value>) {
    let links = load_upload_links(&state);
    let Some(rec) = links.get(&token).cloned() else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({"success": false, "message": "Upload link not found."})),
        );
    };
    if compute_upload_status(&rec) != "active" {
        return (
            StatusCode::GONE,
            Json(json!({"success": false, "message": "Upload link expired or disabled."})),
        );
    }
    if !has_valid_link_unlock(&headers, &state.secret_key, "upload", &token, &rec.password_hash) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"success": false, "message": "Password verification required before uploading."})),
        );
    }

    let mut raw_filename = String::new();
    let mut raw_upload_id = String::new();
    let mut chunk_index: usize = 0;
    let mut total_chunks: usize = 1;
    let mut bad_chunk_num = false;
    let mut is_last_file = false;
    let mut chunk_bytes: Option<Vec<u8>> = None;

    loop {
        match multipart.next_field().await {
            Ok(Some(field)) => {
                let name = field.name().unwrap_or("").to_string();
                let result: Result<(), String> = match name.as_str() {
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
                    "is_last_file" => field.text().await.map(|v| is_last_file = v == "1").map_err(|e| e.to_string()),
                    "file" => {
                        if raw_filename.is_empty() {
                            if let Some(f) = field.file_name() {
                                raw_filename = f.to_string();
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
                if let Err(e) = result {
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
            Json(json!({"success": false, "message": "Invalid chunk index or total_chunks."})),
        );
    }

    let Some(bytes) = chunk_bytes else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"success": false, "message": "Missing file chunk."})),
        );
    };
    let Some(fname) = sanitize_filename(&raw_filename) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"success": false, "message": "Invalid filename."})),
        );
    };
    let ext = std::path::Path::new(&fname)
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
            Json(json!({"success": false, "message": "Invalid chunk parameters."})),
        );
    }

    let base_dir = state.effective_storage_dir();
    let dest_dir = if rec.target_folder.is_empty() {
        base_dir.clone()
    } else {
        base_dir.join(&rec.target_folder)
    };
    if !is_safe_path(&base_dir, &dest_dir) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({"success": false, "message": "Invalid destination folder."})),
        );
    }
    let _ = std::fs::create_dir_all(&dest_dir);

    let tmp_dir = base_dir.join(".upload_temp").join(format!("guest_{}", upload_id));
    let _ = std::fs::create_dir_all(&tmp_dir);
    if let Err(e) = tokio::fs::write(tmp_dir.join(format!("{}.part", chunk_index)), &bytes).await {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"success": false, "message": e.to_string()})),
        );
    }

    if chunk_index + 1 < total_chunks {
        return (
            StatusCode::OK,
            Json(json!({"success": true, "message": format!("Chunk {}/{} received.", chunk_index + 1, total_chunks)})),
        );
    }

    let final_path = dest_dir.join(&fname);
    if !is_safe_path(&dest_dir, &final_path) || !is_safe_path(&base_dir, &final_path) {
        let _ = std::fs::remove_dir_all(&tmp_dir);
        return (
            StatusCode::FORBIDDEN,
            Json(json!({"success": false, "message": "Unauthorized file path."})),
        );
    }

    let mut total_size = 0u64;
    for i in 0..total_chunks {
        let p = tmp_dir.join(format!("{}.part", i));
        let Ok(meta) = std::fs::metadata(&p) else {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"success": false, "message": format!("Incomplete upload: missing chunk {}.", i)})),
            );
        };
        total_size = total_size.saturating_add(meta.len());
    }
    if total_size > MAX_UPLOAD_BYTES {
        let _ = std::fs::remove_dir_all(&tmp_dir);
        return (
            StatusCode::PAYLOAD_TOO_LARGE,
            Json(json!({"success": false, "message": "File exceeds maximum allowed size."})),
        );
    }
    if let Err(msg) = check_share_quota(&state, &rec.target_folder, total_size) {
        let _ = std::fs::remove_dir_all(&tmp_dir);
        return (
            StatusCode::PAYLOAD_TOO_LARGE,
            Json(json!({"success": false, "message": msg})),
        );
    }

    // Assemble chunks to a staged temp file first so single-use links can be claimed atomically.
    let staged_path = tmp_dir.join("assembled.tmp");
    match tokio::fs::File::create(&staged_path).await {
        Ok(mut out) => {
            for i in 0..total_chunks {
                let p = tmp_dir.join(format!("{}.part", i));
                match tokio::fs::File::open(&p).await {
                    Ok(mut part) => {
                        if let Err(e) = tokio::io::copy(&mut part, &mut out).await {
                            drop(out);
                            let _ = std::fs::remove_dir_all(&tmp_dir);
                            return (
                                StatusCode::INTERNAL_SERVER_ERROR,
                                Json(json!({"success": false, "message": e.to_string()})),
                            );
                        }
                    }
                    Err(e) => {
                        drop(out);
                        let _ = std::fs::remove_dir_all(&tmp_dir);
                        return (
                            StatusCode::INTERNAL_SERVER_ERROR,
                            Json(json!({"success": false, "message": e.to_string()})),
                        );
                    }
                }
            }
            if let Err(e) = out.flush().await {
                drop(out);
                let _ = std::fs::remove_dir_all(&tmp_dir);
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({"success": false, "message": e.to_string()})),
                );
            }
        }
        Err(e) => {
            let _ = std::fs::remove_dir_all(&tmp_dir);
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"success": false, "message": e.to_string()})),
            );
        }
    }

    // Atomically verify link is still active (and claim single-use if `one_time && is_last_file`) before writing final_path.
    let claim_res = with_upload_links_mut(&state, |map| match map.get_mut(&token) {
        Some(entry) if compute_upload_status(entry) == "active" => {
            entry.uploads += 1;
            if entry.one_time && is_last_file {
                entry.used = true;
                (true, Ok(true))
            } else {
                (true, Ok(false))
            }
        }
        Some(_) => (false, Err((StatusCode::GONE, "Upload link expired or disabled."))),
        None => (false, Err((StatusCode::NOT_FOUND, "Upload link not found."))),
    });
    let claimed_used = match claim_res {
        Ok(claimed) => claimed,
        Err((code, msg)) => {
            let _ = std::fs::remove_dir_all(&tmp_dir);
            return (code, Json(json!({"success": false, "message": msg})));
        }
    };

    let move_res = rename_with_cross_device_fallback(&staged_path, &final_path);
    let _ = std::fs::remove_dir_all(&tmp_dir);
    if let Err(e) = move_res {
        with_upload_links_mut(&state, |map| {
            if let Some(entry) = map.get_mut(&token) {
                entry.uploads = (entry.uploads - 1).max(0);
                if claimed_used {
                    entry.used = false;
                }
                (true, ())
            } else {
                (false, ())
            }
        });
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"success": false, "message": e.to_string()})),
        );
    }

    (
        StatusCode::OK,
        Json(json!({"success": true, "message": format!("File '{}' uploaded successfully.", fname)})),
    )
}

// =============================================================================
// Active Links Manager API (`/api/links`, `/toggle`, `/extend`, `/delete`, `/bulk`)
// =============================================================================

pub async fn api_list_links(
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
    let mut active_count = 0usize;

    let mut share_list = Vec::new();
    for (tok, rec) in load_share_links(&state) {
        if !admin && !rec.created_by.eq_ignore_ascii_case(&user.username) {
            continue;
        }
        let st = compute_share_status(&rec);
        if st == "active" {
            active_count += 1;
        }
        let rel_display = format!("/{}", rec.rel_path);
        share_list.push(json!({
            "token": tok,
            "kind": "share",
            "type": "share",
            "rel_path": rel_display,
            "target": rel_display,
            "is_dir": rec.is_dir,
            "url": format!("/share/{}", tok),
            "status": st,
            "disabled": rec.disabled,
            "has_password": !rec.password_hash.is_empty(),
            "download_count": rec.downloads,
            "downloads": rec.downloads,
            "max_downloads": rec.max_downloads,
            "created_at": rec.created_at,
            "expiry": expiry_json_val(rec.expires_at),
            "expires_at": if rec.expires_at > 0 { fmt_unix(rec.expires_at) } else { "Unlimited".to_string() },
            "created_by": rec.created_by,
        }));
    }

    let mut upload_list = Vec::new();
    for (tok, rec) in load_upload_links(&state) {
        if !admin && !rec.created_by.eq_ignore_ascii_case(&user.username) {
            continue;
        }
        let st = compute_upload_status(&rec);
        if st == "active" {
            active_count += 1;
        }
        let rel_display = if rec.target_folder.is_empty() {
            "/".to_string()
        } else {
            format!("/{}", rec.target_folder)
        };
        upload_list.push(json!({
            "token": tok,
            "kind": "upload",
            "type": "upload",
            "rel_path": rel_display,
            "target": rel_display,
            "url": format!("/upload_request/{}", tok),
            "status": st,
            "disabled": rec.disabled,
            "used": rec.used,
            "one_time": rec.one_time,
            "uploads": rec.uploads,
            "has_password": !rec.password_hash.is_empty(),
            "created_at": rec.created_at,
            "expiry": expiry_json_val(rec.expires_at),
            "expires_at": if rec.expires_at > 0 { fmt_unix(rec.expires_at) } else { "Unlimited".to_string() },
            "created_by": rec.created_by,
        }));
    }

    (
        StatusCode::OK,
        Json(json!({
            "success": true,
            "active_count": active_count,
            "share_links": share_list,
            "upload_links": upload_list,
        })),
    )
}

#[derive(Debug, Deserialize)]
pub struct LinkActionPayload {
    pub token: Option<String>,
    pub kind: Option<String>,
    #[serde(rename = "type")]
    pub link_type: Option<String>,
    pub action: Option<String>,
    pub expiry: Option<String>,
    pub hours: Option<i64>,
}

fn resolve_link_kind(p: &LinkActionPayload) -> String {
    p.kind
        .as_deref()
        .or(p.link_type.as_deref())
        .unwrap_or("share")
        .trim()
        .to_lowercase()
}

pub async fn api_links_toggle(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(payload): Json<LinkActionPayload>,
) -> (StatusCode, Json<Value>) {
    let Some((user, _)) =
        resolve_current_user(&state.db, &state.secret_key, &state.touch_cache, &headers)
    else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"success": false, "message": "Authentication required."})),
        );
    };
    let kind = resolve_link_kind(&payload);
    let token = payload.token.unwrap_or_default();
    if kind == "upload" {
        return with_upload_links_mut(&state, |map| {
            let Some(rec) = map.get_mut(&token) else {
                return (
                    false,
                    (StatusCode::NOT_FOUND, Json(json!({"success": false, "message": "Link not found."}))),
                );
            };
            if !is_admin_user(&user) && !rec.created_by.eq_ignore_ascii_case(&user.username) {
                return (
                    false,
                    (StatusCode::FORBIDDEN, Json(json!({"success": false, "message": "Access denied."}))),
                );
            }
            rec.disabled = !rec.disabled;
            let msg = if rec.disabled { "Link disabled." } else { "Link enabled." };
            let st = compute_upload_status(rec);
            (true, (StatusCode::OK, Json(json!({"success": true, "status": st, "message": msg}))))
        });
    }

    with_share_links_mut(&state, |map| {
        let Some(rec) = map.get_mut(&token) else {
            return (
                false,
                (StatusCode::NOT_FOUND, Json(json!({"success": false, "message": "Link not found."}))),
            );
        };
        if !is_admin_user(&user) && !rec.created_by.eq_ignore_ascii_case(&user.username) {
            return (
                false,
                (StatusCode::FORBIDDEN, Json(json!({"success": false, "message": "Access denied."}))),
            );
        }
        rec.disabled = !rec.disabled;
        let msg = if rec.disabled { "Link disabled." } else { "Link enabled." };
        let st = compute_share_status(rec);
        (true, (StatusCode::OK, Json(json!({"success": true, "status": st, "message": msg}))))
    })
}

fn compute_extended_expiry(cur_ts: i64, payload: &LinkActionPayload) -> Result<i64, &'static str> {
    let base_ts = cur_ts.max(now_unix());
    match payload.action.as_deref().unwrap_or("") {
        "+1h" => Ok(base_ts + 3600),
        "+24h" => Ok(base_ts + 24 * 3600),
        "+7d" => Ok(base_ts + 7 * 24 * 3600),
        "unlimited" => Ok(0),
        "custom" => {
            let parsed = parse_expiry_input(payload.expiry.as_deref(), None);
            if parsed == 0 {
                Err("Invalid custom date/time.")
            } else {
                Ok(parsed)
            }
        }
        _ => {
            let add_h = payload.hours.unwrap_or(24).clamp(1, 24 * 365);
            Ok(base_ts + add_h * 3600)
        }
    }
}

pub async fn api_links_extend(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(payload): Json<LinkActionPayload>,
) -> (StatusCode, Json<Value>) {
    let Some((user, _)) =
        resolve_current_user(&state.db, &state.secret_key, &state.touch_cache, &headers)
    else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"success": false, "message": "Authentication required."})),
        );
    };
    let kind = resolve_link_kind(&payload);
    let token = payload.token.clone().unwrap_or_default();

    let clamp_for_user = |ts: i64| -> i64 {
        if !is_admin_user(&user) && user.max_link_hours > 0 {
            let cap_ts = (Local::now() + Duration::hours(user.max_link_hours)).timestamp();
            if ts == 0 || ts > cap_ts {
                return cap_ts;
            }
        }
        ts
    };

    if kind == "upload" {
        return with_upload_links_mut(&state, |map| {
            let Some(rec) = map.get_mut(&token) else {
                return (
                    false,
                    (StatusCode::NOT_FOUND, Json(json!({"success": false, "message": "Link not found."}))),
                );
            };
            if !is_admin_user(&user) && !rec.created_by.eq_ignore_ascii_case(&user.username) {
                return (
                    false,
                    (StatusCode::FORBIDDEN, Json(json!({"success": false, "message": "Access denied."}))),
                );
            }
            match compute_extended_expiry(rec.expires_at, &payload) {
                Ok(raw_ts) => {
                    let new_ts = clamp_for_user(raw_ts);
                    rec.expires_at = new_ts;
                    let exp_val = expiry_json_val(new_ts);
                    (
                        true,
                        (StatusCode::OK, Json(json!({"success": true, "expiry": exp_val, "expires_at": exp_val}))),
                    )
                }
                Err(m) => (
                    false,
                    (StatusCode::BAD_REQUEST, Json(json!({"success": false, "message": m}))),
                ),
            }
        });
    }

    with_share_links_mut(&state, |map| {
        let Some(rec) = map.get_mut(&token) else {
            return (
                false,
                (StatusCode::NOT_FOUND, Json(json!({"success": false, "message": "Link not found."}))),
            );
        };
        if !is_admin_user(&user) && !rec.created_by.eq_ignore_ascii_case(&user.username) {
            return (
                false,
                (StatusCode::FORBIDDEN, Json(json!({"success": false, "message": "Access denied."}))),
            );
        }
        match compute_extended_expiry(rec.expires_at, &payload) {
            Ok(raw_ts) => {
                let new_ts = clamp_for_user(raw_ts);
                rec.expires_at = new_ts;
                if rec.max_downloads > 0 && rec.downloads >= rec.max_downloads {
                    rec.downloads = 0;
                }
                let exp_val = expiry_json_val(new_ts);
                (
                    true,
                    (StatusCode::OK, Json(json!({"success": true, "expiry": exp_val, "expires_at": exp_val}))),
                )
            }
            Err(m) => (
                false,
                (StatusCode::BAD_REQUEST, Json(json!({"success": false, "message": m}))),
            ),
        }
    })
}

pub async fn api_links_delete(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(payload): Json<LinkActionPayload>,
) -> (StatusCode, Json<Value>) {
    let Some((user, _)) =
        resolve_current_user(&state.db, &state.secret_key, &state.touch_cache, &headers)
    else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"success": false, "message": "Authentication required."})),
        );
    };
    let kind = resolve_link_kind(&payload);
    let token = payload.token.unwrap_or_default();

    if kind == "upload" {
        return with_upload_links_mut(&state, |map| {
            if let Some(rec) = map.get(&token) {
                if !is_admin_user(&user) && !rec.created_by.eq_ignore_ascii_case(&user.username) {
                    return (
                        false,
                        (StatusCode::FORBIDDEN, Json(json!({"success": false, "message": "Access denied."}))),
                    );
                }
                map.remove(&token);
                (
                    true,
                    (StatusCode::OK, Json(json!({"success": true, "message": "Link deleted."}))),
                )
            } else {
                (
                    false,
                    (StatusCode::NOT_FOUND, Json(json!({"success": false, "message": "Link not found."}))),
                )
            }
        });
    }

    with_share_links_mut(&state, |map| {
        if let Some(rec) = map.get(&token) {
            if !is_admin_user(&user) && !rec.created_by.eq_ignore_ascii_case(&user.username) {
                return (
                    false,
                    (StatusCode::FORBIDDEN, Json(json!({"success": false, "message": "Access denied."}))),
                );
            }
            map.remove(&token);
            (
                true,
                (StatusCode::OK, Json(json!({"success": true, "message": "Link deleted."}))),
            )
        } else {
            (
                false,
                (StatusCode::NOT_FOUND, Json(json!({"success": false, "message": "Link not found."}))),
            )
        }
    })
}

#[derive(Debug, Deserialize)]
pub struct BulkLinksPayload {
    pub action: Option<String>,
}

pub async fn api_links_bulk(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(payload): Json<BulkLinksPayload>,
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
    let action = payload
        .action
        .unwrap_or_else(|| "purge_expired".into())
        .trim()
        .to_lowercase();
    let mut count = 0usize;
    match action.as_str() {
        "purge_expired" | "delete_expired" | "clear_expired" => {
            count += with_share_links_mut(&state, |sl| {
                let before = sl.len();
                sl.retain(|_, v| compute_share_status(v) != "expired");
                let diff = before - sl.len();
                (diff > 0, diff)
            });

            count += with_upload_links_mut(&state, |ul| {
                let before_u = ul.len();
                ul.retain(|_, v| !matches!(compute_upload_status(v), "expired" | "used"));
                let diff = before_u - ul.len();
                (diff > 0, diff)
            });
        }
        "disable_all" => {
            count += with_share_links_mut(&state, |sl| {
                let mut c = 0usize;
                for v in sl.values_mut() {
                    if !v.disabled {
                        v.disabled = true;
                        c += 1;
                    }
                }
                (c > 0, c)
            });
            count += with_upload_links_mut(&state, |ul| {
                let mut c = 0usize;
                for v in ul.values_mut() {
                    if !v.disabled {
                        v.disabled = true;
                        c += 1;
                    }
                }
                (c > 0, c)
            });
        }
        "delete_all" | "reset_all" => {
            count += with_share_links_mut(&state, |sl| {
                let n = sl.len();
                sl.clear();
                (n > 0, n)
            });
            count += with_upload_links_mut(&state, |ul| {
                let n = ul.len();
                ul.clear();
                (n > 0, n)
            });
        }
        _ => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"success": false, "message": "Invalid bulk link action."})),
            );
        }
    }
    (
        StatusCode::OK,
        Json(json!({"success": true, "count": count, "removed": count, "message": format!("Updated {} link(s).", count)})),
    )
}
