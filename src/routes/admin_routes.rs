//! Admin & Settings routes: Users, Departments, Shares, Department ACL Matrix,
//! Settings Hub, Wallpaper presets & SVG generator, Active Sessions, Audit Export CSV/JSON,
//! Crash-Safe SQLite ZIP Backup, and Samba view page.

use axum::body::Body;
use axum::extract::{ConnectInfo, Multipart, Path as AxumPath, Query, Request, State};
use axum::http::header::{CACHE_CONTROL, CONTENT_DISPOSITION, CONTENT_TYPE};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::{Form, Json};
use axum::extract::FromRequest;
use chrono::{Datelike, Local};
use minijinja::context;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::{Cursor, Write};
use std::net::SocketAddr;
use std::path::PathBuf;
use sysinfo::Disks;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

use crate::auth::{
    format_actor_label, hash_password, is_admin_user, is_safe_path, resolve_current_user,
    verify_password,
};
use crate::db::{DbError, User};
use crate::routes::files_routes::format_bytes;
use crate::routes::portal_routes::wallpaper_context;
use crate::AppState;

// =============================================================================
// Helpers
// =============================================================================

fn require_admin_json(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<(User, String), (StatusCode, Json<Value>)> {
    let Some((user, sid)) =
        resolve_current_user(&state.db, &state.secret_key, &state.touch_cache, headers)
    else {
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(json!({"success": false, "message": "Authentication required."})),
        ));
    };
    if !is_admin_user(&user) {
        return Err((
            StatusCode::FORBIDDEN,
            Json(json!({"success": false, "message": "Administrator access required."})),
        ));
    }
    Ok((user, sid))
}

fn is_valid_username(u: &str) -> bool {
    let bytes = u.as_bytes();
    if bytes.len() < 2 || bytes.len() > 32 {
        return false;
    }
    if !bytes[0].is_ascii_lowercase() {
        return false;
    }
    bytes
        .iter()
        .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'))
}

fn is_valid_share_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 48 {
        return false;
    }
    if !bytes[0].is_ascii_alphanumeric() {
        return false;
    }
    bytes
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b' ' | b'_' | b'.' | b'-'))
}

fn classify_ip_label(ip: &str) -> &'static str {
    if ip == "127.0.0.1" || ip == "::1" {
        "Localhost"
    } else if ip.starts_with("100.") {
        "Tailscale VPN"
    } else if ip.starts_with("192.168.") || ip.starts_with("10.") || ip.starts_with("172.") {
        "Local LAN"
    } else {
        "NoraNAS / Tunnel"
    }
}

fn build_preset_wallpaper_svg(preset: &str) -> String {
    let (c1, c2, c3, spot) = match preset {
        "midnight_ocean" => ("#061217", "#0d2733", "#08151d", "#0f4c5c"),
        "deep_forest" => ("#08130f", "#112921", "#0a1612", "#1b4332"),
        "warm_charcoal" => ("#141110", "#261e1a", "#12100f", "#4a3728"),
        _ => ("#0b0f17", "#162033", "#0e131f", "#334155"),
    };
    format!(
        r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1600 900" preserveAspectRatio="xMidYMid slice"><defs><linearGradient id="bg" x1="0%" y1="0%" x2="100%" y2="100%"><stop offset="0%" stop-color="{c1}"/><stop offset="52%" stop-color="{c2}"/><stop offset="100%" stop-color="{c3}"/></linearGradient><radialGradient id="soft" cx="22%" cy="18%" r="65%"><stop offset="0%" stop-color="{spot}" stop-opacity="0.34"/><stop offset="100%" stop-color="{c1}" stop-opacity="0"/></radialGradient></defs><rect width="1600" height="900" fill="url(#bg)"/><rect width="1600" height="900" fill="url(#soft)"/></svg>"#
    )
}

fn wallpaper_presets_json() -> Value {
    json!([
        {"id": "default", "name": "Default Photo", "description": "Original built-in NAS background image", "swatch": "linear-gradient(135deg, #1b2434 0%, #3d2c2e 55%, #121722 100%)"},
        {"id": "obsidian", "name": "Obsidian Slate", "description": "Calm dark graphite with subtle indigo depth", "swatch": "linear-gradient(135deg, #0b0f17 0%, #162033 55%, #0e131f 100%)"},
        {"id": "midnight_ocean", "name": "Midnight Ocean", "description": "Deep maritime slate-teal surface", "swatch": "linear-gradient(135deg, #061217 0%, #0d2733 55%, #08151d 100%)"},
        {"id": "deep_forest", "name": "Deep Pine", "description": "Muted dark spruce for low-glare reading", "swatch": "linear-gradient(135deg, #08130f 0%, #112921 55%, #0a1612 100%)"},
        {"id": "warm_charcoal", "name": "Warm Charcoal", "description": "Matte dark espresso-stone backdrop", "swatch": "linear-gradient(135deg, #141110 0%, #261e1a 55%, #12100f 100%)"}
    ])
}

fn render_admin_page(
    state: &AppState,
    headers: &HeaderMap,
    template_name: &str,
    path_str: &str,
    extra_config: Option<Value>,
) -> Response {
    let Some((user, sid)) =
        resolve_current_user(&state.db, &state.secret_key, &state.touch_cache, headers)
    else {
        return Redirect::to(&format!("/login?next={}", path_str)).into_response();
    };
    if !is_admin_user(&user) {
        return (StatusCode::FORBIDDEN, "Administrator access required.").into_response();
    }

    let (wallpaper_version, wallpaper_dim_alpha) = wallpaper_context(state);
    let mut session_map: HashMap<&str, Value> = HashMap::new();
    session_map.insert("logged_in", json!(true));
    session_map.insert("sid", json!(sid));
    session_map.insert("edit_mode_active", json!(state.edit_mode.is_active(&sid)));

    let request_ctx = json!({ "path": path_str });
    let config_ctx = extra_config.unwrap_or_else(|| json!({}));

    match state.templates.get_template(template_name) {
        Ok(tpl) => match tpl.render(context! {
            current_user => user,
            is_admin => true,
            config => config_ctx,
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
                format!("Template render error ({}): {}", template_name, err),
            )
                .into_response(),
        },
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("Template load error ({}): {}", template_name, err),
        )
            .into_response(),
    }
}

// =============================================================================
// Admin HTML Pages: `/users`, `/samba`, `/settings`
// =============================================================================

pub async fn users_page(State(state): State<AppState>, headers: HeaderMap) -> Response {
    render_admin_page(&state, &headers, "users_manager.html", "/users", None)
}

pub async fn samba_page(State(state): State<AppState>, headers: HeaderMap) -> Response {
    render_admin_page(&state, &headers, "samba_manager.html", "/samba", None)
}

pub async fn settings_get(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let tg_token = state.db.get_setting("tg_bot_token", "").unwrap_or_default();
    let beszel_pw = state.db.get_setting("beszel_password", "").unwrap_or_default();
    let config = json!({
        "host": state.db.get_setting("host", "127.0.0.1").unwrap_or_else(|_| "127.0.0.1".into()),
        "port": state.db.get_setting("port", "5001").unwrap_or_else(|_| "5001".into()),
        "directory": state.effective_storage_dir().to_string_lossy().to_string(),
        "raw_extensions": state.db.get_setting("allowed_extensions", ".txt,.jpg,.png,.pdf,.zip").unwrap_or_default(),
        "has_tg_token": !tg_token.is_empty(),
        "tg_chat_id": state.db.get_setting("tg_chat_id", "").unwrap_or_default(),
        "tg_enabled": state.db.get_setting("tg_enabled", "false").unwrap_or_default().eq_ignore_ascii_case("true"),
        "public_base_url": state.db.get_setting("public_base_url", "").unwrap_or_default(),
        "beszel_url": state.db.get_setting("beszel_url", "").unwrap_or_default(),
        "beszel_email": state.db.get_setting("beszel_email", "").unwrap_or_default(),
        "has_beszel_password": !beszel_pw.is_empty(),
    });
    render_admin_page(&state, &headers, "settings_hub.html", "/settings", Some(config))
}

#[derive(Debug, Deserialize)]
pub struct SettingsForm {
    pub host: Option<String>,
    pub port: Option<String>,
    pub directory: Option<String>,
    pub allowed_extensions: Option<String>,
    pub login_pin: Option<String>,
    pub upload_pin: Option<String>,
    pub edit_pin: Option<String>,
    pub tg_bot_token: Option<String>,
    pub tg_chat_id: Option<String>,
    pub tg_enabled: Option<String>,
    pub public_base_url: Option<String>,
    pub beszel_url: Option<String>,
    pub beszel_email: Option<String>,
    pub beszel_password: Option<String>,
}

pub async fn settings_post(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Form(form): Form<SettingsForm>,
) -> Response {
    let (user, _sid) = match require_admin_json(&state, &headers) {
        Ok(u) => u,
        Err((code, _)) => return (code, "Administrator access required.").into_response(),
    };

    let login_pin_new = form
        .login_pin
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    if let Some(ref lp) = login_pin_new {
        if let Err(msg) = crate::auth::validate_password_strength(lp, Some(&user.username)) {
            return Redirect::to(&format!(
                "/settings?error={}",
                urlencoding::encode(&msg)
            ))
            .into_response();
        }
    }
    let upload_pin_new = form
        .upload_pin
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    if let Some(ref up) = upload_pin_new {
        if let Err(msg) = crate::auth::validate_password_strength(up, None) {
            return Redirect::to(&format!(
                "/settings?error={}",
                urlencoding::encode(&format!("Upload PIN: {}", msg))
            ))
            .into_response();
        }
    }
    let edit_pin_new = form
        .edit_pin
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    if let Some(ref ep) = edit_pin_new {
        if let Err(msg) = crate::auth::validate_password_strength(ep, None) {
            return Redirect::to(&format!(
                "/settings?error={}",
                urlencoding::encode(&format!("Edit PIN: {}", msg))
            ))
            .into_response();
        }
    }

    let port_validated: Option<u16> = if let Some(ref p) = form.port {
        match p.trim().parse::<u16>() {
            Ok(port_num) if port_num >= 1 => Some(port_num),
            _ => {
                return Redirect::to(&format!(
                    "/settings?error={}",
                    urlencoding::encode("Server port must be between 1 and 65535.")
                ))
                .into_response();
            }
        }
    } else {
        None
    };

    let dir_validated: Option<String> = if let Some(ref d) = form.directory {
        let trimmed = d.trim();
        let low = trimmed.replace('\\', "/").trim_end_matches('/').to_lowercase();
        let is_drive_root = low.len() == 2 && low.as_bytes()[1] == b':';
        let dangerous = low.is_empty()
            || is_drive_root
            || matches!(
                low.as_str(),
                "/" | "/etc" | "/root" | "/usr" | "/var" | "/bin" | "/sbin" | "/boot" | "/sys" | "/proc"
                    | "c:/windows" | "c:/windows/system32" | "c:/program files" | "c:/program files (x86)"
            );
        if trimmed.is_empty() || dangerous {
            return Redirect::to(&format!(
                "/settings?error={}",
                urlencoding::encode("Invalid or protected system directory path.")
            ))
            .into_response();
        }
        Some(trimmed.to_string())
    } else {
        None
    };

    if let Some(h) = form.host {
        let _ = state.db.set_setting("host", h.trim());
    }
    if let Some(port_num) = port_validated {
        let _ = state.db.set_setting("port", &port_num.to_string());
    }
    if let Some(trimmed) = dir_validated {
        let _ = state.db.set_setting("directory", &trimmed);
    }
    if let Some(exts) = form.allowed_extensions {
        let _ = state.db.set_setting("allowed_extensions", exts.trim());
    }
    if let Some(lp) = login_pin_new {
        let hashed = hash_password(&lp);
        let _ = state.db.set_setting("login_pin", &hashed);
        let _ = state.db.update_admin_password_sync(&hashed);
    }
    if let Some(up) = upload_pin_new {
        let _ = state.db.set_setting("upload_pin", &hash_password(&up));
    }
    if let Some(ep) = edit_pin_new {
        let _ = state.db.set_setting("edit_pin", &hash_password(&ep));
    }
    if let Some(tok) = form.tg_bot_token.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()) {
        let _ = state.db.set_setting("tg_bot_token", &tok);
    }
    if let Some(cid) = form.tg_chat_id {
        let _ = state.db.set_setting("tg_chat_id", cid.trim());
    }
    let _ = state.db.set_setting(
        "tg_enabled",
        if form.tg_enabled.is_some() { "true" } else { "false" },
    );
    if let Some(pb) = form.public_base_url {
        let _ = state
            .db
            .set_setting("public_base_url", pb.trim().trim_end_matches('/'));
    }
    if let Some(bu) = form.beszel_url {
        let _ = state
            .db
            .set_setting("beszel_url", bu.trim().trim_end_matches('/'));
    }
    if let Some(be) = form.beszel_email {
        let _ = state.db.set_setting("beszel_email", be.trim());
    }
    if let Some(bp) = form
        .beszel_password
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
    {
        let _ = state.db.set_setting("beszel_password", &bp);
    }

    let _ = state.db.log_audit_event(
        "SETTINGS",
        &format_actor_label(&user),
        &peer.ip().to_string(),
        "/settings",
        "Configuration updated",
        "success",
    );

    Redirect::to("/settings?saved=1").into_response()
}

// =============================================================================
// Wallpaper Routes: `GET /image.jpg`, `GET/POST/DELETE /api/settings/wallpaper`
// =============================================================================

const EMBEDDED_DEFAULT_WALLPAPER: &[u8] = include_bytes!("../../assets/image.jpg");

#[derive(Debug, Deserialize)]
pub struct WallpaperQuery {
    pub v: Option<String>,
}

fn wallpaper_data_dir(state: &AppState) -> PathBuf {
    state
        .db_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
}

fn wallpaper_active_path_label(state: &AppState, preset: &str) -> String {
    if preset == "custom" {
        if let Some(p) = get_custom_wallpaper_path(state) {
            return p.to_string_lossy().to_string();
        }
    }
    if matches!(
        preset,
        "obsidian" | "midnight_ocean" | "deep_forest" | "warm_charcoal"
    ) {
        return format!("Built-in SVG Preset ({})", preset);
    }
    if state.default_wallpaper.is_file() {
        return state.default_wallpaper.to_string_lossy().to_string();
    }
    "Embedded Default (assets/image.jpg)".to_string()
}

fn get_custom_wallpaper_path(state: &AppState) -> Option<PathBuf> {
    let fname = state
        .db
        .get_setting("wallpaper_custom_file", "")
        .unwrap_or_default();
    let trimmed = fname.trim();
    if trimmed.is_empty() || trimmed.contains('/') || trimmed.contains('\\') {
        return None;
    }
    let dir = wallpaper_data_dir(state);
    let p = dir.join(trimmed);
    if p.is_file() {
        Some(p)
    } else {
        None
    }
}

pub async fn serve_wallpaper(
    State(state): State<AppState>,
    Query(query): Query<WallpaperQuery>,
) -> Response {
    let preset = state
        .db
        .get_setting("wallpaper_preset", "default")
        .unwrap_or_else(|_| "default".to_string())
        .to_lowercase();

    let cache_hdr = if query.v.is_some() {
        "public, max-age=31536000, immutable"
    } else {
        "no-cache, must-revalidate"
    };

    if preset == "custom" {
        if let Some(custom_path) = get_custom_wallpaper_path(&state) {
            if let Ok(bytes) = tokio::fs::read(&custom_path).await {
                let mime = mime_guess::from_path(&custom_path)
                    .first_or_octet_stream()
                    .essence_str()
                    .to_string();
                let mut resp = Response::new(Body::from(bytes));
                if let Ok(hv) = HeaderValue::from_str(&mime) {
                    resp.headers_mut().insert(CONTENT_TYPE, hv);
                }
                resp.headers_mut()
                    .insert(CACHE_CONTROL, HeaderValue::from_static(cache_hdr));
                return resp;
            }
        }
    }

    if matches!(
        preset.as_str(),
        "obsidian" | "midnight_ocean" | "deep_forest" | "warm_charcoal"
    ) {
        let svg = build_preset_wallpaper_svg(&preset);
        let mut resp = Response::new(Body::from(svg));
        resp.headers_mut()
            .insert(CONTENT_TYPE, HeaderValue::from_static("image/svg+xml"));
        resp.headers_mut()
            .insert(CACHE_CONTROL, HeaderValue::from_static(cache_hdr));
        return resp;
    }

    if state.default_wallpaper.is_file() {
        if let Ok(bytes) = tokio::fs::read(&state.default_wallpaper).await {
            let mut resp = Response::new(Body::from(bytes));
            resp.headers_mut()
                .insert(CONTENT_TYPE, HeaderValue::from_static("image/jpeg"));
            resp.headers_mut()
                .insert(CACHE_CONTROL, HeaderValue::from_static(cache_hdr));
            return resp;
        }
    }

    // Serve the exact original NoraNAS wallpaper embedded inside NoraNAS.exe
    let mut resp = Response::new(Body::from(EMBEDDED_DEFAULT_WALLPAPER));
    resp.headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("image/jpeg"));
    resp.headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static(cache_hdr));
    resp
}

pub async fn serve_custom_wallpaper_preview(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Response {
    if resolve_current_user(&state.db, &state.secret_key, &state.touch_cache, &headers).is_none() {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let Some(custom_path) = get_custom_wallpaper_path(&state) else {
        return (StatusCode::NOT_FOUND, "No custom wallpaper uploaded.").into_response();
    };
    match tokio::fs::read(&custom_path).await {
        Ok(bytes) => {
            let mime = mime_guess::from_path(&custom_path)
                .first_or_octet_stream()
                .essence_str()
                .to_string();
            let mut resp = Response::new(Body::from(bytes));
            if let Ok(hv) = HeaderValue::from_str(&mime) {
                resp.headers_mut().insert(CONTENT_TYPE, hv);
            }
            resp
        }
        Err(_) => StatusCode::NOT_FOUND.into_response(),
    }
}

pub async fn api_wallpaper_get(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> (StatusCode, Json<Value>) {
    if let Err(e) = require_admin_json(&state, &headers) {
        return e;
    }
    let mut preset = state
        .db
        .get_setting("wallpaper_preset", "default")
        .unwrap_or_else(|_| "default".into());
    let custom_path = get_custom_wallpaper_path(&state);
    if preset == "custom" && custom_path.is_none() {
        preset = "default".into();
    }
    let ver = state
        .db
        .get_setting("wallpaper_version", "1")
        .unwrap_or_else(|_| "1".into());
    let dim: i64 = state
        .db
        .get_setting("wallpaper_dim", "38")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(38)
        .clamp(0, 80);
    let custom_size = custom_path
        .as_ref()
        .and_then(|p| std::fs::metadata(p).ok())
        .map(|m| m.len())
        .unwrap_or(0);

    (
        StatusCode::OK,
        Json(json!({
            "success": true,
            "active_preset": preset,
            "has_custom": custom_path.is_some(),
            "custom_url": if custom_path.is_some() { format!("/api/settings/wallpaper/custom?v={}", ver) } else { String::new() },
            "custom_size": custom_size,
            "active_url": format!("/image.jpg?v={}", ver),
            "wallpaper_dir": wallpaper_data_dir(&state).to_string_lossy(),
            "active_path": wallpaper_active_path_label(&state, &preset),
            "version": ver,
            "dim": dim,
            "presets": wallpaper_presets_json(),
        })),
    )
}

#[derive(Debug, Deserialize)]
pub struct WallpaperPostPayload {
    pub preset: Option<String>,
    pub dim: Option<i64>,
}

/// Supports BOTH `application/json` (preset/dim) AND `multipart/form-data` (custom image upload).
pub async fn api_wallpaper_post(
    State(state): State<AppState>,
    req: Request,
) -> (StatusCode, Json<Value>) {
    if let Err(e) = require_admin_json(&state, req.headers()) {
        return e;
    }

    let ct = req
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_lowercase();

    if ct.starts_with("multipart/form-data") {
        let Ok(mut mp) = Multipart::from_request(req, &state).await else {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"success": false, "message": "Invalid multipart upload."})),
            );
        };
        while let Ok(Some(field)) = mp.next_field().await {
            if field.name() == Some("wallpaper") {
                let raw_fn = field.file_name().unwrap_or("").to_lowercase();
                let ext = if raw_fn.ends_with(".png") {
                    ".png"
                } else if raw_fn.ends_with(".webp") {
                    ".webp"
                } else if raw_fn.ends_with(".jpg") || raw_fn.ends_with(".jpeg") {
                    ".jpg"
                } else {
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(json!({"success": false, "message": "Unsupported image format. Use JPG, PNG, or WEBP."})),
                    );
                };
                let Ok(bytes) = field.bytes().await else {
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(json!({"success": false, "message": "Failed to read upload."})),
                    );
                };
                if bytes.len() > 10 * 1024 * 1024 {
                    return (
                        StatusCode::PAYLOAD_TOO_LARGE,
                        Json(json!({"success": false, "message": "Wallpaper exceeds 10 MB limit."})),
                    );
                }
                if image::load_from_memory(&bytes).is_err() {
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(json!({"success": false, "message": "Uploaded file is not a valid image."})),
                    );
                }
                let out_name = format!("custom_wallpaper{}", ext);
                let dir = state
                    .db_path
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .map(PathBuf::from)
                    .unwrap_or_else(|| PathBuf::from("."));
                let out_path = dir.join(&out_name);
                if let Err(e) = tokio::fs::write(&out_path, &bytes).await {
                    return (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        Json(json!({"success": false, "message": e.to_string()})),
                    );
                }
                let ver = Local::now().timestamp_millis().to_string();
                let _ = state.db.set_setting("wallpaper_custom_file", &out_name);
                let _ = state.db.set_setting("wallpaper_preset", "custom");
                let _ = state.db.set_setting("wallpaper_version", &ver);
                return (
                    StatusCode::OK,
                    Json(json!({
                        "success": true,
                        "active_preset": "custom",
                        "has_custom": true,
                        "custom_url": format!("/api/settings/wallpaper/custom?v={}", ver),
                        "custom_size": bytes.len(),
                        "active_url": format!("/image.jpg?v={}", ver),
                        "wallpaper_dir": wallpaper_data_dir(&state).to_string_lossy(),
                        "active_path": out_path.to_string_lossy(),
                        "version": ver,
                        "message": "Custom wallpaper applied.",
                    })),
                );
            }
        }
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"success": false, "message": "No wallpaper file field provided."})),
        );
    }

    let Ok(Json(payload)) = Json::<WallpaperPostPayload>::from_request(req, &state).await else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"success": false, "message": "Invalid JSON payload."})),
        );
    };

    if let (Some(dim_val), None) = (payload.dim, payload.preset.as_ref()) {
        let clamped = dim_val.clamp(0, 80);
        let _ = state.db.set_setting("wallpaper_dim", &clamped.to_string());
        return (
            StatusCode::OK,
            Json(json!({
                "success": true,
                "dim": clamped,
                "message": format!("Backdrop dimming set to {}%.", clamped),
            })),
        );
    }

    let preset = payload.preset.unwrap_or_default().trim().to_lowercase();
    let has_custom = get_custom_wallpaper_path(&state).is_some();
    if preset == "custom" && has_custom {
        // valid switch back to existing custom wallpaper
    } else if !matches!(
        preset.as_str(),
        "default" | "obsidian" | "midnight_ocean" | "deep_forest" | "warm_charcoal"
    ) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"success": false, "message": "Invalid wallpaper preset."})),
        );
    }
    let ver = Local::now().timestamp_millis().to_string();
    let _ = state.db.set_setting("wallpaper_preset", &preset);
    let _ = state.db.set_setting("wallpaper_version", &ver);

    (
        StatusCode::OK,
        Json(json!({
            "success": true,
            "active_preset": preset,
            "has_custom": has_custom,
            "custom_url": if has_custom { format!("/api/settings/wallpaper/custom?v={}", ver) } else { String::new() },
            "active_url": format!("/image.jpg?v={}", ver),
            "wallpaper_dir": wallpaper_data_dir(&state).to_string_lossy(),
            "active_path": wallpaper_active_path_label(&state, &preset),
            "version": ver,
            "message": format!("Wallpaper updated to '{}'.", preset),
        })),
    )
}

pub async fn api_wallpaper_delete(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> (StatusCode, Json<Value>) {
    if let Err(e) = require_admin_json(&state, &headers) {
        return e;
    }
    if let Some(old) = get_custom_wallpaper_path(&state) {
        let _ = std::fs::remove_file(old);
    }
    let ver = Local::now().timestamp_millis().to_string();
    let _ = state.db.set_setting("wallpaper_custom_file", "");
    let _ = state.db.set_setting("wallpaper_preset", "default");
    let _ = state.db.set_setting("wallpaper_version", &ver);
    (
        StatusCode::OK,
        Json(json!({
            "success": true,
            "active_preset": "default",
            "has_custom": false,
            "custom_url": "",
            "active_url": format!("/image.jpg?v={}", ver),
            "wallpaper_dir": wallpaper_data_dir(&state).to_string_lossy(),
            "active_path": wallpaper_active_path_label(&state, "default"),
            "version": ver,
            "message": "Wallpaper reset to default.",
        })),
    )
}

// =============================================================================
// Active Sessions API (`/api/settings/sessions`, `/api/settings/sessions/:sid`)
// =============================================================================

pub async fn api_list_sessions(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> (StatusCode, Json<Value>) {
    let (_user, cur_sid) = match require_admin_json(&state, &headers) {
        Ok(u) => u,
        Err(e) => return e,
    };
    match state.db.list_active_sessions(30) {
        Ok(list) => {
            let rows: Vec<Value> = list
                .into_iter()
                .map(|s| {
                    let net_lbl = classify_ip_label(&s.ip);
                    let is_cur = s.sid == cur_sid;
                    json!({
                        "sid": s.sid,
                        "user_id": s.user_id,
                        "username": s.username,
                        "ip": s.ip,
                        "network_label": net_lbl,
                        "device": if s.device.is_empty() { "Unknown".to_string() } else { s.device },
                        "created_at": s.created_at,
                        "last_seen": s.last_seen,
                        "is_current": is_cur,
                    })
                })
                .collect();
            (
                StatusCode::OK,
                Json(json!({"success": true, "sessions": rows})),
            )
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"success": false, "message": e.to_string(), "sessions": []})),
        ),
    }
}

pub async fn api_revoke_session(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(target_sid): AxumPath<String>,
) -> (StatusCode, Json<Value>) {
    let (_user, cur_sid) = match require_admin_json(&state, &headers) {
        Ok(u) => u,
        Err(e) => return e,
    };

    if target_sid == "others" {
        match state.db.revoke_other_sessions(&cur_sid) {
            Ok(n) => (
                StatusCode::OK,
                Json(json!({"success": true, "revoked": n, "message": format!("Logged out {} other device(s).", n)})),
            ),
            Err(e) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"success": false, "message": e.to_string()})),
            ),
        }
    } else {
        match state.db.revoke_web_session(&target_sid) {
            Ok(()) => {
                state.edit_mode.remove(&target_sid);
                (
                    StatusCode::OK,
                    Json(json!({"success": true, "revoked": 1, "message": "Session revoked."})),
                )
            }
            Err(e) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"success": false, "message": e.to_string()})),
            ),
        }
    }
}

// =============================================================================
// Users / Departments / Shares / ACL API (`/api/nas/state`, `/api/users`, `/api/departments`, `/api/shares`, `/api/permissions`)
// =============================================================================

pub async fn api_nas_state(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> (StatusCode, Json<Value>) {
    if let Err(e) = require_admin_json(&state, &headers) {
        return e;
    }
    let base_dir = state.effective_storage_dir();
    let mut root_folders: Vec<String> = std::fs::read_dir(&base_dir)
        .map(|rd| {
            rd.flatten()
                .filter_map(|e| {
                    let name = e.file_name().to_string_lossy().to_string();
                    if name.starts_with('.') {
                        return None;
                    }
                    let ft = e.file_type().ok()?;
                    if ft.is_dir() && !ft.is_symlink() {
                        Some(name)
                    } else {
                        None
                    }
                })
                .collect()
        })
        .unwrap_or_default();
    root_folders.sort_by_key(|s| s.to_lowercase());

    let enriched_shares: Vec<Value> = state
        .db
        .list_shares()
        .unwrap_or_default()
        .iter()
        .map(|sh| {
            let (d_kind, d_mount, d_dev) = crate::disks::resolve_share_disk(&base_dir, &sh.path);
            let mut v = serde_json::to_value(sh).unwrap_or_else(|_| json!({}));
            if let Some(obj) = v.as_object_mut() {
                obj.insert("disk_kind".into(), json!(d_kind));
                obj.insert("disk_mount".into(), json!(d_mount));
                obj.insert("disk_device".into(), json!(d_dev));
            }
            v
        })
        .collect();

    (
        StatusCode::OK,
        Json(json!({
            "success": true,
            "users": state.db.list_users().unwrap_or_default(),
            "departments": state.db.list_departments().unwrap_or_default(),
            "shares": enriched_shares,
            "root_folders": root_folders,
        })),
    )
}

#[derive(Debug, Deserialize)]
pub struct DeptPayload {
    pub name: Option<String>,
    pub description: Option<String>,
}

pub async fn api_departments_list(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> (StatusCode, Json<Value>) {
    if let Err(e) = require_admin_json(&state, &headers) {
        return e;
    }
    (
        StatusCode::OK,
        Json(json!({"success": true, "departments": state.db.list_departments().unwrap_or_default()})),
    )
}

pub async fn api_departments_create(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(payload): Json<DeptPayload>,
) -> (StatusCode, Json<Value>) {
    if let Err(e) = require_admin_json(&state, &headers) {
        return e;
    }
    let name = payload.name.unwrap_or_default().trim().to_string();
    let desc = payload.description.unwrap_or_default().trim().to_string();
    if name.is_empty() || name.len() > 50 {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"success": false, "message": "Department name is required (max 50 chars)."})),
        );
    }
    match state.db.create_department(&name, &desc) {
        Ok(dept) => (
            StatusCode::OK,
            Json(json!({"success": true, "department": dept})),
        ),
        Err(DbError::Sqlite(_)) => (
            StatusCode::CONFLICT,
            Json(json!({"success": false, "message": format!("Department '{}' already exists.", name)})),
        ),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"success": false, "message": e.to_string()})),
        ),
    }
}

pub async fn api_departments_update(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(dept_id): AxumPath<i64>,
    Json(payload): Json<DeptPayload>,
) -> (StatusCode, Json<Value>) {
    if let Err(e) = require_admin_json(&state, &headers) {
        return e;
    }
    let name = payload.name.unwrap_or_default().trim().to_string();
    let desc = payload.description.unwrap_or_default().trim().to_string();
    if name.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"success": false, "message": "Department name is required."})),
        );
    }
    match state.db.update_department(dept_id, &name, &desc) {
        Ok(Some(dept)) => (
            StatusCode::OK,
            Json(json!({"success": true, "department": dept})),
        ),
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(json!({"success": false, "message": "Department not found."})),
        ),
        Err(_) => (
            StatusCode::CONFLICT,
            Json(json!({"success": false, "message": "Department name already exists."})),
        ),
    }
}

pub async fn api_departments_delete(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(dept_id): AxumPath<i64>,
) -> (StatusCode, Json<Value>) {
    if let Err(e) = require_admin_json(&state, &headers) {
        return e;
    }
    match state.db.delete_department(dept_id) {
        Ok(true) => (
            StatusCode::OK,
            Json(json!({"success": true, "message": "Department deleted."})),
        ),
        _ => (
            StatusCode::NOT_FOUND,
            Json(json!({"success": false, "message": "Department not found."})),
        ),
    }
}

#[derive(Debug, Deserialize)]
pub struct UserCreatePayload {
    pub username: Option<String>,
    pub password: Option<String>,
    pub display_name: Option<String>,
    pub role: Option<String>,
    pub is_active: Option<bool>,
    pub can_download: Option<bool>,
    pub can_upload: Option<bool>,
    pub can_edit_delete: Option<bool>,
    pub can_share_link: Option<bool>,
    pub can_upload_link: Option<bool>,
    pub max_link_hours: Option<i64>,
    pub sync_samba: Option<bool>,
    pub department_ids: Option<Vec<i64>>,
}

pub async fn api_users_list(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> (StatusCode, Json<Value>) {
    if let Err(e) = require_admin_json(&state, &headers) {
        return e;
    }
    (
        StatusCode::OK,
        Json(json!({"success": true, "users": state.db.list_users().unwrap_or_default()})),
    )
}

/// Silently auto-sync SMB shares, NTFS ACLs, and Windows Firewall in a background thread
/// when NoraNAS has native admin/root privileges (skipped in non-elevated tests).
pub(crate) fn spawn_auto_smb_apply(state: &AppState) {
    if !crate::samba::can_auto_sync_silently() {
        return;
    }
    let db = state.db.clone();
    let base_dir = state.effective_storage_dir();
    tokio::task::spawn_blocking(move || {
        let shares = db.list_shares().unwrap_or_default();
        let users = db.list_users().unwrap_or_default();
        let res = crate::samba::apply_smb_config(
            &db,
            &shares,
            &users,
            &base_dir,
            crate::samba::DEFAULT_SMB_CONF,
            false,
        );
        tracing::info!("Auto-SMB apply: {}", res["message"].as_str().unwrap_or("done"));
    });
}

fn spawn_auto_smb_user_sync(
    state: &AppState,
    username: String,
    password: Option<String>,
    enabled: bool,
) {
    if !crate::samba::can_auto_sync_silently() {
        return;
    }
    let db = state.db.clone();
    let base_dir = state.effective_storage_dir();
    tokio::task::spawn_blocking(move || {
        let ures = crate::samba::sync_samba_user(&username, password.as_deref(), enabled);
        tracing::info!(
            "Auto-SMB user sync ({}): {}",
            username,
            ures["message"].as_str().unwrap_or("done")
        );
        let shares = db.list_shares().unwrap_or_default();
        let users = db.list_users().unwrap_or_default();
        let _ = crate::samba::apply_smb_config(
            &db,
            &shares,
            &users,
            &base_dir,
            crate::samba::DEFAULT_SMB_CONF,
            false,
        );
    });
}

fn spawn_auto_smb_user_remove(state: &AppState, username: String) {
    if !crate::samba::can_auto_sync_silently() {
        return;
    }
    let db = state.db.clone();
    let base_dir = state.effective_storage_dir();
    tokio::task::spawn_blocking(move || {
        let _ = crate::samba::remove_samba_user(&username);
        let shares = db.list_shares().unwrap_or_default();
        let users = db.list_users().unwrap_or_default();
        let _ = crate::samba::apply_smb_config(
            &db,
            &shares,
            &users,
            &base_dir,
            crate::samba::DEFAULT_SMB_CONF,
            false,
        );
    });
}

pub async fn api_users_create(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(payload): Json<UserCreatePayload>,
) -> (StatusCode, Json<Value>) {
    if let Err(e) = require_admin_json(&state, &headers) {
        return e;
    }
    let username = payload.username.unwrap_or_default().trim().to_lowercase();
    let password = payload.password.unwrap_or_default().trim().to_string();
    if !is_valid_username(&username) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"success": false, "message": "Username must start with a letter and use 2-32 lowercase chars."})),
        );
    }
    if let Err(msg) = crate::auth::validate_password_strength(&password, Some(&username)) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"success": false, "message": msg})),
        );
    }

    match state.db.create_user_full(
        &username,
        &password,
        payload.display_name.as_deref().unwrap_or(&username),
        payload.role.as_deref().unwrap_or("user"),
        payload.is_active.unwrap_or(true),
        payload.can_download.unwrap_or(true),
        payload.can_upload.unwrap_or(false),
        payload.can_edit_delete.unwrap_or(false),
        payload.can_share_link.unwrap_or(false),
        payload.can_upload_link.unwrap_or(false),
        payload.max_link_hours.unwrap_or(0),
        payload.sync_samba.unwrap_or(false),
        &payload.department_ids.unwrap_or_default(),
    ) {
        Ok(u) => {
            if u.sync_samba {
                spawn_auto_smb_user_sync(
                    &state,
                    u.username.clone(),
                    Some(password.clone()),
                    u.is_active,
                );
            }
            (StatusCode::OK, Json(json!({"success": true, "user": u})))
        }
        Err(DbError::Sqlite(_)) => (
            StatusCode::CONFLICT,
            Json(json!({"success": false, "message": format!("Username '{}' already exists.", username)})),
        ),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"success": false, "message": e.to_string()})),
        ),
    }
}

pub async fn api_users_update(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(user_id): AxumPath<i64>,
    Json(payload): Json<UserCreatePayload>,
) -> (StatusCode, Json<Value>) {
    if let Err(e) = require_admin_json(&state, &headers) {
        return e;
    }
    // Protect the built-in default `admin` account from accidental demotion or suspension
    if let Ok(Some(existing_u)) = state.db.get_user_by_id(user_id) {
        if existing_u.username.eq_ignore_ascii_case("admin") {
            if payload.is_active == Some(false) {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({"success": false, "message": "Default admin account cannot be disabled."})),
                );
            }
            if payload
                .role
                .as_deref()
                .is_some_and(|r| !r.eq_ignore_ascii_case("admin"))
            {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({"success": false, "message": "Default admin role cannot be downgraded."})),
                );
            }
        }
    }
    if let Some(ref pw) = payload.password {
        let trimmed = pw.trim();
        if !trimmed.is_empty() {
            let target_username = state
                .db
                .get_user_by_id(user_id)
                .ok()
                .flatten()
                .map(|u| u.username);
            if let Err(msg) = crate::auth::validate_password_strength(
                trimmed,
                target_username.as_deref(),
            ) {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({"success": false, "message": msg})),
                );
            }
        }
    }
    let new_pw_for_smb = payload
        .password
        .as_deref()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let should_sync_user = new_pw_for_smb.is_some() || payload.is_active.is_some();
    let dept_changed = payload.department_ids.is_some();
    match state.db.update_user(
        user_id,
        payload.display_name,
        payload.password,
        payload.role,
        payload.is_active,
        payload.can_download,
        payload.can_upload,
        payload.can_edit_delete,
        payload.can_share_link,
        payload.can_upload_link,
        payload.max_link_hours,
        payload.sync_samba,
        payload.department_ids,
    ) {
        Ok(Some(u)) => {
            if u.username.eq_ignore_ascii_case("admin") {
                if let Some(ref npw) = new_pw_for_smb {
                    let _ = state.db.set_setting("login_pin", &hash_password(npw));
                }
            }
            if should_sync_user && u.sync_samba {
                spawn_auto_smb_user_sync(&state, u.username.clone(), new_pw_for_smb, u.is_active);
            } else if dept_changed {
                spawn_auto_smb_apply(&state);
            }
            (StatusCode::OK, Json(json!({"success": true, "user": u})))
        }
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(json!({"success": false, "message": "User not found."})),
        ),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"success": false, "message": e.to_string()})),
        ),
    }
}

pub async fn api_users_delete(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(user_id): AxumPath<i64>,
) -> (StatusCode, Json<Value>) {
    if let Err(e) = require_admin_json(&state, &headers) {
        return e;
    }
    let target_username = state
        .db
        .get_user_by_id(user_id)
        .ok()
        .flatten()
        .map(|u| u.username);
    match state.db.delete_user(user_id) {
        Ok(true) => {
            if let Some(uname) = target_username {
                spawn_auto_smb_user_remove(&state, uname);
            }
            (
                StatusCode::OK,
                Json(json!({"success": true, "message": "User deleted."})),
            )
        }
        Ok(false) => (
            StatusCode::BAD_REQUEST,
            Json(json!({"success": false, "message": "User not found or cannot delete default admin."})),
        ),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"success": false, "message": e.to_string()})),
        ),
    }
}

#[derive(Debug, Deserialize)]
pub struct SharePayload {
    pub name: Option<String>,
    pub path: Option<String>,
    pub disk_mount: Option<String>,
    pub description: Option<String>,
    pub enable_samba: Option<bool>,
    pub enable_web: Option<bool>,
    pub read_only: Option<bool>,
    pub browseable: Option<bool>,
    pub recycle_bin: Option<bool>,
    pub quota_gb: Option<f64>,
}

#[derive(Debug)]
struct NewSharePlan {
    rel_path: String,
    bind_mount: Option<String>,
    plan: Value,
}

fn build_new_share_plan(
    state: &AppState,
    name: &str,
    raw_path: &str,
    raw_disk_mount: &str,
) -> Result<NewSharePlan, (StatusCode, String)> {
    let name = name.trim();
    if !is_valid_share_name(name) {
        return Err((
            StatusCode::BAD_REQUEST,
            "Invalid share name (1-48 chars, start with letter/digit, letters/digits/space/._- only).".to_string(),
        ));
    }
    let mut rel_path = raw_path.replace('\\', "/").trim_matches('/').to_string();
    if rel_path.is_empty() {
        rel_path = name.to_string();
    }
    if rel_path != name {
        return Err((
            StatusCode::BAD_REQUEST,
            "Share name and folder name must match (single folder, no subfolders).".to_string(),
        ));
    }
    if !crate::disks::is_safe_disk_folder(&rel_path) || rel_path.contains('/') || rel_path.contains('\\') {
        return Err((StatusCode::BAD_REQUEST, "Invalid folder name.".to_string()));
    }

    let shares = state.db.list_shares().unwrap_or_default();
    if shares.iter().any(|s| {
        s.name.eq_ignore_ascii_case(&rel_path)
            || s.path.replace('\\', "/").trim_matches('/').eq_ignore_ascii_case(&rel_path)
    }) {
        return Err((
            StatusCode::CONFLICT,
            format!("Share or folder '{}' is already registered in NoraNAS.", rel_path),
        ));
    }

    let base_dir = state.effective_storage_dir();
    let base_str = std::fs::canonicalize(&base_dir)
        .unwrap_or_else(|_| base_dir.clone())
        .to_string_lossy()
        .trim_end_matches('/')
        .to_string();

    if crate::samba::is_linux_host() {
        if let Some(conflict) =
            crate::samba::find_smb_section_conflict(crate::samba::DEFAULT_SMB_CONF, &rel_path)
        {
            return Err((
                StatusCode::CONFLICT,
                format!(
                    "Name '{}' is already used by a Samba section in /etc/samba/smb.conf. Choose another name so the existing share is not touched.",
                    conflict
                ),
            ));
        }
    }

    let target_raw = raw_disk_mount.trim();
    let normalized_target = target_raw.trim_end_matches('/');
    let is_bind = !target_raw.is_empty()
        && !target_raw.eq_ignore_ascii_case("root")
        && normalized_target != base_str
        && normalized_target != base_dir.to_string_lossy().trim_end_matches('/');

    if is_bind {
        let plan = crate::disks::preview_new_share_on_disk(target_raw, &base_dir, &rel_path)
            .map_err(|msg| (StatusCode::BAD_REQUEST, msg))?;
        let clean_mount = plan["disk_mount"]
            .as_str()
            .unwrap_or(target_raw)
            .to_string();
        Ok(NewSharePlan {
            rel_path,
            bind_mount: Some(clean_mount),
            plan,
        })
    } else {
        let abs = base_dir.join(&rel_path);
        if std::fs::symlink_metadata(&abs).is_ok() {
            return Err((
                StatusCode::CONFLICT,
                format!(
                    "Folder '{}' already exists in the NAS root. Refusing to reuse or overwrite it.",
                    abs.display()
                ),
            ));
        }
        let plan = json!({
            "mode": "direct",
            "folder_name": rel_path,
            "disk_mount": base_str,
            "physical_path": abs.to_string_lossy(),
            "nas_path": abs.to_string_lossy(),
        });
        Ok(NewSharePlan {
            rel_path,
            bind_mount: None,
            plan,
        })
    }
}

pub async fn api_shares_preview(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(payload): Json<SharePayload>,
) -> (StatusCode, Json<Value>) {
    if let Err(e) = require_admin_json(&state, &headers) {
        return e;
    }
    let name = payload.name.unwrap_or_default();
    let raw_path = payload.path.unwrap_or_default();
    let raw_mount = payload.disk_mount.unwrap_or_default();
    match build_new_share_plan(&state, &name, &raw_path, &raw_mount) {
        Ok(plan) => (StatusCode::OK, Json(json!({"success": true, "plan": plan.plan}))),
        Err((status, message)) => (
            status,
            Json(json!({"success": false, "message": message})),
        ),
    }
}

pub async fn api_shares_list(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> (StatusCode, Json<Value>) {
    if let Err(e) = require_admin_json(&state, &headers) {
        return e;
    }
    (
        StatusCode::OK,
        Json(json!({"success": true, "shares": state.db.list_shares().unwrap_or_default()})),
    )
}

pub async fn api_shares_create(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(payload): Json<SharePayload>,
) -> (StatusCode, Json<Value>) {
    if let Err(e) = require_admin_json(&state, &headers) {
        return e;
    }
    let name = payload.name.clone().unwrap_or_default();
    let raw_path = payload.path.clone().unwrap_or_default();
    let raw_mount = payload.disk_mount.clone().unwrap_or_default();
    let built = match build_new_share_plan(&state, &name, &raw_path, &raw_mount) {
        Ok(plan) => plan,
        Err((status, message)) => {
            return (
                status,
                Json(json!({"success": false, "message": message})),
            );
        }
    };

    let base_dir = state.effective_storage_dir();
    let rel_path = built.rel_path.clone();
    let name = rel_path.clone();
    let target_abs = base_dir.join(&rel_path);

    let mut created_bind: Option<Value> = None;
    if let Some(ref mount) = built.bind_mount {
        match crate::disks::create_new_share_on_disk(mount, &base_dir, &rel_path) {
            Ok(outcome) => created_bind = Some(outcome),
            Err(message) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({"success": false, "message": message})),
                );
            }
        }
    } else {
        if !is_safe_path(&base_dir, &target_abs) {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({"success": false, "message": "Share path must stay inside NAS root."})),
            );
        }
        match std::fs::create_dir(&target_abs) {
            Ok(()) => {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = std::fs::set_permissions(
                        &target_abs,
                        std::fs::Permissions::from_mode(0o775),
                    );
                }
            }
            Err(e) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({
                        "success": false,
                        "message": format!("Could not create folder '{}': {}", target_abs.display(), e)
                    })),
                );
            }
        }
    }

    let created_fstab_line = created_bind
        .as_ref()
        .and_then(|v| v["fstab_line"].as_str())
        .map(|s| s.to_string());
    let created_bind_mount = created_bind
        .as_ref()
        .and_then(|v| v["disk_mount"].as_str())
        .map(|s| s.to_string());

    match state.db.create_share(
        &name,
        &rel_path,
        payload.description.as_deref().unwrap_or(""),
        payload.enable_web.unwrap_or(true),
        payload.read_only.unwrap_or(false),
    ) {
        Ok(mut sh) => {
            if payload.enable_samba.is_some()
                || payload.browseable.is_some()
                || payload.recycle_bin.is_some()
                || payload.quota_gb.is_some()
            {
                if let Ok(Some(updated)) = state.db.update_share(
                    sh.id,
                    None,
                    None,
                    None,
                    payload.enable_samba,
                    None,
                    None,
                    payload.browseable,
                    payload.recycle_bin,
                    payload.quota_gb,
                ) {
                    sh = updated;
                }
            }
            if sh.enable_samba {
                spawn_auto_smb_apply(&state);
            }
            let mut resp = json!({"success": true, "share": sh});
            if let Some(obj) = resp.as_object_mut() {
                obj.insert(
                    "storage".into(),
                    created_bind.clone().unwrap_or_else(|| built.plan.clone()),
                );
            }
            (StatusCode::OK, Json(resp))
        }
        Err(e) => {
            // Roll back filesystem changes if the database insert fails.
            if let (Some(mount), Some(line)) = (
                created_bind_mount.as_deref(),
                created_fstab_line.as_deref(),
            ) {
                crate::disks::rollback_new_share_on_disk(mount, &base_dir, &rel_path, line);
            } else if created_bind.is_none() {
                let _ = std::fs::remove_dir(&target_abs);
            }
            match e {
                DbError::Sqlite(_) => (
                    StatusCode::CONFLICT,
                    Json(json!({"success": false, "message": format!("Share '{}' already exists.", name)})),
                ),
                other => (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({"success": false, "message": other.to_string()})),
                ),
            }
        }
    }
}

pub async fn api_shares_update(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(share_id): AxumPath<i64>,
    Json(payload): Json<SharePayload>,
) -> (StatusCode, Json<Value>) {
    if let Err(e) = require_admin_json(&state, &headers) {
        return e;
    }
    let clean_name = if let Some(ref raw_name) = payload.name {
        let trimmed = raw_name.trim().to_string();
        if !is_valid_share_name(&trimmed) {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"success": false, "message": "Invalid share name."})),
            );
        }
        Some(trimmed)
    } else {
        None
    };

    let clean_path = if let Some(ref raw_path) = payload.path {
        let norm = raw_path.replace('\\', "/").trim_matches('/').to_string();
        if norm.contains(':')
            || norm
                .split('/')
                .filter(|p| !p.is_empty())
                .any(|p| p == ".." || p.starts_with('.'))
        {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"success": false, "message": "Invalid share path."})),
            );
        }
        let base_dir = state.effective_storage_dir();
        let target_abs = if norm.is_empty() {
            base_dir.clone()
        } else {
            base_dir.join(&norm)
        };
        if !is_safe_path(&base_dir, &target_abs) {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({"success": false, "message": "Share path must stay inside NAS root."})),
            );
        }
        let _ = std::fs::create_dir_all(&target_abs);
        Some(norm)
    } else {
        None
    };

    match state.db.update_share(
        share_id,
        clean_name,
        clean_path,
        payload.description,
        payload.enable_samba,
        payload.enable_web,
        payload.read_only,
        payload.browseable,
        payload.recycle_bin,
        payload.quota_gb,
    ) {
        Ok(Some(sh)) => {
            spawn_auto_smb_apply(&state);
            (StatusCode::OK, Json(json!({"success": true, "share": sh})))
        }
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(json!({"success": false, "message": "Share not found."})),
        ),
        Err(_) => (
            StatusCode::CONFLICT,
            Json(json!({"success": false, "message": "Share name already exists."})),
        ),
    }
}

pub async fn api_shares_delete(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(share_id): AxumPath<i64>,
) -> (StatusCode, Json<Value>) {
    if let Err(e) = require_admin_json(&state, &headers) {
        return e;
    }
    let existing = state
        .db
        .list_shares()
        .unwrap_or_default()
        .into_iter()
        .find(|s| s.id == share_id);
    let Some(sh) = existing else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({"success": false, "message": "Share not found."})),
        );
    };
    if sh.path.trim_matches('/').is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"success": false, "message": "Default Shared Root cannot be deleted."})),
        );
    }
    match state.db.delete_share(share_id) {
        Ok(true) => {
            if sh.enable_samba {
                spawn_auto_smb_apply(&state);
            }
            (
                StatusCode::OK,
                Json(json!({"success": true, "message": "Share removed (disk files kept safe)."})),
            )
        }
        _ => (
            StatusCode::NOT_FOUND,
            Json(json!({"success": false, "message": "Share not found."})),
        ),
    }
}

#[derive(Debug, Deserialize)]
pub struct PermissionPayload {
    pub share_id: i64,
    pub subject_type: String,
    pub subject_id: i64,
    pub access_level: String,
}

pub async fn api_set_permission(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(payload): Json<PermissionPayload>,
) -> (StatusCode, Json<Value>) {
    if let Err(e) = require_admin_json(&state, &headers) {
        return e;
    }

    if payload.subject_type == "user" {
        if let Ok(Some(target_u)) = state.db.get_user_by_id(payload.subject_id) {
            if !target_u.department_ids.is_empty() {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({
                        "success": false,
                        "message": format!("User '@{}' is assigned to a department. Manage access via Department Access Matrix.", target_u.username),
                    })),
                );
            }
        }
    }

    match state.db.set_share_permission(
        payload.share_id,
        &payload.subject_type,
        payload.subject_id,
        &payload.access_level,
    ) {
        Ok(()) => {
            spawn_auto_smb_apply(&state);
            (
                StatusCode::OK,
                Json(json!({"success": true, "message": "Permission saved."})),
            )
        }
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({"success": false, "message": e.to_string()})),
        ),
    }
}

// =============================================================================
// Audit Export (CSV/JSON) & SQLite ZIP Backup
// =============================================================================

#[derive(Debug, Deserialize)]
pub struct AuditExportQuery {
    pub format: Option<String>,
    pub action: Option<String>,
    pub q: Option<String>,
}

pub async fn api_export_audit_logs(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<AuditExportQuery>,
) -> Response {
    if let Err((code, body)) = require_admin_json(&state, &headers) {
        return (code, body).into_response();
    }

    let fmt = query.format.unwrap_or_else(|| "csv".into()).to_lowercase();
    let action = query.action.unwrap_or_else(|| "ALL".into());
    let q = query.q.unwrap_or_default();
    let logs = state
        .db
        .query_audit_logs(&action, &q, 1000)
        .map(|(rows, _)| rows)
        .unwrap_or_default();

    if fmt == "json" {
        let data = serde_json::to_vec_pretty(&logs).unwrap_or_default();
        let mut resp = Response::new(Body::from(data));
        resp.headers_mut()
            .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        resp.headers_mut().insert(
            CONTENT_DISPOSITION,
            HeaderValue::from_static("attachment; filename=\"noranas_audit_logs.json\""),
        );
        return resp;
    }

    let mut csv = String::from("id,ts,action,actor,ip,target,details,status\n");
    for row in logs {
        // Neutralize spreadsheet CSV formula injection (=, +, -, @, tab, CR)
        let esc = |s: &str| {
            let safe = if matches!(s.as_bytes().first(), Some(b'=' | b'+' | b'-' | b'@' | b'\t' | b'\r')) {
                format!("'{}", s)
            } else {
                s.to_string()
            };
            format!("\"{}\"", safe.replace('"', "\"\""))
        };
        csv.push_str(&format!(
            "{},{},{},{},{},{},{},{}\n",
            row.id,
            esc(&row.ts),
            esc(&row.action),
            esc(&row.actor),
            esc(&row.ip),
            esc(&row.target),
            esc(&row.details),
            esc(&row.status)
        ));
    }
    let mut resp = Response::new(Body::from(csv));
    resp.headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("text/csv; charset=utf-8"));
    resp.headers_mut().insert(
        CONTENT_DISPOSITION,
        HeaderValue::from_static("attachment; filename=\"noranas_audit_logs.csv\""),
    );
    resp
}

pub async fn api_download_nas_backup(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Response {
    if let Err((code, body)) = require_admin_json(&state, &headers) {
        return (code, body).into_response();
    }

    let db = state.db.clone();
    let data_dir = wallpaper_data_dir(&state);
    let zip_res = tokio::task::spawn_blocking(move || -> Result<Vec<u8>, String> {
        let snapshot_path =
            std::env::temp_dir().join(format!("noranas_backup_{}.db", uuid::Uuid::new_v4()));
        db.snapshot_to(&snapshot_path)
            .map_err(|err| format!("Failed to create database snapshot: {}", err))?;
        let db_bytes = std::fs::read(&snapshot_path).unwrap_or_default();
        let _ = std::fs::remove_file(&snapshot_path);
        if db_bytes.is_empty() {
            return Err("Database snapshot is empty.".to_string());
        }

        let make_opts = || SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
        let mut buf = Cursor::new(Vec::new());
        {
            let mut zw = ZipWriter::new(&mut buf);
            zw.start_file("settings.db", make_opts())
                .map_err(|e| e.to_string())?;
            zw.write_all(&db_bytes).map_err(|e| e.to_string())?;
            for extra in ["rush_shared_links.json", "rush_upload_links.json"] {
                if let Ok(bytes) = std::fs::read(data_dir.join(extra)) {
                    if zw.start_file(extra, make_opts()).is_ok() {
                        let _ = zw.write_all(&bytes);
                    }
                }
            }
            zw.finish().map_err(|e| e.to_string())?;
        }
        Ok(buf.into_inner())
    })
    .await;

    let zip_bytes = match zip_res {
        Ok(Ok(bytes)) => bytes,
        Ok(Err(msg)) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"success": false, "message": msg})),
            )
                .into_response();
        }
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"success": false, "message": e.to_string()})),
            )
                .into_response();
        }
    };

    let mut resp = Response::new(Body::from(zip_bytes));
    resp.headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/zip"));
    resp.headers_mut().insert(
        CONTENT_DISPOSITION,
        HeaderValue::from_static("attachment; filename=\"noranas_backup.zip\""),
    );
    resp
}

// =============================================================================
// Account Password, Audit Logs List/Clear, Storage Usage, Quota, Cleanup, Disks, Samba State
// =============================================================================

#[derive(Debug, Deserialize)]
pub struct ChangePasswordPayload {
    pub current_password: Option<String>,
    pub new_password: Option<String>,
}

pub async fn api_change_own_password(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(payload): Json<ChangePasswordPayload>,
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
    let rate_key = format!("uid:{}:{}", user.id, client_ip);
    if let Err(retry) = state.rate_limiter.check("own_pw", &rate_key) {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Json(json!({"success": false, "message": format!("Too many failed password attempts. Wait {}s.", retry)})),
        );
    }

    let current_pw = payload.current_password.unwrap_or_default();
    let new_pw = payload.new_password.unwrap_or_default().trim().to_string();
    if let Err(msg) = crate::auth::validate_password_strength(&new_pw, Some(&user.username)) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"success": false, "message": msg})),
        );
    }

    let Some(fresh) = state.db.get_user_by_id(user.id).ok().flatten() else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({"success": false, "message": "User not found."})),
        );
    };
    if !verify_password(&current_pw, &fresh.password_hash) {
        state.rate_limiter.record_failure("own_pw", &rate_key);
        return (
            StatusCode::FORBIDDEN,
            Json(json!({"success": false, "message": "Current password is incorrect."})),
        );
    }

    state.rate_limiter.clear("own_pw", &rate_key);
    let _ = state.db.update_user(
        user.id,
        None,
        Some(new_pw.clone()),
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
    );
    if user.username.eq_ignore_ascii_case("admin") {
        let _ = state.db.set_setting("login_pin", &hash_password(&new_pw));
    }
    let _ = state.db.log_audit_event(
        "PASSWORD",
        &format_actor_label(&user),
        &peer.ip().to_string(),
        &format!("user:{}", user.username),
        "User changed own password [rush]",
        "success",
    );

    (
        StatusCode::OK,
        Json(json!({"success": true, "message": "Password updated successfully."})),
    )
}

#[derive(Debug, Deserialize)]
pub struct AuditLogsQuery {
    pub action: Option<String>,
    pub q: Option<String>,
    pub limit: Option<i64>,
}

pub async fn api_get_audit_logs(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<AuditLogsQuery>,
) -> (StatusCode, Json<Value>) {
    if let Err(e) = require_admin_json(&state, &headers) {
        return e;
    }
    let action = query.action.unwrap_or_else(|| "ALL".into());
    let q = query.q.unwrap_or_default();
    let limit = query.limit.unwrap_or(150).clamp(1, 500);

    match state.db.query_audit_logs(&action, &q, limit) {
        Ok((logs, total)) => (
            StatusCode::OK,
            Json(json!({"success": true, "logs": logs, "total": total})),
        ),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"success": false, "message": e.to_string()})),
        ),
    }
}

pub async fn api_clear_audit_logs(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> (StatusCode, Json<Value>) {
    let (user, sid) = match require_admin_json(&state, &headers) {
        Ok(u) => u,
        Err(e) => return e,
    };
    if !state.edit_mode.is_active(&sid) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({"success": false, "message": "Edit Mode must be active to clear activity logs."})),
        );
    }
    if let Err(e) = state.db.clear_audit_logs() {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"success": false, "message": e.to_string()})),
        );
    }
    let _ = state.db.log_audit_event(
        "AUDIT_CLEAR",
        &format_actor_label(&user),
        &peer.ip().to_string(),
        "Activity Log",
        "Audit trail cleared by administrator [rush]",
        "success",
    );
    (
        StatusCode::OK,
        Json(json!({"success": true, "message": "Activity logs cleared."})),
    )
}

fn scan_dir_bounded(path: &std::path::Path, skip_hidden_root: bool) -> (u64, usize, bool) {
    if !path.is_dir() {
        return (0, 0, false);
    }
    let mut bytes = 0u64;
    let mut files = 0usize;
    let mut partial = false;
    let mut stack = vec![(path.to_path_buf(), true)];
    while let Some((dir, is_root)) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&dir) else {
            continue;
        };
        for de in rd.flatten() {
            if files >= 25_000 {
                partial = true;
                return (bytes, files, partial);
            }
            if is_root && skip_hidden_root && de.file_name().to_string_lossy().starts_with('.') {
                continue;
            }
            let Ok(ft) = de.file_type() else { continue };
            if ft.is_symlink() {
                continue;
            }
            if ft.is_dir() {
                stack.push((de.path(), false));
            } else if ft.is_file() {
                files += 1;
                if let Ok(m) = de.metadata() {
                    bytes = bytes.saturating_add(m.len());
                }
            }
        }
    }
    (bytes, files, partial)
}

pub async fn api_nas_storage_usage(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> (StatusCode, Json<Value>) {
    if let Err(e) = require_admin_json(&state, &headers) {
        return e;
    }

    let base_dir = state.effective_storage_dir();
    let disks = Disks::new_with_refreshed_list();
    let canon = crate::routes::portal_routes::normalize_match_path(
        &std::fs::canonicalize(&base_dir).unwrap_or_else(|_| base_dir.clone()),
    );
    let (mut disk_total, mut disk_free) = (0u64, 0u64);
    let mut best_len = 0usize;
    for d in disks.list() {
        let mp = crate::routes::portal_routes::normalize_match_path(d.mount_point());
        if canon.starts_with(&mp) && mp.as_os_str().len() >= best_len {
            best_len = mp.as_os_str().len();
            disk_total = d.total_space();
            disk_free = d.available_space();
        } else if disk_total == 0 {
            disk_total = d.total_space();
            disk_free = d.available_space();
        }
    }
    let disk_used = disk_total.saturating_sub(disk_free);
    let disk_pct = if disk_total > 0 {
        ((disk_used as f64 / disk_total as f64) * 1000.0).round() / 10.0
    } else {
        0.0
    };

    let gb = 1024.0 * 1024.0 * 1024.0;
    let mut shares_out = Vec::new();
    for sh in state.db.list_shares().unwrap_or_default() {
        let rel = sh.path.replace('\\', "/").trim_matches('/').to_string();
        let target = if rel.is_empty() {
            base_dir.clone()
        } else {
            base_dir.join(&rel)
        };
        if !is_safe_path(&base_dir, &target) {
            continue;
        }
        let (used_b, f_cnt, partial) = scan_dir_bounded(&target, rel.is_empty());
        let quota_bytes = if sh.quota_gb > 0.0 {
            (sh.quota_gb * gb) as u64
        } else {
            0
        };
        let quota_pct = if quota_bytes > 0 {
            (((used_b as f64 / quota_bytes as f64) * 100.0).min(100.0) * 10.0).round() / 10.0
        } else {
            0.0
        };
        let disk_share_pct = if disk_total > 0 {
            ((used_b as f64 / disk_total as f64) * 10000.0).round() / 100.0
        } else {
            0.0
        };
        shares_out.push(json!({
            "id": sh.id,
            "name": sh.name,
            "path": if rel.is_empty() { "/".to_string() } else { format!("/{}", rel) },
            "bytes": used_b,
            "size_label": format_bytes(used_b),
            "file_count": f_cnt,
            "partial": partial,
            "quota_gb": sh.quota_gb,
            "quota_pct": quota_pct,
            "over_quota": quota_bytes > 0 && used_b >= quota_bytes,
            "disk_share_pct": disk_share_pct,
            "enable_samba": sh.enable_samba,
        }));
    }

    let (temp_b, temp_cnt, _) = scan_dir_bounded(&base_dir.join(".upload_temp"), false);
    let (trash_b, trash_cnt, _) = scan_dir_bounded(&base_dir.join(".trash"), false);

    (
        StatusCode::OK,
        Json(json!({
            "success": true,
            "base_directory": base_dir.to_string_lossy(),
            "disk": {
                "total_bytes": disk_total,
                "used_bytes": disk_used,
                "free_bytes": disk_free,
                "total_label": format_bytes(disk_total),
                "used_label": format_bytes(disk_used),
                "free_label": format_bytes(disk_free),
                "percent": disk_pct,
            },
            "shares": shares_out,
            "maintenance": {
                "temp_bytes": temp_b,
                "temp_label": format_bytes(temp_b),
                "temp_files": temp_cnt,
                "trash_bytes": trash_b,
                "trash_label": format_bytes(trash_b),
                "trash_items": trash_cnt,
            },
            "scanned_at": Local::now().format("%H:%M:%S").to_string(),
        })),
    )
}

#[derive(Debug, Deserialize)]
pub struct QuotaPayload {
    pub quota_gb: Option<f64>,
}

pub async fn api_set_share_quota(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(share_id): AxumPath<i64>,
    Json(payload): Json<QuotaPayload>,
) -> (StatusCode, Json<Value>) {
    if let Err(e) = require_admin_json(&state, &headers) {
        return e;
    }
    let q_gb = payload.quota_gb.unwrap_or(0.0);
    if !q_gb.is_finite() || !(0.0..=1_000_000.0).contains(&q_gb) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"success": false, "message": "Quota must be 0 (unlimited) or a positive GB value."})),
        );
    }
    let rounded = (q_gb * 100.0).round() / 100.0;
    match state.db.update_share(
        share_id,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        Some(rounded),
    ) {
        Ok(Some(sh)) => (
            StatusCode::OK,
            Json(json!({
                "success": true,
                "share": sh,
                "message": if rounded > 0.0 {
                    format!("Quota set to {} GB.", rounded)
                } else {
                    "Quota set to Unlimited.".to_string()
                },
            })),
        ),
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(json!({"success": false, "message": "Share not found."})),
        ),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"success": false, "message": e.to_string()})),
        ),
    }
}

#[derive(Debug, Deserialize)]
pub struct CleanupPayload {
    pub target: Option<String>,
}

pub async fn api_maintenance_cleanup(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(payload): Json<CleanupPayload>,
) -> (StatusCode, Json<Value>) {
    if let Err(e) = require_admin_json(&state, &headers) {
        return e;
    }
    let target = payload
        .target
        .unwrap_or_else(|| "temp".into())
        .trim()
        .to_lowercase();
    let base_dir = state.effective_storage_dir();
    let mut msgs = Vec::new();
    if target == "temp" || target == "all" {
        let tmp_dir = base_dir.join(".upload_temp");
        let mut cleaned = 0usize;
        if let Ok(rd) = std::fs::read_dir(&tmp_dir) {
            for e in rd.flatten() {
                let res = if e.path().is_dir() {
                    std::fs::remove_dir_all(e.path())
                } else {
                    std::fs::remove_file(e.path())
                };
                if res.is_ok() {
                    cleaned += 1;
                }
            }
        }
        msgs.push(format!("Cleaned {} temp upload item(s)", cleaned));
    }
    if target == "trash_expired" || target == "all" {
        let purged = crate::routes::files_routes::purge_expired_trash(&base_dir, 30);
        msgs.push(format!(
            "Purged {} expired Recycle Bin item(s) (>30 days)",
            purged
        ));
    }
    (
        StatusCode::OK,
        Json(json!({
            "success": true,
            "message": if msgs.is_empty() { "Nothing to clean.".to_string() } else { msgs.join("; ") },
        })),
    )
}

pub async fn api_nas_disks(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> (StatusCode, Json<Value>) {
    if let Err(e) = require_admin_json(&state, &headers) {
        return e;
    }
    let base_dir = state.effective_storage_dir();
    let (disk_list, targets) = crate::disks::inspect_host_disks(&base_dir);
    let (owner, _) = crate::samba::detect_dir_owner_group(&base_dir);
    let run_user = owner
        .or_else(|| std::env::var("USER").ok())
        .or_else(|| std::env::var("USERNAME").ok())
        .unwrap_or_else(|| "root".into());
    let can_auto_mount = crate::samba::is_linux_host()
        && (crate::samba::is_root_user() || crate::samba::has_passwordless_sudo());

    (
        StatusCode::OK,
        Json(json!({
            "success": true,
            "base_directory": base_dir.to_string_lossy(),
            "host_os": std::env::consts::OS,
            "run_user": run_user,
            "can_auto_mount": can_auto_mount,
            "disks": disk_list,
            "targets": targets,
        })),
    )
}

#[derive(Debug, Deserialize)]
pub struct DiskBindPayload {
    pub folder_name: Option<String>,
    pub disk_mount: Option<String>,
}

pub async fn api_nas_disk_bind_helper(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(payload): Json<DiskBindPayload>,
) -> (StatusCode, Json<Value>) {
    if let Err(e) = require_admin_json(&state, &headers) {
        return e;
    }
    let folder = payload.folder_name.unwrap_or_default().trim().to_string();
    let mount = payload.disk_mount.unwrap_or_default().trim().to_string();
    if !crate::disks::is_safe_disk_folder(&folder) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"success": false, "message": "Invalid folder name."})),
        );
    }
    if mount.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"success": false, "message": "Target disk mount is required."})),
        );
    }
    let base_dir = state.effective_storage_dir();
    let (owner, _) = crate::samba::detect_dir_owner_group(&base_dir);
    let run_user = owner.unwrap_or_else(|| "indra".into());
    let mut res = crate::disks::build_bind_mount_snippet(&mount, &base_dir, &folder, &run_user);
    if let Some(obj) = res.as_object_mut() {
        let can_auto_mount = crate::samba::is_linux_host()
            && (crate::samba::is_root_user() || crate::samba::has_passwordless_sudo());
        obj.entry("can_auto_mount").or_insert(json!(can_auto_mount));
    }
    (StatusCode::OK, Json(res))
}

pub async fn api_nas_disk_bind_apply(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(payload): Json<DiskBindPayload>,
) -> (StatusCode, Json<Value>) {
    if let Err(e) = require_admin_json(&state, &headers) {
        return e;
    }
    let folder = payload.folder_name.unwrap_or_default().trim().to_string();
    let mount = payload.disk_mount.unwrap_or_default().trim().to_string();
    let base_dir = state.effective_storage_dir();
    let res = tokio::task::spawn_blocking(move || {
        crate::disks::apply_linux_bind_mount(&mount, &base_dir, &folder)
    })
    .await
    .unwrap_or_else(|e| json!({"success": false, "message": e.to_string()}));
    let status = if res["success"].as_bool().unwrap_or(false) {
        StatusCode::OK
    } else {
        StatusCode::BAD_REQUEST
    };
    (status, Json(res))
}

#[derive(Debug, Deserialize)]
pub struct DiskMigratePayload {
    pub direction: Option<String>,
    pub disk_mount: Option<String>,
    pub folder_name: Option<String>,
}

pub async fn api_nas_disk_migrate_start(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(payload): Json<DiskMigratePayload>,
) -> (StatusCode, Json<Value>) {
    if let Err(e) = require_admin_json(&state, &headers) {
        return e;
    }
    let dir = payload.direction.unwrap_or_else(|| "to_disk".into());
    let mount = payload.disk_mount.unwrap_or_default().trim().to_string();
    let folder = payload.folder_name.unwrap_or_default().trim().to_string();
    let res = crate::disks::start_migration_job(
        state.migrations.clone(),
        dir,
        mount,
        state.effective_storage_dir(),
        folder,
    );
    let status = if res["success"].as_bool().unwrap_or(false) {
        StatusCode::OK
    } else {
        StatusCode::BAD_REQUEST
    };
    (status, Json(res))
}

pub async fn api_nas_disk_migrate_status(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(job_id): AxumPath<String>,
) -> (StatusCode, Json<Value>) {
    if let Err(e) = require_admin_json(&state, &headers) {
        return e;
    }
    match state.migrations.get(&job_id) {
        Some(job) => (
            StatusCode::OK,
            Json(json!({
                "success": true,
                "status": job.state,
                "stage": job.step,
                "percent": job.percent,
                "message": job.message,
                "files_done": 0,
                "files_total": 0,
                "bytes_done": job.copied_bytes,
                "bytes_total": job.total_bytes,
                "bytes_done_label": format_bytes(job.copied_bytes),
                "bytes_total_label": format_bytes(job.total_bytes),
                "commands": "",
                "job": job,
            })),
        ),
        None => (
            StatusCode::NOT_FOUND,
            Json(json!({"success": false, "message": "Migration job not found."})),
        ),
    }
}

pub async fn api_samba_state(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> (StatusCode, Json<Value>) {
    if let Err(e) = require_admin_json(&state, &headers) {
        return e;
    }
    let base_dir = state.effective_storage_dir();
    let env = crate::samba::get_samba_environment(crate::samba::DEFAULT_SMB_CONF);
    let users = state.db.list_users().unwrap_or_default();
    let shares = state.db.list_shares().unwrap_or_default();

    let smb_user_set: std::collections::HashSet<String> = env["smb_users"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(|s| s.to_lowercase()))
                .collect()
        })
        .unwrap_or_default();
    let primary_ip = env["lan_ips"]
        .as_array()
        .and_then(|a| a.first())
        .and_then(|v| v.as_str())
        .unwrap_or("127.0.0.1");

    let enriched_shares: Vec<Value> = shares
        .iter()
        .map(|sh| {
            let (valid_u, write_u) = crate::samba::compute_share_smb_acl(&state.db, sh, &users);
            let (d_kind, d_mount, d_dev) = crate::disks::resolve_share_disk(&base_dir, &sh.path);
            let mut v = serde_json::to_value(sh).unwrap_or_else(|_| json!({}));
            if let Some(obj) = v.as_object_mut() {
                obj.insert("valid_users".into(), json!(valid_u));
                obj.insert("write_users".into(), json!(write_u));
                obj.insert("disk_kind".into(), json!(d_kind));
                obj.insert("disk_mount".into(), json!(d_mount));
                obj.insert("disk_device".into(), json!(d_dev));
                obj.insert("unc_windows".into(), json!(format!("\\\\{}\\{}", primary_ip, sh.name)));
                obj.insert("unc_macos".into(), json!(format!("smb://{}/{}", primary_ip, sh.name)));
            }
            v
        })
        .collect();

    let enriched_users: Vec<Value> = users
        .iter()
        .map(|u| {
            let mut v = serde_json::to_value(u).unwrap_or_else(|_| json!({}));
            if let Some(obj) = v.as_object_mut() {
                obj.insert("in_samba".into(), json!(smb_user_set.contains(&u.username.to_lowercase())));
            }
            v
        })
        .collect();

    #[cfg(windows)]
    let (managed_preview, live_smb_conf) = {
        let win_shares = crate::samba::build_windows_shares_payload(&state.db, &shares, &users, &base_dir);
        let web_port: u16 = state
            .db
            .get_setting("port", "5000")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(5000);
        (
            crate::windows_smb::render_windows_smb_preview(&win_shares, web_port),
            crate::windows_smb::list_live_windows_shares_summary(),
        )
    };
    #[cfg(not(windows))]
    let (managed_preview, live_smb_conf) = (
        crate::samba::render_managed_block(&state.db, &shares, &users, &base_dir),
        std::fs::read_to_string(crate::samba::DEFAULT_SMB_CONF).unwrap_or_default(),
    );
    let root_folders: Vec<String> = std::fs::read_dir(&base_dir)
        .map(|rd| {
            rd.flatten()
                .filter_map(|e| {
                    let name = e.file_name().to_string_lossy().to_string();
                    if !name.starts_with('.') && e.file_type().ok()?.is_dir() {
                        Some(name)
                    } else {
                        None
                    }
                })
                .collect()
        })
        .unwrap_or_default();

    (
        StatusCode::OK,
        Json(json!({
            "success": true,
            "env": env,
            "shares": enriched_shares,
            "users": enriched_users,
            "managed_preview": managed_preview,
            "live_smb_conf": live_smb_conf,
            "root_folders": root_folders,
            "base_directory": base_dir.to_string_lossy(),
        })),
    )
}

pub async fn api_samba_validate(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> (StatusCode, Json<Value>) {
    if let Err(e) = require_admin_json(&state, &headers) {
        return e;
    }
    let base_dir = state.effective_storage_dir();
    let shares = state.db.list_shares().unwrap_or_default();
    let users = state.db.list_users().unwrap_or_default();
    let existing = std::fs::read_to_string(crate::samba::DEFAULT_SMB_CONF).unwrap_or_default();
    let managed = crate::samba::render_managed_block(&state.db, &shares, &users, &base_dir);
    let merged = crate::samba::merge_managed_block(&existing, &managed);
    let (ok, output) = crate::samba::validate_smb_conf_text(&merged);
    (
        if ok { StatusCode::OK } else { StatusCode::BAD_REQUEST },
        Json(json!({
            "success": ok,
            "output": output,
            "managed_preview": managed,
        })),
    )
}

pub async fn api_samba_apply(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> (StatusCode, Json<Value>) {
    if let Err(e) = require_admin_json(&state, &headers) {
        return e;
    }
    let db = state.db.clone();
    let base_dir = state.effective_storage_dir();
    let res = tokio::task::spawn_blocking(move || {
        let shares = db.list_shares().unwrap_or_default();
        let users = db.list_users().unwrap_or_default();
        crate::samba::apply_smb_config(
            &db,
            &shares,
            &users,
            &base_dir,
            crate::samba::DEFAULT_SMB_CONF,
            false,
        )
    })
    .await
    .unwrap_or_else(|e| json!({"success": false, "message": format!("Apply task failed: {}", e)}));
    let status = if res["success"].as_bool().unwrap_or(false) {
        StatusCode::OK
    } else {
        StatusCode::BAD_REQUEST
    };
    (status, Json(res))
}

#[derive(Debug, Deserialize)]
pub struct SambaServicePayload {
    pub action: Option<String>,
}

pub async fn api_samba_service(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(payload): Json<SambaServicePayload>,
) -> (StatusCode, Json<Value>) {
    if let Err(e) = require_admin_json(&state, &headers) {
        return e;
    }
    let act = payload.action.clone().unwrap_or_default();
    let res = tokio::task::spawn_blocking(move || crate::samba::control_samba_service(&act))
        .await
        .unwrap_or_else(|e| {
            json!({"success": false, "message": format!("Service action failed: {}", e)})
        });
    let status = if res["success"].as_bool().unwrap_or(false) {
        StatusCode::OK
    } else {
        StatusCode::BAD_REQUEST
    };
    (status, Json(res))
}

#[derive(Debug, Deserialize)]
pub struct SambaUserPayload {
    pub username: Option<String>,
    pub password: Option<String>,
    pub enabled: Option<bool>,
}

pub async fn api_samba_sync_user(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(payload): Json<SambaUserPayload>,
) -> (StatusCode, Json<Value>) {
    if let Err(e) = require_admin_json(&state, &headers) {
        return e;
    }
    let uname = payload.username.clone().unwrap_or_default();
    let pw = payload.password.clone();
    let enabled = payload.enabled.unwrap_or(true);
    let mut res = tokio::task::spawn_blocking(move || {
        crate::samba::sync_samba_user(&uname, pw.as_deref(), enabled)
    })
    .await
    .unwrap_or_else(|e| json!({"success": false, "message": format!("Sync task failed: {}", e)}));

    if res["success"].as_bool().unwrap_or(false) && crate::samba::can_auto_sync_silently() {
        let db = state.db.clone();
        let base_dir = state.effective_storage_dir();
        let apply_res = tokio::task::spawn_blocking(move || {
            let shares = db.list_shares().unwrap_or_default();
            let users = db.list_users().unwrap_or_default();
            crate::samba::apply_smb_config(
                &db,
                &shares,
                &users,
                &base_dir,
                crate::samba::DEFAULT_SMB_CONF,
                false,
            )
        })
        .await;
        if let Ok(ar) = apply_res {
            if ar["success"].as_bool().unwrap_or(false) {
                if let Some(msg) = res["message"].as_str() {
                    res["message"] = json!(format!("{} Share ACLs updated automatically.", msg));
                }
            }
        }
    }

    let status = if res["success"].as_bool().unwrap_or(false) {
        StatusCode::OK
    } else {
        StatusCode::BAD_REQUEST
    };
    (status, Json(res))
}

pub async fn api_samba_remove_user(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(payload): Json<SambaUserPayload>,
) -> (StatusCode, Json<Value>) {
    if let Err(e) = require_admin_json(&state, &headers) {
        return e;
    }
    let uname = payload.username.clone().unwrap_or_default();
    let res = tokio::task::spawn_blocking(move || crate::samba::remove_samba_user(&uname))
        .await
        .unwrap_or_else(|e| json!({"success": false, "message": format!("Remove task failed: {}", e)}));

    if res["success"].as_bool().unwrap_or(false) {
        spawn_auto_smb_apply(&state);
    }

    let status = if res["success"].as_bool().unwrap_or(false) {
        StatusCode::OK
    } else {
        StatusCode::BAD_REQUEST
    };
    (status, Json(res))
}
