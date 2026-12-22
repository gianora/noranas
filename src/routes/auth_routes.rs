//! Authentication routes (`GET/POST /login`, `GET /logout`, `/toggle_edit_mode`, `/check_edit_mode_status`).

use axum::extract::{ConnectInfo, Query, State};
use axum::http::header::{LOCATION, SET_COOKIE, USER_AGENT};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use axum::{Form, Json};
use chrono::Datelike;
use minijinja::context;
use serde::Deserialize;
use serde_json::{json, Value};
use std::net::SocketAddr;
use uuid::Uuid;

use crate::auth::{
    build_clear_session_cookie, build_session_set_cookie, format_actor_label, is_admin_user,
    resolve_current_user, sign_session_id, verify_password,
};
use crate::AppState;

#[derive(Debug, Deserialize)]
pub struct LoginQuery {
    pub next: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct LoginForm {
    #[serde(default)]
    pub login_method: String,
    #[serde(default)]
    pub username: String,
    pub password: Option<String>,
    pub pin: Option<String>,
    pub otp: Option<String>,
}

pub(crate) fn extract_client_ip(headers: &HeaderMap, peer: SocketAddr) -> String {
    // Only trust X-Forwarded-For when arriving from a local reverse proxy (loopback)
    // or when explicitly enabled via NORANAS_TRUST_PROXY=1; prevents rate-limit bypass!
    let trust_proxy = peer.ip().is_loopback()
        || std::env::var("NORANAS_TRUST_PROXY").unwrap_or_default() == "1";
    if trust_proxy {
        if let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
            if let Some(first) = xff.split(',').next().map(str::trim) {
                if !first.is_empty() && first.parse::<std::net::IpAddr>().is_ok() {
                    return first.to_string();
                }
            }
        }
    }
    peer.ip().to_string()
}

fn escape_telegram_html(raw: &str) -> String {
    raw.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

fn sanitize_next_url(raw: Option<&str>) -> String {
    match raw {
        Some(url)
            if url.starts_with('/')
                && url != "/"
                && !url.starts_with("//")
                && !url.contains('\\') =>
        {
            url.to_string()
        }
        _ => "/portal".to_string(),
    }
}

fn render_login(
    state: &AppState,
    status: StatusCode,
    flashes: Vec<(String, String)>,
) -> Response {
    let year = chrono::Local::now().year();
    let wallpaper_version = state
        .db
        .get_setting("wallpaper_version", "1")
        .unwrap_or_else(|_| "1".to_string());

    match state.templates.get_template("login.html") {
        Ok(tpl) => match tpl.render(context! {
            current_year => year,
            wallpaper_version => wallpaper_version,
            _flashes => flashes,
        }) {
            Ok(rendered) => (status, Html(rendered)).into_response(),
            Err(err) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("Template render error: {}", err),
            )
                .into_response(),
        },
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("Template load error: {}", err),
        )
            .into_response(),
    }
}

pub async fn login_get(State(state): State<AppState>) -> Response {
    render_login(&state, StatusCode::OK, Vec::new())
}

pub async fn login_post(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Query(query): Query<LoginQuery>,
    headers: HeaderMap,
    Form(form): Form<LoginForm>,
) -> Response {
    let client_ip = extract_client_ip(&headers, peer);
    let user_agent = headers
        .get(USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("Unknown Browser");

    if let Err(retry_after) = state.rate_limiter.check("login", &client_ip) {
        return render_login(
            &state,
            StatusCode::TOO_MANY_REQUESTS,
            vec![(
                "danger".into(),
                format!(
                    "Too many failed login attempts. Please wait {} seconds.",
                    retry_after
                ),
            )],
        );
    }

    if form.login_method == "telegram" {
        let otp_in = form.otp.unwrap_or_default();
        match state.otp_store.verify(&client_ip, &otp_in) {
            Ok(()) => {
                state.rate_limiter.clear("login", &client_ip);
                state.rate_limiter.clear("login_user", "admin");
                if let Some(admin_u) = state.db.get_user_by_username("admin").ok().flatten() {
                    let sid = Uuid::new_v4().simple().to_string();
                    let _ = state.db.register_web_session(
                        &sid,
                        admin_u.id,
                        &admin_u.username,
                        &client_ip,
                        user_agent,
                    );
                    state.edit_mode.set(&sid, true);
                    let _ = state.db.log_audit_event(
                        "LOGIN",
                        "admin",
                        &client_ip,
                        "NAS Portal",
                        "Admin Telegram OTP [rush]",
                        "success",
                    );
                    crate::telegram::notify_login_async(
                        state.db.clone(),
                        "SUCCESS (Admin Telegram OTP)".into(),
                        client_ip,
                        user_agent.to_string(),
                    );
                    let signed = sign_session_id(&state.secret_key, &sid);
                    let next_url = sanitize_next_url(query.next.as_deref());
                    let mut resp = Response::new(axum::body::Body::empty());
                    *resp.status_mut() = StatusCode::SEE_OTHER;
                    if let Ok(loc) = HeaderValue::from_str(&next_url) {
                        resp.headers_mut().insert(LOCATION, loc);
                    }
                    if let Ok(cookie) = HeaderValue::from_str(&build_session_set_cookie(&signed)) {
                        resp.headers_mut().insert(SET_COOKIE, cookie);
                    }
                    return resp;
                }
            }
            Err(err_msg) => {
                state.rate_limiter.record_failure("login", &client_ip);
                let _ = state.db.log_audit_event(
                    "LOGIN",
                    "guest",
                    &client_ip,
                    "NAS Portal",
                    "Failed Telegram OTP [rush]",
                    "failed",
                );
                return render_login(
                    &state,
                    StatusCode::UNAUTHORIZED,
                    vec![("danger".into(), err_msg.to_string())],
                );
            }
        }
    }

    let username_in = {
        let raw = form.username.trim().to_lowercase();
        if raw.is_empty() {
            "admin".to_string()
        } else {
            raw
        }
    };
    let password_in = form.password.or(form.pin).unwrap_or_default();

    if let Err(retry_user) = state.rate_limiter.check("login_user", &username_in) {
        return render_login(
            &state,
            StatusCode::TOO_MANY_REQUESTS,
            vec![(
                "danger".into(),
                format!(
                    "Too many failed login attempts for this account. Please wait {} seconds.",
                    retry_user
                ),
            )],
        );
    }

    let login_pin = state
        .db
        .get_setting("login_pin", "")
        .unwrap_or_default();

    let user_opt = state.db.get_user_by_username(&username_in).ok().flatten();

    if let Some(user_rec) = user_opt {
        if !user_rec.is_active {
            let _ = state.db.log_audit_event(
                "LOGIN",
                &username_in,
                &client_ip,
                "NAS Portal",
                &format!("Suspended user: {}", username_in),
                "failed",
            );
        }

        let pw_ok = user_rec.is_active
            && (verify_password(&password_in, &user_rec.password_hash)
                || (username_in == "admin"
                    && !login_pin.trim().is_empty()
                    && verify_password(&password_in, &login_pin)));

        if pw_ok {
            state.rate_limiter.clear("login", &client_ip);
            state.rate_limiter.clear("login_user", &username_in);

            let sid = Uuid::new_v4().simple().to_string();
            let _ = state.db.register_web_session(
                &sid,
                user_rec.id,
                &user_rec.username,
                &client_ip,
                user_agent,
            );
            state.edit_mode.set(&sid, user_rec.role == "admin");

            let actor = format_actor_label(&user_rec);
            let _ = state.db.log_audit_event(
                "LOGIN",
                &actor,
                &client_ip,
                "NAS Portal",
                &format!("Account login ({}) [rush]", user_rec.role),
                "success",
            );
            crate::telegram::notify_login_async(
                state.db.clone(),
                format!("SUCCESS ({})", user_rec.username),
                client_ip,
                user_agent.to_string(),
            );

            let signed = sign_session_id(&state.secret_key, &sid);
            let next_url = sanitize_next_url(query.next.as_deref());

            let mut resp = Response::new(axum::body::Body::empty());
            *resp.status_mut() = StatusCode::SEE_OTHER;
            if let Ok(loc) = HeaderValue::from_str(&next_url) {
                resp.headers_mut().insert(LOCATION, loc);
            }
            if let Ok(cookie) = HeaderValue::from_str(&build_session_set_cookie(&signed)) {
                resp.headers_mut().insert(SET_COOKIE, cookie);
            }
            return resp;
        }
    }

    let locked_ip = state.rate_limiter.record_failure("login", &client_ip);
    let locked_u = state
        .rate_limiter
        .record_failure("login_user", &username_in);
    let details = format!(
        "Failed login ({}){}",
        username_in,
        if locked_ip || locked_u { " (locked)" } else { "" }
    );
    let _ = state.db.log_audit_event(
        "LOGIN",
        "guest",
        &client_ip,
        "NAS Portal",
        &details,
        "failed",
    );

    render_login(
        &state,
        StatusCode::UNAUTHORIZED,
        vec![(
            "danger".into(),
            "Access denied: Invalid username or password.".into(),
        )],
    )
}

pub async fn logout(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Some((user, sid)) =
        resolve_current_user(&state.db, &state.secret_key, &state.touch_cache, &headers)
    {
        let _ = state.db.revoke_web_session(&sid);
        state.edit_mode.remove(&sid);
        let _ = state.db.log_audit_event(
            "LOGOUT",
            &format_actor_label(&user),
            "",
            "Web Dashboard",
            "Session ended [rush]",
            "success",
        );
    }
    let mut resp = Response::new(axum::body::Body::empty());
    *resp.status_mut() = StatusCode::SEE_OTHER;
    resp.headers_mut()
        .insert(LOCATION, HeaderValue::from_static("/login"));
    if let Ok(cookie) = HeaderValue::from_str(&build_clear_session_cookie()) {
        resp.headers_mut().insert(SET_COOKIE, cookie);
    }
    resp
}

#[derive(Debug, Deserialize)]
pub struct ToggleEditPayload {
    pub action: Option<String>,
    pub pin: Option<String>,
}

pub async fn toggle_edit_mode(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(payload): Json<ToggleEditPayload>,
) -> (StatusCode, Json<Value>) {
    let Some((user, sid)) =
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
            Json(json!({"success": false, "message": "Only administrators use Edit Mode PIN."})),
        );
    }

    let action = payload.action.unwrap_or_default();
    let client_ip = extract_client_ip(&headers, peer);
    match action.as_str() {
        "activate" => {
            if let Err(retry) = state.rate_limiter.check("edit_pin", &client_ip) {
                return (
                    StatusCode::TOO_MANY_REQUESTS,
                    Json(json!({"success": false, "message": format!("Too many failed PIN attempts. Retry in {}s.", retry)})),
                );
            }
            let edit_pin = state
                .db
                .get_setting("edit_pin", "")
                .unwrap_or_default();
            if verify_password(payload.pin.as_deref().unwrap_or(""), &edit_pin) {
                state.rate_limiter.clear("edit_pin", &client_ip);
                state.edit_mode.set(&sid, true);
                (StatusCode::OK, Json(json!({"success": true})))
            } else {
                state.rate_limiter.record_failure("edit_pin", &client_ip);
                state.edit_mode.set(&sid, false);
                (
                    StatusCode::FORBIDDEN,
                    Json(json!({"success": false, "message": "Incorrect PIN."})),
                )
            }
        }
        "deactivate" => {
            state.edit_mode.set(&sid, false);
            (StatusCode::OK, Json(json!({"success": true})))
        }
        _ => (
            StatusCode::BAD_REQUEST,
            Json(json!({"success": false, "message": "Invalid action."})),
        ),
    }
}

pub async fn check_edit_mode_status(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> (StatusCode, Json<Value>) {
    let Some((_user, sid)) =
        resolve_current_user(&state.db, &state.secret_key, &state.touch_cache, &headers)
    else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"active": false})),
        );
    };
    (
        StatusCode::OK,
        Json(json!({"active": state.edit_mode.is_active(&sid)})),
    )
}

pub async fn request_telegram_otp(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> (StatusCode, Json<Value>) {
    let tg_enabled = state
        .db
        .get_setting("tg_enabled", "false")
        .unwrap_or_default()
        .eq_ignore_ascii_case("true");
    let token = state.db.get_setting("tg_bot_token", "").unwrap_or_default();
    let chat_id = state.db.get_setting("tg_chat_id", "").unwrap_or_default();
    if !tg_enabled || token.trim().is_empty() || chat_id.trim().is_empty() {
        return (
            StatusCode::OK,
            Json(json!({
                "success": false,
                "message": "Telegram login is not configured on the server.",
            })),
        );
    }

    let client_ip = extract_client_ip(&headers, peer);
    if let Err(retry) = state.rate_limiter.check("tg_otp", &client_ip) {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Json(json!({
                "success": false,
                "message": format!("Too many OTP requests. Please wait {} seconds.", retry),
            })),
        );
    }

    let code = match state.otp_store.generate(&client_ip) {
        Ok(c) => c,
        Err(wait) => {
            return (
                StatusCode::TOO_MANY_REQUESTS,
                Json(json!({
                    "success": false,
                    "message": format!("Please wait {} seconds before requesting a new code.", wait),
                })),
            );
        }
    };
    state.rate_limiter.record_failure("tg_otp", &client_ip);

    let ua = headers
        .get(USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("Unknown Browser");
    let ua_safe = escape_telegram_html(&ua.chars().take(100).collect::<String>());
    let ip_safe = escape_telegram_html(&client_ip);
    let msg = format!(
        "<b>NoraNAS Login OTP</b>\nCode: <code>{}</code>\nValid for 5 minutes.\nIP: <code>{}</code>\nDevice: <code>{}</code>",
        code,
        ip_safe,
        ua_safe
    );

    if crate::telegram::send_telegram_html(&state.db, &msg).await {
        (
            StatusCode::OK,
            Json(json!({"success": true, "message": "OTP has been sent to your Telegram bot."})),
        )
    } else {
        (
            StatusCode::OK,
            Json(json!({"success": false, "message": "Failed to send OTP. Please check Telegram Bot settings."})),
        )
    }
}
