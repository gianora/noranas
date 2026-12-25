//! Interactive two-way Telegram bot (long polling) — Rust port of the legacy engine.
//!
//! Commands: /start /menu /help, /uploadlink, /sharelink (/share), /links,
//! /resetlinks, /status, /cleanup, /seturl. Supports inline keyboard browsing,
//! callback queries, link revoke/cleanup/reset and public base URL updates.

use crate::auth::is_safe_path;
use crate::routes::files_routes::{format_bytes, has_hidden_segment, is_allowed_extension};
use crate::routes::links_routes::{
    compute_share_status, compute_upload_status, fmt_unix, load_share_links, load_upload_links,
    with_share_links_mut, with_upload_links_mut, ShareLinkRecord, UploadLinkRecord,
};
use crate::AppState;
use chrono::Local;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::Cursor;
use std::path::Path;
use std::time::Duration;
use uuid::Uuid;

#[derive(Clone, Debug)]
struct DirEntry {
    name: String,
    rel_path: String,
    is_dir: bool,
    size_str: String,
}

#[derive(Clone, Debug)]
struct BrowseState {
    mode: String,
    cwd: String,
    entries: Vec<DirEntry>,
    page: usize,
}

struct BotRuntime {
    state: AppState,
    client: reqwest::Client,
    api_base: String,
    offset: i64,
    token: String,
    chat_ids: Vec<String>,
    enabled: bool,
    webhook_cleared_for: Option<String>,
    browse: HashMap<String, BrowseState>,
    selected: HashMap<String, String>,
}

/// Spawn the Telegram long-polling engine on a dedicated background thread.
pub fn spawn_bot_poller(state: AppState) {
    let _ = std::thread::Builder::new()
        .name("TelegramBotPoller".to_string())
        .spawn(move || {
            let rt = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(e) => {
                    tracing::warn!("Telegram bot runtime failed: {}", e);
                    return;
                }
            };
            rt.block_on(run_bot_loop(state));
        });
}

pub async fn run_bot_loop(state: AppState) {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(45))
        .build()
        .unwrap_or_else(|_| reqwest::Client::new());
    let mut bot = BotRuntime {
        state,
        client,
        api_base: "https://api.telegram.org".to_string(),
        offset: 0,
        token: String::new(),
        chat_ids: Vec::new(),
        enabled: false,
        webhook_cleared_for: None,
        browse: HashMap::new(),
        selected: HashMap::new(),
    };
    loop {
        bot.refresh_settings();
        if !bot.enabled || bot.token.is_empty() || bot.chat_ids.is_empty() {
            tokio::time::sleep(Duration::from_secs(5)).await;
            continue;
        }
        if bot.webhook_cleared_for.as_deref() != Some(bot.token.as_str()) {
            bot.offset = 0;
            bot.browse.clear();
            bot.selected.clear();
            let _ = bot
                .call("deleteWebhook", json!({"drop_pending_updates": false}))
                .await;
            bot.webhook_cleared_for = Some(bot.token.clone());
            tracing::info!("Telegram interactive bot polling active.");
        }
        let timeout = Some(Duration::from_secs(35));
        let payload = json!({
            "offset": bot.offset,
            "timeout": 25,
            "allowed_updates": ["message", "callback_query"]
        });
        let resp = bot.call_with_timeout("getUpdates", payload, timeout).await;
        let Some(resp) = resp else {
            tokio::time::sleep(Duration::from_secs(5)).await;
            continue;
        };
        if resp["ok"].as_bool() != Some(true) {
            tokio::time::sleep(Duration::from_secs(5)).await;
            continue;
        }
        if let Some(updates) = resp["result"].as_array() {
            for upd in updates {
                let uid = upd["update_id"].as_i64().unwrap_or(0);
                if uid >= bot.offset {
                    bot.offset = uid + 1;
                }
                if let Err(e) = bot.handle_update(upd).await {
                    tracing::warn!("Telegram update error: {}", e);
                }
            }
        }
    }
}

impl BotRuntime {
    fn refresh_settings(&mut self) {
        let enabled = self
            .state
            .db
            .get_setting("tg_enabled", "false")
            .unwrap_or_default()
            .eq_ignore_ascii_case("true");
        let token = self
            .state
            .db
            .get_setting("tg_bot_token", "")
            .unwrap_or_default()
            .trim()
            .to_string();
        let raw = self
            .state
            .db
            .get_setting("tg_chat_id", "")
            .unwrap_or_default();
        let chat_ids: Vec<String> = raw
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        self.enabled = enabled && !token.is_empty() && !chat_ids.is_empty();
        self.token = token;
        self.chat_ids = chat_ids;
    }

    async fn call(&self, method: &str, payload: Value) -> Option<Value> {
        self.call_with_timeout(method, payload, None).await
    }

    async fn call_multipart(&self, method: &str, form: reqwest::multipart::Form) -> Option<Value> {
        if self.token.is_empty() {
            return None;
        }
        let url = format!("{}/bot{}/{}", self.api_base, self.token, method);
        match self.client.post(&url).multipart(form).send().await {
            Ok(resp) => match resp.json::<Value>().await {
                Ok(v) => {
                    if v["ok"].as_bool() != Some(true) {
                        tracing::warn!("Telegram API {} error: {}", method, v);
                    }
                    Some(v)
                }
                Err(e) => {
                    tracing::warn!("Telegram API {} invalid JSON: {}", method, e);
                    None
                }
            },
            Err(e) => {
                tracing::warn!("Telegram API {} request failed: {}", method, e);
                None
            }
        }
    }

    async fn call_with_timeout(
        &self,
        method: &str,
        payload: Value,
        timeout: Option<Duration>,
    ) -> Option<Value> {
        if self.token.is_empty() {
            return None;
        }
        let url = format!("{}/bot{}/{}", self.api_base, self.token, method);
        let mut req = self.client.post(&url).json(&payload);
        if let Some(t) = timeout {
            req = req.timeout(t);
        }
        match req.send().await {
            Ok(resp) => match resp.json::<Value>().await {
                Ok(v) => {
                    if v["ok"].as_bool() != Some(true) {
                        tracing::warn!("Telegram API {} error: {}", method, v);
                    }
                    Some(v)
                }
                Err(e) => {
                    tracing::warn!("Telegram API {} invalid JSON: {}", method, e);
                    None
                }
            },
            Err(e) => {
                tracing::warn!("Telegram API {} request failed: {}", method, e);
                None
            }
        }
    }

    fn is_authorized(&self, chat_id: &str) -> bool {
        self.chat_ids.iter().any(|c| c == chat_id)
    }

    async fn send_message(&self, chat_id: &str, text: &str, markup: Option<Value>) -> bool {
        let mut payload = json!({
            "chat_id": chat_value(chat_id),
            "text": text,
            "parse_mode": "HTML",
            "disable_web_page_preview": true
        });
        if let Some(m) = markup {
            payload["reply_markup"] = m;
        }
        self.call("sendMessage", payload)
            .await
            .as_ref()
            .and_then(|v| v["ok"].as_bool())
            .unwrap_or(false)
    }

    async fn send_qr_or_message(&self, chat_id: &str, qr_data: &str, caption: &str, markup: Value) {
        if let Some(png) = generate_qr_png(qr_data) {
            let chat_str = chat_id.to_string();
            let part = reqwest::multipart::Part::bytes(png)
                .file_name("qr.png")
                .mime_str("image/png");
            if let Ok(part) = part {
                let form = reqwest::multipart::Form::new()
                    .text("chat_id", chat_str)
                    .text("caption", caption.to_string())
                    .text("parse_mode", "HTML")
                    .text("reply_markup", markup.to_string())
                    .part("photo", part);
                if let Some(res) = self.call_multipart("sendPhoto", form).await {
                    if res["ok"].as_bool() == Some(true) {
                        return;
                    }
                }
            }
        }
        self.send_message(chat_id, caption, Some(markup)).await;
    }

    async fn handle_update(&mut self, update: &Value) -> Result<(), String> {
        if let Some(msg) = update.get("message") {
            let Some(chat_id) = extract_chat_id(msg) else {
                return Ok(());
            };
            if !self.is_authorized(&chat_id) {
                tracing::warn!("Unauthorized Telegram command attempt from chat_id={}", chat_id);
                return Ok(());
            }
            let text = msg["text"].as_str().unwrap_or("").trim();
            if text.is_empty() {
                return Ok(());
            }
            self.handle_message(&chat_id, text).await;
        } else if let Some(cb) = update.get("callback_query") {
            self.handle_callback(cb).await;
        }
        Ok(())
    }

    async fn handle_message(&mut self, chat_id: &str, text: &str) {
        let parts: Vec<&str> = text.split_whitespace().collect();
        let cmd = parts
            .first()
            .map(|s| s.split('@').next().unwrap_or("").to_lowercase())
            .unwrap_or_default();
        match cmd.as_str() {
            "/start" | "/menu" | "/help" => {
                let (body, markup) = build_main_menu();
                self.send_message(chat_id, &body, Some(markup)).await;
            }
            "/uploadlink" => {
                if parts.len() >= 2 {
                    let raw_folder = if matches!(parts[1], "/" | "root" | ".") {
                        ""
                    } else {
                        parts[1].trim_matches('/')
                    };
                    let dur = parts.get(2).copied().unwrap_or("24h");
                    self.send_upload_link_result(chat_id, raw_folder, dur).await;
                } else {
                    let (body, markup) = self.build_browser_menu(chat_id, "upload", "", 0);
                    self.send_message(chat_id, &body, Some(markup)).await;
                }
            }
            "/share" | "/sharelink" => {
                if parts.len() >= 2 {
                    let raw_target = parts[1].trim_matches('/');
                    let dur = parts.get(2).copied().unwrap_or("24h");
                    let max_dl = parts
                        .get(3)
                        .and_then(|s| s.parse::<i64>().ok())
                        .unwrap_or(0)
                        .max(0);
                    self.send_share_link_result(chat_id, raw_target, dur, max_dl)
                        .await;
                } else {
                    let (body, markup) = self.build_browser_menu(chat_id, "share", "", 0);
                    self.send_message(chat_id, &body, Some(markup)).await;
                }
            }
            "/links" => {
                let (body, markup) = self.build_links_menu();
                self.send_message(chat_id, &body, Some(markup)).await;
            }
            "/resetlinks" => {
                let (body, markup) = self.build_reset_confirm();
                self.send_message(chat_id, &body, Some(markup)).await;
            }
            "/status" => {
                let (body, markup) = self.build_status_text();
                self.send_message(chat_id, &body, Some(markup)).await;
            }
            "/cleanup" => {
                let (body, markup) = self.build_cleanup_menu();
                self.send_message(chat_id, &body, Some(markup)).await;
            }
            "/seturl" => {
                let raw_url = parts.get(1).copied().unwrap_or("").trim();
                let url_host = raw_url
                    .strip_prefix("http://")
                    .or_else(|| raw_url.strip_prefix("https://"))
                    .and_then(|rest| rest.split(['/', '?', '#']).next())
                    .unwrap_or("");
                let valid_url = !url_host.is_empty()
                    && !raw_url.chars().any(|c| c.is_control() || matches!(c, '<' | '>' | '"' | '\''));
                if !valid_url {
                    let body = format!(
                        "⚠️ Format: <code>/seturl https://domain-anda.com</code>\nURL saat ini: <code>{}</code>",
                        html_escape(&base_url(&self.state))
                    );
                    self.send_message(chat_id, &body, None).await;
                } else {
                    let new_url = raw_url.trim_end_matches('/');
                    let _ = self.state.db.set_setting("public_base_url", new_url);
                    let body = format!(
                        "✅ Public Base URL diperbarui menjadi:\n<code>{}</code>",
                        html_escape(new_url)
                    );
                    self.send_message(chat_id, &body, None).await;
                }
            }
            _ => {
                let body = "Perintah tidak dikenal. Kirim /start untuk membuka menu.";
                self.send_message(chat_id, body, None).await;
            }
        }
    }

    async fn handle_callback(&mut self, cb: &Value) {
        let cb_id = cb["id"].as_str().unwrap_or("");
        let data = cb["data"].as_str().unwrap_or("");
        let msg = cb.get("message").cloned().unwrap_or(Value::Null);
        let Some(chat_id) = extract_chat_id(&msg) else {
            return;
        };
        if !self.is_authorized(&chat_id) {
            let _ = self
                .call(
                    "answerCallbackQuery",
                    json!({"callback_query_id": cb_id, "text": "Unauthorized.", "show_alert": true}),
                )
                .await;
            return;
        }
        let _ = self
            .call(
                "answerCallbackQuery",
                json!({"callback_query_id": cb_id}),
            )
            .await;

        let target = match data {
            "main_menu" => {
                let (body, markup) = build_main_menu();
                Some((body, markup))
            }
            "upl_menu" => {
                let (body, markup) = self.build_browser_menu(&chat_id, "upload", "", 0);
                Some((body, markup))
            }
            "shr_menu" => {
                let (body, markup) = self.build_browser_menu(&chat_id, "share", "", 0);
                Some((body, markup))
            }
            "upl_back" => {
                let st = self.browse.get(&chat_id).cloned();
                let (cwd, page) = st
                    .map(|s| (s.cwd, s.page))
                    .unwrap_or_else(|| (String::new(), 0));
                Some(self.build_browser_menu(&chat_id, "upload", &cwd, page))
            }
            "shr_back" => {
                let st = self.browse.get(&chat_id).cloned();
                let (cwd, page) = st
                    .map(|s| (s.cwd, s.page))
                    .unwrap_or_else(|| (String::new(), 0));
                Some(self.build_browser_menu(&chat_id, "share", &cwd, page))
            }
            "br_up" => {
                if let Some(st) = self.browse.get(&chat_id).cloned() {
                    let parent = st
                        .cwd
                        .rsplit_once('/')
                        .map(|(p, _)| p.to_string())
                        .unwrap_or_default();
                    Some(self.build_browser_menu(&chat_id, &st.mode, &parent, 0))
                } else {
                    Some(build_main_menu())
                }
            }
            "br_pick_dir" => {
                if let Some(st) = self.browse.get(&chat_id).cloned() {
                    self.selected.insert(chat_id.clone(), st.cwd.clone());
                    Some(build_expiry_menu(&st.cwd, &st.mode))
                } else {
                    Some(build_main_menu())
                }
            }
            "br_noop" => None,
            "links_menu" => Some(self.build_links_menu()),
            "reset_all_confirm" => Some(self.build_reset_confirm()),
            "reset_all_exec" => {
                let u_total = with_upload_links_mut(&self.state, |links| {
                    let n = links.len();
                    if n > 0 {
                        links.clear();
                        (true, n)
                    } else {
                        (false, 0)
                    }
                });
                let s_total = with_share_links_mut(&self.state, |links| {
                    let n = links.len();
                    if n > 0 {
                        links.clear();
                        (true, n)
                    } else {
                        (false, 0)
                    }
                });
                let msg_text = format!(
                    "🗑️ <b>Semua link berhasil di-reset!</b>\nDimatikan: <b>{}</b> upload link &amp; <b>{}</b> share link (termasuk Unlimited).",
                    u_total, s_total
                );
                self.send_message(&chat_id, &msg_text, None).await;
                Some(self.build_links_menu())
            }
            "purge_links" => {
                let removed_u = with_upload_links_mut(&self.state, |uploads| {
                    let before_u = uploads.len();
                    uploads.retain(|_, v| compute_upload_status(v) == "active");
                    let removed = before_u.saturating_sub(uploads.len());
                    (removed > 0, removed)
                });
                let removed_s = with_share_links_mut(&self.state, |shares| {
                    let before_s = shares.len();
                    shares.retain(|_, v| compute_share_status(v) == "active");
                    let removed = before_s.saturating_sub(shares.len());
                    (removed > 0, removed)
                });
                let msg_text = format!(
                    "🧹 Dibersihkan: <b>{}</b> upload link &amp; <b>{}</b> share link yang sudah expired/terpakai.",
                    removed_u, removed_s
                );
                self.send_message(&chat_id, &msg_text, None).await;
                Some(self.build_links_menu())
            }
            "sys_status" => Some(self.build_status_text()),
            "cleanup_check" => Some(self.build_cleanup_menu()),
            "cleanup_run" => {
                let (removed, _bytes) = cleanup_temp_files(&self.state);
                let msg_text = format!(
                    "✅ Pembersihan selesai! <b>{}</b> item di <code>.upload_temp</code> dihapus.",
                    removed
                );
                self.send_message(&chat_id, &msg_text, None).await;
                Some(self.build_cleanup_menu())
            }
            other => {
                if let Some(rest) = other.strip_prefix("br_pg:") {
                    let pg = rest.parse::<usize>().unwrap_or(0);
                    if let Some(st) = self.browse.get(&chat_id).cloned() {
                        Some(self.build_browser_menu(&chat_id, &st.mode, &st.cwd, pg))
                    } else {
                        Some(build_main_menu())
                    }
                } else if let Some(rest) = other.strip_prefix("br_cd:") {
                    let idx = rest.parse::<usize>().unwrap_or(usize::MAX);
                    if let Some(st) = self.browse.get(&chat_id).cloned() {
                        let cwd = st
                            .entries
                            .get(idx)
                            .filter(|e| e.is_dir)
                            .map(|e| e.rel_path.clone())
                            .unwrap_or(st.cwd);
                        Some(self.build_browser_menu(&chat_id, &st.mode, &cwd, 0))
                    } else {
                        Some(build_main_menu())
                    }
                } else if let Some(rest) = other.strip_prefix("br_pick_file:") {
                    let idx = rest.parse::<usize>().unwrap_or(usize::MAX);
                    let rel = self
                        .browse
                        .get(&chat_id)
                        .and_then(|s| s.entries.get(idx))
                        .map(|e| e.rel_path.clone())
                        .unwrap_or_default();
                    if rel.is_empty() {
                        None
                    } else {
                        self.selected.insert(chat_id.clone(), rel.clone());
                        Some(build_expiry_menu(&rel, "share"))
                    }
                } else if let Some(rest) = other.strip_prefix("upl_f:") {
                    let idx = rest.parse::<usize>().unwrap_or(usize::MAX);
                    let folders = get_bot_upload_folders(&self.state, 15);
                    if let Some(rel) = folders.get(idx).cloned() {
                        self.selected.insert(chat_id.clone(), rel.clone());
                        Some(build_expiry_menu(&rel, "upload"))
                    } else {
                        Some(build_main_menu())
                    }
                } else if let Some(dur) = other.strip_prefix("upl_e:") {
                    if let Some(rel) = self.selected.get(&chat_id).cloned() {
                        self.send_upload_link_result(&chat_id, &rel, dur).await;
                        None
                    } else {
                        Some(build_main_menu())
                    }
                } else if let Some(dur) = other.strip_prefix("shr_e:") {
                    if let Some(rel) = self.selected.get(&chat_id).cloned() {
                        Some(build_max_downloads_menu(&rel, dur))
                    } else {
                        Some(build_main_menu())
                    }
                } else if let Some(rest) = other.strip_prefix("shr_m:") {
                    let (dur, max_dl) = rest
                        .split_once(':')
                        .map(|(d, m)| (d, m.parse::<i64>().unwrap_or(0).max(0)))
                        .unwrap_or(("24h", 0));
                    if let Some(rel) = self.selected.get(&chat_id).cloned() {
                        self.send_share_link_result(&chat_id, &rel, dur, max_dl)
                            .await;
                        None
                    } else {
                        Some(build_main_menu())
                    }
                } else if other == "shr_exp_back" {
                    if let Some(rel) = self.selected.get(&chat_id).cloned() {
                        Some(build_expiry_menu(&rel, "share"))
                    } else {
                        Some(build_main_menu())
                    }
                } else if let Some(tok) = other.strip_prefix("rev_u:") {
                    let removed = with_upload_links_mut(&self.state, |links| {
                        let ok = links.remove(tok).is_some();
                        (ok, ok)
                    });
                    if removed {
                        let msg_text = format!(
                            "🚫 Upload Link <code>{}</code> berhasil dimatikan (revoked).",
                            html_escape(tok)
                        );
                        self.send_message(&chat_id, &msg_text, None).await;
                    }
                    Some(self.build_links_menu())
                } else if let Some(tok) = other.strip_prefix("rev_s:") {
                    let removed = with_share_links_mut(&self.state, |links| {
                        let ok = links.remove(tok).is_some();
                        (ok, ok)
                    });
                    if removed {
                        let msg_text = format!(
                            "🚫 Share Link <code>{}</code> berhasil dimatikan (revoked).",
                            html_escape(tok)
                        );
                        self.send_message(&chat_id, &msg_text, None).await;
                    }
                    Some(self.build_links_menu())
                } else {
                    None
                }
            }
        };
        if let Some((body, markup)) = target {
            // Every button/menu response is posted as a new message at the bottom
            // so it always lands below recent login alerts, then the previous
            // menu message is removed to avoid stacking old menus.
            let sent = self.send_message(&chat_id, &body, Some(markup)).await;
            if sent {
                if let Some(mid) = msg["message_id"].as_i64() {
                    let _ = self
                        .call(
                            "deleteMessage",
                            json!({
                                "chat_id": chat_value(&chat_id),
                                "message_id": mid
                            }),
                        )
                        .await;
                }
            }
        }
    }

    fn build_browser_menu(
        &mut self,
        chat_id: &str,
        mode: &str,
        cwd: &str,
        page: usize,
    ) -> (String, Value) {
        let clean_cwd = cwd.trim().replace('\\', "/").trim_matches('/').to_string();
        let include_files = mode == "share";
        let entries = get_bot_dir_entries(&self.state, &clean_cwd, include_files);
        let per_page = 10usize;
        let total_pages = ((entries.len() + per_page - 1) / per_page).max(1);
        let page = page.min(total_pages - 1);
        let start = page * per_page;
        let page_entries = entries
            .iter()
            .skip(start)
            .take(per_page)
            .cloned()
            .collect::<Vec<_>>();
        self.browse.insert(
            chat_id.to_string(),
            BrowseState {
                mode: mode.to_string(),
                cwd: clean_cwd.clone(),
                entries: entries.clone(),
                page,
            },
        );
        let display_cwd = if clean_cwd.is_empty() {
            "/".to_string()
        } else {
            format!("/{}", clean_cwd)
        };
        let mut rows: Vec<Value> = Vec::new();
        let (title, hint);
        if mode == "upload" {
            title = "📤 <b>Buat Public Upload Link</b>";
            hint = "Klik folder untuk masuk ke dalamnya, atau klik tombol hijau untuk memilih folder saat ini.";
            let short: String = display_cwd.chars().take(26).collect();
            rows.push(json!([{"text": format!("✅ Pilih Folder Ini ({})", short), "callback_data": "br_pick_dir"}]));
        } else {
            title = "📥 <b>Buat Public Download / Share Link</b>";
            hint = "Klik 📁 untuk masuk subfolder, atau klik 📄 file untuk membuat link download.";
            if !clean_cwd.is_empty() {
                let short: String = display_cwd.chars().take(26).collect();
                rows.push(json!([{"text": format!("📥 Share Folder Ini ({})", short), "callback_data": "br_pick_dir"}]));
            }
        }
        if !clean_cwd.is_empty() {
            rows.push(json!([{"text": "⬅️ .. Kembali ke Folder Induk", "callback_data": "br_up"}]));
        }
        for (local_i, entry) in page_entries.iter().enumerate() {
            let global_idx = start + local_i;
            if entry.is_dir {
                let label: String = entry.name.chars().take(36).collect();
                rows.push(json!([{"text": format!("📁 {}", label), "callback_data": format!("br_cd:{}", global_idx)}]));
            } else {
                let label: String = entry.name.chars().take(28).collect();
                rows.push(json!([{"text": format!("📄 {} ({})", label, entry.size_str), "callback_data": format!("br_pick_file:{}", global_idx)}]));
            }
        }
        if total_pages > 1 {
            let mut nav = Vec::new();
            if page > 0 {
                nav.push(json!({"text": "⏪ Prev", "callback_data": format!("br_pg:{}", page - 1)}));
            }
            nav.push(json!({"text": format!("{}/{}", page + 1, total_pages), "callback_data": "br_noop"}));
            if page < total_pages - 1 {
                nav.push(json!({"text": "Next ⏩", "callback_data": format!("br_pg:{}", page + 1)}));
            }
            rows.push(Value::Array(nav));
        }
        rows.push(json!([{"text": "🏠 Menu Utama", "callback_data": "main_menu"}]));
        let empty_note = if entries.is_empty() {
            if mode == "upload" {
                "\n\n<i>(Tidak ada subfolder di lokasi ini)</i>"
            } else {
                "\n\n<i>(Folder kosong)</i>"
            }
        } else {
            ""
        };
        let text = format!(
            "{}\n📁 <b>Lokasi:</b> <code>{}</code>\n\n{}{}",
            title,
            html_escape(&display_cwd),
            hint,
            empty_note
        );
        (text, json!({"inline_keyboard": rows}))
    }

    async fn send_upload_link_result(&self, chat_id: &str, rel_path: &str, duration_code: &str) {
        let (expires_at, dur_label) = parse_expiry_duration(duration_code);
        let base = base_url(&self.state);
        let clean_rel = rel_path.trim().replace('\\', "/").trim_matches('/').to_string();
        let base_dir = self.state.effective_storage_dir();
        let target_abs = base_dir.join(&clean_rel);
        if (has_hidden_segment(&clean_rel) && !clean_rel.is_empty())
            || !is_safe_path(&base_dir, &target_abs)
            || !target_abs.is_dir()
        {
            let text = format!(
                "❌ Folder <code>{}</code> tidak ditemukan atau tidak diizinkan.",
                html_escape(if rel_path.is_empty() { "/" } else { rel_path })
            );
            self.send_message(chat_id, &text, None).await;
            return;
        }
        let token = new_link_token();
        with_upload_links_mut(&self.state, |links| {
            links.insert(
                token.clone(),
                UploadLinkRecord {
                    target_folder: clean_rel.clone(),
                    created_at: Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
                    expires_at,
                    password_hash: String::new(),
                    disabled: false,
                    used: false,
                    one_time: true,
                    uploads: 0,
                    created_by: "telegram".to_string(),
                },
            );
            (true, ())
        });
        let _ = self.state.db.log_audit_event(
            "LINK_CREATE",
            "telegram",
            "telegram",
            &format!("/{}", clean_rel),
            &format!("Telegram upload link ({})", short_token(&token)),
            "success",
        );
        let full_url = format!("{}/upload_request/{}", base, token);
        let display_folder = if clean_rel.is_empty() {
            "/".to_string()
        } else {
            format!("/{}", clean_rel)
        };
        let exp_display = if expires_at > 0 {
            fmt_unix(expires_at)
        } else {
            "Unlimited".to_string()
        };
        let caption = format!(
            "✅ <b>Public Upload Link Siap!</b>\n\n📁 <b>Folder:</b> <code>{}</code>\n⏳ <b>Berlaku:</b> {} (<code>{}</code>)\n🔗 <b>Link:</b>\n{}\n\n<i>Scan QR atau teruskan link di atas. Link otomatis hangus setelah selesai dipakai.</i>",
            html_escape(&display_folder),
            html_escape(&dur_label),
            html_escape(&exp_display),
            html_escape(&full_url)
        );
        let markup = json!({
            "inline_keyboard": [
                [{"text": "🚫 Revoke Link Ini", "callback_data": format!("rev_u:{}", token)}],
                [
                    {"text": "📤 Buat Lagi", "callback_data": "upl_menu"},
                    {"text": "🏠 Menu Utama", "callback_data": "main_menu"}
                ]
            ]
        });
        self.send_qr_or_message(chat_id, &full_url, &caption, markup)
            .await;
    }

    async fn send_share_link_result(
        &self,
        chat_id: &str,
        rel_path: &str,
        duration_code: &str,
        max_downloads: i64,
    ) {
        let (expires_at, dur_label) = parse_expiry_duration(duration_code);
        let base = base_url(&self.state);
        let clean_rel = rel_path.trim().replace('\\', "/").trim_matches('/').to_string();
        let base_dir = self.state.effective_storage_dir();
        let target_abs = base_dir.join(&clean_rel);
        let mut allowed = !clean_rel.is_empty()
            && is_safe_path(&base_dir, &target_abs)
            && target_abs.exists()
            && !has_hidden_segment(&clean_rel);
        if allowed && target_abs.is_file() {
            let ext = target_abs
                .extension()
                .and_then(|e| e.to_str())
                .map(|e| format!(".{}", e.to_lowercase()))
                .unwrap_or_default();
            allowed = is_allowed_extension(&self.state, &ext, true);
        }
        if !allowed {
            let text = format!(
                "❌ File/Folder <code>{}</code> tidak ditemukan atau tidak diizinkan.",
                html_escape(if rel_path.is_empty() { "/" } else { rel_path })
            );
            self.send_message(chat_id, &text, None).await;
            return;
        }
        let is_dir = target_abs.is_dir();
        let token = new_link_token();
        with_share_links_mut(&self.state, |links| {
            links.insert(
                token.clone(),
                ShareLinkRecord {
                    rel_path: clean_rel.clone(),
                    is_dir,
                    created_at: Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
                    expires_at,
                    password_hash: String::new(),
                    disabled: false,
                    max_downloads: max_downloads.max(0),
                    downloads: 0,
                    created_by: "telegram".to_string(),
                },
            );
            (true, ())
        });
        let _ = self.state.db.log_audit_event(
            "LINK_CREATE",
            "telegram",
            "telegram",
            &format!("/{}", clean_rel),
            &format!("Telegram share link ({})", short_token(&token)),
            "success",
        );
        let full_url = format!("{}/share/{}", base, token);
        let kind_label = if is_dir {
            "📁 Folder"
        } else {
            "📄 File"
        };
        let exp_display = if expires_at > 0 {
            fmt_unix(expires_at)
        } else {
            "Unlimited".to_string()
        };
        let max_label = if max_downloads > 0 {
            format!("{}x", max_downloads)
        } else {
            "Unlimited".to_string()
        };
        let caption = format!(
            "✅ <b>Public Download / Share Link Siap!</b>\n\n{}: <code>/{}</code>\n⏳ <b>Berlaku:</b> {} (<code>{}</code>)\n📥 <b>Max Download:</b> {}\n🔗 <b>Link:</b>\n{}\n\n<i>Scan QR atau bagikan link di atas untuk mengunduh langsung.</i>",
            kind_label,
            html_escape(&clean_rel),
            html_escape(&dur_label),
            html_escape(&exp_display),
            max_label,
            html_escape(&full_url)
        );
        let markup = json!({
            "inline_keyboard": [
                [{"text": "🚫 Revoke Link Ini", "callback_data": format!("rev_s:{}", token)}],
                [
                    {"text": "📥 Share Lainnya", "callback_data": "shr_menu"},
                    {"text": "🏠 Menu Utama", "callback_data": "main_menu"}
                ]
            ]
        });
        self.send_qr_or_message(chat_id, &full_url, &caption, markup)
            .await;
    }

    fn build_links_menu(&self) -> (String, Value) {
        let upload_links = load_upload_links(&self.state);
        let share_links = load_share_links(&self.state);
        let base = base_url(&self.state);
        let mut active_uploads: Vec<(&String, &UploadLinkRecord)> = upload_links
            .iter()
            .filter(|(_, v)| compute_upload_status(v) == "active")
            .collect();
        let mut active_shares: Vec<(&String, &ShareLinkRecord)> = share_links
            .iter()
            .filter(|(_, v)| compute_share_status(v) == "active")
            .collect();
        active_uploads.sort_by(|a, b| a.0.cmp(b.0));
        active_shares.sort_by(|a, b| a.0.cmp(b.0));

        let mut lines = vec!["🔗 <b>Daftar Link Aktif</b>\n".to_string()];
        let mut buttons: Vec<Value> = Vec::new();
        if !active_uploads.is_empty() {
            lines.push(format!("<b>📤 Upload Links ({}):</b>", active_uploads.len()));
            for (idx, (tok, info)) in active_uploads.iter().take(8).enumerate() {
                let folder = if info.target_folder.trim_matches('/').is_empty() {
                    "/".to_string()
                } else {
                    format!("/{}", info.target_folder.trim_matches('/'))
                };
                let exp = if info.expires_at > 0 {
                    fmt_unix(info.expires_at)
                } else {
                    "Unlimited".to_string()
                };
                let pw = if info.password_hash.is_empty() { "" } else { " 🔒" };
                lines.push(format!(
                    "{}. <code>{}</code>{} | Exp: {}\n   {}/upload_request/{}",
                    idx + 1,
                    html_escape(&folder),
                    pw,
                    html_escape(&exp),
                    base,
                    tok
                ));
                let short: String = folder.chars().take(18).collect();
                buttons.push(json!([{"text": format!("🚫 Revoke Upload #{} ({})", idx + 1, short), "callback_data": format!("rev_u:{}", tok)}]));
            }
            lines.push(String::new());
        } else {
            lines.push("📤 <i>Tidak ada Upload Link aktif.</i>\n".to_string());
        }
        if !active_shares.is_empty() {
            lines.push(format!("<b>📥 Share Download Links ({}):</b>", active_shares.len()));
            for (idx, (tok, info)) in active_shares.iter().take(8).enumerate() {
                let target = &info.rel_path;
                let exp = if info.expires_at > 0 {
                    fmt_unix(info.expires_at)
                } else {
                    "Unlimited".to_string()
                };
                let pw = if info.password_hash.is_empty() { "" } else { " 🔒" };
                let dl = if info.max_downloads > 0 {
                    format!(" ({}/{} DL)", info.downloads, info.max_downloads)
                } else {
                    String::new()
                };
                lines.push(format!(
                    "{}. <code>{}</code>{}{} | Exp: {}",
                    idx + 1,
                    html_escape(target),
                    pw,
                    dl,
                    html_escape(&exp)
                ));
                let base_name = target.rsplit('/').next().unwrap_or(target);
                let short: String = base_name.chars().take(18).collect();
                buttons.push(json!([{"text": format!("🚫 Revoke Share #{} ({})", idx + 1, short), "callback_data": format!("rev_s:{}", tok)}]));
            }
        } else {
            lines.push("📥 <i>Tidak ada Share Link aktif.</i>".to_string());
        }
        let expired_u = upload_links.len().saturating_sub(active_uploads.len());
        let expired_s = share_links.len().saturating_sub(active_shares.len());
        if expired_u > 0 || expired_s > 0 {
            lines.push(format!(
                "\n🧹 <i>Expired / Terpakai: {} upload, {} share</i>",
                expired_u, expired_s
            ));
        }
        buttons.push(json!([
            {"text": "🧹 Clear Link Expired", "callback_data": "purge_links"},
            {"text": "⚠️ Reset Semua Link", "callback_data": "reset_all_confirm"}
        ]));
        buttons.push(json!([
            {"text": "🔄 Refresh", "callback_data": "links_menu"},
            {"text": "🏠 Menu Utama", "callback_data": "main_menu"}
        ]));
        (lines.join("\n"), json!({"inline_keyboard": buttons}))
    }

    fn build_reset_confirm(&self) -> (String, Value) {
        let u_count = load_upload_links(&self.state).len();
        let s_count = load_share_links(&self.state).len();
        let text = format!(
            "⚠️ <b>Konfirmasi Reset Semua Link</b>\n\nTindakan ini akan langsung mematikan &amp; menghapus <b>SEMUA</b> link (termasuk yang <b>Unlimited</b>):\n📤 Upload Links: <b>{}</b>\n📥 Share Links: <b>{}</b>\n\nLanjutkan?",
            u_count, s_count
        );
        let markup = json!({
            "inline_keyboard": [[
                {"text": "✅ Ya, Reset Semua", "callback_data": "reset_all_exec"},
                {"text": "❌ Batal", "callback_data": "links_menu"}
            ]]
        });
        (text, markup)
    }

    fn build_status_text(&self) -> (String, Value) {
        let snap = self.state.telemetry.sample();
        let base_dir = self.state.effective_storage_dir();
        let (disk_list, _) = crate::disks::inspect_host_disks(&base_dir);
        let mut disk_lines: Vec<String> = Vec::new();
        let (mut total_used_gb, mut total_total_gb, mut total_free_gb) = (0.0f64, 0.0f64, 0.0f64);
        for d in disk_list.iter().take(6) {
            let kind = d["kind"].as_str().unwrap_or("Disk");
            let mp = d["mountpoint"].as_str().unwrap_or("/");
            let used_gb = d["used_gb"].as_f64().unwrap_or(0.0);
            let total_gb = d["total_gb"].as_f64().unwrap_or(0.0);
            let free_gb = d["free_gb"].as_f64().unwrap_or(0.0);
            let pct = d["percent"].as_f64().unwrap_or(0.0);
            if total_gb <= 0.0 {
                continue;
            }
            total_used_gb += used_gb;
            total_total_gb += total_gb;
            total_free_gb += free_gb;
            let warn = if pct >= 85.0 { " ⚠️" } else { "" };
            disk_lines.push(format!(
                "💽 <b>{} {}</b>: {} / {} ({:.1}%) <code>{}</code>{}",
                html_escape(kind),
                html_escape(mp),
                format_bytes(gb_to_bytes(used_gb)),
                format_bytes(gb_to_bytes(total_gb)),
                pct,
                progress_bar(pct, 10),
                warn
            ));
        }
        if disk_lines.is_empty() {
            // Fallback for environments where no physical disk is reported.
            let disks = sysinfo::Disks::new_with_refreshed_list();
            let canon = std::fs::canonicalize(&base_dir).unwrap_or(base_dir.clone());
            let canon_str = canon.to_string_lossy();
            let target_str = if let Some(rest) = canon_str.strip_prefix(r"\\?\UNC\") {
                format!(r"\\{}", rest)
            } else if let Some(rest) = canon_str.strip_prefix(r"\\?\") {
                rest.to_string()
            } else {
                canon_str.into_owned()
            };
            let target = Path::new(&target_str);
            let mut best: Option<(u64, u64)> = None;
            let mut best_len = 0usize;
            for d in disks.list() {
                let mp = d.mount_point();
                if target.starts_with(mp) && mp.as_os_str().len() >= best_len {
                    best_len = mp.as_os_str().len();
                    best = Some((d.total_space(), d.available_space()));
                } else if best.is_none() {
                    best = Some((d.total_space(), d.available_space()));
                }
            }
            if let Some((total, free)) = best {
                let used = total.saturating_sub(free);
                let pct = if total > 0 {
                    (used as f64 / total as f64) * 100.0
                } else {
                    0.0
                };
                let gb = 1024.0 * 1024.0 * 1024.0;
                total_used_gb = used as f64 / gb;
                total_total_gb = total as f64 / gb;
                total_free_gb = free as f64 / gb;
                disk_lines.push(format!(
                    "💽 <b>Disk NAS</b>: {} / {} ({:.1}%) <code>{}</code>",
                    format_bytes(used),
                    format_bytes(total),
                    pct,
                    progress_bar(pct, 10)
                ));
            }
        }
        let total_line = if total_total_gb > 0.0 {
            format!(
                "\n📦 <b>Total Storage:</b> {} / {} · Sisa {}",
                format_bytes(gb_to_bytes(total_used_gb)),
                format_bytes(gb_to_bytes(total_total_gb)),
                format_bytes(gb_to_bytes(total_free_gb))
            )
        } else {
            String::new()
        };
        let up = fmt_uptime_id(sysinfo::System::uptime());
        let os_name = os_pretty_name();
        let upload_links = load_upload_links(&self.state);
        let active_u = upload_links
            .values()
            .filter(|v| compute_upload_status(v) == "active")
            .count();
        let share_links = load_share_links(&self.state);
        let active_s = share_links
            .values()
            .filter(|v| compute_share_status(v) == "active")
            .count();
        let temp = crate::disks::read_linux_cpu_temp();
        let cpu_line = match temp {
            Some(t) if t >= 80.0 => format!(
                "⚡ <b>CPU:</b> {:.1}% · {:.1}°C ⚠️",
                snap.cpu_pct, t
            ),
            Some(t) => format!("⚡ <b>CPU:</b> {:.1}% · {:.1}°C", snap.cpu_pct, t),
            None => format!("⚡ <b>CPU:</b> {:.1}%", snap.cpu_pct),
        };
        let ram_warn = if snap.ram_pct >= 90.0 { " ⚠️" } else { "" };
        let samba_st = crate::samba::get_samba_quick_status();
        let shares = self.state.db.list_shares().unwrap_or_default();
        let samba_shares = shares.iter().filter(|s| s.enable_samba).count();
        let mut addrs: Vec<String> = Vec::new();
        for iface in self.state.telemetry.sample_interfaces() {
            let ip = iface["ipv4"].as_str().unwrap_or("").trim();
            if ip.is_empty() || ip.starts_with("127.") || ip.starts_with("169.254.") {
                continue;
            }
            let name = iface["name"].as_str().unwrap_or("").to_lowercase();
            let label = if name.contains("tailscale") {
                format!("Tailscale {}", ip)
            } else {
                ip.to_string()
            };
            if !addrs.iter().any(|a| a == &label) {
                addrs.push(label);
            }
            if addrs.len() >= 2 {
                break;
            }
        }
        let net_addrs = if addrs.is_empty() {
            String::new()
        } else {
            format!(" · {}", html_escape(&addrs.join(" / ")))
        };
        let text = format!(
            "📊 <b>Status Server &amp; NAS</b>\n\n🖥️ <b>{}</b> · NoraNAS v{}\n{}\n💾 <b>RAM:</b> {} / {} ({:.1}%){}\n{}{}\n🌐 <b>Network:</b> ↓ {} · ↑ {}{}\n🛠️ <b>Samba:</b> {} · {} Share\n🔗 <b>Link Aktif:</b> {} Upload, {} Share\n⏱️ <b>Uptime:</b> {}\n🕒 <b>Updated:</b> {}",
            html_escape(&os_name),
            env!("CARGO_PKG_VERSION"),
            cpu_line,
            format_bytes(snap.ram_used),
            format_bytes(snap.ram_total),
            snap.ram_pct,
            ram_warn,
            disk_lines.join("\n"),
            total_line,
            format_rate(snap.down_bps),
            format_rate(snap.up_bps),
            net_addrs,
            samba_status_label(&samba_st),
            samba_shares,
            active_u,
            active_s,
            up,
            Local::now().format("%d/%m %H:%M:%S")
        );
        let portal = base_url(&self.state);
        let mut rows: Vec<Value> = vec![json!([
            {"text": "🔄 Refresh", "callback_data": "sys_status"},
            {"text": "🔗 Kelola Link", "callback_data": "links_menu"}
        ])];
        if portal.starts_with("http://") || portal.starts_with("https://") {
            rows.push(json!([
                {"text": "🌐 Buka Portal", "url": format!("{}/portal", portal.trim_end_matches('/'))},
                {"text": "🏠 Menu Utama", "callback_data": "main_menu"}
            ]));
        } else {
            rows.push(json!([{"text": "🏠 Menu Utama", "callback_data": "main_menu"}]));
        }
        let markup = json!({ "inline_keyboard": rows });
        (text, markup)
    }

    fn build_cleanup_menu(&self) -> (String, Value) {
        let (count, total_bytes) = scan_temp_uploads(&self.state);
        let text = format!(
            "🧹 <b>Pemeriksaan File Sementara (.upload_temp)</b>\n\n📄 <b>Jumlah File Temp:</b> {}\n💾 <b>Total Ukuran:</b> {}\n\nKlik tombol di bawah untuk membersihkan partisi upload yang gagal/tertinggal.",
            count,
            format_bytes(total_bytes)
        );
        let mut rows: Vec<Value> = Vec::new();
        if count > 0 || total_bytes > 0 {
            rows.push(json!([{"text": "🧹 Bersihkan Sekarang", "callback_data": "cleanup_run"}]));
        }
        rows.push(json!([{"text": "🏠 Menu Utama", "callback_data": "main_menu"}]));
        (text, json!({"inline_keyboard": rows}))
    }
}

fn progress_bar(pct: f64, width: usize) -> String {
    let p = if pct.is_finite() {
        pct.clamp(0.0, 100.0)
    } else {
        0.0
    };
    let filled = (((p / 100.0) * width as f64).round() as usize).min(width);
    format!("{}{}", "▓".repeat(filled), "░".repeat(width - filled))
}

fn gb_to_bytes(gb: f64) -> u64 {
    if !gb.is_finite() || gb <= 0.0 {
        return 0;
    }
    (gb * 1024.0 * 1024.0 * 1024.0).round() as u64
}

fn fmt_uptime_id(secs: u64) -> String {
    let days = secs / 86400;
    let hours = (secs % 86400) / 3600;
    let mins = (secs % 3600) / 60;
    if days > 0 {
        format!("{} hari {} jam", days, hours)
    } else if hours > 0 {
        format!("{} jam {} mnt", hours, mins)
    } else if mins > 0 {
        format!("{} mnt", mins)
    } else {
        format!("{} dtk", secs)
    }
}

fn format_rate(bytes_per_sec: f64) -> String {
    let b = if bytes_per_sec.is_finite() && bytes_per_sec > 0.0 {
        bytes_per_sec.round() as u64
    } else {
        0
    };
    format!("{}/s", format_bytes(b))
}

fn samba_status_label(code: &str) -> &'static str {
    match code {
        "active" => "Active",
        "windows" => "Windows SMB",
        "not_installed" => "Not Installed",
        "activating" => "Starting",
        "failed" => "Failed",
        _ => "Stopped",
    }
}

fn os_pretty_name() -> String {
    let name = sysinfo::System::name().unwrap_or_default();
    let ver = sysinfo::System::os_version().unwrap_or_default();
    let s = format!("{} {}", name.trim(), ver.trim()).trim().to_string();
    if s.is_empty() {
        sysinfo::System::long_os_version().unwrap_or_else(|| std::env::consts::OS.to_string())
    } else {
        s
    }
}

pub fn build_main_menu() -> (String, Value) {
    let text = "📡 <b>NoraNAS Bot</b>\n\nPilih menu di bawah untuk mengelola server &amp; link langsung dari Telegram:\n\n🏠 <code>/menu</code> - Tampilkan menu utama\n📤 <code>/uploadlink</code> - Browse folder &amp; buat link upload\n📥 <code>/sharelink</code> - Browse file/folder &amp; buat link download\n🔗 <code>/links</code> - Lihat, clear expired &amp; reset link\n📊 <code>/status</code> - Cek CPU, RAM, Disk &amp; NAS\n🧹 <code>/cleanup</code> - Cek &amp; bersihkan file temp\n⚙️ <code>/seturl https://domain.com</code> - Set domain publik";
    let markup = json!({
        "inline_keyboard": [
            [
                {"text": "📤 Buat Upload Link", "callback_data": "upl_menu"},
                {"text": "📥 Buat Download Link", "callback_data": "shr_menu"}
            ],
            [{"text": "🔗 Kelola Link Aktif", "callback_data": "links_menu"}],
            [
                {"text": "📊 Status Server", "callback_data": "sys_status"},
                {"text": "🧹 Cek Temp", "callback_data": "cleanup_check"}
            ]
        ]
    });
    (text.to_string(), markup)
}

pub fn build_expiry_menu(rel_path: &str, mode: &str) -> (String, Value) {
    let display_target = if rel_path.trim_matches('/').is_empty() {
        "/".to_string()
    } else {
        format!("/{}", rel_path.trim_matches('/'))
    };
    let (title, prefix, back_cb, item_label) = if mode == "share" {
        ("📥 <b>Buat Public Download / Share Link</b>", "shr_e", "shr_back", "📥 Target")
    } else {
        ("📤 <b>Buat Public Upload Link</b>", "upl_e", "upl_back", "📁 Folder")
    };
    let step = if mode == "share" { "2/3" } else { "2/2" };
    let text = format!(
        "{}\n{}: <code>{}</code>\n\nLangkah {}: Pilih <b>masa berlaku (expired)</b> link:",
        title,
        item_label,
        html_escape(&display_target),
        step
    );
    let markup = json!({
        "inline_keyboard": [
            [
                {"text": "⏳ 1 Jam", "callback_data": format!("{}:1h", prefix)},
                {"text": "⏳ 6 Jam", "callback_data": format!("{}:6h", prefix)}
            ],
            [
                {"text": "📅 24 Jam", "callback_data": format!("{}:24h", prefix)},
                {"text": "📅 3 Hari", "callback_data": format!("{}:3d", prefix)}
            ],
            [
                {"text": "📅 7 Hari", "callback_data": format!("{}:7d", prefix)},
                {"text": "♾️ Unlimited", "callback_data": format!("{}:none", prefix)}
            ],
            [{"text": "🏠 Kembali ke Browser", "callback_data": back_cb}]
        ]
    });
    (text, markup)
}

pub fn build_max_downloads_menu(rel_path: &str, duration_code: &str) -> (String, Value) {
    let display_target = if rel_path.trim_matches('/').is_empty() {
        "/".to_string()
    } else {
        format!("/{}", rel_path.trim_matches('/'))
    };
    let (_, dur_label) = parse_expiry_duration(duration_code);
    let text = format!(
        "📥 <b>Buat Public Download / Share Link</b>\n📥 Target: <code>{}</code>\n⏳ Berlaku: <b>{}</b>\n\nLangkah 3/3: Pilih <b>batas maksimal download</b> link:",
        html_escape(&display_target),
        html_escape(&dur_label)
    );
    let make_btn = |label: &str, val: i64| {
        json!({
            "text": label,
            "callback_data": format!("shr_m:{}:{}", duration_code, val)
        })
    };
    let markup = json!({
        "inline_keyboard": [
            [make_btn("1x Download", 1), make_btn("5x Download", 5)],
            [make_btn("10x Download", 10), make_btn("25x Download", 25)],
            [make_btn("50x Download", 50), make_btn("100x Download", 100)],
            [make_btn("♾️ Unlimited", 0)],
            [{"text": "⬅️ Kembali ke Masa Berlaku", "callback_data": "shr_exp_back"}]
        ]
    });
    (text, markup)
}

fn generate_qr_png(data: &str) -> Option<Vec<u8>> {
    let code = qrcode::QrCode::new(data.as_bytes()).ok()?;
    let colors = code.to_colors();
    let modules = code.width();
    let quiet = 4usize;
    let scale = 8usize;
    let size = ((modules + quiet * 2) * scale) as u32;
    let mut img = image::GrayImage::from_pixel(size, size, image::Luma([255u8]));
    for y in 0..modules {
        for x in 0..modules {
            if colors[y * modules + x] == qrcode::Color::Dark {
                let px0 = ((x + quiet) * scale) as u32;
                let py0 = ((y + quiet) * scale) as u32;
                for py in py0..py0 + scale as u32 {
                    for px in px0..px0 + scale as u32 {
                        img.put_pixel(px, py, image::Luma([0u8]));
                    }
                }
            }
        }
    }
    let mut cursor = Cursor::new(Vec::new());
    image::DynamicImage::ImageLuma8(img)
        .write_to(&mut cursor, image::ImageFormat::Png)
        .ok()?;
    Some(cursor.into_inner())
}

pub fn parse_expiry_duration(code: &str) -> (i64, String) {
    let c = code.trim().to_lowercase();
    if matches!(c.as_str(), "" | "none" | "unlimited" | "0" | "inf") {
        return (0, "Unlimited".to_string());
    }
    if let Some(rest) = c.strip_suffix('h') {
        if let Ok(h) = rest.parse::<i64>() {
            let h = h.clamp(1, 720);
            let dt = Local::now() + chrono::Duration::hours(h);
            return (dt.timestamp(), format!("{} Jam", h));
        }
    }
    if let Some(rest) = c.strip_suffix('d') {
        if let Ok(d) = rest.parse::<i64>() {
            let d = d.clamp(1, 365);
            let dt = Local::now() + chrono::Duration::days(d);
            return (dt.timestamp(), format!("{} Hari", d));
        }
    }
    (0, "Unlimited".to_string())
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

fn chat_value(chat_id: &str) -> Value {
    if let Ok(n) = chat_id.parse::<i64>() {
        json!(n)
    } else {
        json!(chat_id)
    }
}

fn extract_chat_id(v: &Value) -> Option<String> {
    let id = v.get("chat")?.get("id")?;
    if let Some(n) = id.as_i64() {
        Some(n.to_string())
    } else {
        id.as_str().map(|s| s.to_string())
    }
}

fn new_link_token() -> String {
    Uuid::new_v4().simple().to_string()[..16].to_string()
}

fn short_token(tok: &str) -> String {
    tok.chars().take(8).collect()
}

fn base_url(state: &AppState) -> String {
    let configured = state
        .db
        .get_setting("public_base_url", "")
        .unwrap_or_default();
    let trimmed = configured.trim().trim_end_matches('/');
    if !trimmed.is_empty() {
        return trimmed.to_string();
    }
    let ips = crate::samba::detect_lan_ips();
    let ip = ips
        .into_iter()
        .find(|ip| !ip.starts_with("127."))
        .unwrap_or_else(|| "127.0.0.1".to_string());
    let port = state
        .db
        .get_setting("port", "5000")
        .unwrap_or_else(|_| "5000".to_string());
    format!("http://{}:{}", ip, port.trim())
}

fn get_bot_dir_entries(state: &AppState, rel_path: &str, include_files: bool) -> Vec<DirEntry> {
    let clean_rel = rel_path.trim().replace('\\', "/").trim_matches('/').to_string();
    let base_dir = state.effective_storage_dir();
    let target = base_dir.join(&clean_rel);
    if !is_safe_path(&base_dir, &target) || !target.is_dir() {
        return Vec::new();
    }
    let mut dirs: Vec<DirEntry> = Vec::new();
    let mut files: Vec<DirEntry> = Vec::new();
    if let Ok(rd) = std::fs::read_dir(&target) {
        for entry in rd.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if name.starts_with('.') {
                continue;
            }
            let full = entry.path();
            if let Ok(ft) = entry.file_type() {
                if ft.is_symlink() {
                    continue;
                }
            }
            if !is_safe_path(&base_dir, &full) {
                continue;
            }
            let item_rel = if clean_rel.is_empty() {
                name.clone()
            } else {
                format!("{}/{}", clean_rel, name)
            };
            let is_dir = full.is_dir();
            if is_dir {
                dirs.push(DirEntry {
                    name: name.clone(),
                    rel_path: item_rel,
                    is_dir: true,
                    size_str: String::new(),
                });
            } else if include_files && full.is_file() {
                let ext = full
                    .extension()
                    .and_then(|e| e.to_str())
                    .map(|e| format!(".{}", e.to_lowercase()))
                    .unwrap_or_default();
                if is_allowed_extension(state, &ext, true) {
                    let size = std::fs::metadata(&full).map(|m| m.len()).unwrap_or(0);
                    files.push(DirEntry {
                        name: name.clone(),
                        rel_path: item_rel,
                        is_dir: false,
                        size_str: format_bytes(size),
                    });
                }
            }
        }
    }
    dirs.sort_by_key(|e| e.name.to_lowercase());
    files.sort_by_key(|e| e.name.to_lowercase());
    dirs.extend(files);
    dirs
}

fn get_bot_upload_folders(state: &AppState, max_folders: usize) -> Vec<String> {
    let mut folders = vec![String::new()];
    let base = state.effective_storage_dir();
    if let Ok(rd) = std::fs::read_dir(&base) {
        let mut names: Vec<String> = rd
            .flatten()
            .filter_map(|e| {
                let path = e.path();
                let name = e.file_name().to_string_lossy().to_string();
                if !name.starts_with('.') && path.is_dir() {
                    Some(name)
                } else {
                    None
                }
            })
            .collect();
        names.sort_by_key(|n| n.to_lowercase());
        for n in names.into_iter().take(max_folders) {
            folders.push(n);
        }
    }
    folders
}

fn scan_temp_uploads(state: &AppState) -> (usize, u64) {
    let temp_dir = state.effective_storage_dir().join(".upload_temp");
    fn walk(path: &Path, count: &mut usize, total: &mut u64) {
        if let Ok(rd) = std::fs::read_dir(path) {
            for e in rd.flatten() {
                let Ok(ft) = e.file_type() else {
                    continue;
                };
                if ft.is_symlink() {
                    continue;
                }
                let p = e.path();
                if ft.is_dir() {
                    walk(&p, count, total);
                } else if ft.is_file() {
                    *count += 1;
                    *total += std::fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
                }
            }
        }
    }
    let mut count = 0usize;
    let mut total = 0u64;
    walk(&temp_dir, &mut count, &mut total);
    (count, total)
}

fn cleanup_temp_files(state: &AppState) -> (usize, u64) {
    let temp_dir = state.effective_storage_dir().join(".upload_temp");
    let mut removed = 0usize;
    let mut freed = 0u64;
    if let Ok(rd) = std::fs::read_dir(&temp_dir) {
        for e in rd.flatten() {
            let p = e.path();
            let size = if p.is_file() {
                std::fs::metadata(&p).map(|m| m.len()).unwrap_or(0)
            } else {
                0
            };
            let ok = if p.is_dir() {
                std::fs::remove_dir_all(&p).is_ok()
            } else {
                std::fs::remove_file(&p).is_ok()
            };
            if ok {
                removed += 1;
                freed += size;
            }
        }
    }
    (removed, freed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::{AuthRateLimiter, EditModeStore, SessionTouchCache};
    use crate::db::Database;
    use crate::disks::DiskMigrationManager;
    use crate::routes::files_routes::ThumbnailCache;
    use crate::routes::links_routes::{save_share_links, save_upload_links};
    use crate::routes::portal_routes::TelemetryMonitor;
    use crate::telegram::OtpStore;
    use crate::templates::build_template_engine;
    use std::path::PathBuf;
    use std::sync::Arc;
    use uuid::Uuid;

    fn test_state() -> (AppState, PathBuf) {
        let id = Uuid::new_v4().simple().to_string();
        let root = std::env::temp_dir().join(format!("noranas_tgbot_test_{}", id));
        let storage = root.join("nas");
        std::fs::create_dir_all(&storage).unwrap();
        let db_path = root.join("settings.db");
        let db = Database::open(&db_path).unwrap();
        db.init_and_migrate(&storage.to_string_lossy(), "5000").unwrap();
        let state = AppState {
            db,
            db_path,
            templates: build_template_engine(None),
            secret_key: Arc::new(b"telegram-bot-test-secret-key-32b!".to_vec()),
            rate_limiter: AuthRateLimiter::default(),
            touch_cache: SessionTouchCache::default(),
            edit_mode: EditModeStore::default(),
            thumb_cache: ThumbnailCache::default(),
            otp_store: OtpStore::default(),
            migrations: DiskMigrationManager::default(),
            telemetry: TelemetryMonitor::default(),
            default_wallpaper: PathBuf::from("unused.jpg"),
            fallback_storage_dir: storage,
        };
        (state, root)
    }

    fn test_bot(state: AppState) -> BotRuntime {
        BotRuntime {
            state,
            client: reqwest::Client::new(),
            api_base: "http://127.0.0.1:1".to_string(),
            offset: 0,
            token: "test-token".to_string(),
            chat_ids: vec!["12345".to_string()],
            enabled: true,
            webhook_cleared_for: None,
            browse: HashMap::new(),
            selected: HashMap::new(),
        }
    }

    #[test]
    fn browser_menu_lists_folders_files_and_hides_dotfiles() {
        let (state, root) = test_state();
        let base = state.effective_storage_dir();
        std::fs::create_dir_all(base.join("Photos/2026")).unwrap();
        std::fs::create_dir_all(base.join(".hidden_dir")).unwrap();
        std::fs::write(base.join("Photos/a.jpg"), b"jpg").unwrap();
        std::fs::write(base.join("Photos/.secret.jpg"), b"jpg").unwrap();
        std::fs::write(base.join("Photos/notes.xyz"), b"xyz").unwrap();
        let mut bot = test_bot(state);
        let (text, markup) = bot.build_browser_menu("12345", "share", "Photos", 0);
        assert!(text.contains("/Photos"));
        let flat = markup.to_string();
        assert!(flat.contains("br_cd:0"), "folder callback missing: {}", flat);
        assert!(flat.contains("a.jpg"), "allowed file missing: {}", flat);
        assert!(!flat.contains(".secret.jpg"));
        assert!(!flat.contains("notes.xyz"));
        assert!(!flat.contains(".hidden_dir"));
        let entries = get_bot_dir_entries(&bot.state, "", true);
        assert!(entries.iter().any(|e| e.name == "Photos" && e.is_dir));
        assert!(!entries.iter().any(|e| e.name == ".hidden_dir"));
        let (icon, icon_markup) = bot.build_browser_menu("12345", "upload", "Photos", 0);
        assert!(icon.contains("Upload Link"), "{}", icon);
        assert!(icon_markup.to_string().contains("br_pick_dir"));
        assert!(icon_markup.to_string().contains("Pilih Folder"));
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn links_menu_shows_active_links_and_revoke_buttons() {
        let (state, root) = test_state();
        let mut uploads = HashMap::new();
        uploads.insert(
            "upltoken12345678".to_string(),
            UploadLinkRecord {
                target_folder: "DropBox".to_string(),
                created_at: "2026-01-01 00:00:00".to_string(),
                expires_at: 0,
                password_hash: String::new(),
                disabled: false,
                used: false,
                one_time: true,
                uploads: 0,
                created_by: "telegram".to_string(),
            },
        );
        save_upload_links(&state, &uploads);
        let mut shares = HashMap::new();
        shares.insert(
            "shrtoken12345678".to_string(),
            ShareLinkRecord {
                rel_path: "Photos/a.jpg".to_string(),
                is_dir: false,
                created_at: "2026-01-01 00:00:00".to_string(),
                expires_at: 0,
                password_hash: String::new(),
                disabled: false,
                max_downloads: 0,
                downloads: 0,
                created_by: "telegram".to_string(),
            },
        );
        save_share_links(&state, &shares);
        let bot = test_bot(state);
        let (text, markup) = bot.build_links_menu();
        assert!(text.contains("Upload Links (1)"), "{}", text);
        assert!(text.contains("Share Download Links (1)"), "{}", text);
        assert!(text.contains("/DropBox"));
        assert!(text.contains("Photos/a.jpg"));
        let flat = markup.to_string();
        for cb in [
            "rev_u:upltoken12345678",
            "rev_s:shrtoken12345678",
            "purge_links",
            "reset_all_confirm",
            "links_menu",
        ] {
            assert!(flat.contains(cb), "missing {} in {}", cb, flat);
        }
        let _ = std::fs::remove_dir_all(root);
    }

    fn mock_telegram_server(expected: usize) -> (String, std::thread::JoinHandle<Vec<(String, String)>>) {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = std::thread::spawn(move || {
            let mut captured = Vec::new();
            for _ in 0..expected {
                let (mut stream, _) = listener.accept().unwrap();
                stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let header_end = loop {
                    let n = stream.read(&mut tmp).unwrap();
                    if n == 0 {
                        break buf.len();
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos + 4;
                    }
                };
                let headers = String::from_utf8_lossy(&buf[..header_end]).to_string();
                let content_len = headers
                    .lines()
                    .find_map(|l| {
                        let low = l.to_lowercase();
                        low.strip_prefix("content-length:")
                            .and_then(|v| v.trim().parse::<usize>().ok())
                    })
                    .unwrap_or(0);
                while buf.len() < header_end + content_len {
                    let n = stream.read(&mut tmp).unwrap();
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                }
                let body = String::from_utf8_lossy(&buf[header_end..header_end + content_len]).to_string();
                let path = headers
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("")
                    .to_string();
                captured.push((path, body));
                let resp_body = r#"{"ok":true,"result":{"message_id":1}}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    resp_body.len(),
                    resp_body
                );
                stream.write_all(resp.as_bytes()).unwrap();
            }
            captured
        });
        (format!("http://{}", addr), handle)
    }

    #[test]
    fn start_command_sends_interactive_menu_to_authorized_chat() {
        let (state, root) = test_state();
        let (base, server) = mock_telegram_server(1);
        let mut bot = test_bot(state);
        bot.api_base = base;
        let update = json!({
            "update_id": 10,
            "message": {
                "message_id": 5,
                "chat": {"id": 12345},
                "text": "/start"
            }
        });
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(bot.handle_update(&update)).unwrap();
        let captured = server.join().unwrap();
        assert_eq!(captured.len(), 1);
        assert_eq!(captured[0].0, "/bottest-token/sendMessage");
        let body: Value = serde_json::from_str(&captured[0].1).unwrap();
        assert_eq!(body["chat_id"].as_i64(), Some(12345));
        let text = body["text"].as_str().unwrap();
        assert!(text.contains("NoraNAS Bot"), "{}", text);
        assert!(text.contains("/uploadlink"));
        let keyboard = body["reply_markup"]["inline_keyboard"].to_string();
        assert!(keyboard.contains("upl_menu"));
        assert!(keyboard.contains("links_menu"));
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn callback_creates_upload_link_and_sends_qr_photo() {
        let (state, root) = test_state();
        std::fs::create_dir_all(state.effective_storage_dir().join("DropBox")).unwrap();
        let (base, server) = mock_telegram_server(2);
        let mut bot = test_bot(state);
        bot.api_base = base;
        bot.selected.insert("12345".to_string(), "DropBox".to_string());
        let cb = json!({
            "id": "cb-1",
            "data": "upl_e:24h",
            "message": {
                "message_id": 7,
                "chat": {"id": 12345},
                "text": "previous"
            }
        });
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(bot.handle_callback(&cb));
        let captured = server.join().unwrap();
        assert_eq!(captured.len(), 2);
        assert_eq!(captured[0].0, "/bottest-token/answerCallbackQuery");
        assert_eq!(captured[1].0, "/bottest-token/sendPhoto");
        let photo_body = &captured[1].1;
        assert!(photo_body.contains("filename=\"qr.png\""));
        assert!(photo_body.contains("image/png"));
        assert!(photo_body.contains("PNG"));
        assert!(photo_body.contains("/DropBox"));
        assert!(photo_body.contains("/upload_request/"));
        assert!(!photo_body.contains("qrserver.com"));
        let links = load_upload_links(&bot.state);
        assert_eq!(links.len(), 1);
        let rec = links.values().next().unwrap();
        assert_eq!(rec.target_folder, "DropBox");
        assert_eq!(rec.created_by, "telegram");
        assert!(rec.expires_at > Local::now().timestamp());
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn qr_generator_produces_valid_png() {
        let png = generate_qr_png("https://example.com/share/abc123").unwrap();
        assert_eq!(&png[..4], b"\x89PNG");
        let img = image::load_from_memory(&png).unwrap();
        assert!(img.width() >= 200 && img.width() == img.height());
    }

    #[test]
    fn share_flow_offers_max_download_then_creates_limited_link() {
        let (state, root) = test_state();
        let base_dir = state.effective_storage_dir();
        std::fs::create_dir_all(base_dir.join("Photos")).unwrap();
        std::fs::write(base_dir.join("Photos/a.jpg"), b"img").unwrap();

        let (_, menu) = build_max_downloads_menu("Photos/a.jpg", "24h");
        let menu_str = menu.to_string();
        for cb in [
            "shr_m:24h:1",
            "shr_m:24h:5",
            "shr_m:24h:10",
            "shr_m:24h:25",
            "shr_m:24h:50",
            "shr_m:24h:100",
            "shr_m:24h:0",
            "shr_exp_back",
        ] {
            assert!(menu_str.contains(cb), "missing {}", cb);
        }

        let (base, server) = mock_telegram_server(3);
        let mut bot = test_bot(state);
        bot.api_base = base;
        bot.selected.insert("12345".to_string(), "Photos/a.jpg".to_string());
        let expiry_cb = json!({
            "id": "cb-2",
            "data": "shr_e:24h",
            "message": {"message_id": 8, "chat": {"id": 12345}, "text": "pick expiry"}
        });
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(bot.handle_callback(&expiry_cb));
        let captured = server.join().unwrap();
        assert_eq!(captured[0].0, "/bottest-token/answerCallbackQuery");
        assert_eq!(captured[1].0, "/bottest-token/sendMessage");
        assert!(captured[1].1.contains("Langkah 3/3"));
        assert!(captured[1].1.contains("shr_m:24h:5"));
        assert_eq!(captured[2].0, "/bottest-token/deleteMessage");
        assert!(captured[2].1.contains("\"message_id\":8"));

        let (base2, server2) = mock_telegram_server(2);
        bot.api_base = base2;
        let max_cb = json!({
            "id": "cb-3",
            "data": "shr_m:24h:5",
            "message": {"message_id": 9, "chat": {"id": 12345}, "text": "pick max"}
        });
        rt.block_on(bot.handle_callback(&max_cb));
        let captured2 = server2.join().unwrap();
        assert_eq!(captured2[0].0, "/bottest-token/answerCallbackQuery");
        assert_eq!(captured2[1].0, "/bottest-token/sendPhoto");
        assert!(captured2[1].1.contains("Max Download:"));
        assert!(captured2[1].1.contains("> 5x"));
        let links = load_share_links(&bot.state);
        assert_eq!(links.len(), 1);
        let rec = links.values().next().unwrap();
        assert_eq!(rec.rel_path, "Photos/a.jpg");
        assert_eq!(rec.max_downloads, 5);
        assert_eq!(rec.downloads, 0);
        assert_eq!(rec.created_by, "telegram");
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn expiry_parser_handles_hours_days_and_unlimited() {
        let (ts_none, label_none) = parse_expiry_duration("none");
        assert_eq!(ts_none, 0);
        assert_eq!(label_none, "Unlimited");
        let now = Local::now().timestamp();
        let (ts_h, label_h) = parse_expiry_duration("6h");
        assert!(ts_h >= now + 6 * 3600 - 5 && ts_h <= now + 6 * 3600 + 5);
        assert_eq!(label_h, "6 Jam");
        let (ts_d, label_d) = parse_expiry_duration("3d");
        assert!(ts_d >= now + 3 * 86400 - 5 && ts_d <= now + 3 * 86400 + 5);
        assert_eq!(label_d, "3 Hari");
        assert_eq!(parse_expiry_duration("bogus").0, 0);
    }

    #[test]
    fn html_escaper_is_safe_for_telegram_parse_mode() {
        assert_eq!(
            html_escape("<b>A & B</b> \"x\" 'y'"),
            "&lt;b&gt;A &amp; B&lt;/b&gt; &quot;x&quot; &#39;y&#39;"
        );
    }

    #[test]
    fn main_menu_lists_all_commands_and_buttons() {
        let (text, markup) = build_main_menu();
        for needle in [
            "/menu",
            "/uploadlink",
            "/sharelink",
            "/links",
            "/status",
            "/cleanup",
            "/seturl",
        ] {
            assert!(text.contains(needle), "missing {}", needle);
        }
        let keyboard = markup["inline_keyboard"].as_array().unwrap();
        assert!(!keyboard.is_empty());
        let flat = markup.to_string();
        for cb in ["upl_menu", "shr_menu", "links_menu", "sys_status", "cleanup_check"] {
            assert!(flat.contains(cb), "missing callback {}", cb);
        }
    }

    #[test]
    fn status_text_reports_disks_services_network_and_version() {
        let (state, root) = test_state();
        let bot = test_bot(state);
        let (text, markup) = bot.build_status_text();
        assert!(text.contains("Status Server &amp; NAS"), "{}", text);
        assert!(
            text.contains(&format!("NoraNAS v{}", env!("CARGO_PKG_VERSION"))),
            "{}",
            text
        );
        assert!(text.contains("RAM:"), "{}", text);
        assert!(text.contains("Samba:"), "{}", text);
        assert!(text.contains("Network:"), "{}", text);
        assert!(text.contains("Uptime:"), "{}", text);
        assert!(text.contains("Updated:"), "{}", text);
        assert!(text.contains("Total Storage:") || text.contains("Disk NAS"), "{}", text);
        let keys = markup.to_string();
        assert!(keys.contains("sys_status"), "{}", keys);
        assert!(keys.contains("links_menu"), "{}", keys);
        assert!(keys.contains("main_menu"), "{}", keys);
        assert!(keys.contains("/portal"), "{}", keys);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn helpers_format_bar_uptime_rate_and_samba_labels() {
        assert_eq!(progress_bar(0.0, 10), "░░░░░░░░░░");
        assert_eq!(progress_bar(15.0, 10), "▓▓░░░░░░░░");
        assert_eq!(progress_bar(100.0, 10), "▓▓▓▓▓▓▓▓▓▓");
        assert_eq!(progress_bar(f64::NAN, 10), "░░░░░░░░░░");
        assert_eq!(fmt_uptime_id(14 * 86400 + 23 * 3600 + 38 * 60), "14 hari 23 jam");
        assert_eq!(fmt_uptime_id(2 * 3600 + 5 * 60), "2 jam 5 mnt");
        assert_eq!(fmt_uptime_id(42), "42 dtk");
        assert_eq!(format_rate(0.0), "0 B/s");
        assert!(format_rate(1536.0).ends_with("KB/s"));
        assert_eq!(samba_status_label("active"), "Active");
        assert_eq!(samba_status_label("not_installed"), "Not Installed");
        assert_eq!(samba_status_label("inactive"), "Stopped");
    }

    #[test]
    fn expiry_menu_contains_all_duration_buttons() {
        let (text, markup) = build_expiry_menu("DropBox", "upload");
        assert!(text.contains("/DropBox"));
        let s = markup.to_string();
        for cb in ["upl_e:1h", "upl_e:6h", "upl_e:24h", "upl_e:3d", "upl_e:7d", "upl_e:none", "upl_back"] {
            assert!(s.contains(cb), "missing {}", cb);
        }
        let (_, share_markup) = build_expiry_menu("DropBox/a.pdf", "share");
        assert!(share_markup.to_string().contains("shr_e:24h"));
    }
}
