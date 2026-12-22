//! Telegram Bot API notifications (using `reqwest` + `rustls-tls`) and 6-digit 2FA OTP store.

#![allow(dead_code)]

use rand::Rng;
use serde_json::json;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;

use crate::db::Database;

#[derive(Debug, Clone)]
struct OtpRecord {
    code: String,
    expires_at: Instant,
    attempts: u8,
}

type OtpStoreInner = (HashMap<String, OtpRecord>, HashMap<String, Instant>);

#[derive(Clone, Default)]
pub struct OtpStore {
    inner: Arc<Mutex<OtpStoreInner>>,
}

impl OtpStore {
    /// Generate a 6-digit OTP for `client_ip`, enforcing a 30s per-IP cooldown.
    pub fn generate(&self, client_ip: &str) -> Result<String, u64> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        guard.0.retain(|_, rec| now <= rec.expires_at);
        guard.1.retain(|_, last| now.duration_since(*last) < Duration::from_secs(30));
        if let Some(last) = guard.1.get(client_ip) {
            let elapsed = now.duration_since(*last);
            if elapsed < Duration::from_secs(30) {
                return Err(30 - elapsed.as_secs());
            }
        }
        let code: String = (0..6)
            .map(|_| char::from(b'0' + rand::thread_rng().gen_range(0..10)))
            .collect();
        guard.1.insert(client_ip.to_string(), now);
        guard.0.insert(
            client_ip.to_string(),
            OtpRecord {
                code: code.clone(),
                expires_at: now + Duration::from_secs(300),
                attempts: 0,
            },
        );
        Ok(code)
    }

    /// Verify a 6-digit OTP in constant time; invalidates after 5 failed attempts or expiry.
    pub fn verify(&self, client_ip: &str, provided: &str) -> Result<(), &'static str> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        let Some(rec) = guard.0.get_mut(client_ip) else {
            return Err("OTP not requested or session expired.");
        };
        if now > rec.expires_at {
            guard.0.remove(client_ip);
            return Err("OTP has expired. Please request a new one.");
        }
        if bool::from(provided.trim().as_bytes().ct_eq(rec.code.as_bytes())) {
            guard.0.remove(client_ip);
            return Ok(());
        }
        rec.attempts += 1;
        if rec.attempts >= 5 {
            guard.0.remove(client_ip);
            return Err("Too many wrong OTP attempts. OTP invalidated; please request a new one.");
        }
        Err("Invalid OTP code.")
    }
}

pub async fn send_telegram_html(db: &Database, message_html: &str) -> bool {
    let enabled = db
        .get_setting("tg_enabled", "false")
        .unwrap_or_default()
        .eq_ignore_ascii_case("true");
    if !enabled {
        return false;
    }
    let token = db.get_setting("tg_bot_token", "").unwrap_or_default();
    let chat_id = db.get_setting("tg_chat_id", "").unwrap_or_default();
    if token.trim().is_empty() || chat_id.trim().is_empty() {
        return false;
    }

    let url = format!("https://api.telegram.org/bot{}/sendMessage", token.trim());
    let client = match reqwest::Client::builder()
        .timeout(Duration::from_secs(8))
        .build()
    {
        Ok(c) => c,
        Err(_) => return false,
    };

    client
        .post(url)
        .json(&json!({
            "chat_id": chat_id.trim(),
            "text": message_html,
            "parse_mode": "HTML",
        }))
        .send()
        .await
        .map(|r| r.status().is_success())
        .unwrap_or(false)
}

fn escape_html(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

pub fn notify_login_async(db: Database, status_label: String, client_ip: String, user_agent: String) {
    tokio::spawn(async move {
        let ua_short: String = user_agent.chars().take(120).collect();
        let msg = format!(
            "<b>NoraNAS Login Alert</b>\nStatus: {}\nIP: <code>{}</code>\nDevice: <code>{}</code>",
            escape_html(&status_label),
            escape_html(&client_ip),
            escape_html(&ua_short)
        );
        let _ = send_telegram_html(&db, &msg).await;
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn otp_generate_verify_and_lockout() {
        let store = OtpStore::default();
        let code = store.generate("10.0.0.1").unwrap();
        assert_eq!(code.len(), 6);
        // Immediate second request hits 30s cooldown
        assert!(store.generate("10.0.0.1").is_err());

        // Wrong attempts
        assert!(store.verify("10.0.0.1", "000000").is_err());
        // Correct code succeeds and consumes OTP
        assert!(store.verify("10.0.0.1", &code).is_ok());
        assert!(store.verify("10.0.0.1", &code).is_err());
    }

    #[test]
    fn otp_invalidates_after_five_failures() {
        let store = OtpStore::default();
        let code = store.generate("10.0.0.2").unwrap();
        for _ in 0..5 {
            assert!(store.verify("10.0.0.2", "999999").is_err());
        }
        // Even the real code is now rejected because OTP was invalidated
        assert!(store.verify("10.0.0.2", &code).is_err());
    }
}
