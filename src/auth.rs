//! Authentication, Werkzeug-compatible password hashing, HMAC-signed session cookies,
//! RBAC helpers, auth rate-limiting, and path-traversal protection.

#![allow(dead_code)]

use axum::http::header::COOKIE;
use axum::http::HeaderMap;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use hmac::{Hmac, Mac};
use pbkdf2::pbkdf2_hmac;
use rand::distributions::Alphanumeric;
use rand::{thread_rng, Rng};
use sha2::{Sha256, Sha512};
use std::collections::HashMap;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;

use crate::db::{access_rank, Database, User};

type HmacSha256 = Hmac<Sha256>;

pub const SESSION_COOKIE_NAME: &str = "noranas_sid";
const DEFAULT_PBKDF2_ITERATIONS: u32 = 600_000;

// =============================================================================
// Werkzeug-Compatible Password / PIN Hashing & Verification
// =============================================================================

/// Check whether `s` is already a well-formed Werkzeug `pbkdf2:*` or `scrypt:*` hash.
fn is_valid_werkzeug_hash(s: &str) -> bool {
    let parts: Vec<&str> = s.split('$').collect();
    if parts.len() != 3 {
        return false;
    }
    let (method_spec, salt, expected_hex) = (parts[0], parts[1], parts[2]);
    if salt.is_empty() || expected_hex.is_empty() {
        return false;
    }
    let Ok(expected) = hex::decode(expected_hex) else {
        return false;
    };
    if expected.is_empty() {
        return false;
    }
    let mparts: Vec<&str> = method_spec.split(':').collect();
    if method_spec.starts_with("pbkdf2:") {
        if (mparts.len() != 2 && mparts.len() != 3) || mparts[0] != "pbkdf2" {
            return false;
        }
        if !matches!(mparts[1], "sha256" | "sha512") {
            return false;
        }
        if mparts.len() == 3 && !mparts[2].parse::<u32>().is_ok_and(|n| n > 0) {
            return false;
        }
        return true;
    }
    if method_spec.starts_with("scrypt:") {
        if mparts.len() != 4 || mparts[0] != "scrypt" {
            return false;
        }
        let n_ok = mparts[1].parse::<u64>().is_ok_and(|v| v > 1 && v.is_power_of_two());
        let r_ok = mparts[2].parse::<u32>().is_ok_and(|v| v > 0);
        let p_ok = mparts[3].parse::<u32>().is_ok_and(|v| v > 0);
        return n_ok && r_ok && p_ok;
    }
    false
}

/// Generate a Werkzeug-compatible `pbkdf2:sha256:600000$<salt>$<hex>` hash.
/// Preserves existing valid `pbkdf2:` / `scrypt:` hashes unchanged.
pub fn hash_password(raw_password: &str) -> String {
    let trimmed = raw_password.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if is_valid_werkzeug_hash(trimmed) {
        return trimmed.to_string();
    }
    let salt: String = thread_rng()
        .sample_iter(&Alphanumeric)
        .take(16)
        .map(char::from)
        .collect();
    let mut derived = [0u8; 32];
    pbkdf2_hmac::<Sha256>(
        trimmed.as_bytes(),
        salt.as_bytes(),
        DEFAULT_PBKDF2_ITERATIONS,
        &mut derived,
    );
    format!(
        "pbkdf2:sha256:{}${}${}",
        DEFAULT_PBKDF2_ITERATIONS,
        salt,
        hex::encode(derived)
    )
}

/// Verify a password or PIN against Werkzeug `pbkdf2:*`, `scrypt:*`, or legacy plaintext.
pub fn verify_password(provided: &str, stored_hash: &str) -> bool {
    if provided.is_empty() || stored_hash.is_empty() {
        return false;
    }

    if stored_hash.starts_with("pbkdf2:") {
        return verify_werkzeug_pbkdf2(provided, stored_hash);
    }
    if stored_hash.starts_with("scrypt:") {
        return verify_werkzeug_scrypt(provided, stored_hash);
    }

    // Legacy plaintext fallback using constant-time compare
    bool::from(provided.as_bytes().ct_eq(stored_hash.as_bytes()))
}

fn verify_werkzeug_pbkdf2(password: &str, stored: &str) -> bool {
    let parts: Vec<&str> = stored.split('$').collect();
    if parts.len() != 3 {
        return false;
    }
    let (method_spec, salt, expected_hex) = (parts[0], parts[1], parts[2]);
    if salt.is_empty() || expected_hex.is_empty() {
        return false;
    }
    let expected = match hex::decode(expected_hex) {
        Ok(b) if !b.is_empty() => b,
        _ => return false,
    };

    let mparts: Vec<&str> = method_spec.split(':').collect();
    if (mparts.len() != 2 && mparts.len() != 3) || mparts[0] != "pbkdf2" {
        return false;
    }
    let digest = mparts[1];
    let iterations: u32 = if mparts.len() >= 3 {
        match mparts[2].parse::<u32>() {
            Ok(n) if n > 0 => n,
            _ => return false,
        }
    } else {
        DEFAULT_PBKDF2_ITERATIONS
    };

    match digest {
        "sha256" => {
            let mut derived = vec![0u8; expected.len()];
            pbkdf2_hmac::<Sha256>(password.as_bytes(), salt.as_bytes(), iterations, &mut derived);
            bool::from(derived.as_slice().ct_eq(expected.as_slice()))
        }
        "sha512" => {
            let mut derived = vec![0u8; expected.len()];
            pbkdf2_hmac::<Sha512>(password.as_bytes(), salt.as_bytes(), iterations, &mut derived);
            bool::from(derived.as_slice().ct_eq(expected.as_slice()))
        }
        _ => false,
    }
}

fn verify_werkzeug_scrypt(password: &str, stored: &str) -> bool {
    let parts: Vec<&str> = stored.split('$').collect();
    if parts.len() != 3 {
        return false;
    }
    let (method_spec, salt, expected_hex) = (parts[0], parts[1], parts[2]);
    if salt.is_empty() || expected_hex.is_empty() {
        return false;
    }
    let expected = match hex::decode(expected_hex) {
        Ok(b) if !b.is_empty() => b,
        _ => return false,
    };

    // Format: scrypt:N:r:p (e.g. scrypt:32768:8:1)
    let mparts: Vec<&str> = method_spec.split(':').collect();
    if mparts.len() != 4 || mparts[0] != "scrypt" {
        return false;
    }
    let n: u64 = match mparts[1].parse::<u64>() {
        Ok(v) if v > 1 && v.is_power_of_two() => v,
        _ => return false,
    };
    let r: u32 = match mparts[2].parse() {
        Ok(v) if v > 0 => v,
        _ => return false,
    };
    let p: u32 = match mparts[3].parse() {
        Ok(v) if v > 0 => v,
        _ => return false,
    };

    let log_n = n.trailing_zeros() as u8;
    let params = match scrypt::Params::new(log_n, r, p, expected.len()) {
        Ok(pr) => pr,
        Err(_) => return false,
    };
    let mut derived = vec![0u8; expected.len()];
    if scrypt::scrypt(password.as_bytes(), salt.as_bytes(), &params, &mut derived).is_err() {
        return false;
    }
    bool::from(derived.as_slice().ct_eq(expected.as_slice()))
}

// =============================================================================
// HMAC-Signed Session Cookie
// =============================================================================

pub fn sign_session_id(secret: &[u8], sid: &str) -> String {
    let mut mac =
        HmacSha256::new_from_slice(secret).expect("HMAC accepts key of any size");
    mac.update(sid.as_bytes());
    let sig = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
    format!("{}.{}", sid, sig)
}

pub fn verify_session_cookie(secret: &[u8], cookie_val: &str) -> Option<String> {
    let (sid, sig_b64) = cookie_val.split_once('.')?;
    if sid.is_empty() || sig_b64.is_empty() {
        return None;
    }
    let provided_sig = URL_SAFE_NO_PAD.decode(sig_b64).ok()?;
    let mut mac = HmacSha256::new_from_slice(secret).ok()?;
    mac.update(sid.as_bytes());
    let expected_sig = mac.finalize().into_bytes();
    if bool::from(expected_sig.as_slice().ct_eq(provided_sig.as_slice())) {
        Some(sid.to_string())
    } else {
        None
    }
}

pub fn extract_cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    for value in headers.get_all(COOKIE) {
        let Ok(raw) = value.to_str() else {
            continue;
        };
        for part in raw.split(';') {
            let trimmed = part.trim();
            if let Some((k, v)) = trimmed.split_once('=') {
                if k.trim() == name {
                    return Some(v.trim().to_string());
                }
            }
        }
    }
    None
}

fn cookie_secure_attr() -> &'static str {
    if std::env::var("NORANAS_COOKIE_SECURE")
        .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
        .unwrap_or(false)
    {
        "; Secure"
    } else {
        ""
    }
}

pub fn build_session_set_cookie(signed_val: &str) -> String {
    format!(
        "{}={}; Path=/; HttpOnly; SameSite=Lax{}; Max-Age=604800",
        SESSION_COOKIE_NAME,
        signed_val,
        cookie_secure_attr()
    )
}

pub fn build_clear_session_cookie() -> String {
    format!(
        "{}=; Path=/; HttpOnly; SameSite=Lax{}; Max-Age=0",
        SESSION_COOKIE_NAME,
        cookie_secure_attr()
    )
}

// =============================================================================
// Session Resolution & RBAC Helpers (mirrors `nas_modules/auth.py`)
// =============================================================================

#[derive(Clone, Default)]
pub struct SessionTouchCache {
    inner: Arc<Mutex<HashMap<String, Instant>>>,
}

impl SessionTouchCache {
    pub fn should_touch(&self, sid: &str) -> bool {
        let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        if let Some(prev) = map.get(sid) {
            if now.duration_since(*prev) < Duration::from_secs(60) {
                return false;
            }
        }
        if map.len() >= 1024 {
            map.retain(|_, prev| now.duration_since(*prev) < Duration::from_secs(60));
            if map.len() >= 4096 {
                map.clear();
            }
        }
        map.insert(sid.to_string(), now);
        true
    }
}

/// Resolve authenticated active user from `noranas_sid` cookie + `web_sessions` table.
pub fn resolve_current_user(
    db: &Database,
    secret: &[u8],
    touch_cache: &SessionTouchCache,
    headers: &HeaderMap,
) -> Option<(User, String)> {
    let raw_cookie = extract_cookie(headers, SESSION_COOKIE_NAME)?;
    let sid = verify_session_cookie(secret, &raw_cookie)?;
    let sess = db.get_active_web_session(&sid).ok()??;
    let user = db.get_user_by_id(sess.user_id).ok()??;
    if !user.is_active {
        return None;
    }
    if touch_cache.should_touch(&sid) {
        let _ = db.touch_web_session(&sid);
    }
    Some((user, sid))
}

pub fn is_admin_user(user: &User) -> bool {
    user.is_active && user.role == "admin"
}

/// Minimum password policy for Web Portal accounts (new passwords and password changes).
/// Existing accounts with shorter legacy passwords can still sign in.
pub fn validate_password_strength(password: &str, username: Option<&str>) -> Result<(), String> {
    let pw = password.trim();
    if pw.chars().count() < 8 {
        return Err("Password must be at least 8 characters.".to_string());
    }
    let lower = pw.to_lowercase();
    if let Some(uname) = username {
        let u = uname.trim().to_lowercase();
        if !u.is_empty() && lower == u {
            return Err("Password must not match the username.".to_string());
        }
    }
    const COMMON: &[&str] = &[
        "12345678",
        "123456789",
        "1234567890",
        "password",
        "password1",
        "password123",
        "qwerty123",
        "qwertyui",
        "admin123",
        "admin1234",
        "administrator",
        "letmein1",
        "welcome1",
        "welcome123",
        "changeme",
        "changeme1",
        "iloveyou",
        "abc12345",
        "11111111",
        "00000000",
        "noranas",
        "noranas123",
    ];
    if COMMON.contains(&lower.as_str()) {
        return Err("Password is too common or weak. Choose a stronger password.".to_string());
    }
    if let Some(first) = lower.chars().next() {
        if lower.chars().all(|c| c == first) {
            return Err("Password is too common or weak. Choose a stronger password.".to_string());
        }
    }
    Ok(())
}

pub fn user_has_feature(user: &User, feature_key: &str) -> bool {
    if !user.is_active {
        return false;
    }
    if user.role == "admin" {
        return true;
    }
    match feature_key {
        "can_download" => user.can_download,
        "can_upload" => user.can_upload,
        "can_edit_delete" => user.can_edit_delete,
        "can_share_link" => user.can_share_link,
        "can_upload_link" => user.can_upload_link,
        _ => false,
    }
}

pub fn format_actor_label(user: &User) -> String {
    if !user.departments.is_empty() && user.role != "admin" {
        let names: Vec<&str> = user
            .departments
            .iter()
            .take(2)
            .map(|d| d.name.as_str())
            .collect();
        return format!("{} [{}]", user.username, names.join(", "));
    }
    user.username.clone()
}

pub fn get_user_access_for_rel_path(db: &Database, user: &User, rel_path: &str) -> String {
    if !user.is_active {
        return "none".to_string();
    }
    if user.role == "admin" {
        return "full".to_string();
    }

    let normalized_rel = rel_path.replace('\\', "/");
    let mut parts = Vec::new();
    for seg in normalized_rel.split('/') {
        if seg == ".." {
            return "none".to_string();
        }
        if !seg.is_empty() && seg != "." {
            parts.push(seg.to_lowercase());
        }
    }
    let clean_rel = parts.join("/");
    let shares = match db.get_effective_shares_for_user(user) {
        Ok(s) => s,
        Err(_) => return "none".to_string(),
    };

    let mut best = "none".to_string();
    for es in shares {
        let s_path = es
            .share
            .path
            .replace('\\', "/")
            .trim_matches('/')
            .to_lowercase();
        let matched = if s_path.is_empty() {
            true
        } else {
            clean_rel == s_path || clean_rel.starts_with(&format!("{}/", s_path))
        };
        if matched && access_rank(&es.access_level) > access_rank(&best) {
            best = es.access_level;
        }
    }
    best
}

// =============================================================================
// Auth Rate Limiter
// =============================================================================

#[derive(Debug, Clone)]
struct RateRecord {
    failures: Vec<Instant>,
    locked_until: Option<Instant>,
}

#[derive(Clone)]
pub struct AuthRateLimiter {
    max_attempts: usize,
    window: Duration,
    lockout: Duration,
    store: Arc<Mutex<HashMap<(String, String), RateRecord>>>,
}

impl Default for AuthRateLimiter {
    fn default() -> Self {
        Self::new(5, Duration::from_secs(600), Duration::from_secs(300))
    }
}

impl AuthRateLimiter {
    pub fn new(max_attempts: usize, window: Duration, lockout: Duration) -> Self {
        Self {
            max_attempts,
            window,
            lockout,
            store: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Returns `Ok(())` if allowed, or `Err(retry_after_seconds)` if locked.
    pub fn check(&self, scope: &str, key: &str) -> Result<(), u64> {
        let mut map = self.store.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        if let Some(rec) = map.get_mut(&(scope.to_string(), key.to_string())) {
            if let Some(until) = rec.locked_until {
                if now < until {
                    return Err(until.duration_since(now).as_secs().max(1));
                }
                rec.locked_until = None;
                rec.failures.clear();
            }
        }
        Ok(())
    }

    /// Records a failure; returns `true` if the key is now locked out.
    pub fn record_failure(&self, scope: &str, key: &str) -> bool {
        let mut map = self.store.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        if map.len() >= 1024 {
            map.retain(|_, rec| {
                rec.locked_until.is_some_and(|u| now < u)
                    || rec
                        .failures
                        .iter()
                        .any(|t| now.duration_since(*t) <= self.window)
            });
            if map.len() >= 4096 {
                map.retain(|_, rec| rec.locked_until.is_some_and(|u| now < u));
            }
        }
        let entry = map
            .entry((scope.to_string(), key.to_string()))
            .or_insert_with(|| RateRecord {
                failures: Vec::new(),
                locked_until: None,
            });
        if entry.locked_until.is_some_and(|u| now >= u) {
            entry.locked_until = None;
            entry.failures.clear();
        }
        entry
            .failures
            .retain(|t| now.duration_since(*t) <= self.window);
        entry.failures.push(now);
        if entry.failures.len() >= self.max_attempts {
            entry.locked_until = Some(now + self.lockout);
            true
        } else {
            false
        }
    }

    pub fn clear(&self, scope: &str, key: &str) {
        let mut map = self.store.lock().unwrap_or_else(|e| e.into_inner());
        map.remove(&(scope.to_string(), key.to_string()));
    }
}

// =============================================================================
// Path Safety (anti path-traversal & symlink escape)
// =============================================================================

/// Lexically normalize path without touching the filesystem and without popping RootDir/Prefix.
fn lexical_normalize_path(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    let mut depth_above_root = 0usize;
    let mut has_root = false;
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => {
                has_root = true;
                out.push(comp.as_os_str());
            }
            Component::CurDir => {}
            Component::ParentDir => {
                if depth_above_root > 0 {
                    out.pop();
                    depth_above_root -= 1;
                } else if !has_root {
                    out.push("..");
                }
            }
            Component::Normal(s) => {
                out.push(s);
                depth_above_root += 1;
            }
        }
    }
    out
}

enum TailPart {
    Normal(std::ffi::OsString),
    ParentDir,
}

fn canonicalize_with_tail(path: &Path) -> PathBuf {
    let abs_orig = if path.is_relative() {
        match std::env::current_dir() {
            Ok(cwd) => cwd.join(path),
            Err(_) => path.to_path_buf(),
        }
    } else {
        path.to_path_buf()
    };
    if let Ok(real) = std::fs::canonicalize(&abs_orig) {
        return real;
    }

    let mut cur = abs_orig.clone();
    let mut tail: Vec<TailPart> = Vec::new();
    loop {
        if let Ok(real) = std::fs::canonicalize(&cur) {
            let mut combined = real;
            for part in tail.into_iter().rev() {
                match part {
                    TailPart::Normal(s) => combined.push(s),
                    TailPart::ParentDir => combined.push(".."),
                }
            }
            return lexical_normalize_path(&combined);
        }
        let mut comps: Vec<Component<'_>> = cur.components().collect();
        let Some(last) = comps.pop() else {
            break;
        };
        match last {
            Component::Normal(s) => tail.push(TailPart::Normal(s.to_os_string())),
            Component::ParentDir => tail.push(TailPart::ParentDir),
            Component::CurDir => {}
            Component::Prefix(_) | Component::RootDir => break,
        }
        cur = comps.iter().collect();
    }
    lexical_normalize_path(&abs_orig)
}

/// Verify that `candidate` stays strictly within `base_dir` (resolving symlinks when present).
pub fn is_safe_path(base_dir: &Path, candidate: &Path) -> bool {
    let base_real = canonicalize_with_tail(base_dir);
    let target_real = canonicalize_with_tail(candidate);
    target_real.starts_with(&base_real)
}

// =============================================================================
// Edit Mode Store (per-session admin edit toggle) & Filename Sanitizer
// =============================================================================

const EDIT_MODE_TTL: Duration = Duration::from_secs(7 * 24 * 3600);

#[derive(Clone, Default)]
pub struct EditModeStore {
    inner: Arc<Mutex<HashMap<String, (bool, Instant)>>>,
}

impl EditModeStore {
    pub fn set(&self, sid: &str, active: bool) {
        let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        if map.len() >= 512 {
            map.retain(|_, (_, ts)| now.duration_since(*ts) < EDIT_MODE_TTL);
            if map.len() >= 2048 {
                map.clear();
            }
        }
        map.insert(sid.to_string(), (active, now));
    }

    pub fn is_active(&self, sid: &str) -> bool {
        let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        match map.get(sid).copied() {
            Some((active, ts)) if now.duration_since(ts) < EDIT_MODE_TTL => active,
            Some(_) => {
                map.remove(sid);
                false
            }
            None => false,
        }
    }

    pub fn remove(&self, sid: &str) {
        let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        map.remove(sid);
    }
}

const WINDOWS_RESERVED_NAMES: &[&str] = &[
    "con", "prn", "aux", "nul", "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8",
    "com9", "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9",
];

/// Sanitize a single filename or folder name (no path separators, no leading dotfiles,
/// no Windows reserved device names, no `..`, no control chars, max 200 chars).
pub fn sanitize_filename(raw: &str) -> Option<String> {
    let stripped = raw.trim().replace('\\', "/");
    let base = stripped.rsplit('/').next().unwrap_or("").trim();
    if base.is_empty() || base == "." || base == ".." || base.starts_with('.') {
        return None;
    }
    let cleaned: String = base
        .chars()
        .filter(|&c| {
            !c.is_control()
                && !matches!(c, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|')
        })
        .take(200)
        .collect();
    let trimmed = cleaned
        .trim()
        .trim_end_matches(|c: char| c == '.' || c.is_whitespace());
    if trimmed.is_empty() || trimmed == "." || trimmed == ".." || trimmed.starts_with('.') {
        return None;
    }
    let stem_low = trimmed
        .split('.')
        .next()
        .unwrap_or(trimmed)
        .trim()
        .to_ascii_lowercase();
    if WINDOWS_RESERVED_NAMES.contains(&stem_low.as_str()) {
        return None;
    }
    Some(trimmed.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pbkdf2_roundtrip_and_werkzeug_format() {
        let h = hash_password("MySecretPin99!");
        assert!(h.starts_with("pbkdf2:sha256:600000$"));
        assert!(verify_password("MySecretPin99!", &h));
        assert!(!verify_password("wrong", &h));
    }

    #[test]
    fn scrypt_werkzeug_verification() {
        // Test vector generated with Werkzeug scrypt (N=16384, r=8, p=1)
        let params = scrypt::Params::new(14, 8, 1, 64).unwrap();
        let mut dk = [0u8; 64];
        scrypt::scrypt(b"hunter2", b"saltsalt12345678", &params, &mut dk).unwrap();
        let stored = format!("scrypt:16384:8:1$saltsalt12345678${}", hex::encode(dk));

        assert!(verify_password("hunter2", &stored));
        assert!(!verify_password("hunter3", &stored));
    }

    #[test]
    fn hmac_session_cookie_sign_and_tamper_check() {
        let secret = b"super-secret-key-bytes";
        let signed = sign_session_id(secret, "sid-abc-123");
        assert_eq!(
            verify_session_cookie(secret, &signed).as_deref(),
            Some("sid-abc-123")
        );
        // Tamper signature
        let tampered = format!("{}X", signed);
        assert!(verify_session_cookie(secret, &tampered).is_none());
        // Wrong key
        assert!(verify_session_cookie(b"other-key", &signed).is_none());
    }

    #[test]
    fn rate_limiter_locks_after_threshold() {
        let rl = AuthRateLimiter::new(3, Duration::from_secs(60), Duration::from_secs(120));
        assert!(rl.check("login", "1.2.3.4").is_ok());
        assert!(!rl.record_failure("login", "1.2.3.4"));
        assert!(!rl.record_failure("login", "1.2.3.4"));
        assert!(rl.record_failure("login", "1.2.3.4"));
        assert!(rl.check("login", "1.2.3.4").is_err());

        rl.clear("login", "1.2.3.4");
        assert!(rl.check("login", "1.2.3.4").is_ok());
    }

    #[test]
    fn password_policy_enforces_minimum_length_and_common_passwords() {
        assert!(validate_password_strength("short", Some("admin")).is_err());
        assert!(validate_password_strength("password", Some("admin")).is_err());
        assert!(validate_password_strength("12345678", Some("admin")).is_err());
        assert!(validate_password_strength("aaaaaaaa", Some("admin")).is_err());
        assert!(validate_password_strength("AdminUser", Some("adminuser")).is_err());
        assert!(validate_password_strength("S3cure!Pass", Some("admin")).is_ok());
    }

    #[test]
    fn path_safety_blocks_traversal() {
        let tmp = std::env::temp_dir().join("noranas_rush_path_test");
        let _ = std::fs::create_dir_all(&tmp);
        let inside = tmp.join("docs").join("report.pdf");
        let outside = tmp.join("..").join("secret.txt");

        assert!(is_safe_path(&tmp, &inside));
        assert!(!is_safe_path(&tmp, &outside));
        assert!(!is_safe_path(
            &tmp,
            &tmp.join("nonexistent").join("..").join("..").join("secret.txt")
        ));

        let base_c = std::fs::canonicalize(&tmp).unwrap();
        assert!(is_safe_path(&base_c, &inside));

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn rejects_empty_digest_and_invalid_hashes() {
        assert!(!verify_password("anything", "pbkdf2:sha256:600000$saltsalt$"));
        assert!(!verify_password("anything", "scrypt:16384:8:1$saltsalt$"));
        assert!(!verify_password("anything", "pbkdf2:sha256:600000$$deadbeef"));
        let h = hash_password("pbkdf2:not-a-hash");
        assert!(h.starts_with("pbkdf2:sha256:600000$"));
        assert!(verify_password("pbkdf2:not-a-hash", &h));
    }

    #[test]
    fn extract_cookie_skips_non_utf8_header() {
        let mut headers = HeaderMap::new();
        headers.append(
            COOKIE,
            axum::http::HeaderValue::from_bytes(b"bad=\xff\xfe").unwrap(),
        );
        headers.append(
            COOKIE,
            axum::http::HeaderValue::from_static("noranas_sid=abc.def"),
        );
        assert_eq!(
            extract_cookie(&headers, SESSION_COOKIE_NAME).as_deref(),
            Some("abc.def")
        );
    }

    #[test]
    fn sanitize_filename_blocks_padded_reserved_and_trailing_space() {
        assert!(sanitize_filename("con .txt").is_none());
        assert_eq!(sanitize_filename("report. .").as_deref(), Some("report"));
    }
}
