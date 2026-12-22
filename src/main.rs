//! Entry point for `NoraNAS` (cross-platform Windows & Linux single binary).
//!
//! - Clean portable layout (Option 1):
//!   - Visible: `NoraNAS.exe` (or `NoraNAS` on Linux) + `NAS_Data/`
//!   - Hidden:  `.noranas/` containing `settings.db` (+ `-wal`/`-shm`) and `.secret_key`
//!   - Legacy upgrade support: automatically reuses existing `./settings.db` if present.
//! - On Windows release builds:
//!   - First run (no DB yet): shows native Setup Wizard (NAS folder, port, admin password, LAN).
//!   - Running: shows native Control Panel window; clicking Close (`X`) hides into System Tray.
//!   - Pass `--minimized` / `--tray` to start directly in tray, or `--no-tray` for headless mode.
//! - On Linux: runs purely headless (zero GUI/tray dependencies).
//! - Supports `--init-setup` CLI mode (100% compatible with `install.ps1` & `install.sh`).

#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

mod auth;
mod db;
mod disks;
#[cfg(test)]
mod integration_tests;
mod routes;
mod samba;
mod telegram;
mod telegram_bot;
mod templates;
#[cfg(windows)]
mod tray;
mod updater;
#[cfg(windows)]
mod windows_smb;

use auth::{hash_password, AuthRateLimiter, EditModeStore, SessionTouchCache};
use db::Database;
use disks::DiskMigrationManager;
use rand::RngCore;
use routes::files_routes::ThumbnailCache;
use routes::portal_routes::TelemetryMonitor;
#[cfg(windows)]
use std::net::TcpStream;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::Arc;
#[cfg(windows)]
use std::time::Duration;
use telegram::OtpStore;
use templates::{build_template_engine, TemplateEngine};
use tracing_subscriber::EnvFilter;

const HIDDEN_DATA_DIR: &str = ".noranas";

#[derive(Clone)]
pub struct AppState {
    pub db: Database,
    pub db_path: PathBuf,
    pub templates: TemplateEngine,
    pub secret_key: Arc<Vec<u8>>,
    pub rate_limiter: AuthRateLimiter,
    pub touch_cache: SessionTouchCache,
    pub edit_mode: EditModeStore,
    pub thumb_cache: ThumbnailCache,
    pub otp_store: OtpStore,
    pub migrations: DiskMigrationManager,
    pub telemetry: TelemetryMonitor,
    pub default_wallpaper: PathBuf,
    pub fallback_storage_dir: PathBuf,
}

impl AppState {
    pub fn effective_storage_dir(&self) -> PathBuf {
        let configured = self
            .db
            .get_setting("directory", "")
            .unwrap_or_default();
        let trimmed = configured.trim();
        if trimmed.is_empty() {
            self.fallback_storage_dir.clone()
        } else {
            PathBuf::from(trimmed)
        }
    }
}

fn env_var_any(keys: &[&str]) -> Option<String> {
    for k in keys {
        if let Ok(v) = std::env::var(k) {
            let trimmed = v.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

/// Ensure parent directory exists, and mark `.noranas` hidden on Windows.
fn ensure_parent_dir(path: &Path) {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            let _ = std::fs::create_dir_all(parent);
            #[cfg(windows)]
            {
                if parent
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with('.'))
                {
                    tray::mark_path_hidden(parent);
                }
            }
        }
    }
}

/// Resolve default SQLite path:
/// 1) Explicit env `NORANAS_DB_PATH` / `RUSH_DB_PATH`
/// 2) Legacy `./settings.db` if already present (seamless upgrade from Python NoraNAS)
/// 3) Clean hidden `./.noranas/settings.db`
fn resolve_db_path() -> PathBuf {
    if let Some(p) = env_var_any(&["NORANAS_DB_PATH", "RUSH_DB_PATH"]) {
        return PathBuf::from(p);
    }
    let legacy = PathBuf::from("settings.db");
    if legacy.exists() {
        return legacy;
    }
    PathBuf::from(HIDDEN_DATA_DIR).join("settings.db")
}

/// Resolve default secret key path (kept inside hidden `.noranas/` unless overridden).
fn resolve_secret_path() -> PathBuf {
    if let Some(p) = env_var_any(&["NORANAS_SECRET_KEY", "RUSH_SECRET_KEY"]) {
        return PathBuf::from(p);
    }
    let legacy = PathBuf::from(".secret_key");
    if legacy.exists() {
        return legacy;
    }
    PathBuf::from(HIDDEN_DATA_DIR).join(".secret_key")
}

fn load_or_create_secret_key(path: &Path) -> Vec<u8> {
    ensure_parent_dir(path);
    if let Ok(bytes) = std::fs::read(path) {
        if bytes.len() >= 16 {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
            }
            return bytes;
        }
    }
    let mut key = vec![0u8; 32];
    rand::thread_rng().fill_bytes(&mut key);
    let _ = std::fs::write(path, &key);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    #[cfg(windows)]
    {
        if path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.starts_with('.'))
        {
            tray::mark_path_hidden(path);
        }
    }
    key
}

#[cfg(windows)]
fn is_local_port_open(port: u16) -> bool {
    let addr: SocketAddr = ([127, 0, 0, 1], port).into();
    TcpStream::connect_timeout(&addr, Duration::from_millis(350)).is_ok()
}

/// Search CWD and up to 4 ancestors of the running executable for a relative path
/// matching `predicate`. Makes the binary portable regardless of working directory.
fn discover_asset_path<F: Fn(&Path) -> bool>(candidates: &[&str], predicate: F) -> Option<PathBuf> {
    let mut roots: Vec<PathBuf> = Vec::new();
    if let Ok(cwd) = std::env::current_dir() {
        roots.push(cwd);
    }
    if let Ok(exe) = std::env::current_exe() {
        let mut cur = exe.parent();
        for _ in 0..4 {
            if let Some(dir) = cur {
                roots.push(dir.to_path_buf());
                cur = dir.parent();
            } else {
                break;
            }
        }
    }
    for root in roots {
        for rel in candidates {
            let p = root.join(rel);
            if predicate(&p) {
                return Some(p);
            }
        }
    }
    None
}

/// Mirrors `app.py --init-setup` used by `install.ps1` and `install.sh`.
fn run_init_setup() {
    let db_path = resolve_db_path();
    ensure_parent_dir(&db_path);
    let nas_dir = env_var_any(&["WFS_INIT_DIR"]).unwrap_or_else(|| "NAS_Data".to_string());
    let app_port = env_var_any(&["WFS_INIT_PORT"]).unwrap_or_else(|| "5000".to_string());
    let admin_pw = std::env::var("WFS_INIT_PW").unwrap_or_default();
    let is_fresh = std::env::var("WFS_FRESH").unwrap_or_default() == "1";

    if is_fresh && !admin_pw.trim().is_empty() {
        if let Err(msg) = crate::auth::validate_password_strength(admin_pw.trim(), Some("admin")) {
            eprintln!("NoraNAS: {}", msg);
            std::process::exit(1);
        }
    }

    let _ = std::fs::create_dir_all(&nas_dir);
    let db = Database::open(&db_path).expect("failed to open SQLite database during --init-setup");
    db.init_and_migrate(&nas_dir, &app_port)
        .expect("failed to initialize SQLite tables during --init-setup");
    let _ = db.set_setting("directory", &nas_dir);
    let _ = db.set_setting("port", &app_port);

    if is_fresh && !admin_pw.trim().is_empty() {
        let hashed = hash_password(admin_pw.trim());
        let _ = db.set_setting("login_pin", &hashed);
        let _ = db.update_admin_password_sync(&hashed);
    }
}

fn resolve_bind_addr(host: &str, port: u16) -> SocketAddr {
    let trimmed = host.trim();
    let bare = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    if let Ok(ip) = bare.parse::<IpAddr>() {
        return SocketAddr::new(ip, port);
    }
    if let Ok(mut addrs) = (bare, port).to_socket_addrs() {
        if let Some(addr) = addrs.next() {
            return addr;
        }
    }
    tracing::error!(
        "Invalid bind host '{}'; falling back to 0.0.0.0:{}",
        host,
        port
    );
    SocketAddr::from(([0, 0, 0, 0], port))
}

async fn run_http_server(
    app: axum::Router,
    addr: SocketAddr,
    db_path: PathBuf,
    shared_dir: String,
    templates_label: String,
    static_label: String,
) {
    tracing::info!(
        "NoraNAS listening on http://{} (db={}, storage={}, templates={}, static={})",
        addr,
        db_path.display(),
        shared_dir,
        templates_label,
        static_label,
    );

    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .expect("failed to bind TCP listener");
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await
    .expect("server error");
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--init-setup") {
        run_init_setup();
        return;
    }

    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let no_tray = args.iter().any(|a| a == "--no-tray")
        || env_var_any(&["NORANAS_NO_TRAY", "RUSH_NO_TRAY"]).as_deref() == Some("1");
    let start_minimized = args.iter().any(|a| a == "--minimized" || a == "--tray")
        || env_var_any(&["NORANAS_START_MINIMIZED"]).as_deref() == Some("1");
    let skip_wizard = args.iter().any(|a| a == "--skip-setup")
        || env_var_any(&["NORANAS_SKIP_SETUP"]).as_deref() == Some("1");

    let db_path = resolve_db_path();
    let secret_path = resolve_secret_path();
    let env_host = env_var_any(&["NORANAS_HOST", "RUSH_HOST"]);
    let env_port: Option<u16> = env_var_any(&["NORANAS_PORT", "RUSH_PORT"])
        .and_then(|v| v.parse().ok())
        .filter(|&p| p >= 1);
    #[cfg_attr(not(windows), allow(unused_mut))]
    let mut shared_dir = env_var_any(&["NORANAS_SHARED_DIR", "RUSH_SHARED_DIR"])
        .unwrap_or_else(|| "NAS_Data".to_string());

    let is_fresh_db = !db_path.exists();

    // On Windows GUI launch with no existing database, show First-Time Setup Wizard
    // (NAS folder, port, admin password, LAN toggle) before initializing DB or creating folders.
    #[cfg(windows)]
    let mut wizard_result: Option<tray::SetupWizardResult> = None;
    #[cfg(windows)]
    {
        if is_fresh_db && !no_tray && !start_minimized && !skip_wizard {
            let default_nas = std::env::current_dir()
                .map(|cwd| cwd.join(&shared_dir))
                .unwrap_or_else(|_| PathBuf::from(&shared_dir));
            let default_port = env_port.unwrap_or(5000);
            let default_lan = env_host
                .as_deref()
                .map(|h| h == "0.0.0.0")
                .unwrap_or(true);
            match tray::run_first_time_setup_wizard(&default_nas, default_port, default_lan) {
                Some(res) => {
                    shared_dir = res.nas_dir.clone();
                    wizard_result = Some(res);
                }
                None => {
                    // User cancelled setup: exit cleanly without creating stray files
                    return;
                }
            }
        }
    }
    let _ = (is_fresh_db, skip_wizard);

    ensure_parent_dir(&db_path);

    let default_port_str = env_port.unwrap_or(5000).to_string();
    #[cfg(windows)]
    let mut set_wizard_init_pw = false;
    #[cfg(windows)]
    if let Some(ref res) = wizard_result {
        if !res.admin_password.trim().is_empty() {
            std::env::set_var("WFS_INIT_PW", res.admin_password.trim());
            set_wizard_init_pw = true;
        }
    }
    let db = Database::open(&db_path).expect("failed to open SQLite database");
    db.init_and_migrate(&shared_dir, &default_port_str)
        .expect("failed to initialize/migrate SQLite tables");
    #[cfg(windows)]
    if set_wizard_init_pw {
        std::env::remove_var("WFS_INIT_PW");
    }

    #[cfg(windows)]
    if let Some(res) = wizard_result {
        let _ = std::fs::create_dir_all(&res.nas_dir);
        let _ = db.set_setting("directory", &res.nas_dir);
        let _ = db.set_setting("port", &res.port.to_string());
        let _ = db.set_setting("host", if res.allow_lan { "0.0.0.0" } else { "127.0.0.1" });
        if !res.admin_password.trim().is_empty() {
            let hashed = hash_password(res.admin_password.trim());
            let _ = db.set_setting("login_pin", &hashed);
            let _ = db.update_admin_password_sync(&hashed);
        }
        // When running elevated on Windows, automatically sync admin SMB user + open Firewall
        // in the background so LAN Web & SMB work out-of-the-box without manual steps!
        if samba::can_auto_sync_silently() {
            let db_bg = db.clone();
            let nas_bg = PathBuf::from(&res.nas_dir);
            let pw_bg = res.admin_password.trim().to_string();
            std::thread::spawn(move || {
                if !pw_bg.is_empty() {
                    let _ = samba::sync_samba_user("admin", Some(&pw_bg), true);
                }
                let shares = db_bg.list_shares().unwrap_or_default();
                let users = db_bg.list_users().unwrap_or_default();
                let _ = samba::apply_smb_config(
                    &db_bg,
                    &shares,
                    &users,
                    &nas_bg,
                    samba::DEFAULT_SMB_CONF,
                    false,
                );
            });
        }
    }

    let host = env_host.unwrap_or_else(|| {
        db.get_setting("host", "0.0.0.0")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| "0.0.0.0".to_string())
    });

    let port: u16 = env_port.unwrap_or_else(|| {
        db.get_setting("port", "5000")
            .ok()
            .and_then(|v| v.trim().parse().ok())
            .filter(|&p| p >= 1)
            .unwrap_or(5000)
    });

    // Windows duplicate-launch & graceful restart handling (mirrors app.py)
    #[cfg(windows)]
    {
        if std::env::var("NORANAS_RESTARTING").unwrap_or_default() == "1" {
            for _ in 0..25 {
                if !is_local_port_open(port) {
                    break;
                }
                std::thread::sleep(Duration::from_millis(200));
            }
        } else if is_local_port_open(port) {
            tracing::info!(
                "NoraNAS is already running on port {}; skipping duplicate launch.",
                port
            );
            if std::env::var("NORANAS_NO_BROWSER").unwrap_or_default() != "1"
                && !tray::bring_existing_window_to_front()
            {
                tray::open_url_in_browser(&format!("http://127.0.0.1:{}/portal", port));
            }
            return;
        }
    }

    let templates_dir = env_var_any(&["NORANAS_TEMPLATES_DIR", "RUSH_TEMPLATES_DIR"])
        .map(PathBuf::from)
        .filter(|p| p.join("login.html").is_file())
        .or_else(|| {
            discover_asset_path(&["templates", "rush/templates"], |p| {
                p.join("login.html").is_file()
            })
        });

    let static_dir = env_var_any(&["NORANAS_STATIC_DIR", "RUSH_STATIC_DIR"])
        .map(PathBuf::from)
        .filter(|p| p.join("vendor/tailwind.min.css").is_file())
        .or_else(|| {
            discover_asset_path(&["static", "../static", "rush/static"], |p| {
                p.join("vendor/tailwind.min.css").is_file()
            })
        });

    let default_wallpaper = env_var_any(&["NORANAS_WALLPAPER_PATH", "RUSH_WALLPAPER_PATH"])
        .map(PathBuf::from)
        .filter(|p| p.is_file())
        .or_else(|| discover_asset_path(&["image.jpg", "../image.jpg"], |p| p.is_file()))
        .unwrap_or_else(|| PathBuf::from("image.jpg"));

    let secret_key = Arc::new(load_or_create_secret_key(&secret_path));
    let templates = build_template_engine(templates_dir.clone());

    let state = AppState {
        db,
        db_path: db_path.clone(),
        templates,
        secret_key,
        rate_limiter: AuthRateLimiter::default(),
        touch_cache: SessionTouchCache::default(),
        edit_mode: EditModeStore::default(),
        thumb_cache: ThumbnailCache::default(),
        otp_store: OtpStore::default(),
        migrations: DiskMigrationManager::default(),
        telemetry: TelemetryMonitor::default(),
        default_wallpaper,
        fallback_storage_dir: PathBuf::from(&shared_dir),
    };

    let effective_storage = state.effective_storage_dir();
    let _ = std::fs::create_dir_all(&effective_storage);

    telegram_bot::spawn_bot_poller(state.clone());

    let app = routes::build_router(state, static_dir.clone());
    let addr = resolve_bind_addr(&host, port);

    let templates_label = templates_dir
        .as_ref()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "embedded".to_string());
    let static_label = static_dir
        .as_ref()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "embedded".to_string());

    let rt = tokio::runtime::Runtime::new().expect("failed to create Tokio runtime");

    #[cfg(windows)]
    {
        if !no_tray {
            let ui_cfg = tray::WindowsUiConfig {
                host: host.clone(),
                port,
                storage_dir: effective_storage.clone(),
                db_path: db_path.clone(),
                start_minimized,
            };
            let storage_str = effective_storage.display().to_string();
            std::thread::spawn(move || {
                rt.block_on(run_http_server(
                    app,
                    addr,
                    db_path,
                    storage_str,
                    templates_label,
                    static_label,
                ));
            });
            tray::run_windows_ui(ui_cfg);
            return;
        }
    }

    let _ = (no_tray, start_minimized);
    rt.block_on(run_http_server(
        app,
        addr,
        db_path,
        effective_storage.display().to_string(),
        templates_label,
        static_label,
    ));
}
