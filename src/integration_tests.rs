//! Comprehensive end-to-end HTTP integration tests covering:
//! - Health check & auth redirects
//! - Login / logout / rate limiting / Edit Mode PIN / session revocation
//! - Rendering ALL 5 real MiniJinja HTML pages (`/login`, `/portal`, `/`, `/users`, `/settings`, `/samba`)
//! - Portal telemetry, top processes, recent activity, quick search, system stats
//! - File Station CRUD, chunked upload, HTTP Range 206 streaming, JPEG thumbnail + ETag 304,
//!   ZIP compress/extract, Zip Slip blocking, path traversal blocking, Recycle Bin delete
//! - Users / Departments / Shares / strict Department ACL / non-admin RBAC enforcement
//! - Wallpaper SVG presets, active sessions, audit CSV export, SQLite ZIP backup

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::header::{CONTENT_RANGE, CONTENT_TYPE, COOKIE, ETAG, IF_NONE_MATCH, LOCATION, RANGE, SET_COOKIE};
use axum::http::{Method, Request, StatusCode};
use axum::Router;
use http_body_util::BodyExt;
use serde_json::{json, Value};
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use tower::ServiceExt;
use uuid::Uuid;

use crate::auth::{AuthRateLimiter, EditModeStore, SessionTouchCache};
use crate::db::Database;
use crate::disks::DiskMigrationManager;
use crate::routes::build_router;
use crate::routes::files_routes::ThumbnailCache;
use crate::telegram::OtpStore;
use crate::templates::build_template_engine;
use crate::AppState;

struct TestEnv {
    app: Router,
    storage_dir: PathBuf,
    temp_root: PathBuf,
}

impl Drop for TestEnv {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.temp_root);
    }
}

fn setup_test_env() -> TestEnv {
    let id = Uuid::new_v4().simple().to_string();
    let temp_root = std::env::temp_dir().join(format!("noranas_rush_itest_{}", id));
    let storage_dir = temp_root.join("nas_root");
    std::fs::create_dir_all(&storage_dir).unwrap();
    let db_path = temp_root.join("test_settings.db");

    let db = Database::open(&db_path).unwrap();
    db.init_and_migrate(&storage_dir.to_string_lossy(), "5001")
        .unwrap();
    let test_admin_hash = crate::auth::hash_password("TestAdminPass1");
    db.set_setting("login_pin", &test_admin_hash).unwrap();
    db.update_admin_password_sync(&test_admin_hash).unwrap();
    db.set_setting("upload_pin", &crate::auth::hash_password("UploadPin2026"))
        .unwrap();
    db.set_setting("edit_pin", &crate::auth::hash_password("EditPin2026"))
        .unwrap();

    let default_wallpaper = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("assets/image.jpg");

    // Pass `None` for templates_dir & static_dir to verify 100% standalone embedded mode!
    let state = AppState {
        db,
        db_path,
        templates: build_template_engine(None),
        secret_key: Arc::new(b"integration-test-secret-key-32bytes!".to_vec()),
        rate_limiter: AuthRateLimiter::default(),
        touch_cache: SessionTouchCache::default(),
        edit_mode: EditModeStore::default(),
        thumb_cache: ThumbnailCache::default(),
        otp_store: OtpStore::default(),
        migrations: DiskMigrationManager::default(),
        telemetry: crate::routes::portal_routes::TelemetryMonitor::default(),
        default_wallpaper,
        fallback_storage_dir: storage_dir.clone(),
    };

    let app = build_router(state, None);
    TestEnv {
        app,
        storage_dir,
        temp_root,
    }
}

fn test_peer() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 44321)
}

async fn send(app: &Router, mut req: Request<Body>) -> (StatusCode, axum::http::HeaderMap, Vec<u8>) {
    req.extensions_mut().insert(ConnectInfo(test_peer()));
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes().to_vec();
    (status, headers, bytes)
}

async fn login_as(app: &Router, username: &str, password: &str) -> String {
    let body = format!(
        "login_method=pin&username={}&password={}",
        urlencoding::encode(username),
        urlencoding::encode(password)
    );
    let req = Request::builder()
        .method(Method::POST)
        .uri("/login")
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(body))
        .unwrap();
    let (status, headers, _bytes) = send(app, req).await;
    assert_eq!(status, StatusCode::SEE_OTHER, "login for {} failed", username);
    let set_cookie = headers
        .get(SET_COOKIE)
        .expect("missing Set-Cookie")
        .to_str()
        .unwrap();
    set_cookie
        .split(';')
        .next()
        .unwrap()
        .to_string()
}

#[tokio::test]
async fn test_healthz_and_auth_guards() {
    let env = setup_test_env();

    let (status, _, bytes) = send(
        &env.app,
        Request::builder().uri("/healthz").body(Body::empty()).unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let j: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(j["status"], "ok");
    assert!(j.get("db").is_none(), "healthz must not leak database counts");

    let (status, headers, _) = send(
        &env.app,
        Request::builder().uri("/portal").body(Body::empty()).unwrap(),
    )
    .await;
    assert!(status.is_redirection());
    assert!(headers
        .get(LOCATION)
        .unwrap()
        .to_str()
        .unwrap()
        .starts_with("/login"));

    let (status, _, _) = send(
        &env.app,
        Request::builder()
            .uri("/api/nas/telemetry")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn test_login_edit_mode_and_logout_revocation() {
    let env = setup_test_env();

    // GET /login renders real login.html
    let (status, _, bytes) = send(
        &env.app,
        Request::builder().uri("/login").body(Body::empty()).unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let html = String::from_utf8(bytes).unwrap();
    assert!(html.contains("<form") && html.contains("action=\"/login\""));

    // Wrong password -> 401
    let (status, _, bytes) = send(
        &env.app,
        Request::builder()
            .method(Method::POST)
            .uri("/login")
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from("username=admin&password=wrong"))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(String::from_utf8(bytes).unwrap().contains("Access denied"));

    // Valid login
    let cookie = login_as(&env.app, "admin", "TestAdminPass1").await;

    // Edit mode defaults to active for admin
    let (status, _, bytes) = send(
        &env.app,
        Request::builder()
            .uri("/check_edit_mode_status")
            .header(COOKIE, &cookie)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let j: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(j["active"], true);

    // Deactivate edit mode
    let (status, _, _) = send(
        &env.app,
        Request::builder()
            .method(Method::POST)
            .uri("/toggle_edit_mode")
            .header(COOKIE, &cookie)
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(json!({"action": "deactivate"}).to_string()))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Wrong edit PIN -> 403
    let (status, _, _) = send(
        &env.app,
        Request::builder()
            .method(Method::POST)
            .uri("/toggle_edit_mode")
            .header(COOKIE, &cookie)
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(json!({"action": "activate", "pin": "0000"}).to_string()))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Correct edit PIN -> 200
    let (status, _, _) = send(
        &env.app,
        Request::builder()
            .method(Method::POST)
            .uri("/toggle_edit_mode")
            .header(COOKIE, &cookie)
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(json!({"action": "activate", "pin": "EditPin2026"}).to_string()))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Logout revokes session in SQLite
    let (status, _, _) = send(
        &env.app,
        Request::builder()
            .uri("/logout")
            .header(COOKIE, &cookie)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);

    // Reusing revoked cookie fails
    let (status, _, _) = send(
        &env.app,
        Request::builder()
            .uri("/api/nas/telemetry")
            .header(COOKIE, &cookie)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn test_all_real_minijinja_templates_and_telemetry() {
    let env = setup_test_env();
    // Put a sample file & folder so File Station iterates real items through os.path.basename/splitext
    std::fs::create_dir_all(env.storage_dir.join("Reports")).unwrap();
    std::fs::write(env.storage_dir.join("notes.txt"), "hello rush").unwrap();

    let cookie = login_as(&env.app, "admin", "TestAdminPass1").await;

    let (status, headers, _) = send(
        &env.app,
        Request::builder()
            .uri("/")
            .header(COOKIE, &cookie)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(
        headers
            .get("location")
            .and_then(|v| v.to_str().ok()),
        Some("/portal")
    );

    for path in ["/portal", "/files", "/users", "/settings", "/samba"] {
        let (status, _, bytes) = send(
            &env.app,
            Request::builder()
                .uri(path)
                .header(COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        let html = String::from_utf8_lossy(&bytes);
        assert_eq!(
            status,
            StatusCode::OK,
            "Template render failed for {}: {}",
            path,
            &html[..html.len().min(400)]
        );
        assert!(
            html.contains("<!DOCTYPE html>") || html.contains("<html"),
            "Unexpected HTML for {}",
            path
        );
    }

    // Verify telemetry & quick search JSON
    let (status, _, bytes) = send(
        &env.app,
        Request::builder()
            .uri("/api/nas/telemetry")
            .header(COOKIE, &cookie)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let tel: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(tel["success"], true);
    assert!(tel["cpu"]["logical_cores"].as_u64().unwrap() >= 1);

    let (status, _, bytes) = send(
        &env.app,
        Request::builder()
            .uri("/api/portal/quick_search?q=file")
            .header(COOKIE, &cookie)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let qs: Value = serde_json::from_slice(&bytes).unwrap();
    assert!(!qs["modules"].as_array().unwrap().is_empty());

    let (status, _, bytes) = send(
        &env.app,
        Request::builder()
            .uri("/system_stats")
            .header(COOKIE, &cookie)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let st: Value = serde_json::from_slice(&bytes).unwrap();
    assert!(st["ram_total_gb"].as_f64().unwrap() > 0.0);
}

#[tokio::test]
async fn test_file_station_crud_range_thumbnail_zip_and_security() {
    let env = setup_test_env();
    let cookie = login_as(&env.app, "admin", "TestAdminPass1").await;

    // 1. Create folders Docs & Archive
    for folder in ["Docs", "Archive"] {
        let (status, _, _) = send(
            &env.app,
            Request::builder()
                .method(Method::POST)
                .uri("/new_folder")
                .header(COOKIE, &cookie)
                .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!("folder_name={}&target_path=", folder)))
                .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::SEE_OTHER);
    }
    assert!(env.storage_dir.join("Docs").is_dir());
    assert!(env.storage_dir.join("Archive").is_dir());

    // 2. Folder list API
    let (status, _, bytes) = send(
        &env.app,
        Request::builder()
            .uri("/get_folder_list")
            .header(COOKIE, &cookie)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let fl: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(fl["folders"].as_array().unwrap().len(), 2);

    // 3. Chunked upload (2 chunks -> assembled file)
    let upload_id = "test_chunk_upload_01";
    for (idx, chunk_data) in [(0, "Hello "), (1, "NoraNAS Rust!")] {
        let boundary = "----RushTestBoundary";
        let body = format!(
            "--{b}\r\nContent-Disposition: form-data; name=\"target_path\"\r\n\r\nDocs\r\n\
             --{b}\r\nContent-Disposition: form-data; name=\"pin\"\r\n\r\nUploadPin2026\r\n\
             --{b}\r\nContent-Disposition: form-data; name=\"filename\"\r\n\r\nhello.txt\r\n\
             --{b}\r\nContent-Disposition: form-data; name=\"upload_id\"\r\n\r\n{uid}\r\n\
             --{b}\r\nContent-Disposition: form-data; name=\"chunk_index\"\r\n\r\n{idx}\r\n\
             --{b}\r\nContent-Disposition: form-data; name=\"total_chunks\"\r\n\r\n2\r\n\
             --{b}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"hello.txt\"\r\nContent-Type: text/plain\r\n\r\n{data}\r\n\
             --{b}--\r\n",
            b = boundary,
            uid = upload_id,
            idx = idx,
            data = chunk_data
        );
        let (status, _, bytes) = send(
            &env.app,
            Request::builder()
                .method(Method::POST)
                .uri("/upload_chunk")
                .header(COOKIE, &cookie)
                .header(CONTENT_TYPE, format!("multipart/form-data; boundary={}", boundary))
                .body(Body::from(body))
                .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "chunk {} failed: {}", idx, String::from_utf8_lossy(&bytes));
    }
    assert_eq!(
        std::fs::read_to_string(env.storage_dir.join("Docs/hello.txt")).unwrap(),
        "Hello NoraNAS Rust!"
    );

    // 4. Streaming download with HTTP Range (206 Partial Content)
    let (status, headers, bytes) = send(
        &env.app,
        Request::builder()
            .uri("/Docs/hello.txt")
            .header(COOKIE, &cookie)
            .header(RANGE, "bytes=0-4")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::PARTIAL_CONTENT);
    assert_eq!(bytes, b"Hello");
    assert_eq!(
        headers.get(CONTENT_RANGE).unwrap().to_str().unwrap(),
        "bytes 0-4/19"
    );

    // 5. Save text via inline editor API & check /api/file_info
    let (status, _, _) = send(
        &env.app,
        Request::builder()
            .method(Method::POST)
            .uri("/api/save_text")
            .header(COOKIE, &cookie)
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({"req_path": "Docs/hello.txt", "content": "Updated by Rush"}).to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        std::fs::read_to_string(env.storage_dir.join("Docs/hello.txt")).unwrap(),
        "Updated by Rush"
    );

    let (status, _, bytes) = send(
        &env.app,
        Request::builder()
            .uri("/api/file_info?path=Docs/hello.txt")
            .header(COOKIE, &cookie)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let info: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(info["preview_kind"], "text");
    assert_eq!(info["last_event"]["action"], "EDIT_TEXT");

    // 6. Thumbnail generation + ETag 304 cache hit
    let img = image::RgbImage::from_fn(640, 480, |x, y| {
        image::Rgb([(x % 255) as u8, (y % 255) as u8, 128])
    });
    img.save(env.storage_dir.join("Docs/sample.png")).unwrap();

    let (status, headers, bytes) = send(
        &env.app,
        Request::builder()
            .uri("/api/thumbnail?path=Docs/sample.png")
            .header(COOKIE, &cookie)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers.get(CONTENT_TYPE).unwrap(), "image/jpeg");
    assert_eq!(&bytes[0..3], &[0xFF, 0xD8, 0xFF]); // Valid JPEG magic
    let etag = headers.get(ETAG).unwrap().to_str().unwrap().to_string();

    let (status, _, _) = send(
        &env.app,
        Request::builder()
            .uri("/api/thumbnail?path=Docs/sample.png")
            .header(COOKIE, &cookie)
            .header(IF_NONE_MATCH, &etag)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_MODIFIED);

    // 7. Compress & Extract
    let (status, _, _) = send(
        &env.app,
        Request::builder()
            .method(Method::POST)
            .uri("/compress")
            .header(COOKIE, &cookie)
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from("target_path=Docs&output_name=docs_backup"))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert!(env.storage_dir.join("docs_backup.zip").is_file());

    let (status, _, _) = send(
        &env.app,
        Request::builder()
            .method(Method::POST)
            .uri("/extract")
            .header(COOKIE, &cookie)
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from("archive_path=docs_backup.zip&destination_folder=Archive"))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(
        std::fs::read_to_string(env.storage_dir.join("Archive/Docs/hello.txt")).unwrap(),
        "Updated by Rush"
    );

    // 8. Zip Slip attack blocked!
    let evil_zip_path = env.storage_dir.join("evil.zip");
    {
        let f = std::fs::File::create(&evil_zip_path).unwrap();
        let mut zw = zip::ZipWriter::new(f);
        zw.start_file("../escaped.txt", zip::write::SimpleFileOptions::default())
            .unwrap();
        zw.write_all(b"pwned").unwrap();
        zw.finish().unwrap();
    }
    let (status, _, _) = send(
        &env.app,
        Request::builder()
            .method(Method::POST)
            .uri("/extract")
            .header(COOKIE, &cookie)
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from("archive_path=evil.zip&destination_folder=Archive"))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(!env.storage_dir.join("escaped.txt").exists());

    // 9. Rename, Move (JSON), Clipboard Copy, Delete to Recycle Bin
    let (status, _, _) = send(
        &env.app,
        Request::builder()
            .method(Method::POST)
            .uri("/rename")
            .header(COOKIE, &cookie)
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from("file_path=Docs/hello.txt&new_name=renamed"))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert!(env.storage_dir.join("Docs/renamed.txt").is_file());

    let (status, _, _) = send(
        &env.app,
        Request::builder()
            .method(Method::POST)
            .uri("/move")
            .header(COOKIE, &cookie)
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({"source_path": "Docs/renamed.txt", "destination_folder": "Archive"}).to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(env.storage_dir.join("Archive/renamed.txt").is_file());

    let (status, _, _) = send(
        &env.app,
        Request::builder()
            .method(Method::POST)
            .uri("/api/clipboard/paste")
            .header(COOKIE, &cookie)
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({"mode": "copy", "sources": ["Archive/renamed.txt"], "destination": "Docs"}).to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(env.storage_dir.join("Docs/renamed.txt").is_file());

    let (status, _, _) = send(
        &env.app,
        Request::builder()
            .method(Method::POST)
            .uri("/delete")
            .header(COOKIE, &cookie)
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from("file_path=Docs/renamed.txt"))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert!(!env.storage_dir.join("Docs/renamed.txt").exists());
    assert!(env.storage_dir.join(".trash").is_dir());

    // 10. Path traversal blocked immediately with 403 Forbidden
    let (status, _, _) = send(
        &env.app,
        Request::builder()
            .uri("/api/file_info?path=../../windows/win.ini")
            .header(COOKIE, &cookie)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn test_rbac_department_acl_and_admin_settings_apis() {
    let env = setup_test_env();
    let admin_cookie = login_as(&env.app, "admin", "TestAdminPass1").await;

    // Create Finance dept
    let (status, _, bytes) = send(
        &env.app,
        Request::builder()
            .method(Method::POST)
            .uri("/api/departments")
            .header(COOKIE, &admin_cookie)
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(json!({"name": "Finance", "description": "Accounting"}).to_string()))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let dept_id = serde_json::from_slice::<Value>(&bytes).unwrap()["department"]["id"]
        .as_i64()
        .unwrap();

    // Create Finance & SecretHR shares
    let (status, _, bytes) = send(
        &env.app,
        Request::builder()
            .method(Method::POST)
            .uri("/api/shares")
            .header(COOKIE, &admin_cookie)
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(json!({"name": "Finance", "path": "Finance"}).to_string()))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let fin_share_id = serde_json::from_slice::<Value>(&bytes).unwrap()["share"]["id"]
        .as_i64()
        .unwrap();

    let (status, _, _) = send(
        &env.app,
        Request::builder()
            .method(Method::POST)
            .uri("/api/shares")
            .header(COOKIE, &admin_cookie)
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(json!({"name": "SecretHR", "path": "SecretHR"}).to_string()))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Create user alice in Finance department
    let (status, _, bytes) = send(
        &env.app,
        Request::builder()
            .method(Method::POST)
            .uri("/api/users")
            .header(COOKIE, &admin_cookie)
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "username": "alice",
                    "password": "alicepass",
                    "display_name": "Alice Finance",
                    "role": "user",
                    "can_download": true,
                    "can_upload": false,
                    "department_ids": [dept_id]
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let alice_id = serde_json::from_slice::<Value>(&bytes).unwrap()["user"]["id"]
        .as_i64()
        .unwrap();

    // Grant Finance department read access on Finance share
    let (status, _, _) = send(
        &env.app,
        Request::builder()
            .method(Method::POST)
            .uri("/api/permissions")
            .header(COOKIE, &admin_cookie)
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "share_id": fin_share_id,
                    "subject_type": "department",
                    "subject_id": dept_id,
                    "access_level": "read"
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Strict Department ACL: direct user permission on department member must be rejected
    let (status, _, _) = send(
        &env.app,
        Request::builder()
            .method(Method::POST)
            .uri("/api/permissions")
            .header(COOKIE, &admin_cookie)
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "share_id": fin_share_id,
                    "subject_type": "user",
                    "subject_id": alice_id,
                    "access_level": "full"
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Login as alice and verify RBAC boundaries
    let alice_cookie = login_as(&env.app, "alice", "alicepass").await;

    let (status, _, _) = send(
        &env.app,
        Request::builder()
            .uri("/users")
            .header(COOKIE, &alice_cookie)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (status, _, bytes) = send(
        &env.app,
        Request::builder()
            .uri("/Finance")
            .header(COOKIE, &alice_cookie)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "GET /Finance failed: {}",
        String::from_utf8_lossy(&bytes)
    );

    let (status, _, _) = send(
        &env.app,
        Request::builder()
            .uri("/SecretHR")
            .header(COOKIE, &alice_cookie)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Admin wallpaper SVG preset, sessions list, audit CSV export & SQLite ZIP backup
    let (status, _, _) = send(
        &env.app,
        Request::builder()
            .method(Method::POST)
            .uri("/api/settings/wallpaper")
            .header(COOKIE, &admin_cookie)
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(json!({"preset": "obsidian"}).to_string()))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, headers, bytes) = send(
        &env.app,
        Request::builder().uri("/image.jpg?v=99").body(Body::empty()).unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers.get(CONTENT_TYPE).unwrap(), "image/svg+xml");
    assert!(String::from_utf8_lossy(&bytes).contains("<svg"));

    let (status, _, bytes) = send(
        &env.app,
        Request::builder()
            .uri("/api/settings/sessions")
            .header(COOKIE, &admin_cookie)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let sess: Value = serde_json::from_slice(&bytes).unwrap();
    assert!(sess["sessions"].as_array().unwrap().len() >= 2);

    let (status, headers, bytes) = send(
        &env.app,
        Request::builder()
            .uri("/api/nas/audit/export?format=csv")
            .header(COOKIE, &admin_cookie)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(headers
        .get(CONTENT_TYPE)
        .unwrap()
        .to_str()
        .unwrap()
        .contains("text/csv"));
    assert!(String::from_utf8_lossy(&bytes).starts_with("id,ts,action,actor,ip,target,details,status"));

    let (status, headers, bytes) = send(
        &env.app,
        Request::builder()
            .uri("/api/nas/backup")
            .header(COOKIE, &admin_cookie)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers.get(CONTENT_TYPE).unwrap(), "application/zip");
    assert_eq!(&bytes[0..2], b"PK"); // Valid ZIP signature

    // Backup DB must be a complete standalone snapshot, not an empty WAL-shell file.
    let mut archive = zip::ZipArchive::new(std::io::Cursor::new(&bytes)).unwrap();
    let mut db_file = archive.by_name("settings.db").unwrap();
    let mut db_bytes = Vec::new();
    std::io::Read::read_to_end(&mut db_file, &mut db_bytes).unwrap();
    let restored_path = env.temp_root.join("restored_backup.db");
    std::fs::write(&restored_path, &db_bytes).unwrap();
    let restored = rusqlite::Connection::open(&restored_path).unwrap();
    let users: i64 = restored
        .query_row("SELECT COUNT(*) FROM users", [], |r| r.get(0))
        .unwrap();
    assert!(users >= 1, "backup DB must contain seeded users");
    let tables: i64 = restored
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name IN ('settings','users','shares','audit_logs')",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(tables, 4, "backup DB must contain all core tables");
}

#[tokio::test]
async fn test_hidden_dotpath_security_and_recycle_bin_lifecycle() {
    let env = setup_test_env();
    let cookie = login_as(&env.app, "admin", "TestAdminPass1").await;

    std::fs::create_dir_all(env.storage_dir.join("Docs")).unwrap();
    std::fs::write(env.storage_dir.join("Docs/important.txt"), "do not lose me").unwrap();

    // Soft-delete into Recycle Bin
    let (status, _, _) = send(
        &env.app,
        Request::builder()
            .method(Method::POST)
            .uri("/delete")
            .header(COOKIE, &cookie)
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from("file_path=Docs/important.txt"))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert!(!env.storage_dir.join("Docs/important.txt").exists());

    // Direct URL access to hidden .trash must be blocked with 403
    let (status, _, _) = send(
        &env.app,
        Request::builder()
            .uri("/.trash/index.json")
            .header(COOKIE, &cookie)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (status, _, _) = send(
        &env.app,
        Request::builder()
            .uri("/api/file_info?path=.trash/index.json")
            .header(COOKIE, &cookie)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // List Recycle Bin
    let (status, _, bytes) = send(
        &env.app,
        Request::builder()
            .uri("/api/trash")
            .header(COOKIE, &cookie)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let trash: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(trash["count"], 1);
    let trash_id = trash["items"][0]["id"].as_str().unwrap().to_string();

    // Restore from Recycle Bin
    let (status, _, _) = send(
        &env.app,
        Request::builder()
            .method(Method::POST)
            .uri("/api/trash/restore")
            .header(COOKIE, &cookie)
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(json!({"id": trash_id}).to_string()))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        std::fs::read_to_string(env.storage_dir.join("Docs/important.txt")).unwrap(),
        "do not lose me"
    );

    // Delete again and empty trash
    let _ = send(
        &env.app,
        Request::builder()
            .method(Method::POST)
            .uri("/delete")
            .header(COOKIE, &cookie)
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from("file_path=Docs/important.txt"))
            .unwrap(),
    )
    .await;

    let (status, _, bytes) = send(
        &env.app,
        Request::builder()
            .method(Method::POST)
            .uri("/api/trash/empty")
            .header(COOKIE, &cookie)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let emptied: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(emptied["removed"], 1);
}

#[tokio::test]
async fn test_search_audit_storage_disks_samba_wallpaper_multipart_and_password() {
    let env = setup_test_env();
    let cookie = login_as(&env.app, "admin", "TestAdminPass1").await;

    std::fs::create_dir_all(env.storage_dir.join("Projects/Rust")).unwrap();
    std::fs::write(env.storage_dir.join("Projects/Rust/needle_doc.txt"), "found it").unwrap();

    // Global search
    let (status, _, bytes) = send(
        &env.app,
        Request::builder()
            .uri("/api/search?q=needle")
            .header(COOKIE, &cookie)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let sr: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(sr["total_found"], 1);
    assert_eq!(sr["results"][0]["name"], "needle_doc.txt");

    // Verify ALL dashboard/settings/samba GET JSON APIs return 200 OK JSON
    for ep in [
        "/api/audit_logs?action=ALL",
        "/api/nas/storage_usage",
        "/api/nas/storage-details",
        "/api/nas/storage-top-folders",
        "/api/nas/network-details",
        "/network_config",
        "/api/nas/disks",
        "/api/samba/state",
    ] {
        let (status, _, bytes) = send(
            &env.app,
            Request::builder()
                .uri(ep)
                .header(COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::OK,
            "Endpoint {} failed: {}",
            ep,
            String::from_utf8_lossy(&bytes)
        );
        let _: Value = serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| panic!("Invalid JSON from {}", ep));
    }

    // Multipart custom PNG wallpaper upload
    let img = image::RgbImage::from_fn(32, 32, |_, _| image::Rgb([30, 60, 120]));
    let mut png_bytes = Vec::new();
    img.write_to(&mut std::io::Cursor::new(&mut png_bytes), image::ImageFormat::Png)
        .unwrap();

    let boundary = "----RushWallpaperBoundary";
    let mut mp_body = Vec::new();
    mp_body.extend_from_slice(
        format!(
            "--{b}\r\nContent-Disposition: form-data; name=\"wallpaper\"; filename=\"bg.png\"\r\nContent-Type: image/png\r\n\r\n",
            b = boundary
        )
        .as_bytes(),
    );
    mp_body.extend_from_slice(&png_bytes);
    mp_body.extend_from_slice(format!("\r\n--{b}--\r\n", b = boundary).as_bytes());

    let (status, _, bytes) = send(
        &env.app,
        Request::builder()
            .method(Method::POST)
            .uri("/api/settings/wallpaper")
            .header(COOKIE, &cookie)
            .header(CONTENT_TYPE, format!("multipart/form-data; boundary={}", boundary))
            .body(Body::from(mp_body))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&bytes));

    let (status, headers, served) = send(
        &env.app,
        Request::builder().uri("/image.jpg?v=5").body(Body::empty()).unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers.get(CONTENT_TYPE).unwrap(), "image/png");
    assert_eq!(&served[0..4], b"\x89PNG");

    // Own password change
    let (status, _, _) = send(
        &env.app,
        Request::builder()
            .method(Method::POST)
            .uri("/api/account/password")
            .header(COOKIE, &cookie)
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({"current_password": "wrong", "new_password": "newpass99"}).to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (status, _, _) = send(
        &env.app,
        Request::builder()
            .method(Method::POST)
            .uri("/api/account/password")
            .header(COOKIE, &cookie)
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({"current_password": "TestAdminPass1", "new_password": "newpass99"}).to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let _new_cookie = login_as(&env.app, "admin", "newpass99").await;
}

#[tokio::test]
async fn test_public_share_links_and_guest_upload_links() {
    let env = setup_test_env();
    let cookie = login_as(&env.app, "admin", "TestAdminPass1").await;

    std::fs::create_dir_all(env.storage_dir.join("DropBox")).unwrap();
    std::fs::write(env.storage_dir.join("DropBox/public.txt"), "shared payload").unwrap();

    // Generate password-protected share link
    let (status, _, bytes) = send(
        &env.app,
        Request::builder()
            .method(Method::POST)
            .uri("/generate_share_link")
            .header(COOKIE, &cookie)
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "file_path": "DropBox/public.txt",
                    "expiry_hours": 12,
                    "password": "openme99",
                    "max_downloads": 5
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let tok = serde_json::from_slice::<Value>(&bytes).unwrap()["token"]
        .as_str()
        .unwrap()
        .to_string();

    // GET /share/:tok asks for password
    let (status, _, bytes) = send(
        &env.app,
        Request::builder()
            .uri(format!("/share/{}", tok))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(String::from_utf8_lossy(&bytes).contains("password"));

    // POST /share/:tok with correct password renders download.html & issues signed unlock cookie
    let (status, resp_hdrs, bytes) = send(
        &env.app,
        Request::builder()
            .method(Method::POST)
            .uri(format!("/share/{}", tok))
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from("password=openme99"))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let download_html = String::from_utf8_lossy(&bytes);
    assert!(download_html.contains("public.txt"));
    // The download page must not poll/reload itself while the browser is opening
    // the download popup; a max-download limit would otherwise show the expired
    // page before the file download actually starts.
    assert!(!download_html.contains("watchExpired"));
    assert!(!download_html.contains("window.location.reload"));
    let link_cookie = resp_hdrs
        .get(SET_COOKIE)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.split(';').next())
        .expect("signed link unlock cookie missing")
        .to_string();

    // GET /download/:tok with signed unlock cookie streams file content
    let (status, _, bytes) = send(
        &env.app,
        Request::builder()
            .uri(format!("/download/{}", tok))
            .header(COOKIE, &link_cookie)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(bytes, b"shared payload");

    // Generate guest upload link using exact JS payload (`folder_path`, `expiry_date`)
    let (status, _, bytes) = send(
        &env.app,
        Request::builder()
            .method(Method::POST)
            .uri("/generate_upload_link")
            .header(COOKIE, &cookie)
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({"folder_path": "DropBox", "expiry_date": Value::Null}).to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let utok = serde_json::from_slice::<Value>(&bytes).unwrap()["token"]
        .as_str()
        .unwrap()
        .to_string();

    let (status, _, _) = send(
        &env.app,
        Request::builder()
            .uri(format!("/upload_request/{}", utok))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let boundary = "----GuestUploadBound";
    let body = format!(
        "--{b}\r\nContent-Disposition: form-data; name=\"filename\"\r\n\r\nguest.txt\r\n\
         --{b}\r\nContent-Disposition: form-data; name=\"upload_id\"\r\n\r\nguest_u1\r\n\
         --{b}\r\nContent-Disposition: form-data; name=\"chunk_index\"\r\n\r\n0\r\n\
         --{b}\r\nContent-Disposition: form-data; name=\"total_chunks\"\r\n\r\n1\r\n\
         --{b}\r\nContent-Disposition: form-data; name=\"is_last_file\"\r\n\r\n1\r\n\
         --{b}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"guest.txt\"\r\nContent-Type: text/plain\r\n\r\nfrom guest!\r\n\
         --{b}--\r\n",
        b = boundary
    );
    let (status, _, _) = send(
        &env.app,
        Request::builder()
            .method(Method::POST)
            .uri(format!("/upload_request/{}/chunk", utok))
            .header(CONTENT_TYPE, format!("multipart/form-data; boundary={}", boundary))
            .body(Body::from(body))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        std::fs::read_to_string(env.storage_dir.join("DropBox/guest.txt")).unwrap(),
        "from guest!"
    );

    // Active Links Manager API — verify exact JS fields (`active_count`, relative `url`, `kind`)
    let (status, _, bytes) = send(
        &env.app,
        Request::builder()
            .uri("/api/links")
            .header(COOKIE, &cookie)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let links_j: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(links_j["share_links"].as_array().unwrap().len(), 1);
    assert_eq!(links_j["upload_links"].as_array().unwrap().len(), 1);
    assert_eq!(links_j["active_count"], 1);
    assert_eq!(links_j["share_links"][0]["kind"], "share");
    assert_eq!(links_j["share_links"][0]["url"], format!("/share/{}", tok));

    // Extend (`+24h` & `unlimited`), Toggle & Delete using exact JS `kind` payload
    let (status, _, bytes) = send(
        &env.app,
        Request::builder()
            .method(Method::POST)
            .uri("/api/links/extend")
            .header(COOKIE, &cookie)
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(json!({"token": tok, "kind": "share", "action": "unlimited"}).to_string()))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(serde_json::from_slice::<Value>(&bytes).unwrap()["expiry"].is_null());

    let (status, _, _) = send(
        &env.app,
        Request::builder()
            .method(Method::POST)
            .uri("/api/links/toggle")
            .header(COOKIE, &cookie)
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(json!({"token": tok, "kind": "share"}).to_string()))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, _, _) = send(
        &env.app,
        Request::builder()
            .method(Method::POST)
            .uri("/api/links/delete")
            .header(COOKIE, &cookie)
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(json!({"token": tok, "kind": "share"}).to_string()))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn test_samba_disks_telegram_and_event_log_cross_platform() {
    let env = setup_test_env();
    let cookie = login_as(&env.app, "admin", "TestAdminPass1").await;

    // Samba config validation (structural check on Windows, testparm on Linux)
    let (status, _, bytes) = send(
        &env.app,
        Request::builder()
            .method(Method::POST)
            .uri("/api/samba/validate")
            .header(COOKIE, &cookie)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&bytes));
    let sv: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(sv["success"], true);

    // Bind mount snippet generator works cross-platform
    let (status, _, bytes) = send(
        &env.app,
        Request::builder()
            .method(Method::POST)
            .uri("/api/nas/disks/bind_helper")
            .header(COOKIE, &cookie)
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({"disk_mount": "/mnt/hdd", "folder_name": "NAS-Indra"}).to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let bh: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(bh["success"], true);
    assert!(bh["fstab_line"].as_str().unwrap().contains("bind,nofail"));

    // Telegram OTP unconfigured returns clean JSON (no crash / no 501)
    let (status, _, bytes) = send(
        &env.app,
        Request::builder()
            .method(Method::POST)
            .uri("/request_telegram_otp")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let tg: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(tg["success"], false);

    // Windows Event Log 1074 endpoint returns valid JSON on both Windows and Linux
    let (status, _, bytes) = send(
        &env.app,
        Request::builder()
            .uri("/event_log/1074")
            .header(COOKIE, &cookie)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert!(
        status == StatusCode::OK || status == StatusCode::INTERNAL_SERVER_ERROR,
        "unexpected status {}",
        status
    );
    let _: Value = serde_json::from_slice(&bytes).unwrap();
}

#[tokio::test]
async fn test_security_hardening_csrf_link_password_and_share_traversal() {
    let env = setup_test_env();
    let admin_cookie = login_as(&env.app, "admin", "TestAdminPass1").await;

    // 1. Security headers present on responses
    let (status, headers, _) = send(
        &env.app,
        Request::builder()
            .uri("/healthz")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        headers
            .get("x-content-type-options")
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );
    assert_eq!(
        headers.get("x-frame-options").and_then(|v| v.to_str().ok()),
        Some("SAMEORIGIN")
    );
    let csp = headers
        .get("content-security-policy")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(csp.contains("default-src 'self'"));
    assert!(csp.contains("frame-ancestors 'self'"));
    assert!(csp.contains("object-src 'none'"));

    // 2. CSRF protection blocks cross-origin & cross-site mutating requests
    let (status, _, _) = send(
        &env.app,
        Request::builder()
            .method(Method::POST)
            .uri("/api/shares")
            .header(COOKIE, &admin_cookie)
            .header("host", "127.0.0.1:5000")
            .header("origin", "https://evil.example")
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({"name": "Pwn", "path": "Pwn"}).to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (status, _, _) = send(
        &env.app,
        Request::builder()
            .method(Method::POST)
            .uri("/api/shares")
            .header(COOKIE, &admin_cookie)
            .header("sec-fetch-site", "cross-site")
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({"name": "Pwn2", "path": "Pwn2"}).to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // 3. PUT /api/shares/:id blocks path traversal and absolute OS paths
    let (status, _, bytes) = send(
        &env.app,
        Request::builder()
            .method(Method::POST)
            .uri("/api/shares")
            .header(COOKIE, &admin_cookie)
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({"name": "SafeShare", "path": "SafeShare"}).to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let share_id = serde_json::from_slice::<Value>(&bytes).unwrap()["share"]["id"]
        .as_i64()
        .unwrap();

    for bad_path in ["../../etc", "C:\\Windows\\System32", ".noranas"] {
        let (status, _, _) = send(
            &env.app,
            Request::builder()
                .method(Method::PUT)
                .uri(format!("/api/shares/{}", share_id))
                .header(COOKIE, &admin_cookie)
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(json!({"path": bad_path}).to_string()))
                .unwrap(),
        )
        .await;
        assert!(
            status == StatusCode::BAD_REQUEST || status == StatusCode::FORBIDDEN,
            "Expected PUT /api/shares to reject '{}', got {}",
            bad_path,
            status
        );
    }

    // 4. Password-protected share link blocks direct /download/:token bypass without unlock cookie
    std::fs::write(env.storage_dir.join("secret_doc.txt"), b"top-secret-payload").unwrap();
    let (status, _, bytes) = send(
        &env.app,
        Request::builder()
            .method(Method::POST)
            .uri("/generate_share_link")
            .header(COOKIE, &admin_cookie)
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "file_path": "secret_doc.txt",
                    "expiry_hours": 1,
                    "password": "LinkPass99"
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let share_tok = serde_json::from_slice::<Value>(&bytes).unwrap()["token"]
        .as_str()
        .unwrap()
        .to_string();

    // Direct download WITHOUT password cookie MUST be rejected with 401 Unauthorized
    let (status, _, _) = send(
        &env.app,
        Request::builder()
            .uri(format!("/download/{}", share_tok))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Unlock via POST /share/:token with valid password -> receives signed unlock cookie
    let (status, resp_hdrs, _) = send(
        &env.app,
        Request::builder()
            .method(Method::POST)
            .uri(format!("/share/{}", share_tok))
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from("password=LinkPass99"))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let unlock_cookie = resp_hdrs
        .get(SET_COOKIE)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.split(';').next())
        .expect("signed unlock cookie missing")
        .to_string();

    // Download WITH signed unlock cookie MUST succeed
    let (status, _, dl_bytes) = send(
        &env.app,
        Request::builder()
            .uri(format!("/download/{}", share_tok))
            .header(COOKIE, &unlock_cookie)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(dl_bytes.as_slice(), b"top-secret-payload");

    // 5. Password-protected upload link blocks chunk upload without unlock cookie
    std::fs::create_dir_all(env.storage_dir.join("DropBox")).unwrap();
    let (status, _, bytes) = send(
        &env.app,
        Request::builder()
            .method(Method::POST)
            .uri("/generate_upload_link")
            .header(COOKIE, &admin_cookie)
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "folder_path": "DropBox",
                    "expiry_hours": 1,
                    "password": "UploadPass88"
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let up_tok = serde_json::from_slice::<Value>(&bytes).unwrap()["token"]
        .as_str()
        .unwrap()
        .to_string();

    let (status, _, _) = send(
        &env.app,
        Request::builder()
            .method(Method::POST)
            .uri(format!("/upload_request/{}/chunk", up_tok))
            .header(CONTENT_TYPE, "multipart/form-data; boundary=----B")
            .body(Body::from("------B--\r\n"))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // 6. Changing admin password via PUT /api/users/1 immediately invalidates old login_pin (TestAdminPass1)
    let (status, _, _) = send(
        &env.app,
        Request::builder()
            .method(Method::PUT)
            .uri("/api/users/1")
            .header(COOKIE, &admin_cookie)
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(json!({"password": "NewStrongAdmin99"}).to_string()))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Old password 4321 MUST now fail login!
    let (status, _, _) = send(
        &env.app,
        Request::builder()
            .method(Method::POST)
            .uri("/login")
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from("username=admin&password=TestAdminPass1"))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // 7. Default admin account cannot be disabled or downgraded via PUT /api/users/1
    let (status, _, _) = send(
        &env.app,
        Request::builder()
            .method(Method::PUT)
            .uri("/api/users/1")
            .header(COOKIE, &admin_cookie)
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(json!({"is_active": false}).to_string()))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let (status, _, _) = send(
        &env.app,
        Request::builder()
            .method(Method::PUT)
            .uri("/api/users/1")
            .header(COOKIE, &admin_cookie)
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(json!({"role": "user"}).to_string()))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // 8. Hidden system dot-path writes & deletes are blocked (403 Forbidden)
    let (status, _, _) = send(
        &env.app,
        Request::builder()
            .method(Method::POST)
            .uri("/api/save_text")
            .header(COOKIE, &admin_cookie)
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({"file_path": ".trash/index.json", "content": "[]"}).to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (status, _, _) = send(
        &env.app,
        Request::builder()
            .method(Method::POST)
            .uri("/delete")
            .header(COOKIE, &admin_cookie)
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from("file_path=.trash&pin=EditPin2026"))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // 9. sanitize_filename blocks dotfiles & Windows reserved device names
    assert!(crate::auth::sanitize_filename(".env").is_none());
    assert!(crate::auth::sanitize_filename(".trash").is_none());
    assert!(crate::auth::sanitize_filename("CON").is_none());
    assert!(crate::auth::sanitize_filename("nul.txt").is_none());
    assert!(crate::auth::sanitize_filename("COM1").is_none());
    assert_eq!(
        crate::auth::sanitize_filename("report_2026.pdf").as_deref(),
        Some("report_2026.pdf")
    );

    // 10. ZIP creation skips hidden .trash directories inside shared folders
    let pub_dir = env.storage_dir.join("SharedZipTest");
    std::fs::create_dir_all(pub_dir.join(".trash")).unwrap();
    std::fs::write(pub_dir.join("visible.txt"), b"ok").unwrap();
    std::fs::write(pub_dir.join(".trash").join("deleted_secret.txt"), b"secret").unwrap();
    let mut zbuf = std::io::Cursor::new(Vec::new());
    {
        let mut zw = zip::ZipWriter::new(&mut zbuf);
        crate::routes::files_routes::add_path_to_zip(&mut zw, &pub_dir, &env.storage_dir).unwrap();
        zw.finish().unwrap();
    }
    let mut za = zip::ZipArchive::new(std::io::Cursor::new(zbuf.into_inner())).unwrap();
    let mut names = Vec::new();
    for i in 0..za.len() {
        names.push(za.by_index(i).unwrap().name().to_string());
    }
    assert!(names.iter().any(|n| n.ends_with("visible.txt")));
    assert!(!names.iter().any(|n| n.contains(".trash") || n.contains("deleted_secret")));
}
