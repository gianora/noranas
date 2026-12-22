pub mod admin_routes;
pub mod auth_routes;
pub mod files_routes;
pub mod health;
pub mod links_routes;
pub mod portal_routes;

use axum::body::Body;
use axum::extract::{DefaultBodyLimit, Path as AxumPath, Request};
use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE, HOST, ORIGIN};
use axum::http::{HeaderValue, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{delete, get, post, put};
use axum::Router;
use std::path::PathBuf;
use tower_http::services::ServeDir;

use crate::AppState;

fn origin_host_port(origin: &str) -> Option<&str> {
    let rest = origin
        .strip_prefix("https://")
        .or_else(|| origin.strip_prefix("http://"))?;
    let host_port = rest.split('/').next()?;
    if host_port.is_empty() {
        None
    } else {
        Some(host_port)
    }
}

/// Global CSRF Same-Origin guard (for state-changing HTTP methods) + HTTP Security Headers.
async fn security_headers_and_csrf(req: Request, next: Next) -> Response {
    let is_mutating = matches!(
        *req.method(),
        Method::POST | Method::PUT | Method::DELETE | Method::PATCH
    );
    if is_mutating {
        let headers = req.headers();
        if let Some(sfs) = headers.get("sec-fetch-site").and_then(|v| v.to_str().ok()) {
            if sfs.eq_ignore_ascii_case("cross-site") {
                return (
                    StatusCode::FORBIDDEN,
                    "Cross-site request blocked by CSRF protection.",
                )
                    .into_response();
            }
        }
        if let Some(orig) = headers.get(ORIGIN).and_then(|v| v.to_str().ok()) {
            if orig.eq_ignore_ascii_case("null") {
                return (
                    StatusCode::FORBIDDEN,
                    "Null-origin request blocked by CSRF protection.",
                )
                    .into_response();
            }
            if let Some(host_hdr) = headers.get(HOST).and_then(|v| v.to_str().ok()) {
                match origin_host_port(orig) {
                    Some(oh) if oh.eq_ignore_ascii_case(host_hdr.trim()) => {}
                    _ => {
                        return (
                            StatusCode::FORBIDDEN,
                            "Cross-origin request blocked by CSRF protection.",
                        )
                            .into_response();
                    }
                }
            }
        }
    }

    let mut resp = next.run(req).await;
    let h = resp.headers_mut();
    h.entry("x-content-type-options")
        .or_insert(HeaderValue::from_static("nosniff"));
    h.entry("x-frame-options")
        .or_insert(HeaderValue::from_static("SAMEORIGIN"));
    h.entry("referrer-policy")
        .or_insert(HeaderValue::from_static("strict-origin-when-cross-origin"));
    h.entry("permissions-policy")
        .or_insert(HeaderValue::from_static(
            "camera=(), microphone=(), geolocation=()",
        ));
    h.entry("content-security-policy").or_insert(HeaderValue::from_static(
        "default-src 'self'; script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net https://cdnjs.cloudflare.com; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com https://cdnjs.cloudflare.com; font-src 'self' https://fonts.gstatic.com https://cdnjs.cloudflare.com data:; img-src 'self' data: blob:; media-src 'self' blob:; connect-src 'self'; worker-src 'self' blob: https://cdnjs.cloudflare.com; frame-src 'self' blob:; frame-ancestors 'self'; base-uri 'self'; form-action 'self'; object-src 'none'",
    ));
    resp
}

const FAVICON_SVG: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" fill="#818cf8"><path fill-rule="evenodd" d="M15.528 2.973a.75.75 0 0 1 .472.696v8.662a.75.75 0 0 1-.472.696l-7.25 2.9a.75.75 0 0 1-.557 0l-7.25-2.9A.75.75 0 0 1 0 12.331V3.669a.75.75 0 0 1 .471-.696L7.443.184l.01-.003.268-.108a.75.75 0 0 1 .558 0l.269.108.01.003zM10.404 2 4.25 4.461 1.846 3.5 1 3.839v.4l6.5 2.6v7.922l.5.2.5-.2V6.84l6.5-2.6v-.4l-.846-.339L8 5.961 5.596 5l6.154-2.461z"/></svg>"##;

async fn redirect_to_portal() -> Response {
    Redirect::to("/portal").into_response()
}

async fn serve_favicon() -> Response {
    let mut resp = Response::new(Body::from(FAVICON_SVG));
    resp.headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("image/svg+xml"));
    resp.headers_mut().insert(
        CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=86400"),
    );
    resp
}

async fn serve_embedded_static(AxumPath(rel): AxumPath<String>) -> Response {
    let clean = rel.trim_start_matches('/');
    let asset: Option<(&'static [u8], &'static str)> = match clean {
        "vendor/tailwind.min.css" => Some((
            include_bytes!("../../static/vendor/tailwind.min.css"),
            "text/css; charset=utf-8",
        )),
        "vendor/bootstrap-icons/bootstrap-icons.min.css" => Some((
            include_bytes!("../../static/vendor/bootstrap-icons/bootstrap-icons.min.css"),
            "text/css; charset=utf-8",
        )),
        "vendor/bootstrap-icons/fonts/bootstrap-icons.woff2" => Some((
            include_bytes!("../../static/vendor/bootstrap-icons/fonts/bootstrap-icons.woff2"),
            "font/woff2",
        )),
        "vendor/bootstrap-icons/fonts/bootstrap-icons.woff" => Some((
            include_bytes!("../../static/vendor/bootstrap-icons/fonts/bootstrap-icons.woff"),
            "font/woff",
        )),
        _ => None,
    };
    match asset {
        Some((bytes, mime)) => {
            let mut resp = Response::new(Body::from(bytes));
            resp.headers_mut()
                .insert(CONTENT_TYPE, HeaderValue::from_static(mime));
            resp.headers_mut().insert(
                CACHE_CONTROL,
                HeaderValue::from_static("public, max-age=86400"),
            );
            resp
        }
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

pub fn build_router(state: AppState, static_dir: Option<PathBuf>) -> Router {
    let mut router = Router::new()
        // Health, Favicon & Auth
        .route("/healthz", get(health::healthz))
        .route("/favicon.ico", get(serve_favicon))
        .route("/favicon.svg", get(serve_favicon))
        .route(
            "/login",
            get(auth_routes::login_get).post(auth_routes::login_post),
        )
        .route("/logout", get(auth_routes::logout))
        .route(
            "/request_telegram_otp",
            post(auth_routes::request_telegram_otp),
        )
        .route("/toggle_edit_mode", post(auth_routes::toggle_edit_mode))
        .route(
            "/check_edit_mode_status",
            get(auth_routes::check_edit_mode_status),
        )
        // Portal & Telemetry
        .route("/portal", get(portal_routes::portal_home))
        .route("/system_stats", get(portal_routes::system_stats))
        .route("/network_config", get(portal_routes::network_config))
        .route("/event_log/1074", get(portal_routes::event_log_1074))
        .route("/api/nas/telemetry", get(portal_routes::api_nas_telemetry))
        .route(
            "/api/nas/top-processes",
            get(portal_routes::api_nas_top_processes),
        )
        .route(
            "/api/nas/recent-activity",
            get(portal_routes::api_nas_recent_activity),
        )
        .route(
            "/api/nas/network-details",
            get(portal_routes::api_nas_network_details),
        )
        .route(
            "/api/nas/storage-details",
            get(portal_routes::api_nas_storage_details),
        )
        .route(
            "/api/nas/storage-top-folders",
            get(portal_routes::api_nas_storage_top_folders),
        )
        .route(
            "/api/portal/quick_search",
            get(portal_routes::api_portal_quick_search),
        )
        // Admin Pages & Settings
        .route("/users", get(admin_routes::users_page))
        .route("/samba", get(admin_routes::samba_page))
        .route(
            "/settings",
            get(admin_routes::settings_get).post(admin_routes::settings_post),
        )
        .route("/image.jpg", get(admin_routes::serve_wallpaper))
        .route(
            "/api/settings/wallpaper/custom",
            get(admin_routes::serve_custom_wallpaper_preview),
        )
        .route(
            "/api/settings/wallpaper",
            get(admin_routes::api_wallpaper_get)
                .post(admin_routes::api_wallpaper_post)
                .delete(admin_routes::api_wallpaper_delete),
        )
        .route("/api/settings/sessions", get(admin_routes::api_list_sessions))
        .route(
            "/api/settings/sessions/:sid",
            delete(admin_routes::api_revoke_session),
        )
        // Account, Audit, Storage Usage, Quotas, Backup, Maintenance, Disks & Samba
        .route(
            "/api/account/password",
            post(admin_routes::api_change_own_password),
        )
        .route("/api/audit_logs", get(admin_routes::api_get_audit_logs))
        .route(
            "/api/audit_logs/clear",
            post(admin_routes::api_clear_audit_logs),
        )
        .route(
            "/api/audit_logs/export",
            get(admin_routes::api_export_audit_logs),
        )
        .route(
            "/api/nas/audit/export",
            get(admin_routes::api_export_audit_logs),
        )
        .route(
            "/api/nas/backup",
            get(admin_routes::api_download_nas_backup),
        )
        .route(
            "/api/nas/storage_usage",
            get(admin_routes::api_nas_storage_usage),
        )
        .route(
            "/api/nas/maintenance/cleanup",
            post(admin_routes::api_maintenance_cleanup),
        )
        .route("/api/nas/disks", get(admin_routes::api_nas_disks))
        .route(
            "/api/nas/disks/bind_helper",
            post(admin_routes::api_nas_disk_bind_helper),
        )
        .route(
            "/api/nas/disks/bind_apply",
            post(admin_routes::api_nas_disk_bind_apply),
        )
        .route(
            "/api/nas/disks/migrate_start",
            post(admin_routes::api_nas_disk_migrate_start),
        )
        .route(
            "/api/nas/disks/migrate_status/:job_id",
            get(admin_routes::api_nas_disk_migrate_status),
        )
        .route("/api/samba/state", get(admin_routes::api_samba_state))
        .route(
            "/api/samba/validate",
            post(admin_routes::api_samba_validate),
        )
        .route("/api/samba/apply", post(admin_routes::api_samba_apply))
        .route(
            "/api/samba/service",
            post(admin_routes::api_samba_service),
        )
        .route(
            "/api/samba/sync_user",
            post(admin_routes::api_samba_sync_user),
        )
        .route(
            "/api/samba/remove_user",
            post(admin_routes::api_samba_remove_user),
        )
        // Users, Departments, Shares, Quotas & ACL APIs
        .route("/api/nas/state", get(admin_routes::api_nas_state))
        .route(
            "/api/departments",
            get(admin_routes::api_departments_list).post(admin_routes::api_departments_create),
        )
        .route(
            "/api/departments/:dept_id",
            put(admin_routes::api_departments_update).delete(admin_routes::api_departments_delete),
        )
        .route(
            "/api/users",
            get(admin_routes::api_users_list).post(admin_routes::api_users_create),
        )
        .route(
            "/api/users/:user_id",
            put(admin_routes::api_users_update).delete(admin_routes::api_users_delete),
        )
        .route(
            "/api/shares",
            get(admin_routes::api_shares_list).post(admin_routes::api_shares_create),
        )
        .route(
            "/api/shares/preview",
            post(admin_routes::api_shares_preview),
        )
        .route(
            "/api/shares/:share_id",
            put(admin_routes::api_shares_update).delete(admin_routes::api_shares_delete),
        )
        .route(
            "/api/shares/:share_id/quota",
            post(admin_routes::api_set_share_quota),
        )
        .route("/api/permissions", post(admin_routes::api_set_permission))
        // Public Share Links & Guest Upload Links
        .route(
            "/generate_share_link",
            post(links_routes::generate_share_link),
        )
        .route(
            "/generate_upload_link",
            post(links_routes::generate_upload_link),
        )
        .route(
            "/share/:token",
            get(links_routes::share_view_root).post(links_routes::share_view_root),
        )
        .route(
            "/share/:token/*subpath",
            get(links_routes::share_view_subpath).post(links_routes::share_view_subpath),
        )
        .route("/download/:token", get(links_routes::download_shared_root))
        .route(
            "/download/:token/*filename",
            get(links_routes::download_shared_file),
        )
        .route("/zip_folder/:token", get(links_routes::zip_shared_root))
        .route(
            "/zip_folder/:token/*subpath",
            get(links_routes::zip_shared_subpath),
        )
        .route(
            "/upload_request/:token",
            get(links_routes::upload_request_view).post(links_routes::upload_request_view),
        )
        .route(
            "/upload_request/:token/chunk",
            post(links_routes::upload_request_chunk),
        )
        .route("/api/links", get(links_routes::api_list_links))
        .route("/api/links/toggle", post(links_routes::api_links_toggle))
        .route("/api/links/extend", post(links_routes::api_links_extend))
        .route("/api/links/delete", post(links_routes::api_links_delete))
        .route("/api/links/bulk", post(links_routes::api_links_bulk))
        // File Station APIs, Search, Recycle Bin & Write Routes
        .route("/api/file_info", get(files_routes::api_file_info))
        .route("/api/thumbnail", get(files_routes::api_thumbnail))
        .route("/api/search", get(files_routes::api_global_search))
        .route("/api/trash", get(files_routes::api_list_trash))
        .route("/api/trash/restore", post(files_routes::api_restore_trash))
        .route(
            "/api/trash/delete",
            post(files_routes::api_delete_trash_item),
        )
        .route("/api/trash/empty", post(files_routes::api_empty_trash))
        .route("/get_folder_list", get(files_routes::get_folder_list))
        .route("/new_folder", post(files_routes::new_folder))
        .route("/rename", post(files_routes::rename_file))
        .route("/move", post(files_routes::move_file))
        .route(
            "/api/clipboard/paste",
            post(files_routes::api_clipboard_paste),
        )
        .route("/delete", post(files_routes::delete_file))
        .route("/bulk_delete", post(files_routes::bulk_delete))
        .route("/upload", post(files_routes::upload_direct))
        .route("/upload_chunk", post(files_routes::upload_chunk))
        .route("/compress", post(files_routes::compress_file))
        .route("/bulk_compress", post(files_routes::bulk_compress))
        .route("/extract", post(files_routes::extract_file))
        .route("/api/save_text", post(files_routes::api_save_text))
        // Root opens NAS Portal; File Station lives at /files (legacy root paths still work)
        .route("/", get(redirect_to_portal))
        .route("/files", get(files_routes::list_root))
        .route("/files/*req_path", get(files_routes::list_subpath))
        .route("/*req_path", get(files_routes::list_subpath))
        .with_state(state);

    if let Some(dir) = static_dir.filter(|d| d.join("vendor/tailwind.min.css").is_file()) {
        router = router.nest_service("/static", ServeDir::new(dir));
    } else {
        router = router.route("/static/*path", get(serve_embedded_static));
    }

    router
        .layer(DefaultBodyLimit::max(12 * 1024 * 1024))
        .layer(middleware::from_fn(security_headers_and_csrf))
}
