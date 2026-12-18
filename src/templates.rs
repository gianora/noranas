//! MiniJinja template environment with ALL 15 HTML templates embedded into the binary
//! (`include_str!`) plus optional disk override when a valid `templates/login.html` exists.
//!
//! Guarantees zero `template not found` errors regardless of working directory or deployment path.

use minijinja::value::{Kwargs, Object, ValueKind};
use minijinja::{Environment, Error, ErrorKind, State, Value};
use std::path::{Path, PathBuf};
use std::sync::Arc;

pub type TemplateEngine = Arc<Environment<'static>>;

fn embedded_template(name: &str) -> Option<&'static str> {
    match name {
        "base_portal.html" => Some(include_str!("../templates/base_portal.html")),
        "download.html" => Some(include_str!("../templates/download.html")),
        "file_station.html" => Some(include_str!("../templates/file_station.html")),
        "link_password.html" => Some(include_str!("../templates/link_password.html")),
        "login.html" => Some(include_str!("../templates/login.html")),
        "modals.html" => Some(include_str!("../templates/modals.html")),
        "portal_home.html" => Some(include_str!("../templates/portal_home.html")),
        "samba_manager.html" => Some(include_str!("../templates/samba_manager.html")),
        "settings_hub.html" => Some(include_str!("../templates/settings_hub.html")),
        "settings_legacy.html" => Some(include_str!("../templates/settings_legacy.html")),
        "share_link_expired.html" => Some(include_str!("../templates/share_link_expired.html")),
        "shared_folder.html" => Some(include_str!("../templates/shared_folder.html")),
        "upload_link_expired.html" => Some(include_str!("../templates/upload_link_expired.html")),
        "upload_request.html" => Some(include_str!("../templates/upload_request.html")),
        "users_manager.html" => Some(include_str!("../templates/users_manager.html")),
        _ => None,
    }
}

#[derive(Debug)]
struct OsPathObj;

impl Object for OsPathObj {
    fn call_method(
        self: &Arc<Self>,
        _state: &State<'_, '_>,
        method: &str,
        args: &[Value],
    ) -> Result<Value, Error> {
        match method {
            "basename" => {
                let raw = args
                    .first()
                    .and_then(|v| v.as_str())
                    .unwrap_or_default();
                let clean = raw.replace('\\', "/");
                let base = clean.rsplit('/').next().unwrap_or("");
                Ok(Value::from(base))
            }
            "dirname" => {
                let raw = args
                    .first()
                    .and_then(|v| v.as_str())
                    .unwrap_or_default();
                let clean = raw.replace('\\', "/");
                let dir = match clean.rsplit_once('/') {
                    Some((d, _)) => d,
                    None => "",
                };
                Ok(Value::from(dir))
            }
            "splitext" => {
                let raw = args
                    .first()
                    .and_then(|v| v.as_str())
                    .unwrap_or_default();
                let p = Path::new(raw);
                let ext = p
                    .extension()
                    .and_then(|e| e.to_str())
                    .map(|e| format!(".{}", e))
                    .unwrap_or_default();
                let stem = if ext.is_empty() {
                    raw.to_string()
                } else {
                    raw[..raw.len() - ext.len()].to_string()
                };
                Ok(Value::from(vec![Value::from(stem), Value::from(ext)]))
            }
            _ => Err(Error::from(ErrorKind::UnknownMethod)),
        }
    }
}

#[derive(Debug)]
struct OsModuleObj;

impl Object for OsModuleObj {
    fn get_value(self: &Arc<Self>, key: &Value) -> Option<Value> {
        if key.as_str() == Some("path") {
            Some(Value::from_object(OsPathObj))
        } else {
            None
        }
    }
}

pub fn build_template_engine(templates_dir: Option<PathBuf>) -> TemplateEngine {
    let mut env = Environment::new();

    // Load from disk first ONLY if a valid rush templates directory is present,
    // otherwise transparently fall back to the compiled-in embedded templates.
    env.set_loader(move |name| {
        if name.contains("..") || name.contains('\\') || name.starts_with('/') {
            return Ok(None);
        }
        if let Some(ref dir) = templates_dir {
            let disk_path = dir.join(name);
            if disk_path.is_file() {
                if let Ok(content) = std::fs::read_to_string(&disk_path) {
                    return Ok(Some(content));
                }
            }
        }
        Ok(embedded_template(name).map(|s| s.to_string()))
    });

    env.add_global("os", Value::from_object(OsModuleObj));
    env.add_filter("urlencode", |value: Value| {
        let s = value.as_str().unwrap_or_default();
        urlencoding::encode(s).into_owned()
    });
    env.add_function("url_for", url_for_helper);
    env.add_function("get_flashed_messages", get_flashed_messages_helper);
    env.set_unknown_method_callback(pycompat_method_callback);
    Arc::new(env)
}

/// Bridges Python-style string & dict methods used inside the migrated Jinja2 templates.
fn pycompat_method_callback(
    _state: &State<'_, '_>,
    value: &Value,
    method: &str,
    args: &[Value],
) -> Result<Value, Error> {
    match value.kind() {
        ValueKind::String => {
            let s = value.as_str().unwrap_or_default();
            match method {
                "startswith" => {
                    let arg = args.first();
                    let matched = match arg {
                        Some(v) if v.kind() == ValueKind::Seq => v
                            .try_iter()
                            .map(|mut it| {
                                it.any(|item| {
                                    item.as_str().map(|p| s.starts_with(p)).unwrap_or(false)
                                })
                            })
                            .unwrap_or(false),
                        Some(v) => v.as_str().map(|p| s.starts_with(p)).unwrap_or(false),
                        None => false,
                    };
                    Ok(Value::from(matched))
                }
                "endswith" => {
                    let arg = args.first();
                    let matched = match arg {
                        Some(v) if v.kind() == ValueKind::Seq => v
                            .try_iter()
                            .map(|mut it| {
                                it.any(|item| {
                                    item.as_str().map(|p| s.ends_with(p)).unwrap_or(false)
                                })
                            })
                            .unwrap_or(false),
                        Some(v) => v.as_str().map(|p| s.ends_with(p)).unwrap_or(false),
                        None => false,
                    };
                    Ok(Value::from(matched))
                }
                "lower" => Ok(Value::from(s.to_lowercase())),
                "upper" => Ok(Value::from(s.to_uppercase())),
                "strip" => {
                    let pat = args.first().and_then(|v| v.as_str());
                    let out = match pat {
                        Some(chars) => s.trim_matches(|c| chars.contains(c)),
                        None => s.trim(),
                    };
                    Ok(Value::from(out))
                }
                "rstrip" => {
                    let pat = args.first().and_then(|v| v.as_str());
                    let out = match pat {
                        Some(chars) => s.trim_end_matches(|c| chars.contains(c)),
                        None => s.trim_end(),
                    };
                    Ok(Value::from(out))
                }
                "lstrip" => {
                    let pat = args.first().and_then(|v| v.as_str());
                    let out = match pat {
                        Some(chars) => s.trim_start_matches(|c| chars.contains(c)),
                        None => s.trim_start(),
                    };
                    Ok(Value::from(out))
                }
                "replace" => {
                    let from = args.first().and_then(|v| v.as_str()).unwrap_or_default();
                    let to = args.get(1).and_then(|v| v.as_str()).unwrap_or_default();
                    Ok(Value::from(s.replace(from, to)))
                }
                "split" => {
                    let sep = args.first().and_then(|v| v.as_str());
                    let parts: Vec<String> = match sep {
                        Some(sep_s) => s.split(sep_s).map(|x| x.to_string()).collect(),
                        None => s.split_whitespace().map(|x| x.to_string()).collect(),
                    };
                    Ok(Value::from(parts))
                }
                _ => Err(Error::from(ErrorKind::UnknownMethod)),
            }
        }
        ValueKind::Map => match method {
            "get" => {
                let key = args.first().cloned().unwrap_or(Value::UNDEFINED);
                let default = args.get(1).cloned().unwrap_or(Value::from(()));
                match value.get_item(&key) {
                    Ok(v) if !v.is_undefined() && !v.is_none() => Ok(v),
                    _ => Ok(default),
                }
            }
            "keys" => {
                let keys: Vec<Value> = value
                    .try_iter()
                    .map(|it| it.collect())
                    .unwrap_or_default();
                Ok(Value::from(keys))
            }
            _ => Err(Error::from(ErrorKind::UnknownMethod)),
        },
        _ => Err(Error::from(ErrorKind::UnknownMethod)),
    }
}

/// Bridges Flask's `url_for('endpoint', ...)` calls inside all migrated Jinja2 templates.
fn url_for_helper(endpoint: &str, kwargs: Kwargs) -> Value {
    let url = match endpoint {
        "login" => "/login".to_string(),
        "logout" => "/logout".to_string(),
        "index" | "list_files" => {
            let clean = kwargs
                .get::<Option<String>>("req_path")
                .ok()
                .flatten()
                .unwrap_or_default();
            let clean = clean.trim_matches('/');
            if clean.is_empty() {
                "/files".to_string()
            } else {
                let encoded: Vec<String> = clean
                    .split('/')
                    .map(|seg| urlencoding::encode(seg).into_owned())
                    .collect();
                format!("/files/{}", encoded.join("/"))
            }
        }
        "public_share" => {
            let token = kwargs
                .get::<Option<String>>("token")
                .ok()
                .flatten()
                .unwrap_or_default();
            let subpath = kwargs
                .get::<Option<String>>("subpath")
                .ok()
                .flatten()
                .unwrap_or_default();
            let clean = subpath.trim_matches('/');
            if clean.is_empty() {
                format!("/share/{}", token)
            } else {
                let encoded: Vec<String> = clean
                    .split('/')
                    .map(|seg| urlencoding::encode(seg).into_owned())
                    .collect();
                format!("/share/{}/{}", token, encoded.join("/"))
            }
        }
        "download_from_folder" => {
            let token = kwargs
                .get::<Option<String>>("token")
                .ok()
                .flatten()
                .unwrap_or_default();
            let filename = kwargs
                .get::<Option<String>>("filename")
                .ok()
                .flatten()
                .unwrap_or_default();
            let encoded: Vec<String> = filename
                .trim_matches('/')
                .split('/')
                .filter(|s| !s.is_empty())
                .map(|seg| urlencoding::encode(seg).into_owned())
                .collect();
            format!("/download/{}/{}", token, encoded.join("/"))
        }
        "zip_folder" => {
            let token = kwargs
                .get::<Option<String>>("token")
                .ok()
                .flatten()
                .unwrap_or_default();
            let subpath = kwargs
                .get::<Option<String>>("subpath")
                .ok()
                .flatten()
                .unwrap_or_default();
            let clean = subpath.trim_matches('/');
            if clean.is_empty() {
                format!("/zip_folder/{}", token)
            } else {
                let encoded: Vec<String> = clean
                    .split('/')
                    .map(|seg| urlencoding::encode(seg).into_owned())
                    .collect();
                format!("/zip_folder/{}/{}", token, encoded.join("/"))
            }
        }
        "settings" | "settings_dashboard" => "/settings".to_string(),
        "nas_portal.portal_home" => "/portal".to_string(),
        "nas_portal.users_page" => "/users".to_string(),
        "nas_portal.samba_page" => "/samba".to_string(),
        "delete_file" => "/delete".to_string(),
        "bulk_delete" => "/bulk_delete".to_string(),
        "bulk_compress" => "/bulk_compress".to_string(),
        "compress_file" => "/compress".to_string(),
        "extract_file" => "/extract".to_string(),
        "move_file" => "/move".to_string(),
        "new_folder" => "/new_folder".to_string(),
        "rename_file" => "/rename".to_string(),
        "upload_file" => "/upload".to_string(),
        "static" => {
            let fname = kwargs
                .get::<Option<String>>("filename")
                .ok()
                .flatten()
                .unwrap_or_default();
            format!("/static/{}", fname.trim_start_matches('/'))
        }
        other => format!("/{}", other.trim_start_matches('/')),
    };
    Value::from_safe_string(url)
}

/// Bridges Flask's `get_flashed_messages(with_categories=true)` using per-request `_flashes`.
fn get_flashed_messages_helper(state: &State, kwargs: Kwargs) -> Value {
    let with_categories = kwargs
        .get::<Option<bool>>("with_categories")
        .ok()
        .flatten()
        .unwrap_or(false);

    let Some(flashes) = state.lookup("_flashes") else {
        return Value::from(Vec::<Value>::new());
    };

    if with_categories {
        flashes
    } else {
        let mut msgs = Vec::new();
        if let Ok(iter) = flashes.try_iter() {
            for item in iter {
                if let Ok(msg) = item.get_item(&Value::from(1usize)) {
                    msgs.push(msg);
                }
            }
        }
        Value::from(msgs)
    }
}
