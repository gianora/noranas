//! GitHub Releases version checker and safe Windows self-updater.
//!
//! - Queries `https://api.github.com/repos/<owner>/<repo>/releases/latest`
//!   (default `gianora/noranas`, override via `NORANAS_REPO` env var).
//! - Compares semver tags against `CARGO_PKG_VERSION`.
//! - On Windows: downloads the new `NoraNAS.exe` (directly or extracted from a `.zip`
//!   release asset), verifies `SHA256SUMS.txt` when the release provides it, validates
//!   the PE header (`MZ`) and minimum size, then swaps the binary atomically and
//!   restarts `NoraNAS.exe` while preserving `.noranas/` and `NAS_Data/`.

#![allow(dead_code)]

use serde_json::Value;
use sha2::{Digest, Sha256};
use std::time::Duration;

pub const CURRENT_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const DEFAULT_GITHUB_REPO: &str = "gianora/noranas";

#[derive(Debug, Clone)]
pub struct UpdateInfo {
    pub current_version: String,
    pub latest_version: String,
    pub update_available: bool,
    pub download_url: Option<String>,
    pub asset_name: Option<String>,
    pub checksum_url: Option<String>,
    pub release_url: String,
}

pub fn configured_repo() -> String {
    std::env::var("NORANAS_REPO")
        .ok()
        .map(|s| s.trim().trim_matches('/').to_string())
        .filter(|s| s.contains('/'))
        .unwrap_or_else(|| DEFAULT_GITHUB_REPO.to_string())
}

pub fn parse_semver(raw: &str) -> Option<(u64, u64, u64)> {
    let clean = raw
        .trim()
        .trim_start_matches(['v', 'V'])
        .split(['-', '+'])
        .next()
        .unwrap_or("");
    let mut parts = clean.split('.');
    let major: u64 = parts.next()?.parse().ok()?;
    let minor: u64 = parts.next().unwrap_or("0").parse().ok()?;
    let patch: u64 = parts.next().unwrap_or("0").parse().ok()?;
    Some((major, minor, patch))
}

pub fn is_newer_version(current: &str, candidate: &str) -> bool {
    match (parse_semver(current), parse_semver(candidate)) {
        (Some(c), Some(n)) => n > c,
        _ => false,
    }
}

/// Strictly allow HTTPS downloads only from official GitHub release hosts.
pub fn is_trusted_github_download_url(raw: &str) -> bool {
    let Some(rest) = raw.strip_prefix("https://") else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') || authority.contains('\\') {
        return false;
    }
    let host = authority
        .split(':')
        .next()
        .unwrap_or("")
        .to_lowercase();
    host == "github.com"
        || host.ends_with(".github.com")
        || host == "githubusercontent.com"
        || host.ends_with(".githubusercontent.com")
}

fn local_update_tests_enabled() -> bool {
    std::env::var("NORANAS_UPDATE_ALLOW_LOCAL")
        .map(|v| v.trim() == "1")
        .unwrap_or(false)
}

/// Download URL trust check. Production only trusts HTTPS GitHub hosts; local
/// `127.0.0.1`/`localhost` HTTP is allowed only for local self-update tests when
/// `NORANAS_UPDATE_ALLOW_LOCAL=1` is explicitly set.
pub fn is_trusted_download_url(raw: &str) -> bool {
    if is_trusted_github_download_url(raw) {
        return true;
    }
    if !local_update_tests_enabled() {
        return false;
    }
    let Some(rest) = raw.strip_prefix("http://") else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') || authority.contains('\\') {
        return false;
    }
    let host = authority
        .split(':')
        .next()
        .unwrap_or("")
        .to_lowercase();
    host == "127.0.0.1" || host == "localhost"
}

/// GitHub API base URL (`https://api.github.com`), overridable for local update tests.
pub fn update_api_base() -> String {
    let default = "https://api.github.com".to_string();
    let Ok(raw) = std::env::var("NORANAS_UPDATE_API_BASE") else {
        return default;
    };
    let base = raw.trim().trim_end_matches('/').to_string();
    if base.starts_with("https://") {
        return base;
    }
    if local_update_tests_enabled() {
        if let Some(rest) = base.strip_prefix("http://") {
            let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
            if !authority.contains('@') && !authority.contains('\\') {
                let host = authority.split(':').next().unwrap_or("").to_lowercase();
                if host == "127.0.0.1" || host == "localhost" {
                    return base;
                }
            }
        }
    }
    default
}

/// Select the best Windows binary asset (direct `.exe` preferred, `.zip` fallback).
pub fn pick_windows_asset(assets: &[Value]) -> Option<(String, String)> {
    let mut best_exe: Option<(String, String)> = None;
    let mut best_zip: Option<(String, String)> = None;

    for a in assets {
        let name = a["name"].as_str().unwrap_or("").trim();
        let url = a["browser_download_url"].as_str().unwrap_or("").trim();
        if name.is_empty() || !is_trusted_download_url(url) {
            continue;
        }
        let lower = name.to_lowercase();
        if lower.ends_with(".exe") {
            if lower == "noranas.exe" || lower.contains("windows") || lower.contains("win64") {
                return Some((name.to_string(), url.to_string()));
            }
            if best_exe.is_none() {
                best_exe = Some((name.to_string(), url.to_string()));
            }
        } else if lower.ends_with(".zip") && lower.contains("win") && best_zip.is_none() {
            best_zip = Some((name.to_string(), url.to_string()));
        }
    }

    best_exe.or(best_zip)
}

/// Select `SHA256SUMS.txt` (or similar) from release assets, if provided.
pub fn pick_checksum_asset(assets: &[Value]) -> Option<String> {
    for a in assets {
        let name = a["name"].as_str().unwrap_or("").trim();
        let url = a["browser_download_url"].as_str().unwrap_or("").trim();
        if name.is_empty() || !is_trusted_download_url(url) {
            continue;
        }
        let lower = name.to_lowercase();
        if lower == "sha256sums.txt"
            || lower == "sha256sums"
            || lower == "checksums.txt"
            || lower.ends_with(".sha256")
        {
            return Some(url.to_string());
        }
    }
    None
}

/// Parse an expected SHA-256 hex digest for `filename` from a `sha256sum`-style file.
pub fn expected_sha256_from_sums(content: &str, filename: &str) -> Option<String> {
    let want = filename.trim().trim_start_matches('*').to_lowercase();
    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split_whitespace();
        let hash = parts.next()?;
        let name = parts.next().unwrap_or("");
        let name_clean = name.trim_start_matches('*').to_lowercase();
        let base = name_clean.rsplit(['/', '\\']).next().unwrap_or(&name_clean);
        if !hash.is_empty() && hash.len() == 64 && hash.chars().all(|c| c.is_ascii_hexdigit()) && base == want {
            return Some(hash.to_lowercase());
        }
    }
    None
}

/// Pure parser for a GitHub `releases/latest` JSON body (unit-testable).
pub fn parse_release_info(body: &Value, repo: &str, current_version: &str) -> UpdateInfo {
    let tag = body["tag_name"]
        .as_str()
        .unwrap_or(current_version)
        .trim()
        .to_string();
    let release_url = body["html_url"]
        .as_str()
        .map(str::trim)
        .filter(|s| is_trusted_github_download_url(s))
        .map(|s| s.to_string())
        .unwrap_or_else(|| format!("https://github.com/{}/releases", repo));
    let assets = body["assets"].as_array().cloned().unwrap_or_default();
    let picked = pick_windows_asset(&assets);
    let checksum_url = pick_checksum_asset(&assets);
    let newer = is_newer_version(current_version, &tag);

    UpdateInfo {
        current_version: current_version.to_string(),
        latest_version: tag.trim_start_matches(['v', 'V']).to_string(),
        update_available: newer,
        download_url: picked.as_ref().map(|(_, u)| u.clone()),
        asset_name: picked.as_ref().map(|(n, _)| n.clone()),
        checksum_url,
        release_url,
    }
}

/// Async check against GitHub Releases latest endpoint.
pub async fn check_for_update_async() -> Result<UpdateInfo, String> {
    let repo = configured_repo();
    let api_url = format!("{}/repos/{}/releases/latest", update_api_base(), repo);
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .user_agent(format!("NoraNAS/{}", CURRENT_VERSION))
        .build()
        .map_err(|e| format!("HTTP client error: {}", e))?;

    let resp = client
        .get(&api_url)
        .header("Accept", "application/vnd.github+json")
        .send()
        .await
        .map_err(|e| format!("Failed to reach GitHub: {}", e))?;

    if resp.status().as_u16() == 404 {
        return Ok(UpdateInfo {
            current_version: CURRENT_VERSION.to_string(),
            latest_version: CURRENT_VERSION.to_string(),
            update_available: false,
            download_url: None,
            asset_name: None,
            checksum_url: None,
            release_url: format!("https://github.com/{}/releases", repo),
        });
    }
    if !resp.status().is_success() {
        return Err(format!("GitHub API HTTP {}", resp.status().as_u16()));
    }

    let body: Value = resp
        .json()
        .await
        .map_err(|e| format!("Invalid GitHub JSON: {}", e))?;
    Ok(parse_release_info(&body, &repo, CURRENT_VERSION))
}

/// Blocking wrapper safe to call from a dedicated Win32 background thread.
pub fn check_for_update_blocking() -> Result<UpdateInfo, String> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("Runtime init failed: {}", e))?;
    rt.block_on(check_for_update_async())
}

#[cfg(windows)]
pub fn download_and_apply_windows_update(info: &UpdateInfo) -> Result<(), String> {
    use std::io::Read;
    use std::os::windows::process::CommandExt;
    use std::process::{Command, Stdio};

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    let Some(ref download_url) = info.download_url else {
        return Err("Windows (.exe) asset is not available for this release yet - please download manually from GitHub Releases.".to_string());
    };
    if !is_trusted_download_url(download_url) {
        return Err("Untrusted update download URL rejected (only HTTPS GitHub hosts allowed).".to_string());
    }
    let asset_name = info.asset_name.as_deref().unwrap_or("NoraNAS.exe");

    let current_exe = std::env::current_exe()
        .map_err(|e| format!("Could not resolve NoraNAS.exe path: {}", e))?;
    let exe_dir = current_exe
        .parent()
        .ok_or_else(|| "Invalid executable directory.".to_string())?;
    let staged_exe = exe_dir.join("NoraNAS.exe.new");

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("Runtime init failed: {}", e))?;

    let (bytes, sums_text) = rt.block_on(async {
        let redirect_policy = reqwest::redirect::Policy::custom(|attempt| {
            if attempt.previous().len() >= 10 {
                attempt.error("Too many redirects")
            } else if is_trusted_download_url(attempt.url().as_str()) {
                attempt.follow()
            } else {
                attempt.error("Untrusted update redirect URL rejected")
            }
        });
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(180))
            .user_agent(format!("NoraNAS/{}", CURRENT_VERSION))
            .redirect(redirect_policy)
            .build()
            .map_err(|e| format!("HTTP client error: {}", e))?;
        let resp = client
            .get(download_url)
            .send()
            .await
            .map_err(|e| format!("Failed to download update: {}", e))?;
        if !resp.status().is_success() {
            return Err(format!("Download failed (HTTP {}).", resp.status().as_u16()));
        }
        let bytes = resp
            .bytes()
            .await
            .map(|b| b.to_vec())
            .map_err(|e| format!("Failed to read update payload: {}", e))?;

        let sums_text = if let Some(ref checksum_url) = info.checksum_url {
            if !is_trusted_download_url(checksum_url) {
                return Err("Untrusted checksum URL rejected.".to_string());
            }
            let cresp = client
                .get(checksum_url)
                .send()
                .await
                .map_err(|e| format!("Failed to download SHA256SUMS.txt: {}", e))?;
            if !cresp.status().is_success() {
                return Err(format!(
                    "Checksum download failed (HTTP {}).",
                    cresp.status().as_u16()
                ));
            }
            Some(
                cresp
                    .text()
                    .await
                    .map_err(|e| format!("Failed to read SHA256SUMS.txt: {}", e))?,
            )
        } else {
            None
        };
        Ok::<_, String>((bytes, sums_text))
    })?;

    // Verify SHA-256 of the downloaded asset against SHA256SUMS.txt before unzipping.
    if let Some(ref sums) = sums_text {
        let expected = expected_sha256_from_sums(sums, asset_name)
            .ok_or_else(|| format!("Could not find {} in SHA256SUMS.txt.", asset_name))?;
        let actual = hex::encode(Sha256::digest(&bytes));
        if !actual.eq_ignore_ascii_case(&expected) {
            return Err(format!(
                "Update checksum mismatch for {}: expected {}, got {}.",
                asset_name, expected, actual
            ));
        }
    }

    const MAX_UPDATE_EXE_BYTES: u64 = 256 * 1024 * 1024;
    let exe_bytes: Vec<u8> = if asset_name.to_lowercase().ends_with(".zip") {
        let cursor = std::io::Cursor::new(bytes);
        let mut archive = zip::ZipArchive::new(cursor)
            .map_err(|e| format!("Invalid update ZIP archive: {}", e))?;
        let mut exact_idx: Option<usize> = None;
        let mut fallback_idx: Option<usize> = None;
        for i in 0..archive.len() {
            let file = archive.by_index(i).map_err(|e| e.to_string())?;
            if !file.is_file() {
                continue;
            }
            let fname = file.name().replace('\\', "/").to_lowercase();
            let base = fname.rsplit('/').next().unwrap_or(&fname);
            if base == "noranas.exe" {
                exact_idx = Some(i);
                break;
            } else if base.ends_with(".exe") && fallback_idx.is_none() {
                fallback_idx = Some(i);
            }
        }
        let target_idx = exact_idx
            .or(fallback_idx)
            .ok_or_else(|| "NoraNAS.exe was not found inside the release ZIP archive.".to_string())?;
        let file = archive.by_index(target_idx).map_err(|e| e.to_string())?;
        if file.size() > MAX_UPDATE_EXE_BYTES {
            return Err("Update executable inside ZIP exceeds maximum allowed size.".to_string());
        }
        let mut buf = Vec::new();
        file.take(MAX_UPDATE_EXE_BYTES + 1)
            .read_to_end(&mut buf)
            .map_err(|e| e.to_string())?;
        if buf.len() as u64 > MAX_UPDATE_EXE_BYTES {
            return Err("Update executable inside ZIP exceeds maximum allowed size.".to_string());
        }
        buf
    } else {
        bytes
    };

    // Validate PE magic header ("MZ") & reasonable size (> 1 MB) before swapping
    if exe_bytes.len() < 1_000_000 || !exe_bytes.starts_with(b"MZ") {
        return Err("Downloaded file is not a valid Windows executable (.exe).".to_string());
    }

    std::fs::write(&staged_exe, &exe_bytes)
        .map_err(|e| format!("Failed to stage update binary: {}", e))?;

    let pid = std::process::id();
    let cwd = std::env::current_dir().unwrap_or_else(|_| exe_dir.to_path_buf());
    let hidden_dir = exe_dir.join(".noranas");
    let _ = std::fs::create_dir_all(&hidden_dir);
    crate::tray::mark_path_hidden(&hidden_dir);
    let log_path = hidden_dir.join("update.log");
    let swap_script = hidden_dir.join(format!("noranas_selfupdate_{}.ps1", pid));
    let ps = format!(
        r#"$ErrorActionPreference = 'Stop'
$log = '{log}'
function Log($m) {{ Add-Content -LiteralPath $log -Value ("[" + (Get-Date -Format 'yyyy-MM-dd HH:mm:ss') + "] " + $m) -Encoding UTF8 -ErrorAction SilentlyContinue }}
$targetPid = {pid}
$exePath   = '{exe}'
$newPath   = '{staged}'
$oldPath   = '{exe}.old'
$workDir   = '{cwd}'
Log "update script started (pid $targetPid -> $exePath)"
for ($i = 0; $i -lt 120; $i++) {{
    if (-not (Get-Process -Id $targetPid -ErrorAction SilentlyContinue)) {{ break }}
    Start-Sleep -Milliseconds 250
}}
Start-Sleep -Milliseconds 300
$swapped = $false
$movedOld = $false
try {{
    if (-not (Test-Path -LiteralPath $newPath)) {{ throw "staged update missing: $newPath" }}
    if ((Get-Item -LiteralPath $newPath).Length -lt 1000000) {{ throw "staged update is smaller than 1 MB" }}
    if (Test-Path -LiteralPath $oldPath) {{ Remove-Item -LiteralPath $oldPath -Force -ErrorAction Stop }}
    if (Test-Path -LiteralPath $exePath) {{
        Move-Item -LiteralPath $exePath -Destination $oldPath -Force -ErrorAction Stop
        $movedOld = $true
    }}
    Move-Item -LiteralPath $newPath -Destination $exePath -Force -ErrorAction Stop
    $swapped = $true
    Log "binary swapped to $exePath"
}} catch {{
    Log "update failed: $_"
}}
if ($swapped) {{
    if (Test-Path -LiteralPath $oldPath) {{ Remove-Item -LiteralPath $oldPath -Force -ErrorAction SilentlyContinue }}
}} elseif ($movedOld -and (Test-Path -LiteralPath $oldPath)) {{
    Log "restoring previous NoraNAS.exe"
    Move-Item -LiteralPath $oldPath -Destination $exePath -Force -ErrorAction SilentlyContinue
}}
$env:NORANAS_RESTARTING = '1'
try {{
    Start-Process -FilePath $exePath -WorkingDirectory $workDir | Out-Null
    Log "restart requested: $exePath"
}} catch {{
    Log "restart failed: $_"
}}
Remove-Item -LiteralPath $MyInvocation.MyCommand.Path -Force -ErrorAction SilentlyContinue
"#,
        log = log_path.to_string_lossy().replace('\'', "''"),
        pid = pid,
        exe = current_exe.to_string_lossy().replace('\'', "''"),
        staged = staged_exe.to_string_lossy().replace('\'', "''"),
        cwd = cwd.to_string_lossy().replace('\'', "''"),
    );

    let mut bom_ps = Vec::with_capacity(3 + ps.len());
    bom_ps.extend_from_slice(&[0xEF, 0xBB, 0xBF]);
    bom_ps.extend_from_slice(ps.as_bytes());
    if let Err(e) = std::fs::write(&swap_script, &bom_ps) {
        let _ = std::fs::remove_file(&staged_exe);
        return Err(format!("Failed to write updater script: {}", e));
    }

    if let Err(e) = Command::new("powershell.exe")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-WindowStyle",
            "Hidden",
            "-File",
            &swap_script.to_string_lossy(),
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    {
        let _ = std::fs::remove_file(&swap_script);
        let _ = std::fs::remove_file(&staged_exe);
        return Err(format!("Failed to launch updater process: {}", e));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn semver_compare_handles_v_prefix_and_prerelease() {
        assert!(is_newer_version("0.2.0", "v0.3.0"));
        assert!(is_newer_version("0.2.0", "1.0.0"));
        assert!(is_newer_version("0.2.0", "v0.2.1"));
        assert!(!is_newer_version("0.2.0", "v0.2.0"));
        assert!(!is_newer_version("0.2.0", "v0.1.9"));
        assert!(is_newer_version("0.2.0", "v0.2.1-rc1"));
        // v4.0.0 must not "update" to the older v3.1.5 release on GitHub.
        assert!(is_newer_version("4.0.0", "V4.0.1"));
        assert!(is_newer_version("4.0.0", "v4.1.0"));
        assert!(!is_newer_version("4.0.0", "v3.1.5"));
        assert!(!is_newer_version("4.0.0", "v4.0.0"));
    }

    #[test]
    fn picks_direct_windows_exe_over_zip() {
        let assets = vec![
            json!({"name": "noranas-v0.3.0-windows.zip", "browser_download_url": "https://github.com/gianora/noranas/releases/download/v0.3.0/win.zip"}),
            json!({"name": "NoraNAS.exe", "browser_download_url": "https://github.com/gianora/noranas/releases/download/v0.3.0/NoraNAS.exe"}),
            json!({"name": "noranas-linux-x86_64", "browser_download_url": "https://github.com/gianora/noranas/releases/download/v0.3.0/linux"}),
        ];
        let picked = pick_windows_asset(&assets).unwrap();
        assert_eq!(picked.0, "NoraNAS.exe");
        assert_eq!(
            picked.1,
            "https://github.com/gianora/noranas/releases/download/v0.3.0/NoraNAS.exe"
        );
        assert!(!is_trusted_github_download_url("http://github.com/a/b.exe"));
        assert!(!is_trusted_github_download_url("https://evil.com/NoraNAS.exe"));
        assert!(is_trusted_github_download_url("https://objects.githubusercontent.com/file.exe"));
    }

    #[test]
    fn release_fixture_v4_0_1_enables_update_and_selects_assets() {
        let body = json!({
            "tag_name": "v4.0.1",
            "html_url": "https://github.com/gianora/noranas/releases/tag/v4.0.1",
            "assets": [
                {"name": "SHA256SUMS.txt", "browser_download_url": "https://github.com/gianora/noranas/releases/download/v4.0.1/SHA256SUMS.txt"},
                {"name": "NoraNAS.exe", "browser_download_url": "https://github.com/gianora/noranas/releases/download/v4.0.1/NoraNAS.exe"},
                {"name": "noranas-linux-x64.tar.gz", "browser_download_url": "https://github.com/gianora/noranas/releases/download/v4.0.1/noranas-linux-x64.tar.gz"}
            ]
        });
        let info = parse_release_info(&body, "gianora/noranas", "4.0.0");
        assert_eq!(info.current_version, "4.0.0");
        assert_eq!(info.latest_version, "4.0.1");
        assert!(info.update_available);
        assert_eq!(info.asset_name.as_deref(), Some("NoraNAS.exe"));
        assert_eq!(
            info.download_url.as_deref(),
            Some("https://github.com/gianora/noranas/releases/download/v4.0.1/NoraNAS.exe")
        );
        assert_eq!(
            info.checksum_url.as_deref(),
            Some("https://github.com/gianora/noranas/releases/download/v4.0.1/SHA256SUMS.txt")
        );
    }

    #[test]
    fn release_fixture_v3_1_5_is_older_and_has_no_windows_asset() {
        let body = json!({
            "tag_name": "v3.1.5",
            "html_url": "https://github.com/gianora/noranas/releases/tag/v3.1.5",
            "assets": [
                {"name": "noranas-v3.1.5-linux.tar.gz", "browser_download_url": "https://github.com/gianora/noranas/releases/download/v3.1.5/noranas-v3.1.5-linux.tar.gz"},
                {"name": "SHA256SUMS.txt", "browser_download_url": "https://github.com/gianora/noranas/releases/download/v3.1.5/SHA256SUMS.txt"}
            ]
        });
        let info = parse_release_info(&body, "gianora/noranas", "4.0.0");
        assert!(!info.update_available);
        assert!(info.download_url.is_none());
        assert!(info.checksum_url.is_some());
    }

    #[test]
    fn parses_sha256sums_for_windows_asset() {
        let sums = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef  NoraNAS.exe\n\
                    fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210  noranas-linux-x64.tar.gz\n";
        assert_eq!(
            expected_sha256_from_sums(sums, "NoraNAS.exe").as_deref(),
            Some("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
        );
        assert_eq!(
            expected_sha256_from_sums(sums, "noranas-linux-x64.tar.gz").as_deref(),
            Some("fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210")
        );
        assert!(expected_sha256_from_sums(sums, "other.exe").is_none());
    }
}
