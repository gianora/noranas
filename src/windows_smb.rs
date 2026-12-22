//! Native Windows SMB (`\\<IP>\<Share>`) & Windows Firewall manager.
//!
//! Strictly `#[cfg(windows)]` — Linux builds continue using native `smbd` / `smb.conf`.
//!
//! Design highlights:
//! - Runs normally without UAC on startup; requests on-demand Administrator elevation (UAC)
//!   via Win32 `ShellExecuteExW("runas")` only when applying SMB shares, syncing/removing
//!   Windows SMB users, controlling `LanmanServer`, or configuring Windows Firewall.
//! - Read-only checks (`is_windows_admin`, `lanmanserver_status`) use pure Win32 APIs
//!   with zero subprocesses and zero CMD flashing.
//! - Managed Windows local users are tagged with Description `"NoraNAS SMB User"` and
//!   automatically hidden from the Windows Login Screen via `SpecialAccounts\UserList`.
//!   Pre-existing personal/system Windows accounts are NEVER modified or deleted.
//! - Applies BOTH SMB Share ACL (`New-SmbShare` / `Grant-SmbShareAccess`) AND NTFS
//!   folder permissions (`icacls`) + Windows Firewall rules (Private & Domain profiles).

#![cfg(windows)]

use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine;
use serde_json::{json, Value};
use std::os::windows::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::ptr::{null, null_mut};
use uuid::Uuid;
use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, HANDLE};
use windows_sys::Win32::Security::{
    GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
};
use windows_sys::Win32::System::Com::{CoInitializeEx, CoUninitialize, COINIT_APARTMENTTHREADED};
use windows_sys::Win32::System::Services::{
    CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatus, SC_MANAGER_CONNECT,
    SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_STATUS,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, OpenProcessToken, WaitForSingleObject,
};
use windows_sys::Win32::UI::Shell::{ShellExecuteExW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW};
use windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const ERROR_CANCELLED: u32 = 1223;
const MANAGED_USER_DESC: &str = "NoraNAS SMB User";
const MANAGED_SHARE_PREFIX: &str = "[NoraNAS]";

const RESERVED_WIN_USERS: &[&str] = &[
    "administrator",
    "guest",
    "defaultaccount",
    "wdagutilityaccount",
    "system",
    "localservice",
    "networkservice",
    "everyone",
    "users",
    "administrators",
];

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Fast pure-Win32 check: is the current NoraNAS process running elevated as Administrator?
pub fn is_windows_admin() -> bool {
    unsafe {
        let mut token: HANDLE = null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut ret_len: u32 = 0;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            (&mut elevation as *mut TOKEN_ELEVATION).cast(),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        );
        CloseHandle(token);
        ok != 0 && elevation.TokenIsElevated != 0
    }
}

/// Fast pure-Win32 check of the Windows SMB Server service (`LanmanServer`).
/// Zero subprocesses, <0.1ms — safe for `/api/system/metrics` polling!
pub fn lanmanserver_status() -> String {
    unsafe {
        let scm = OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT);
        if scm.is_null() {
            return "active".to_string();
        }
        let svc_name = to_wide("LanmanServer");
        let svc = OpenServiceW(scm, svc_name.as_ptr(), SERVICE_QUERY_STATUS);
        if svc.is_null() {
            CloseServiceHandle(scm);
            return "inactive".to_string();
        }
        let mut status: SERVICE_STATUS = std::mem::zeroed();
        let ok = QueryServiceStatus(svc, &mut status);
        CloseServiceHandle(svc);
        CloseServiceHandle(scm);
        if ok != 0 && status.dwCurrentState == SERVICE_RUNNING {
            "active".to_string()
        } else {
            "inactive".to_string()
        }
    }
}

/// Run a non-elevated read-only PowerShell snippet cleanly with `CREATE_NO_WINDOW`.
fn run_ps_readonly(script: &str) -> Option<String> {
    let out = Command::new("powershell.exe")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            script,
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// List Windows local accounts created & managed by NoraNAS (read-only, no UAC needed).
pub fn list_managed_windows_users() -> Vec<String> {
    let ps = format!(
        "try {{ $u = @(Get-LocalUser -ErrorAction Stop | Where-Object {{ $_.Description -eq '{}' }} | Select-Object -ExpandProperty Name); if ($u.Count -gt 0) {{ $u -join \"`n\" }} }} catch {{}}",
        MANAGED_USER_DESC
    );
    let Some(raw) = run_ps_readonly(&ps) else {
        return Vec::new();
    };
    raw.lines()
        .map(|l| l.trim().to_lowercase())
        .filter(|l| !l.is_empty())
        .collect()
}

/// List active Windows SMB client sessions (only returns sessions if running elevated;
/// returns empty gracefully when non-elevated so it NEVER triggers UAC on page load).
pub fn list_active_smb_sessions() -> Vec<Value> {
    if !is_windows_admin() {
        return Vec::new();
    }
    let ps = "try { $s = @(Get-SmbSession -ErrorAction Stop | Select-Object SessionId, ClientUserName, ClientComputerName, Dialect); if ($s.Count -gt 0) { $s | ConvertTo-Json -Compress } } catch {}";
    let Some(raw) = run_ps_readonly(ps) else {
        return Vec::new();
    };
    if raw.is_empty() {
        return Vec::new();
    }
    let parsed: Value = match serde_json::from_str(&raw) {
        Ok(v) => v,
        Err(_) => return Vec::new(),
    };
    let items: Vec<Value> = match parsed {
        Value::Array(arr) => arr,
        Value::Object(_) => vec![parsed],
        _ => Vec::new(),
    };
    items
        .into_iter()
        .map(|item| {
            let sid = item["SessionId"]
                .as_u64()
                .map(|n| n.to_string())
                .or_else(|| item["SessionId"].as_str().map(|s| s.to_string()))
                .unwrap_or_else(|| "-".to_string());
            json!({
                "pid": sid,
                "username": item["ClientUserName"].as_str().unwrap_or("-"),
                "group": "Windows SMB",
                "ip": item["ClientComputerName"].as_str().unwrap_or("-"),
                "protocol": format!("SMB {}", item["Dialect"].as_str().unwrap_or("3.x")),
            })
        })
        .collect()
}

/// List currently active Windows SMB shares managed by NoraNAS (for Preview tab).
pub fn list_live_windows_shares_summary() -> String {
    let ps = format!(
        "try {{ $sh = @(Get-SmbShare -ErrorAction Stop | Where-Object {{ $_.Description -and $_.Description.StartsWith('{}') }} | Select-Object Name, Path, Description); if ($sh.Count -eq 0) {{ '# No active [NoraNAS] Windows SMB shares yet. Click Apply Windows SMB & Firewall to create them.' }} else {{ ($sh | Format-Table -AutoSize | Out-String).Trim() }} }} catch {{ '# Unable to query Get-SmbShare on this host.' }}",
        MANAGED_SHARE_PREFIX
    );
    run_ps_readonly(&ps).unwrap_or_else(|| {
        "# Unable to read Windows SMB share status on this host.".to_string()
    })
}

/// Build human-readable Windows SMB configuration preview (shown in Config Preview tab).
pub fn render_windows_smb_preview(shares_payload: &[Value], web_port: u16) -> String {
    let mut lines = vec![
        "# ============================================================".to_string(),
        "# NoraNAS — Windows Native SMB & Firewall Plan".to_string(),
        "# ============================================================".to_string(),
        format!("# Web Portal Firewall Rule : TCP {} (Private, Domain)", web_port),
        "# SMB Server Firewall Rule : TCP 445 + File and Printer Sharing (Private, Domain)"
            .to_string(),
        "# Local Users Policy       : Hidden from Windows Login Screen (SpecialAccounts\\UserList)"
            .to_string(),
        String::new(),
    ];

    if shares_payload.is_empty() {
        lines.push("# No shares have 'Enable Samba SMB' turned on yet.".to_string());
    } else {
        for s in shares_payload {
            let name = s["name"].as_str().unwrap_or("Share");
            let path = s["path"].as_str().unwrap_or("");
            let ro = s["read_only"].as_bool().unwrap_or(false);
            let valid: Vec<&str> = s["valid_users"]
                .as_array()
                .map(|a| a.iter().filter_map(|v| v.as_str()).collect())
                .unwrap_or_default();
            let writers: Vec<&str> = s["write_users"]
                .as_array()
                .map(|a| a.iter().filter_map(|v| v.as_str()).collect())
                .unwrap_or_default();
            lines.push(format!("[\\\\<IP-LAN>\\{}]", name));
            lines.push(format!("  Folder Path : {}", path));
            lines.push(format!("  Mode        : {}", if ro { "Read-Only" } else { "Read/Write per ACL" }));
            lines.push(format!(
                "  Read Users  : {}",
                if valid.is_empty() { "Administrators only".into() } else { valid.join(", ") }
            ));
            lines.push(format!(
                "  Write Users : {}",
                if ro || writers.is_empty() { "(none)".into() } else { writers.join(", ") }
            ));
            lines.push(String::new());
        }
    }
    lines.join("\n")
}

/// Helper that executes a PowerShell script 100% in-memory via child-only environment
/// variables (`NORANAS_SMB_SCRIPT_B64` & `NORANAS_SMB_REQ_B64`) and `[ScriptBlock]::Create`.
/// Zero `.ps1` files, zero plaintext password files on disk, zero `-Command -` stdin quirks.
fn run_in_memory_powershell(ps_body: &str, in_json: &str) -> Value {
    let req_b64 = BASE64_STD.encode(in_json.as_bytes());
    let inline_script = format!(
        r#"$ErrorActionPreference = 'Stop'
function Write-Result($obj) {{
    $json = $obj | ConvertTo-Json -Depth 6 -Compress
    $b64  = [System.Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($json))
    Write-Output "NORANAS_B64:$b64"
}}
try {{
    $rawB64 = $env:NORANAS_SMB_REQ_B64
    $env:NORANAS_SMB_REQ_B64 = ''
    $reqJson = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String($rawB64))
    $req = $reqJson | ConvertFrom-Json
    {body}
}} catch {{
    Write-Result @{{ success = $false; message = $_.Exception.Message }}
}}
"#,
        body = ps_body,
    );
    let script_b64 = BASE64_STD.encode(inline_script.as_bytes());

    let out = match Command::new("powershell.exe")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            "$s=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($env:NORANAS_SMB_SCRIPT_B64));$env:NORANAS_SMB_SCRIPT_B64='';& ([ScriptBlock]::Create($s))",
        ])
        .env("NORANAS_SMB_SCRIPT_B64", &script_b64)
        .env("NORANAS_SMB_REQ_B64", &req_b64)
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
    {
        Ok(o) => o,
        Err(e) => {
            return json!({"success": false, "message": format!("Failed to launch PowerShell: {}", e)})
        }
    };

    let stdout_str = String::from_utf8_lossy(&out.stdout);
    for line in stdout_str.lines().rev() {
        if let Some(b64_str) = line.trim().strip_prefix("NORANAS_B64:") {
            if let Ok(bytes) = BASE64_STD.decode(b64_str.trim()) {
                if let Ok(parsed) = serde_json::from_slice::<Value>(&bytes) {
                    return parsed;
                }
            }
        }
    }
    let stderr_str = String::from_utf8_lossy(&out.stderr).trim().to_string();
    json!({
        "success": false,
        "message": if stderr_str.is_empty() {
            "Windows SMB command produced no output.".to_string()
        } else {
            format!("Windows SMB error: {}", stderr_str)
        }
    })
}

/// Execute a parameterized PowerShell script securely:
/// - When already Administrator (normal `NoraNAS.exe` launch): runs 100% in-memory via
///   child-only env vars + `[ScriptBlock]::Create` (ZERO `.ps1` or password files on disk).
/// - When non-elevated (fallback): stages UTF-8 BOM script and requests on-demand UAC.
fn run_elevated_powershell(ps_body: &str, input_payload: &Value) -> Value {
    let in_json = match serde_json::to_string(input_payload) {
        Ok(s) => s,
        Err(e) => return json!({"success": false, "message": format!("Serialization error: {}", e)}),
    };

    if is_windows_admin() {
        return run_in_memory_powershell(ps_body, &in_json);
    }

    // Non-elevated fallback: on-demand UAC via ShellExecuteExW("runas")
    let id = Uuid::new_v4().simple().to_string();
    let tmp = std::env::temp_dir();
    let script_path = tmp.join(format!("noranas_smb_{}.ps1", id));
    let in_path = tmp.join(format!("noranas_smb_in_{}.json", id));
    let out_path = tmp.join(format!("noranas_smb_out_{}.json", id));

    if let Err(e) = std::fs::write(&in_path, in_json.as_bytes()) {
        return json!({"success": false, "message": format!("Failed to stage temp payload: {}", e)});
    }

    let wrapper = format!(
        r#"$ErrorActionPreference = 'Stop'
$inFile  = '{in_path}'
$outFile = '{out_path}'
function Write-Result($obj) {{
    $json = $obj | ConvertTo-Json -Depth 6 -Compress
    [System.IO.File]::WriteAllText($outFile, $json, [System.Text.UTF8Encoding]::new($false))
}}
try {{
    $req = [System.IO.File]::ReadAllText($inFile, [System.Text.UTF8Encoding]::new($false)) | ConvertFrom-Json
    {body}
}} catch {{
    Write-Result @{{ success = $false; message = $_.Exception.Message }}
}} finally {{
    Remove-Item -LiteralPath $inFile -Force -ErrorAction SilentlyContinue
}}
"#,
        in_path = in_path.to_string_lossy().replace('\'', "''"),
        out_path = out_path.to_string_lossy().replace('\'', "''"),
        body = ps_body,
    );

    // Write with UTF-8 BOM so Windows PowerShell 5.1 always decodes UTF-8 cleanly
    let mut script_bytes = Vec::with_capacity(3 + wrapper.len());
    script_bytes.extend_from_slice(&[0xEF, 0xBB, 0xBF]);
    script_bytes.extend_from_slice(wrapper.as_bytes());
    if let Err(e) = std::fs::write(&script_path, &script_bytes) {
        let _ = std::fs::remove_file(&in_path);
        return json!({"success": false, "message": format!("Failed to write temp script: {}", e)});
    }

    let verb_w = to_wide("runas");
    let file_w = to_wide("powershell.exe");
    let params = format!(
        "-NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -File \"{}\"",
        script_path.to_string_lossy()
    );
    let params_w = to_wide(&params);
    let exec_result: Result<(), String> = unsafe {
        let com_hr = CoInitializeEx(null(), COINIT_APARTMENTTHREADED as u32);
        let mut sei: SHELLEXECUTEINFOW = std::mem::zeroed();
        sei.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
        sei.fMask = SEE_MASK_NOCLOSEPROCESS;
        sei.lpVerb = verb_w.as_ptr();
        sei.lpFile = file_w.as_ptr();
        sei.lpParameters = params_w.as_ptr();
        sei.nShow = SW_HIDE;
        let res = if ShellExecuteExW(&mut sei) == 0 {
            let err = GetLastError();
            if err == ERROR_CANCELLED {
                Err("Administrator elevation (UAC) was cancelled. Click Yes on the UAC prompt to apply Windows SMB & Firewall settings.".to_string())
            } else {
                Err(format!("Failed to request Administrator privileges (Win32 error {}).", err))
            }
        } else if !sei.hProcess.is_null() {
            let wait = WaitForSingleObject(sei.hProcess, 120_000);
            CloseHandle(sei.hProcess);
            if wait == 0x0000_0102 {
                Err("Windows SMB script timed out after 120 seconds. It may still complete in the background; refresh Samba state before retrying.".to_string())
            } else {
                Ok(())
            }
        } else {
            Ok(())
        };
        if com_hr >= 0 {
            CoUninitialize();
        }
        res
    };

    let response = match exec_result {
        Err(msg) => json!({"success": false, "message": msg}),
        Ok(()) => match std::fs::read_to_string(&out_path) {
            Ok(raw) => serde_json::from_str::<Value>(raw.trim()).unwrap_or_else(|_| {
                json!({"success": false, "message": format!("Unexpected PowerShell output: {}", raw.trim())})
            }),
            Err(_) => json!({
                "success": false,
                "message": "Windows SMB script produced no output (possibly blocked by antivirus or elevation failed)."
            }),
        },
    };

    // Always scrub temporary files
    let _ = std::fs::remove_file(&script_path);
    let _ = std::fs::remove_file(&in_path);
    let _ = std::fs::remove_file(&out_path);

    response
}

/// Shared password policy for Windows SMB accounts: minimum 8 characters and not a common/username password.
fn validate_windows_smb_password(username: &str, password: &str) -> Result<(), String> {
    crate::auth::validate_password_strength(password, Some(username))
        .map_err(|msg| format!("SMB {}", msg))
}

/// Sync a NoraNAS user into a hidden Windows Local User account (`NoraNAS SMB User`).
pub fn sync_windows_smb_user(username: &str, password: Option<&str>, enabled: bool) -> Value {
    let uname = username.trim().to_lowercase();
    if !crate::samba::is_safe_username(&uname) {
        return json!({"success": false, "message": "Username must be 2-32 lowercase letters, digits, dots, underscores, or hyphens."});
    }
    if RESERVED_WIN_USERS.contains(&uname.as_str()) {
        return json!({
            "success": false,
            "message": format!("Username '{}' is a protected Windows system account. Use another NAS username (e.g. 'nas_{}') for SMB login.", uname, uname)
        });
    }
    let pw_opt = password.map(|s| s.trim()).filter(|s| !s.is_empty());
    if let Some(pw) = pw_opt {
        if let Err(msg) = validate_windows_smb_password(&uname, pw) {
            return json!({"success": false, "message": msg});
        }
    }

    let payload = json!({
        "username": uname,
        "password": pw_opt.unwrap_or(""),
        "has_password": pw_opt.is_some(),
        "enabled": enabled,
        "desc": MANAGED_USER_DESC,
    });

    let ps_body = r#"
    $u = [string]$req.username
    $pw = [string]$req.password
    $hasPw = [bool]$req.has_password
    $en = [bool]$req.enabled
    $desc = [string]$req.desc

    $existing = Get-LocalUser -Name $u -ErrorAction SilentlyContinue
    if ($null -ne $existing) {
        if ($existing.Description -ne $desc) {
            Write-Result @{
                success = $false
                message = "Windows account '$u' already exists as a personal/system account (not managed by NoraNAS). Use a different NAS username to protect your Windows login."
            }
            return
        }
        if ($hasPw) {
            $sec = ConvertTo-SecureString -String $pw -AsPlainText -Force
            Set-LocalUser -Name $u -Password $sec -PasswordNeverExpires $true -UserMayChangePassword $false
        }
        if ($en) { Enable-LocalUser -Name $u } else { Disable-LocalUser -Name $u }
    } else {
        if (-not $hasPw) {
            Write-Result @{ success = $true; message = "Windows SMB account '$u' not created yet (no password provided)." }
            return
        }
        $sec = ConvertTo-SecureString -String $pw -AsPlainText -Force
        New-LocalUser -Name $u -Password $sec -FullName $u -Description $desc -PasswordNeverExpires -UserMayNotChangePassword | Out-Null
        if (-not $en) { Disable-LocalUser -Name $u }
    }

    # Hide managed NAS user from Windows Login Screen
    $regPath = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\SpecialAccounts\UserList'
    if (-not (Test-Path $regPath)) {
        New-Item -Path $regPath -Force | Out-Null
    }
    New-ItemProperty -Path $regPath -Name $u -Value 0 -PropertyType DWord -Force | Out-Null

    $stateLabel = if ($en) { 'enabled' } else { 'disabled' }
    Write-Result @{
        success = $true
        message = "Windows SMB account '$u' synchronized ($stateLabel) and hidden from the Windows login screen."
    }
"#;

    run_elevated_powershell(ps_body, &payload)
}

/// Remove a NoraNAS-managed Windows Local User account (refuses to touch non-NoraNAS accounts).
pub fn remove_windows_smb_user(username: &str) -> Value {
    let uname = username.trim().to_lowercase();
    if !crate::samba::is_safe_username(&uname) || RESERVED_WIN_USERS.contains(&uname.as_str()) {
        return json!({"success": false, "message": "Invalid or protected Windows username."});
    }

    let payload = json!({
        "username": uname,
        "desc": MANAGED_USER_DESC,
    });

    let ps_body = r#"
    $u = [string]$req.username
    $desc = [string]$req.desc
    $existing = Get-LocalUser -Name $u -ErrorAction SilentlyContinue
    if ($null -eq $existing) {
        Write-Result @{ success = $true; message = "Windows SMB account '$u' does not exist." }
        return
    }
    if ($existing.Description -ne $desc) {
        Write-Result @{ success = $false; message = "Refused: account '$u' is not managed by NoraNAS." }
        return
    }
    Remove-LocalUser -Name $u
    $regPath = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\SpecialAccounts\UserList'
    if (Test-Path $regPath) {
        Remove-ItemProperty -Path $regPath -Name $u -ErrorAction SilentlyContinue
    }
    Write-Result @{ success = $true; message = "Windows SMB account '$u' removed successfully." }
"#;

    run_elevated_powershell(ps_body, &payload)
}

/// Apply all enabled NoraNAS SMB shares as native Windows SMB Shares (`\\<IP>\<Share>`),
/// enforce SMB + NTFS ACLs, and open Windows Firewall (Private & Domain) for SMB & Web Portal.
pub fn apply_windows_smb_shares(
    shares_payload: &[Value],
    web_port: u16,
    base_dir: &Path,
) -> Value {
    let payload = json!({
        "shares": shares_payload,
        "web_port": web_port,
        "base_dir": base_dir.to_string_lossy(),
        "prefix": MANAGED_SHARE_PREFIX,
        "user_desc": MANAGED_USER_DESC,
    });

    let ps_body = r#"
    $prefix   = [string]$req.prefix
    $userDesc = [string]$req.user_desc
    $webPort  = [int]$req.web_port
    $desired  = @($req.shares)

    $adminGroup = (New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')).Translate([System.Security.Principal.NTAccount]).Value

    # 1. Ensure Windows SMB Server service (LanmanServer) is running
    $svc = Get-Service -Name 'LanmanServer' -ErrorAction SilentlyContinue
    if ($null -ne $svc -and $svc.Status -ne 'Running') {
        Start-Service -Name 'LanmanServer' -ErrorAction SilentlyContinue
    }

    # Discover existing Windows local users (for safe ACL binding)
    $allWinUsers = @{}
    $managedWinUsers = @()
    foreach ($lu in @(Get-LocalUser -ErrorAction SilentlyContinue)) {
        $ln = $lu.Name.ToLower()
        $allWinUsers[$ln] = $lu.Name
        if ($lu.Description -eq $userDesc) {
            $managedWinUsers += $lu.Name
        }
    }

    # 2. Remove stale [NoraNAS] shares that are no longer in desired list
    $desiredNames = @{}
    foreach ($d in $desired) { $desiredNames[([string]$d.name).ToLower()] = $true }
    foreach ($ex in @(Get-SmbShare -ErrorAction SilentlyContinue)) {
        if ($ex.Description -and $ex.Description.StartsWith($prefix)) {
            if (-not $desiredNames.ContainsKey($ex.Name.ToLower())) {
                Remove-SmbShare -Name $ex.Name -Force -ErrorAction SilentlyContinue
            }
        }
    }

    # 3. Create / update each desired share + SMB ACL + NTFS ACL
    $appliedCount = 0
    $unsyncedSet = @{}
    foreach ($d in $desired) {
        $shName = [string]$d.name
        $shPath = [string]$d.path
        $shRo   = [bool]$d.read_only
        $cleanDesc = ([string]$d.description -replace '[\r\n]+', ' ').Trim()
        $shDescRaw = if ([string]::IsNullOrWhiteSpace($cleanDesc)) { "$prefix $shName" } else { "$prefix $cleanDesc" }
        $shDesc = if ($shDescRaw.Length -gt 200) { $shDescRaw.Substring(0, 200) } else { $shDescRaw }

        if (-not (Test-Path -LiteralPath $shPath)) {
            New-Item -ItemType Directory -Path $shPath -Force | Out-Null
        }

        $rwUsers = @()
        $roUsers = @()
        $writeLookup = @{}
        foreach ($wu in @($d.write_users)) {
            $k = ([string]$wu).ToLower()
            if ($k) { $writeLookup[$k] = $true }
        }
        foreach ($vu in @($d.valid_users)) {
            $k = ([string]$vu).ToLower()
            if (-not $k) { continue }
            if ($allWinUsers.ContainsKey($k)) {
                $realName = $allWinUsers[$k]
                if (-not $shRo -and $writeLookup.ContainsKey($k)) {
                    $rwUsers += $realName
                } else {
                    $roUsers += $realName
                }
            } else {
                $unsyncedSet[$k] = $true
            }
        }

        $existingShare = Get-SmbShare -Name $shName -ErrorAction SilentlyContinue
        if ($null -ne $existingShare) {
            $isManaged = ($existingShare.Description -and $existingShare.Description.StartsWith($prefix))
            $pathMismatch = ([string]$existingShare.Path).TrimEnd('\') -ine $shPath.TrimEnd('\')
            if ($pathMismatch -or (-not $isManaged)) {
                if ($isManaged) {
                    Remove-SmbShare -Name $shName -Force
                    $existingShare = $null
                } else {
                    # Do not overwrite an unrelated pre-existing Windows share
                    continue
                }
            }
        }

        if ($null -eq $existingShare) {
            New-SmbShare -Name $shName -Path $shPath -Description $shDesc -FullAccess $adminGroup | Out-Null
        } else {
            Set-SmbShare -Name $shName -Description $shDesc -Force | Out-Null
        }

        # Reset non-admin SMB share permissions cleanly
        foreach ($acc in @(Get-SmbShareAccess -Name $shName -ErrorAction SilentlyContinue)) {
            $acct = [string]$acc.AccountName
            if ($acct -ine $adminGroup -and $acct -notmatch '(?i)(^|\\)Administrators$') {
                Revoke-SmbShareAccess -Name $shName -AccountName $acct -Force -ErrorAction SilentlyContinue | Out-Null
            }
        }
        Grant-SmbShareAccess -Name $shName -AccountName $adminGroup -AccessRight Full -Force -ErrorAction SilentlyContinue | Out-Null
        foreach ($u in $rwUsers) {
            Grant-SmbShareAccess -Name $shName -AccountName $u -AccessRight Change -Force | Out-Null
        }
        foreach ($u in $roUsers) {
            Grant-SmbShareAccess -Name $shName -AccountName $u -AccessRight Read -Force | Out-Null
        }

        # Sync NTFS folder permissions for managed NoraNAS users (preserving system/owner ACLs)
        $allowedLookup = @{}
        foreach ($u in ($rwUsers + $roUsers)) { $allowedLookup[$u.ToLower()] = $true }
        foreach ($mu in $managedWinUsers) {
            if (-not $allowedLookup.ContainsKey($mu.ToLower())) {
                & icacls.exe $shPath /remove:g "$mu" /Q | Out-Null
            }
        }
        foreach ($u in $rwUsers) {
            & icacls.exe $shPath /grant:r "${u}:(OI)(CI)M" /Q | Out-Null
        }
        foreach ($u in $roUsers) {
            & icacls.exe $shPath /grant:r "${u}:(OI)(CI)RX" /Q | Out-Null
        }

        $appliedCount++
    }

    # 4. Configure Windows Firewall (Private & Domain LAN profiles) for SMB + Web Portal
    $fwOk = $true
    try {
        $smbRule = 'NoraNAS SMB File Sharing (TCP 445)'
        if (-not (Get-NetFirewallRule -DisplayName $smbRule -ErrorAction SilentlyContinue)) {
            New-NetFirewallRule -DisplayName $smbRule -Direction Inbound -Protocol TCP -LocalPort 445 -Profile Private,Domain -Action Allow | Out-Null
        } else {
            Set-NetFirewallRule -DisplayName $smbRule -Profile Private,Domain -Enabled True -Action Allow | Out-Null
        }
        $webRule = "NoraNAS Web Portal (TCP $webPort)"
        if (-not (Get-NetFirewallRule -DisplayName $webRule -ErrorAction SilentlyContinue)) {
            New-NetFirewallRule -DisplayName $webRule -Direction Inbound -Protocol TCP -LocalPort $webPort -Profile Private,Domain -Action Allow | Out-Null
        } else {
            Set-NetFirewallRule -DisplayName $webRule -Profile Private,Domain -Enabled True -Action Allow | Out-Null
        }
        foreach ($grp in @('@FirewallAPI.dll,-28502', 'File and Printer Sharing')) {
            Get-NetFirewallRule -Group $grp -ErrorAction SilentlyContinue |
                Where-Object { $_.Direction -eq 'Inbound' } |
                ForEach-Object {
                    Set-NetFirewallRule -Name $_.Name -Profile Private,Domain -Enabled True -ErrorAction SilentlyContinue | Out-Null
                }
            Get-NetFirewallRule -DisplayGroup $grp -ErrorAction SilentlyContinue |
                Where-Object { $_.Direction -eq 'Inbound' } |
                ForEach-Object {
                    Set-NetFirewallRule -Name $_.Name -Profile Private,Domain -Enabled True -ErrorAction SilentlyContinue | Out-Null
                }
        }
    } catch {
        $fwOk = $false
    }

    $unsyncedList = @($unsyncedSet.Keys | Sort-Object)
    $warn = if ($unsyncedList.Count -gt 0) {
        " Note: these users are not synced to Windows SMB yet (" + ($unsyncedList -join ', ') + ") - open the Samba Users tab and click Sync."
    } else {
        ""
    }
    $fwMsg = if ($fwOk) { "LAN Firewall rules (TCP 445 & TCP $webPort) enabled." } else { "Please verify Windows Firewall manually." }
    Write-Result @{
        success = $true
        applied_shares = $appliedCount
        firewall_ok = $fwOk
        unsynced_users = $unsyncedList
        message = "Applied $appliedCount Windows SMB Share(s) & NTFS ACLs. $fwMsg$warn"
    }
"#;

    run_elevated_powershell(ps_body, &payload)
}

/// Control the Windows `LanmanServer` SMB service (`start`, `stop`, `restart`, `reload`).
pub fn control_windows_smb_service(action: &str) -> Value {
    let act = action.trim().to_lowercase();
    if !matches!(act.as_str(), "start" | "stop" | "restart" | "reload") {
        return json!({"success": false, "message": "Invalid service action."});
    }
    let payload = json!({ "action": act });
    let ps_body = r#"
    $act = [string]$req.action
    switch ($act) {
        'start'   { Start-Service -Name 'LanmanServer' }
        'stop'    { Stop-Service -Name 'LanmanServer' -Force }
        'restart' { Restart-Service -Name 'LanmanServer' -Force }
        'reload'  { Restart-Service -Name 'LanmanServer' -Force }
    }
    $st = (Get-Service -Name 'LanmanServer').Status.ToString()
    Write-Result @{ success = $true; message = "Windows SMB Service (LanmanServer) '$act' completed (status: $st)." }
"#;
    run_elevated_powershell(ps_body, &payload)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn smb_password_policy_requires_at_least_8_chars() {
        assert!(validate_windows_smb_password("nasuser", "abc123").is_err());
        assert!(validate_windows_smb_password("nasuser", "Abcd123").is_err());
        assert!(validate_windows_smb_password("nasuser", "12345678").is_err());
        assert!(validate_windows_smb_password("nasuserx", "nasuserx").is_err());
        assert!(validate_windows_smb_password("nasuser", "StrongPass9").is_ok());
    }

    #[test]
    fn in_memory_powershell_scriptblock_roundtrip_works() {
        let long_msg = format!("Share_IT_Data — {}", "A".repeat(260));
        let input = serde_json::to_string(&json!({ "name": long_msg })).unwrap();
        let res = run_in_memory_powershell(
            r#"
            $n = [string]$req.name
            Write-Result @{ success = $true; echoed = $n; env_cleared = [string]::IsNullOrEmpty($env:NORANAS_SMB_REQ_B64) }
            "#,
            &input,
        );
        assert_eq!(res["success"], json!(true), "unexpected response: {}", res);
        assert_eq!(res["echoed"], json!(long_msg));
        assert_eq!(res["env_cleared"], json!(true));
    }
}
