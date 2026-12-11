# ==============================================================================
# NoraNAS - 1-Line Interactive Installer for Windows PowerShell
# Usage:
#   irm https://raw.githubusercontent.com/gianora/noranas/main/install.ps1 | iex
# ==============================================================================
$ErrorActionPreference = "Stop"

$RepoUrl    = if ($env:NORANAS_REPO_URL)    { $env:NORANAS_REPO_URL }    else { "https://github.com/gianora/noranas.git" }
$Branch     = if ($env:NORANAS_BRANCH)      { $env:NORANAS_BRANCH }      else { "main" }
$InstallDir = if ($env:NORANAS_INSTALL_DIR) { $env:NORANAS_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA "NoraNAS" }
$DefaultNas = if ($env:NORANAS_NAS_DIR)     { $env:NORANAS_NAS_DIR }     else { Join-Path $env:USERPROFILE "NoraNAS_Data" }
$DefaultPort = if ($env:NORANAS_PORT)       { $env:NORANAS_PORT }        else { "5000" }

function Write-Info($msg) { Write-Host "[INFO] $msg" -ForegroundColor Cyan }
function Write-Ok($msg)   { Write-Host "[ OK ] $msg" -ForegroundColor Green }
function Write-Warn($msg) { Write-Host "[WARN] $msg" -ForegroundColor Yellow }
function Write-Err($msg)  { Write-Host "[ERR ] $msg" -ForegroundColor Red }

Write-Host ""
Write-Host "==============================================================" -ForegroundColor Cyan
Write-Host "  NoraNAS - Self-Hosted NAS & Web Portal (Windows)            " -ForegroundColor White
Write-Host "==============================================================" -ForegroundColor Cyan
Write-Host ""

# 1. Check Python 3
$PyCmd = $null
foreach ($cand in @("python", "py")) {
    if (Get-Command $cand -ErrorAction SilentlyContinue) {
        try {
            $ver = & $cand -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}')" 2>$null
            if ($ver -and ([version]$ver -ge [version]"3.9")) {
                $PyCmd = $cand
                break
            }
        } catch {}
    }
}

if (-not $PyCmd) {
    Write-Warn "Python 3.9+ was not found on this PC."
    if (Get-Command winget -ErrorAction SilentlyContinue) {
        $ans = Read-Host "Install Python 3.12 automatically via winget? [Y/n]"
        if ([string]::IsNullOrWhiteSpace($ans) -or $ans -match "^[Yy]$") {
            Write-Info "Installing Python 3.12 via winget..."
            winget install -e --id Python.Python.3.12 --accept-package-agreements --accept-source-agreements
            Write-Ok "Python installed. Please reopen PowerShell and run this installer again."
            exit 0
        }
    }
    Write-Err "Please install Python 3.9+ from https://www.python.org/downloads/ (check 'Add Python to PATH') and retry."
    exit 1
}
Write-Ok "Found Python via '$PyCmd'."

# 2. Interactive prompts
$NasInput = Read-Host "1. NAS storage root folder [$DefaultNas]"
$NasDir = if ([string]::IsNullOrWhiteSpace($NasInput)) { $DefaultNas } else { $NasInput.Trim() }

$AppPort = $DefaultPort
while ($true) {
    $PortInput = Read-Host "2. Web Portal port [$DefaultPort]"
    $PortCand = if ([string]::IsNullOrWhiteSpace($PortInput)) { $DefaultPort } else { $PortInput.Trim() }
    if ($PortCand -match "^\d+$" -and [int]$PortCand -ge 1 -and [int]$PortCand -le 65535) {
        $AppPort = $PortCand
        break
    }
    Write-Warn "Port must be a number between 1 and 65535."
}

# 3. Acquire application files (local folder, git clone, or zip download)
$ScriptDir = if ($PSScriptRoot) { $PSScriptRoot } else { "" }
if ($ScriptDir -and (Test-Path (Join-Path $ScriptDir "app.py"))) {
    $InstallDir = $ScriptDir
    Write-Info "Installing in-place inside $InstallDir."
} elseif (Test-Path (Join-Path $InstallDir ".git")) {
    Write-Info "Updating existing installation in $InstallDir..."
    git -C $InstallDir pull --ff-only origin $Branch
} else {
    if (Get-Command git -ErrorAction SilentlyContinue) {
        Write-Info "Cloning repository into $InstallDir..."
        git clone --depth 1 --branch $Branch $RepoUrl $InstallDir
    } else {
        $ZipUrl = ($RepoUrl -replace "\.git$", "") + "/archive/refs/heads/$Branch.zip"
        $TmpZip = Join-Path $env:TEMP "wfs_download.zip"
        $TmpExt = Join-Path $env:TEMP "wfs_extract"
        Write-Info "Git not found; downloading ZIP archive from $ZipUrl..."
        Invoke-WebRequest -Uri $ZipUrl -OutFile $TmpZip
        if (Test-Path $TmpExt) { Remove-Item -Recurse -Force $TmpExt }
        Expand-Archive -Path $TmpZip -DestinationPath $TmpExt -Force
        $Inner = Get-ChildItem -Path $TmpExt -Directory | Select-Object -First 1
        if (-not (Test-Path $InstallDir)) { New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null }
        Copy-Item -Path (Join-Path $Inner.FullName "*") -Destination $InstallDir -Recurse -Force
        Remove-Item -Force $TmpZip -ErrorAction SilentlyContinue
        Remove-Item -Recurse -Force $TmpExt -ErrorAction SilentlyContinue
    }
}
Write-Ok "Application files ready at $InstallDir."

# 4. Ask for new Admin password if fresh DB
$DbPath = Join-Path $InstallDir "settings.db"
$IsFreshDb = -not (Test-Path $DbPath)
$AdminPassword = ""
if ($IsFreshDb) {
    while ($true) {
        $sec1 = Read-Host "3. Create new Admin password (username: admin)" -AsSecureString
        $b1 = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec1)
        $pw1 = [Runtime.InteropServices.Marshal]::PtrToStringAuto($b1)
        [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($b1)
        if ($pw1.Length -lt 4) {
            Write-Warn "Password must be at least 4 characters."
            continue
        }
        $sec2 = Read-Host "Confirm Admin password" -AsSecureString
        $b2 = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec2)
        $pw2 = [Runtime.InteropServices.Marshal]::PtrToStringAuto($b2)
        [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($b2)
        if ($pw1 -ne $pw2) {
            Write-Warn "Passwords do not match. Please try again."
            continue
        }
        $AdminPassword = $pw1
        break
    }
} else {
    Write-Info "Existing settings.db detected. Keeping current accounts & settings."
}

# 5. Create virtual environment & install dependencies
$VenvDir = Join-Path $InstallDir ".venv"
$VenvPy  = Join-Path $VenvDir "Scripts\python.exe"
$VenvPip = Join-Path $VenvDir "Scripts\pip.exe"

if (-not (Test-Path $VenvPy)) {
    Write-Info "Creating Python virtual environment..."
    & $PyCmd -m venv $VenvDir
}
Write-Info "Installing Python dependencies..."
& $VenvPip install --quiet --upgrade pip
& $VenvPip install --quiet -r (Join-Path $InstallDir "requirements.txt")
Write-Ok "Dependencies installed."

# 6. Prepare NAS folder & initialize settings.db
if (-not (Test-Path $NasDir)) {
    New-Item -ItemType Directory -Path $NasDir -Force | Out-Null
}
Write-Info "Initializing settings.db..."
$env:WFS_INIT_DIR  = $NasDir
$env:WFS_INIT_PORT = $AppPort
$env:WFS_INIT_PW   = $AdminPassword
$env:WFS_FRESH     = if ($IsFreshDb) { "1" } else { "0" }

$InitPy = @"
import os, sys
sys.path.insert(0, r'$InstallDir')
os.chdir(r'$InstallDir')
import app as wfs
from nas_modules import database as db

nas_dir = os.environ['WFS_INIT_DIR']
app_port = os.environ['WFS_INIT_PORT']
admin_pw = os.environ.get('WFS_INIT_PW', '')
is_fresh = os.environ.get('WFS_FRESH', '0') == '1'

wfs.set_setting('directory', nas_dir)
wfs.set_setting('port', app_port)
db.init_nas_tables(wfs.get_setting('login_pin', '4321'), nas_dir)

if is_fresh and admin_pw:
    wfs.set_setting('login_pin', wfs.hash_pin_value(admin_pw))
    admin_u = db.get_user_by_username('admin')
    if admin_u:
        db.update_user(admin_u['id'], password=admin_pw)
"@
& $VenvPy -c $InitPy
Remove-Item Env:WFS_INIT_PW -ErrorAction SilentlyContinue
Write-Ok "Database initialized securely."

# 7. Create launcher batch file
$LauncherPath = Join-Path $InstallDir "Start-NoraNAS.bat"
@"
@echo off
cd /d "$InstallDir"
"$VenvPy" "$InstallDir\app.py"
"@ | Set-Content -Path $LauncherPath -Encoding ASCII

Write-Host ""
Write-Host "==============================================================" -ForegroundColor Green
Write-Host "  Installation Complete!                                      " -ForegroundColor Green
Write-Host "==============================================================" -ForegroundColor Green
Write-Host "  Web Portal URL  : http://localhost:$AppPort" -ForegroundColor White
Write-Host "  NAS Root Folder : $NasDir"
Write-Host "  App Directory   : $InstallDir"
Write-Host "  Quick Launcher  : $LauncherPath"
if ($IsFreshDb) {
    Write-Host "  Admin Username  : admin" -ForegroundColor White
    Write-Host "  Admin Password  : (the password you just created)"
}
Write-Host "==============================================================" -ForegroundColor Green
Write-Host ""

$StartNow = Read-Host "Start NoraNAS now and open in browser? [Y/n]"
if ([string]::IsNullOrWhiteSpace($StartNow) -or $StartNow -match "^[Yy]$") {
    Start-Process -FilePath $VenvPy -ArgumentList "`"$InstallDir\app.py`"" -WorkingDirectory $InstallDir
    Start-Sleep -Seconds 2
    Start-Process "http://localhost:$AppPort"
}
