# ==============================================================================
# NoraNAS - 1-Line Interactive Installer for Windows PowerShell
# Usage:
#   irm https://raw.githubusercontent.com/gianora/noranas/main/install.ps1 | iex
# ==============================================================================
$ErrorActionPreference = "Stop"
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

$RepoUrl     = if ($env:NORANAS_REPO_URL)    { $env:NORANAS_REPO_URL }         else { "https://github.com/gianora/noranas" }
$RepoBase    = ($RepoUrl -replace "\.git$", "").TrimEnd('/')
$Branch      = if ($env:NORANAS_BRANCH)      { $env:NORANAS_BRANCH }           else { "main" }
$Version     = if ($env:NORANAS_VERSION)     { $env:NORANAS_VERSION.Trim() }   else { "" }
$DefaultPort = if ($env:NORANAS_PORT)        { $env:NORANAS_PORT }             else { "5000" }

$RuntimeFiles = @("app.py", "requirements.txt", "icon.ico", "image.jpg", "LICENSE")
$RuntimeDirs  = @("nas_modules", "templates", "static")

function Resolve-LatestReleaseTag([string]$baseUrl) {
    try {
        $req = [System.Net.HttpWebRequest]::Create("$baseUrl/releases/latest")
        $req.Method = "HEAD"
        $req.AllowAutoRedirect = $false
        $req.Timeout = 10000
        $req.UserAgent = "NoraNAS-Installer"
        $resp = $req.GetResponse()
        $loc = $resp.Headers["Location"]
        $resp.Close()
        if ($loc -and ($loc -match "/releases/tag/([^/?#]+)$")) {
            return $Matches[1]
        }
    } catch {
        try {
            $resp = $_.Exception.Response
            if ($resp) {
                $loc = $resp.Headers["Location"]
                $resp.Close()
                if ($loc -and ($loc -match "/releases/tag/([^/?#]+)$")) {
                    return $Matches[1]
                }
            }
        } catch {}
    }
    return $null
}

function Copy-RuntimeFiles([string]$srcDir, [string]$dstDir) {
    foreach ($f in $RuntimeFiles) {
        $srcFile = Join-Path $srcDir $f
        if (Test-Path $srcFile) {
            Copy-Item -Path $srcFile -Destination (Join-Path $dstDir $f) -Force
        }
    }
    foreach ($d in $RuntimeDirs) {
        $srcSub = Join-Path $srcDir $d
        $dstSub = Join-Path $dstDir $d
        if (Test-Path $srcSub) {
            if (Test-Path $dstSub) {
                Remove-Item -Path $dstSub -Recurse -Force
            }
            Copy-Item -Path $srcSub -Destination $dstSub -Recurse -Force
            Get-ChildItem -Path $dstSub -Directory -Recurse -Filter "__pycache__" -ErrorAction SilentlyContinue |
                Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}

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

# 2. Choose App Installation Directory (respect custom working directory when launched outside system/profile root)
$ScriptDir = if ($PSScriptRoot) { $PSScriptRoot } else { "" }
$PwdPath = (Get-Location).Path
$IsSystemOrHome = ($PwdPath -ieq $env:USERPROFILE) -or ($PwdPath -like "$env:SystemRoot*") -or ($PwdPath -ieq (Join-Path $env:USERPROFILE "Desktop"))

if ($env:NORANAS_INSTALL_DIR) {
    $DefaultInstallDir = $env:NORANAS_INSTALL_DIR
} elseif ($ScriptDir -and (Test-Path (Join-Path $ScriptDir "app.py"))) {
    $DefaultInstallDir = $ScriptDir
} elseif (-not $IsSystemOrHome) {
    $DefaultInstallDir = $PwdPath
} else {
    $DefaultInstallDir = Join-Path $env:LOCALAPPDATA "NoraNAS"
}

if ($ScriptDir -and (Test-Path (Join-Path $ScriptDir "app.py")) -and (-not $env:NORANAS_INSTALL_DIR)) {
    $InstallDir = $ScriptDir
    Write-Info "Installing in-place inside $InstallDir."
} else {
    $InstallInput = Read-Host "1. Application install folder [$DefaultInstallDir]"
    $InstallDir = if ([string]::IsNullOrWhiteSpace($InstallInput)) { $DefaultInstallDir } else { $InstallInput.Trim().Trim('"') }
}

$DefaultNas = if ($env:NORANAS_NAS_DIR) { $env:NORANAS_NAS_DIR } else { Join-Path $InstallDir "NAS_Data" }
while ($true) {
    $NasInput = Read-Host "2. NAS storage root folder [$DefaultNas]"
    $NasDir = if ([string]::IsNullOrWhiteSpace($NasInput)) { $DefaultNas } else { $NasInput.Trim().Trim('"') }
    if ($NasDir.TrimEnd('\','/') -ieq $InstallDir.TrimEnd('\','/')) {
        Write-Warn "Please choose a separate subfolder for NAS files (e.g. $DefaultNas) so app.py and settings.db are not exposed in File Station."
        $DefaultNas = Join-Path $InstallDir "NAS_Data"
        continue
    }
    break
}

$AppPort = $DefaultPort
while ($true) {
    $PortInput = Read-Host "3. Web Portal port [$DefaultPort]"
    $PortCand = if ([string]::IsNullOrWhiteSpace($PortInput)) { $DefaultPort } else { $PortInput.Trim() }
    if ($PortCand -match "^\d+$" -and [int]$PortCand -ge 1 -and [int]$PortCand -le 65535) {
        $AppPort = $PortCand
        break
    }
    Write-Warn "Port must be a number between 1 and 65535."
}

# 3. Acquire clean application runtime files (no git clone, no repo/docs clutter)
if (-not (Test-Path $InstallDir)) {
    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
}
$InstallDir = (Resolve-Path $InstallDir).Path

if ($ScriptDir -and ($InstallDir -ieq (Resolve-Path $ScriptDir).Path) -and (Test-Path (Join-Path $InstallDir "app.py"))) {
    Write-Info "Using local application directory at $InstallDir."
} elseif ($ScriptDir -and (Test-Path (Join-Path $ScriptDir "app.py"))) {
    Write-Info "Copying runtime files from $ScriptDir to $InstallDir..."
    Copy-RuntimeFiles -srcDir $ScriptDir -dstDir $InstallDir
} else {
    if (Test-Path (Join-Path $InstallDir "app.py")) {
        Write-Info "Updating existing NoraNAS runtime files in $InstallDir (keeping settings.db & NAS data)..."
        try {
            Get-CimInstance Win32_Process -ErrorAction SilentlyContinue |
                Where-Object { $_.CommandLine -like "*$InstallDir*app.py*" } |
                ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
            Start-Sleep -Milliseconds 300
        } catch {}
    }

    $TmpZip = Join-Path $env:TEMP "noranas_download_$PID.zip"
    $TmpExt = Join-Path $env:TEMP "noranas_extract_$PID"
    try {
        $Downloaded = $false
        $TargetTag = $Version
        if (-not $TargetTag -and ($Branch -eq "main")) {
            $TargetTag = Resolve-LatestReleaseTag -baseUrl $RepoBase
        }

        if ($TargetTag) {
            $ReleaseZipUrl = "$RepoBase/releases/download/$TargetTag/noranas-$TargetTag-windows.zip"
            Write-Info "Downloading NoraNAS $TargetTag Windows package..."
            try {
                Invoke-WebRequest -Uri $ReleaseZipUrl -OutFile $TmpZip -UseBasicParsing
                $Downloaded = $true
            } catch {
                if ($Version) {
                    throw "Failed to download release $Version from $ReleaseZipUrl"
                }
                Write-Warn "Release asset $TargetTag unavailable; falling back to clean branch package ($Branch)."
            }
        }

        if (-not $Downloaded) {
            $BranchZipUrl = "$RepoBase/archive/refs/heads/$Branch.zip"
            Write-Info "Downloading NoraNAS ($Branch) package..."
            Invoke-WebRequest -Uri $BranchZipUrl -OutFile $TmpZip -UseBasicParsing
        }

        if (Test-Path $TmpExt) { Remove-Item -Recurse -Force $TmpExt }
        Expand-Archive -Path $TmpZip -DestinationPath $TmpExt -Force

        $SrcRoot = $TmpExt
        if (-not (Test-Path (Join-Path $SrcRoot "app.py"))) {
            $Inner = Get-ChildItem -Path $TmpExt -Directory | Select-Object -First 1
            if ($Inner -and (Test-Path (Join-Path $Inner.FullName "app.py"))) {
                $SrcRoot = $Inner.FullName
            }
        }
        if (-not (Test-Path (Join-Path $SrcRoot "app.py"))) {
            throw "Downloaded archive does not contain app.py."
        }

        Copy-RuntimeFiles -srcDir $SrcRoot -dstDir $InstallDir
    } finally {
        Remove-Item -Force $TmpZip -ErrorAction SilentlyContinue
        Remove-Item -Recurse -Force $TmpExt -ErrorAction SilentlyContinue
    }
}
Write-Ok "Clean runtime files ready at $InstallDir."

# 4. Ask for new Admin password if fresh DB
$DbPath = Join-Path $InstallDir "settings.db"
$IsFreshDb = -not (Test-Path $DbPath)
$AdminPassword = ""
if ($IsFreshDb) {
    while ($true) {
        $sec1 = Read-Host "4. Create new Admin password (username: admin)" -AsSecureString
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

# 5. Create virtual environment & install dependencies (use python -m pip to avoid Windows pip.exe self-lock)
$VenvDir = Join-Path $InstallDir ".venv"
$VenvPy  = Join-Path $VenvDir "Scripts\python.exe"
$VenvPyW = Join-Path $VenvDir "Scripts\pythonw.exe"

if (-not (Test-Path $VenvPy)) {
    Write-Info "Creating Python virtual environment..."
    & $PyCmd -m venv $VenvDir
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to create virtual environment."
    }
}
Write-Info "Installing Python dependencies..."
& $VenvPy -m pip install --no-cache-dir --disable-pip-version-check --quiet --upgrade pip
if ($LASTEXITCODE -ne 0) {
    throw "Failed to upgrade pip."
}
& $VenvPy -m pip install --no-cache-dir --disable-pip-version-check --quiet -r (Join-Path $InstallDir "requirements.txt")
if ($LASTEXITCODE -ne 0) {
    throw "Failed to install Python dependencies from requirements.txt."
}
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
$InitExit = $LASTEXITCODE
Remove-Item Env:WFS_INIT_PW -ErrorAction SilentlyContinue
if ($InitExit -ne 0) {
    throw "Database initialization failed."
}
Write-Ok "Database initialized securely."

# 7. Create Start (System Tray, no CMD popup), optional Startup Shortcut, Firewall rule & Uninstall batch file
$TrayExe = if (Test-Path $VenvPyW) { $VenvPyW } else { $VenvPy }
$LauncherPath = Join-Path $InstallDir "Start-NoraNAS.bat"
@"
@echo off
cd /d "$InstallDir"
start "" "$TrayExe" "$InstallDir\app.py"
"@ | Set-Content -Path $LauncherPath -Encoding ASCII

$StartupDir = [Environment]::GetFolderPath("Startup")
$StartupLnk = Join-Path $StartupDir "NoraNAS.lnk"
$AutoStartAns = Read-Host "5. Auto-start NoraNAS in System Tray when Windows logs in? [Y/n]"
$AutoStartEnabled = $false
if ([string]::IsNullOrWhiteSpace($AutoStartAns) -or $AutoStartAns -match "^[Yy]$") {
    try {
        $WshShell = New-Object -ComObject WScript.Shell
        $Shortcut = $WshShell.CreateShortcut($StartupLnk)
        $Shortcut.TargetPath = $TrayExe
        $Shortcut.Arguments = "`"$InstallDir\app.py`""
        $Shortcut.WorkingDirectory = $InstallDir
        $IconFile = Join-Path $InstallDir "icon.ico"
        if (Test-Path $IconFile) { $Shortcut.IconLocation = $IconFile }
        $Shortcut.Description = "NoraNAS Self-Hosted NAS Portal"
        $Shortcut.Save()
        $AutoStartEnabled = $true
        Write-Ok "Auto-start shortcut created in Windows Startup folder."
    } catch {
        Write-Warn "Could not create Windows Startup shortcut: $($_.Exception.Message)"
    }
}

# Windows Defender Firewall (auto-open port if running as Administrator; otherwise show 1-line tip)
$FwRuleName = "NoraNAS Web Portal (TCP $AppPort)"
$FwConfigured = $false
$IsAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if ($IsAdmin) {
    try {
        $existingFw = Get-NetFirewallRule -DisplayName $FwRuleName -ErrorAction SilentlyContinue
        if (-not $existingFw) {
            New-NetFirewallRule -DisplayName $FwRuleName -Direction Inbound -Protocol TCP -LocalPort ([int]$AppPort) -Action Allow -Profile Private,Domain -ErrorAction Stop | Out-Null
        }
        $FwConfigured = $true
        Write-Ok "Windows Firewall inbound rule allowed for port $AppPort/TCP (Private/Domain LAN)."
    } catch {
        Write-Warn "Could not configure Windows Firewall automatically: $($_.Exception.Message)"
    }
}

$UninstallPath = Join-Path $InstallDir "Uninstall-NoraNAS.bat"
@"
@echo off
setlocal
echo ==============================================================
echo   NoraNAS - Windows Uninstaller
echo ==============================================================
echo   App Folder : $InstallDir
echo   NAS Data   : $NasDir (AMAN, tidak akan dihapus)
echo ==============================================================
set /p CONF=Lanjutkan hapus aplikasi NoraNAS? [y/N]: 
if /I not "%CONF%"=="Y" (
    echo Uninstall dibatalkan.
    pause
    exit /b 0
)
powershell -NoProfile -Command "Get-CimInstance Win32_Process | Where-Object { `$_.CommandLine -like '*$InstallDir*app.py*' } | ForEach-Object { Stop-Process -Id `$_.ProcessId -Force -ErrorAction SilentlyContinue }"
if exist "$StartupLnk" del /f /q "$StartupLnk"
netsh advfirewall firewall delete rule name="$FwRuleName" >nul 2>&1
timeout /t 1 /nobreak >nul
for %%D in (.venv .git .github nas_modules templates static __pycache__ image web-dashboard) do (
    if exist "$InstallDir\%%D" rmdir /s /q "$InstallDir\%%D"
)
for %%F in (app.py requirements.txt install.sh install.ps1 favicon.svg icon.ico icon.png image.jpg README.md LICENSE CHANGELOG.md SECURITY.md googlee26ff4fdd0988bd5.html settings.db settings.db-wal settings.db-shm shared_links.json shared_upload_links.json noranas.log noranas.log.1 noranas.log.2 Start-NoraNAS.bat .gitignore .gitattributes release.yml) do (
    if exist "$InstallDir\%%F" del /f /q "$InstallDir\%%F"
)
echo.
echo [OK] NoraNAS telah dihapus. File NAS Anda tetap aman di: $NasDir
pause
(goto) 2>nul & del "%~f0"
"@ | Set-Content -Path $UninstallPath -Encoding ASCII

# Detect Windows IPv4 for display (app still binds 0.0.0.0 so both 127.0.0.1 and LAN IPv4 work)
$LanIp = $null
try {
    $LanIp = (Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Where-Object { $_.IPAddress -notmatch '^(127\.|169\.254\.)' -and $_.PrefixOrigin -ne 'WellKnown' } |
        Select-Object -First 1 -ExpandProperty IPAddress)
} catch {}

Write-Host ""
Write-Host "==============================================================" -ForegroundColor Green
Write-Host "  Installation Complete!                                      " -ForegroundColor Green
Write-Host "==============================================================" -ForegroundColor Green
Write-Host "  Local URL       : http://127.0.0.1:$AppPort" -ForegroundColor White
if ($LanIp) {
    Write-Host "  LAN IPv4 URL    : http://${LanIp}:$AppPort" -ForegroundColor White
}
Write-Host "  NAS Root Folder : $NasDir"
Write-Host "  App Directory   : $InstallDir"
Write-Host "  Quick Launcher  : $LauncherPath (System Tray)"
if ($AutoStartEnabled) {
    Write-Host "  Auto-Start      : Enabled (Windows Startup)"
}
Write-Host "  Uninstaller     : $UninstallPath"
if ($IsFreshDb) {
    Write-Host "  Admin Username  : admin" -ForegroundColor White
    Write-Host "  Admin Password  : (the password you just created)"
}
Write-Host "==============================================================" -ForegroundColor Green
if (-not $FwConfigured) {
    Write-Warn "If phones/other PCs on LAN cannot open http://${LanIp}:$AppPort, allow port $AppPort once in an Admin PowerShell:"
    Write-Host "  New-NetFirewallRule -DisplayName `"$FwRuleName`" -Direction Inbound -Protocol TCP -LocalPort $AppPort -Action Allow -Profile Private" -ForegroundColor Gray
}
Write-Host ""

$StartNow = Read-Host "Start NoraNAS in System Tray now and open in browser? [Y/n]"
if ([string]::IsNullOrWhiteSpace($StartNow) -or $StartNow -match "^[Yy]$") {
    Start-Process -FilePath $TrayExe -ArgumentList "`"$InstallDir\app.py`"" -WorkingDirectory $InstallDir
    for ($i = 0; $i -lt 25; $i++) {
        try {
            $resp = Invoke-WebRequest -Uri "http://127.0.0.1:$AppPort/login" -UseBasicParsing -TimeoutSec 1 -ErrorAction Stop
            if ($resp.StatusCode -eq 200) { break }
        } catch {
            Start-Sleep -Milliseconds 300
        }
    }
    Start-Process "http://127.0.0.1:$AppPort"
}
