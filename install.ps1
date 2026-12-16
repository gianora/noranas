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

function Write-Info($msg) { Write-Host "[INFO] $msg" -ForegroundColor Cyan }
function Write-Ok($msg)   { Write-Host "[ OK ] $msg" -ForegroundColor Green }
function Write-Warn($msg) { Write-Host "[WARN] $msg" -ForegroundColor Yellow }
function Write-Err($msg)  { Write-Host "[ERR ] $msg" -ForegroundColor Red }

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

function Stop-RunningNoraNAS([string]$dirPath) {
    $exeTarget = Join-Path $dirPath "NoraNAS.exe"
    $rtPrefix  = Join-Path $dirPath "_runtime"
    try {
        Get-CimInstance Win32_Process -ErrorAction SilentlyContinue |
            Where-Object {
                ($_.ExecutablePath -like "$rtPrefix\*") -or
                ($_.ExecutablePath -ieq $exeTarget) -or
                ($_.CommandLine -like "*$dirPath*app.py*")
            } |
            ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
        Start-Sleep -Milliseconds 350
    } catch {}
}

function Copy-RuntimeBundle([string]$srcDir, [string]$dstDir) {
    $dstRt = Join-Path $dstDir "_runtime"
    if (Test-Path $dstRt) {
        Remove-Item -Path $dstRt -Recurse -Force
    }
    Copy-Item -Path (Join-Path $srcDir "_runtime") -Destination $dstRt -Recurse -Force

    # Clean legacy PyInstaller artifacts if upgrading from a previous build
    foreach ($legacyDir in @("_internal")) {
        $p = Join-Path $dstDir $legacyDir
        if (Test-Path $p) { Remove-Item -Path $p -Recurse -Force -ErrorAction SilentlyContinue }
    }
    foreach ($legacyFile in @("NoraNAS.exe", "Start-NoraNAS.bat")) {
        $p = Join-Path $dstDir $legacyFile
        if (Test-Path $p) { Remove-Item -Path $p -Force -ErrorAction SilentlyContinue }
    }
}

function Copy-ExeBundle([string]$srcDir, [string]$dstDir) {
    $dstInternal = Join-Path $dstDir "_internal"
    if (Test-Path $dstInternal) {
        Remove-Item -Path $dstInternal -Recurse -Force
    }
    Copy-Item -Path (Join-Path $srcDir "NoraNAS.exe") -Destination (Join-Path $dstDir "NoraNAS.exe") -Force
    Copy-Item -Path (Join-Path $srcDir "_internal") -Destination $dstInternal -Recurse -Force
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

Write-Host ""
Write-Host "==============================================================" -ForegroundColor Cyan
Write-Host "  NoraNAS - Self-Hosted NAS & Web Portal (Windows)            " -ForegroundColor White
Write-Host "==============================================================" -ForegroundColor Cyan
Write-Host ""

# 1. Choose App Installation Directory, NAS Data Folder, and Web Portal Port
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
        Write-Warn "Please choose a separate subfolder for NAS files (e.g. $DefaultNas) so app files and settings.db are not exposed in File Station."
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

# 2. Acquire application package (Signed Python runtime bundle preferred; fallback supported)
if (-not (Test-Path $InstallDir)) {
    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
}
$InstallDir = (Resolve-Path $InstallDir).Path
$InstallMode = "runtime"

if ($ScriptDir -and ($InstallDir -ieq (Resolve-Path $ScriptDir).Path) -and (Test-Path (Join-Path $InstallDir "app.py"))) {
    Write-Info "Using local source directory at $InstallDir."
    $InstallMode = "python"
} elseif ($ScriptDir -and (Test-Path (Join-Path $ScriptDir "app.py"))) {
    Write-Info "Copying runtime files from $ScriptDir to $InstallDir..."
    Stop-RunningNoraNAS -dirPath $InstallDir
    Copy-RuntimeFiles -srcDir $ScriptDir -dstDir $InstallDir
    $InstallMode = "python"
} else {
    if ((Test-Path (Join-Path $InstallDir "_runtime\pythonw.exe")) -or (Test-Path (Join-Path $InstallDir "NoraNAS.exe")) -or (Test-Path (Join-Path $InstallDir "app.py"))) {
        Write-Info "Updating existing NoraNAS installation in $InstallDir (keeping settings.db & NAS data)..."
        Stop-RunningNoraNAS -dirPath $InstallDir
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
            Write-Info "Downloading NoraNAS $TargetTag for Windows..."
            try {
                Invoke-WebRequest -Uri $ReleaseZipUrl -OutFile $TmpZip -UseBasicParsing
                $Downloaded = $true
            } catch {
                if ($Version) {
                    throw "Failed to download release $Version from $ReleaseZipUrl"
                }
                Write-Warn "Release asset $TargetTag unavailable; falling back to branch package ($Branch)."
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
        if (-not (Test-Path (Join-Path $SrcRoot "_runtime\pythonw.exe")) -and -not (Test-Path (Join-Path $SrcRoot "NoraNAS.exe")) -and -not (Test-Path (Join-Path $SrcRoot "app.py"))) {
            $Inner = Get-ChildItem -Path $TmpExt -Directory | Select-Object -First 1
            if ($Inner) { $SrcRoot = $Inner.FullName }
        }

        if ((Test-Path (Join-Path $SrcRoot "_runtime\pythonw.exe")) -and (Test-Path (Join-Path $SrcRoot "_runtime\app\app.py"))) {
            Copy-RuntimeBundle -srcDir $SrcRoot -dstDir $InstallDir
            $InstallMode = "runtime"
        } elseif ((Test-Path (Join-Path $SrcRoot "NoraNAS.exe")) -and (Test-Path (Join-Path $SrcRoot "_internal"))) {
            Copy-ExeBundle -srcDir $SrcRoot -dstDir $InstallDir
            $InstallMode = "exe"
        } elseif (Test-Path (Join-Path $SrcRoot "app.py")) {
            Copy-RuntimeFiles -srcDir $SrcRoot -dstDir $InstallDir
            $InstallMode = "python"
        } else {
            throw "Downloaded archive does not contain NoraNAS runtime files."
        }
    } finally {
        Remove-Item -Force $TmpZip -ErrorAction SilentlyContinue
        Remove-Item -Recurse -Force $TmpExt -ErrorAction SilentlyContinue
    }
}
Write-Ok "Application files ready at $InstallDir."

# 3. Ask for new Admin password if fresh DB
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

# 4. Prepare runtime & initialize settings.db
if (-not (Test-Path $NasDir)) {
    New-Item -ItemType Directory -Path $NasDir -Force | Out-Null
}

$env:WFS_INIT_DIR  = $NasDir
$env:WFS_INIT_PORT = $AppPort
$env:WFS_INIT_PW   = $AdminPassword
$env:WFS_FRESH     = if ($IsFreshDb) { "1" } else { "0" }

$LaunchExe  = ""
$LaunchArgs = ""
$IconPath   = ""

if ($InstallMode -eq "runtime") {
    $RtPy      = Join-Path $InstallDir "_runtime\python.exe"
    $RtPyW     = Join-Path $InstallDir "_runtime\pythonw.exe"
    $RtApp     = Join-Path $InstallDir "_runtime\app\app.py"
    $LaunchExe = if (Test-Path $RtPyW) { $RtPyW } else { $RtPy }
    $LaunchArgs = "`"$RtApp`""
    $IconPath  = Join-Path $InstallDir "_runtime\app\icon.ico"

    Write-Info "Initializing settings.db..."
    & $RtPy $RtApp --init-setup
    $InitExit = $LASTEXITCODE

    try {
        $AppShortcutPath = Join-Path $InstallDir "NoraNAS.lnk"
        $WshShell = New-Object -ComObject WScript.Shell
        $AppSc = $WshShell.CreateShortcut($AppShortcutPath)
        $AppSc.TargetPath = $LaunchExe
        $AppSc.Arguments = $LaunchArgs
        $AppSc.WorkingDirectory = $InstallDir
        if (Test-Path $IconPath) { $AppSc.IconLocation = $IconPath }
        $AppSc.Description = "NoraNAS Self-Hosted NAS Portal"
        $AppSc.Save()
    } catch {
        Write-Warn "Could not create NoraNAS launcher shortcut: $($_.Exception.Message)"
    }
} elseif ($InstallMode -eq "exe") {
    $LaunchExe = Join-Path $InstallDir "NoraNAS.exe"
    $IconPath  = $LaunchExe
    Write-Info "Initializing settings.db..."
    $initProc = Start-Process -FilePath $LaunchExe -ArgumentList "--init-setup" -WorkingDirectory $InstallDir -Wait -PassThru
    $InitExit = $initProc.ExitCode
} else {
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

    $VenvDir = Join-Path $InstallDir ".venv"
    $VenvPy  = Join-Path $VenvDir "Scripts\python.exe"
    $VenvPyW = Join-Path $VenvDir "Scripts\pythonw.exe"
    if (-not (Test-Path $VenvPy)) {
        Write-Info "Creating Python virtual environment..."
        & $PyCmd -m venv $VenvDir
        if ($LASTEXITCODE -ne 0) { throw "Failed to create virtual environment." }
    }
    Write-Info "Installing Python dependencies..."
    & $VenvPy -m pip install --no-cache-dir --disable-pip-version-check --quiet --upgrade pip
    if ($LASTEXITCODE -ne 0) { throw "Failed to upgrade pip." }
    & $VenvPy -m pip install --no-cache-dir --disable-pip-version-check --quiet -r (Join-Path $InstallDir "requirements.txt")
    if ($LASTEXITCODE -ne 0) { throw "Failed to install Python dependencies from requirements.txt." }
    Write-Ok "Dependencies installed."

    Write-Info "Initializing settings.db..."
    & $VenvPy (Join-Path $InstallDir "app.py") --init-setup
    $InitExit = $LASTEXITCODE

    $LaunchExe  = if (Test-Path $VenvPyW) { $VenvPyW } else { $VenvPy }
    $LaunchArgs = "`"$InstallDir\app.py`""
    $IconPath   = Join-Path $InstallDir "icon.ico"

    $LauncherPath = Join-Path $InstallDir "Start-NoraNAS.bat"
    @"
@echo off
cd /d "$InstallDir"
start "" "$LaunchExe" "$InstallDir\app.py"
"@ | Set-Content -Path $LauncherPath -Encoding ASCII
}

Remove-Item Env:WFS_INIT_DIR, Env:WFS_INIT_PORT, Env:WFS_INIT_PW, Env:WFS_FRESH -ErrorAction SilentlyContinue
if ($InitExit -ne 0) {
    throw "Database initialization failed (exit code $InitExit)."
}
Write-Ok "Database initialized securely."

# 5. Optional Startup Shortcut, Windows Firewall rule & Uninstaller
$StartupDir = [Environment]::GetFolderPath("Startup")
$StartupLnk = Join-Path $StartupDir "NoraNAS.lnk"
$AutoStartAns = Read-Host "5. Auto-start NoraNAS in System Tray when Windows logs in? [Y/n]"
$AutoStartEnabled = $false
if ([string]::IsNullOrWhiteSpace($AutoStartAns) -or $AutoStartAns -match "^[Yy]$") {
    try {
        $WshShell = New-Object -ComObject WScript.Shell
        $Shortcut = $WshShell.CreateShortcut($StartupLnk)
        $Shortcut.TargetPath = $LaunchExe
        if ($LaunchArgs) { $Shortcut.Arguments = $LaunchArgs }
        $Shortcut.WorkingDirectory = $InstallDir
        if ($IconPath -and (Test-Path $IconPath)) { $Shortcut.IconLocation = $IconPath }
        $Shortcut.Description = "NoraNAS Self-Hosted NAS Portal"
        $Shortcut.Save()
        $AutoStartEnabled = $true
        Write-Ok "Auto-start shortcut created in Windows Startup folder."
    } catch {
        Write-Warn "Could not create Windows Startup shortcut: $($_.Exception.Message)"
    }
}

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
powershell -NoProfile -Command "Get-CimInstance Win32_Process | Where-Object { (`$_.ExecutablePath -like '$InstallDir\_runtime\*') -or (`$_.ExecutablePath -ieq '$InstallDir\NoraNAS.exe') -or (`$_.CommandLine -like '*$InstallDir*app.py*') } | ForEach-Object { Stop-Process -Id `$_.ProcessId -Force -ErrorAction SilentlyContinue }"
if exist "$StartupLnk" del /f /q "$StartupLnk"
netsh advfirewall firewall delete rule name="$FwRuleName" >nul 2>&1
timeout /t 1 /nobreak >nul
for %%D in (_runtime _internal .venv .git .github nas_modules templates static __pycache__ image web-dashboard) do (
    if exist "$InstallDir\%%D" rmdir /s /q "$InstallDir\%%D"
)
for %%F in (NoraNAS.lnk NoraNAS.exe app.py requirements.txt install.sh install.ps1 favicon.svg icon.ico icon.png image.jpg README.md LICENSE CHANGELOG.md SECURITY.md googlee26ff4fdd0988bd5.html settings.db settings.db-wal settings.db-shm shared_links.json shared_upload_links.json noranas.log noranas.log.1 noranas.log.2 Start-NoraNAS.bat .gitignore .gitattributes release.yml) do (
    if exist "$InstallDir\%%F" del /f /q "$InstallDir\%%F"
)
echo.
echo [OK] NoraNAS telah dihapus. File NAS Anda tetap aman di: $NasDir
pause
(goto) 2>nul & del "%~f0"
"@ | Set-Content -Path $UninstallPath -Encoding ASCII

# Detect Windows IPv4 for display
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
if ($InstallMode -eq "runtime") {
    Write-Host "  App Launcher    : $InstallDir\NoraNAS.lnk (System Tray)"
} elseif ($InstallMode -eq "exe") {
    Write-Host "  App Launcher    : $LaunchExe (System Tray)"
} else {
    Write-Host "  Quick Launcher  : $InstallDir\Start-NoraNAS.bat (System Tray)"
}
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
    if ($LaunchArgs) {
        Start-Process -FilePath $LaunchExe -ArgumentList $LaunchArgs -WorkingDirectory $InstallDir
    } else {
        Start-Process -FilePath $LaunchExe -WorkingDirectory $InstallDir
    }
    for ($i = 0; $i -lt 30; $i++) {
        try {
            $resp = Invoke-WebRequest -Uri "http://127.0.0.1:$AppPort/login" -UseBasicParsing -TimeoutSec 1 -ErrorAction Stop
            if ($resp.StatusCode -eq 200) { break }
        } catch {
            Start-Sleep -Milliseconds 300
        }
    }
    Start-Process "http://127.0.0.1:$AppPort"
}
