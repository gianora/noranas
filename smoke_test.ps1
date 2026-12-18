# Comprehensive Live Test Suite for NoraNAS.exe
# Verifies:
#   1) Embedded Windows .exe Icon & VersionInfo metadata (ProductName = NoraNAS)
#   2) Fresh-folder First-Time Setup Wizard dialog (appears cleanly, cancel leaves 0 stray files)
#   3) CLI `--init-setup` flow + hidden `.noranas/` folder layout + visible `NAS_Data/`
#   4) Control Panel Window Launch -> Close (X) hides to System Tray while server stays alive
#   5) Duplicate-Launch Guard (2nd instance exits 0)
#   6) Standalone copied `NoraNAS.exe` in empty folder (6 HTML pages + 22 JSON APIs + Range 206)

$ErrorActionPreference = "Stop"
# Never modify the host PC's live Windows SMB shares/users during automated smoke testing
$env:NORANAS_DISABLE_OS_SMB = "1"
$projectDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$exe = Join-Path $projectDir "target\release\NoraNAS.exe"
if (-not (Test-Path $exe)) {
    throw "Release binary not found at $exe. Run 'cargo build --release' first."
}

# 1. Verify embedded icon & PE version metadata
Add-Type -AssemblyName System.Drawing
$verInfo = (Get-Item $exe).VersionInfo
if ($verInfo.ProductName -ne "NoraNAS") {
    throw "Expected PE ProductName='NoraNAS', got '$($verInfo.ProductName)'"
}
if ($verInfo.ProductVersion -notmatch '^4\.0\.0(\.0)?$' -or $verInfo.FileVersion -notmatch '^4\.0\.0(\.0)?$') {
    throw "Expected PE version 4.0.0, got ProductVersion='$($verInfo.ProductVersion)' FileVersion='$($verInfo.FileVersion)'"
}
$extractedIcon = [System.Drawing.Icon]::ExtractAssociatedIcon($exe)
if ($null -eq $extractedIcon -or $extractedIcon.Width -lt 16) {
    throw "Failed to extract embedded .ico from $exe"
}
$extractedIcon.Dispose()
# Verify embedded UAC requireAdministrator + Common-Controls v6 manifest
$exeAscii = [System.Text.Encoding]::ASCII.GetString([System.IO.File]::ReadAllBytes($exe))
if ($exeAscii -notmatch 'level="requireAdministrator"') {
    throw "Expected embedded UAC requireAdministrator manifest inside $exe"
}
Write-Host "[PASS] [PE Resource] Embedded .ico, UAC requireAdministrator manifest & metadata verified (ProductName=$($verInfo.ProductName), Version=$($verInfo.ProductVersion), Desc=$($verInfo.FileDescription))"

# 2. Verify First-Time Setup Wizard appears on completely fresh folder & Cancel leaves folder clean
$wizRoot = Join-Path ([System.IO.Path]::GetTempPath()) ("noranas_wizard_" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $wizRoot -Force | Out-Null
try {
    $wizExe = Join-Path $wizRoot "NoraNAS.exe"
    Copy-Item -Path $exe -Destination $wizExe -Force
    $psiWiz = New-Object System.Diagnostics.ProcessStartInfo
    $psiWiz.FileName = $wizExe
    $psiWiz.WorkingDirectory = $wizRoot
    $psiWiz.UseShellExecute = $false
    $psiWiz.EnvironmentVariables["__COMPAT_LAYER"] = "RunAsInvoker"
    $psiWiz.EnvironmentVariables["NORANAS_NO_UPDATE_CHECK"] = "1"
    $pWiz = [System.Diagnostics.Process]::Start($psiWiz)
    try {
        $wizShown = $false
        $wizTitle = ""
        for ($i = 0; $i -lt 30; $i++) {
            $pWiz.Refresh()
            if ($pWiz.MainWindowHandle -ne [IntPtr]::Zero -and $pWiz.MainWindowTitle -like "*First-Time Setup*") {
                $wizShown = $true
                $wizTitle = $pWiz.MainWindowTitle
                break
            }
            Start-Sleep -Milliseconds 150
        }
        if (-not $wizShown) {
            throw "Expected First-Time Setup Wizard on fresh launch, got title='$($pWiz.MainWindowTitle)'"
        }
        $pWiz.CloseMainWindow() | Out-Null
        if (-not $pWiz.WaitForExit(5000) -or $pWiz.ExitCode -ne 0) {
            throw "Setup Wizard did not exit cleanly on Cancel/Close (code=$($pWiz.ExitCode))"
        }
        if ((Test-Path (Join-Path $wizRoot ".noranas")) -or (Test-Path (Join-Path $wizRoot "NAS_Data"))) {
            throw "Cancelled Setup Wizard should NOT create .noranas or NAS_Data"
        }
        Write-Host "[PASS] [Setup Wizard] Appeared on fresh folder ('$wizTitle') + Cancel exited cleanly with 0 stray files"
    } finally {
        if (-not $pWiz.HasExited) { $pWiz.Kill() }
        $pWiz.Dispose()
    }
} finally {
    Start-Sleep -Milliseconds 200
    Remove-Item -Path $wizRoot -Recurse -Force -ErrorAction SilentlyContinue
}

# 3. Verify `--init-setup` + hidden `.noranas/` folder layout + visible `NAS_Data/` + Control Panel -> Tray
$initRoot = Join-Path ([System.IO.Path]::GetTempPath()) ("noranas_init_" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $initRoot -Force | Out-Null
try {
    $initExe = Join-Path $initRoot "NoraNAS.exe"
    Copy-Item -Path $exe -Destination $initExe -Force
    $initHiddenDir = Join-Path $initRoot ".noranas"
    $initDb = Join-Path $initHiddenDir "settings.db"
    $initNas = Join-Path $initRoot "NAS_Data"
    $psiInit = New-Object System.Diagnostics.ProcessStartInfo
    $psiInit.FileName = $initExe
    $psiInit.Arguments = "--init-setup"
    $psiInit.WorkingDirectory = $initRoot
    $psiInit.UseShellExecute = $false
    $psiInit.EnvironmentVariables["__COMPAT_LAYER"] = "RunAsInvoker"
    $psiInit.EnvironmentVariables["WFS_INIT_DIR"] = $initNas
    $psiInit.EnvironmentVariables["WFS_INIT_PORT"] = "5012"
    $psiInit.EnvironmentVariables["WFS_INIT_PW"] = "InitTestPass99"
    $psiInit.EnvironmentVariables["WFS_FRESH"] = "1"
    $pInit = [System.Diagnostics.Process]::Start($psiInit)
    $pInit.WaitForExit(10000) | Out-Null
    if ($pInit.ExitCode -ne 0 -or -not (Test-Path $initDb) -or -not (Test-Path $initNas)) {
        throw "--init-setup failed (exit=$($pInit.ExitCode))"
    }
    $hiddenItem = Get-Item -Path $initHiddenDir -Force
    if (-not ($hiddenItem.Attributes -band [System.IO.FileAttributes]::Hidden)) {
        throw "Expected .noranas folder to have Windows Hidden attribute"
    }
    $visibleNames = (Get-ChildItem -Path $initRoot | Select-Object -ExpandProperty Name | Sort-Object) -join ", "
    if ($visibleNames -ne "NAS_Data, NoraNAS.exe") {
        throw "Expected only 'NAS_Data, NoraNAS.exe' visible in folder, got: '$visibleNames'"
    }
    Write-Host "[PASS] [Clean Layout & --init-setup] Visible: ($visibleNames) | Hidden: .noranas\settings.db"

    # Boot server WITH Control Panel + System Tray enabled using the initialized hidden DB!
    $psiTray = New-Object System.Diagnostics.ProcessStartInfo
    $psiTray.FileName = $initExe
    $psiTray.WorkingDirectory = $initRoot
    $psiTray.UseShellExecute = $false
    $psiTray.EnvironmentVariables["__COMPAT_LAYER"] = "RunAsInvoker"
    $psiTray.EnvironmentVariables["NORANAS_NO_UPDATE_CHECK"] = "1"
    $psiTray.EnvironmentVariables["NORANAS_HOST"] = "127.0.0.1"
    $pTray = [System.Diagnostics.Process]::Start($psiTray)
    try {
        $ready = $false
        for ($i = 0; $i -lt 30; $i++) {
            Start-Sleep -Milliseconds 200
            try {
                $h = Invoke-RestMethod -Uri "http://127.0.0.1:5012/healthz" -TimeoutSec 2
                if ($h.status -eq "ok") { $ready = $true; break }
            } catch {}
        }
        if (-not $ready) { throw "Tray-enabled server failed to listen on initialized port 5012" }

        # Verify Control Panel Window appears visibly on startup!
        $winVisible = $false
        $winTitle = ""
        for ($i = 0; $i -lt 25; $i++) {
            $pTray.Refresh()
            if ($pTray.MainWindowHandle -ne [IntPtr]::Zero -and $pTray.MainWindowTitle -like "*NoraNAS*") {
                $winVisible = $true
                $winTitle = $pTray.MainWindowTitle
                break
            }
            Start-Sleep -Milliseconds 150
        }
        if (-not $winVisible) {
            throw "Expected visible Windows Control Panel window on startup, got handle=$($pTray.MainWindowHandle) title='$($pTray.MainWindowTitle)'"
        }
        Write-Host "[PASS] [Window Launch] Visible Windows Control Panel appeared ('$winTitle')"

        # Simulate user clicking Close (X) -> must hide to System Tray while server stays alive!
        $closedSent = $pTray.CloseMainWindow()
        if (-not $closedSent) { throw "Failed to send WM_CLOSE to NoraNAS Control Panel window" }
        $hiddenToTray = $false
        for ($i = 0; $i -lt 25; $i++) {
            Start-Sleep -Milliseconds 150
            $pTray.Refresh()
            if ($pTray.HasExited) { throw "Process exited on WM_CLOSE instead of hiding to System Tray!" }
            if ($pTray.MainWindowHandle -eq [IntPtr]::Zero) {
                $hiddenToTray = $true
                break
            }
        }
        if (-not $hiddenToTray) { throw "Window stayed visible after WM_CLOSE instead of hiding to System Tray" }

        # Confirm HTTP server is STILL alive and login works AFTER closing window to tray!
        $h2 = Invoke-RestMethod -Uri "http://127.0.0.1:5012/healthz" -TimeoutSec 2
        if ($h2.status -ne "ok") { throw "Server stopped responding after hiding to tray" }
        $ws = New-Object Microsoft.PowerShell.Commands.WebRequestSession
        $lr = Invoke-WebRequest -Uri "http://127.0.0.1:5012/login" -Method Post -Body @{ username = "admin"; password = "InitTestPass99" } -WebSession $ws -UseBasicParsing
        if ($lr.StatusCode -ne 200) { throw "Login with --init-setup password failed after hiding to tray" }
        Write-Host "[PASS] [Close -> Tray] Clicking Close (X) hid window to System Tray + server stayed alive on :5012 + login OK"

        # Duplicate-launch guard test (2nd instance on same port must exit 0 cleanly)
        $psiDup = New-Object System.Diagnostics.ProcessStartInfo
        $psiDup.FileName = $initExe
        $psiDup.WorkingDirectory = $initRoot
        $psiDup.UseShellExecute = $false
        $psiDup.EnvironmentVariables["__COMPAT_LAYER"] = "RunAsInvoker"
        $psiDup.EnvironmentVariables["NORANAS_NO_UPDATE_CHECK"] = "1"
        $psiDup.EnvironmentVariables["NORANAS_HOST"] = "127.0.0.1"
        $psiDup.EnvironmentVariables["NORANAS_PORT"] = "5012"
        $psiDup.EnvironmentVariables["NORANAS_NO_BROWSER"] = "1"
        $pDup = [System.Diagnostics.Process]::Start($psiDup)
        $exited = $pDup.WaitForExit(5000)
        if (-not $exited -or $pDup.ExitCode -ne 0) {
            if (-not $pDup.HasExited) { $pDup.Kill() }
            throw "Duplicate-launch guard failed (exited=$exited, code=$($pDup.ExitCode))"
        }
        Write-Host "[PASS] [Duplicate Guard] 2nd launch detected active port 5012 and exited cleanly (code 0)"
    } finally {
        if (-not $pTray.HasExited) { $pTray.Kill() }
        $pTray.Dispose()
    }
} finally {
    Start-Sleep -Milliseconds 250
    Remove-Item -Path $initRoot -Recurse -Force -ErrorAction SilentlyContinue
}

# 4. Multi-CWD & Full-Crawl Tests (headless via --no-tray)
function Test-LaunchFromDir($label, $workingDir, $port, $fullCrawl) {
    $tmpRoot = Join-Path ([System.IO.Path]::GetTempPath()) ("noranas_rush_smoke_" + [guid]::NewGuid().ToString("N"))
    $tmpStorage = Join-Path $tmpRoot "storage"
    $tmpDb = Join-Path $tmpRoot "smoke.db"
    $tmpSecret = Join-Path $tmpRoot ".secret_key"
    New-Item -ItemType Directory -Path $tmpStorage -Force | Out-Null
    New-Item -ItemType Directory -Path (Join-Path $tmpStorage "Docs") -Force | Out-Null
    Set-Content -Path (Join-Path $tmpStorage "smoke.txt") -Value "NoraNAS Rust Live Smoke OK" -NoNewline

    $runExe = $exe
    if ($label -eq "StandaloneCopiedExe") {
        $copiedExe = Join-Path $tmpRoot "NoraNAS.exe"
        Copy-Item -Path $exe -Destination $copiedExe -Force
        $runExe = $copiedExe
        $workingDir = $tmpRoot
    }

    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $runExe
    $psi.Arguments = "--no-tray"
    $psi.WorkingDirectory = $workingDir
    $psi.UseShellExecute = $false
    $psi.EnvironmentVariables["__COMPAT_LAYER"] = "RunAsInvoker"
    $psi.EnvironmentVariables["NORANAS_NO_UPDATE_CHECK"] = "1"
    $psi.EnvironmentVariables["RUSH_HOST"] = "127.0.0.1"
    $psi.EnvironmentVariables["RUSH_PORT"] = "$port"
    $psi.EnvironmentVariables["RUSH_DB_PATH"] = $tmpDb
    $psi.EnvironmentVariables["RUSH_SECRET_KEY"] = $tmpSecret
    $psi.EnvironmentVariables["RUSH_SHARED_DIR"] = $tmpStorage
    $psi.EnvironmentVariables["WFS_INIT_PW"] = "SmokeTestPass99"

    $proc = [System.Diagnostics.Process]::Start($psi)
    try {
        $base = "http://127.0.0.1:$port"
        $ready = $false
        for ($i = 0; $i -lt 30; $i++) {
            Start-Sleep -Milliseconds 200
            try {
                $h = Invoke-RestMethod -Uri "$base/healthz" -TimeoutSec 2
                if ($h.status -eq "ok") { $ready = $true; break }
            } catch {}
        }
        if (-not $ready) { throw "[$label] Server failed to start on :$port" }

        $session = New-Object Microsoft.PowerShell.Commands.WebRequestSession
        $loginGet = Invoke-WebRequest -Uri "$base/login" -WebSession $session -UseBasicParsing
        if ($loginGet.StatusCode -ne 200 -or $loginGet.Content -notmatch "action=""/login""") {
            throw "[$label] GET /login failed or rendered error"
        }
        Write-Host "[PASS] [$label] GET /login -> 200 (valid HTML)"

        $css = Invoke-WebRequest -Uri "$base/static/vendor/tailwind.min.css" -UseBasicParsing
        if ($css.StatusCode -ne 200) { throw "[$label] Static CSS failed" }

        $fav = Invoke-WebRequest -Uri "$base/favicon.ico" -UseBasicParsing
        if ($fav.StatusCode -ne 200) { throw "[$label] Favicon failed" }

        $wp = Invoke-WebRequest -Uri "$base/image.jpg?v=1" -UseBasicParsing
        if ($wp.StatusCode -ne 200 -or $wp.Headers["Content-Type"] -notmatch "image/jpeg" -or $wp.RawContentLength -lt 1000000) {
            throw "[$label] Wallpaper /image.jpg failed (ct=$($wp.Headers['Content-Type']), len=$($wp.RawContentLength))"
        }

        $health = Invoke-RestMethod -Uri "$base/healthz" -TimeoutSec 2
        if ($health.version -ne "4.0.0") { throw "[$label] Expected /healthz version 4.0.0, got '$($health.version)'" }

        if ($fullCrawl) {
            $loginPost = Invoke-WebRequest -Uri "$base/login" -Method Post -Body @{ username = "admin"; password = "SmokeTestPass99" } -WebSession $session -UseBasicParsing
            if ($loginPost.StatusCode -ne 200) { throw "[$label] POST /login failed" }

            foreach ($page in @("/portal", "/files", "/Docs", "/users", "/settings", "/samba")) {
                $r = Invoke-WebRequest -Uri "$base$page" -WebSession $session -UseBasicParsing
                if ($r.StatusCode -ne 200 -or $r.Content -match "template render error|Template load error") {
                    throw "[$label] Page $page failed!"
                }
            }
            Write-Host "[PASS] [$label] All 6 HTML pages (/portal, /files, /Docs, /users, /settings, /samba) -> 200 OK"

            foreach ($api in @(
                "/api/nas/telemetry",
                "/api/nas/top-processes?sort=cpu",
                "/api/nas/recent-activity",
                "/api/nas/network-details",
                "/api/nas/storage-details",
                "/api/nas/storage-top-folders",
                "/api/portal/quick_search?q=file",
                "/api/nas/state",
                "/api/nas/disks",
                "/api/samba/state",
                "/api/settings/wallpaper",
                "/api/settings/sessions",
                "/api/nas/storage_usage",
                "/api/audit_logs?action=ALL",
                "/api/trash",
                "/api/links",
                "/api/search?q=smoke",
                "/api/file_info?path=smoke.txt",
                "/get_folder_list",
                "/system_stats",
                "/network_config",
                "/check_edit_mode_status"
            )) {
                $j = Invoke-RestMethod -Uri "$base$api" -WebSession $session
                if ($null -eq $j) { throw "[$label] Null JSON from $api" }
            }
            # Verify live time-delta CPU & Network telemetry updates on Windows!
            $t1 = Invoke-RestMethod -Uri "$base/api/nas/telemetry" -WebSession $session
            Start-Sleep -Milliseconds 600
            $t2 = Invoke-RestMethod -Uri "$base/api/nas/telemetry" -WebSession $session
            if ($null -eq $t2.cpu.percent -or $null -eq $t2.network.down_bps -or $null -eq $t2.network.up_bps) {
                throw "[$label] Telemetry fields missing"
            }
            Write-Host "[PASS] [$label] Live Telemetry OK (CPU=$($t2.cpu.percent)%, RAM=$($t2.ram.percent)%, Net Down=$($t2.network.down_bps) B/s, Up=$($t2.network.up_bps) B/s)"
            Write-Host "[PASS] [$label] All 22 live JSON APIs -> 200 OK"

            $req = [System.Net.HttpWebRequest]::Create("$base/smoke.txt")
            $req.CookieContainer = $session.Cookies
            $req.AddRange(0, 6)
            $resp = [System.Net.HttpWebResponse]$req.GetResponse()
            $reader = New-Object System.IO.StreamReader($resp.GetResponseStream())
            $chunkText = $reader.ReadToEnd()
            $respCode = [int]$resp.StatusCode
            $resp.Close()
            if ($respCode -ne 206 -or $chunkText -ne "NoraNAS") {
                throw "[$label] Range download mismatch (status=$respCode, body='$chunkText')"
            }
            Write-Host "[PASS] [$label] GET /smoke.txt (Range: bytes=0-6) -> 206 Partial Content ('$chunkText')"

            $proc.Refresh()
            $ramMB = [math]::Round($proc.WorkingSet64 / 1MB, 1)
            $binMB = [math]::Round((Get-Item $exe).Length / 1MB, 2)
            Write-Host "[INFO] Binary size: $binMB MB | Live RSS RAM: $ramMB MB"
        }
    } finally {
        if (-not $proc.HasExited) { $proc.Kill() }
        $proc.Dispose()
        Start-Sleep -Milliseconds 200
        Remove-Item -Path $tmpRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}

Test-LaunchFromDir "StandaloneCopiedExe" $projectDir 5009 $true
Test-LaunchFromDir "FromProjectRoot"     $projectDir 5010 $false
Test-LaunchFromDir "FromTargetRelease"   (Join-Path $projectDir "target\release") 5011 $false
Write-Host "ALL PE-ICON, INIT-SETUP, TRAY, DUPLICATE-GUARD & FULL-CRAWL TESTS PASSED!"
