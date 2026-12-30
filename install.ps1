<#
.SYNOPSIS
    Switchback - native Windows installer.
#>
[CmdletBinding()]
param(
    [switch]$SkipWarmCheck
)

$ErrorActionPreference = "Stop"

$Brand = "opencode-unlimited"
$Dest = Join-Path $env:LOCALAPPDATA $Brand
$ScriptsDest = Join-Path $Dest "scripts"
$BinDest = Join-Path $Dest "bin"
$TaskKeeper = "OpencodeUnlimited-Keeper"
$TaskGuard = "OpencodeUnlimited-Guard"
$TaskWatchdog = "OpencodeUnlimited-Watchdog"
$RepoWinDir = Join-Path $PSScriptRoot "src"
if (-not (Test-Path (Join-Path $RepoWinDir "ouc_common.py"))) {
    $RepoWinDir = Join-Path $PSScriptRoot "windows"
}
$RepoVersionFile = Join-Path $PSScriptRoot "VERSION"
$RepoBuildInfoFile = Join-Path $PSScriptRoot "build_info.json"
$Version = "0.0.1"
if (Test-Path -LiteralPath $RepoVersionFile) {
    $Version = (Get-Content -LiteralPath $RepoVersionFile -Raw).Trim()
}
$Channel = "stable"
$StateSchema = 1
if (Test-Path -LiteralPath $RepoBuildInfoFile) {
    try {
        $bi = Get-Content -LiteralPath $RepoBuildInfoFile -Raw | ConvertFrom-Json
        if ($bi.version) { $Version = [string]$bi.version }
        if ($bi.channel) { $Channel = [string]$bi.channel }
        if ($bi.state_schema) { $StateSchema = [int]$bi.state_schema }
    } catch {
        Write-Host "  [!]  build_info.json is unreadable; using VERSION with stable schema 1" -ForegroundColor Yellow
    }
}

function Say([string]$Msg) { Write-Host "  $Msg" }
function Ok([string]$Msg) { Write-Host "  [OK] $Msg" -ForegroundColor Green }
function Warn([string]$Msg) { Write-Host "  [!]  $Msg" -ForegroundColor Yellow }
function Die([string]$Msg) { Write-Host "  [X]  $Msg" -ForegroundColor Red; exit 1 }

function Write-FileTextAtomic([string]$Path, [string]$Text, [System.Text.Encoding]$Encoding) {
    $Dir = Split-Path -Parent $Path
    if ($Dir -and -not (Test-Path -LiteralPath $Dir)) {
        New-Item -ItemType Directory -Force -Path $Dir | Out-Null
    }
    $Tmp = Join-Path $Dir (".{0}.{1}.tmp" -f (Split-Path -Leaf $Path), ([guid]::NewGuid().ToString("N")))
    try {
        [IO.File]::WriteAllText($Tmp, $Text, $Encoding)
        Move-Item -LiteralPath $Tmp -Destination $Path -Force
    } finally {
        if (Test-Path -LiteralPath $Tmp) { Remove-Item -LiteralPath $Tmp -Force -ErrorAction SilentlyContinue }
    }
}

function Copy-FileAtomic([string]$Source, [string]$Destination) {
    $Dir = Split-Path -Parent $Destination
    if (-not (Test-Path -LiteralPath $Dir)) {
        New-Item -ItemType Directory -Force -Path $Dir | Out-Null
    }
    $Tmp = Join-Path $Dir (".{0}.{1}.tmp" -f (Split-Path -Leaf $Destination), ([guid]::NewGuid().ToString("N")))
    try {
        Copy-Item -LiteralPath $Source -Destination $Tmp -Force
        Move-Item -LiteralPath $Tmp -Destination $Destination -Force
    } finally {
        if (Test-Path -LiteralPath $Tmp) { Remove-Item -LiteralPath $Tmp -Force -ErrorAction SilentlyContinue }
    }
}

function Write-CmdShim([string]$Path, [string]$Content) {
    if ($Content -match '[^\x00-\x7F]') {
        $Prefix = "@echo off`r`n"
        if ($Content.StartsWith($Prefix, [StringComparison]::OrdinalIgnoreCase)) {
            $Content = $Prefix + "chcp 65001 >nul`r`n" + $Content.Substring($Prefix.Length)
        }
        $Enc = New-Object System.Text.UTF8Encoding($false)
    } else {
        $Enc = [System.Text.Encoding]::ASCII
    }
    Write-FileTextAtomic -Path $Path -Text $Content -Encoding $Enc
}

function Quote-CmdPath([string]$Value) {
    return '"' + $Value.Replace('%', '%%') + '"'
}

function Test-IsAdmin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $p = New-Object Security.Principal.WindowsPrincipal($id)
    return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

Write-Host ""
Write-Host "  ==================================================="
Write-Host "  Switchback (Windows v$Version)"
Write-Host "  Created & Maintained by Avatar (Shadowy_Sphinx)"
Write-Host "  ==================================================="
Write-Host ""

if (-not (Test-Path (Join-Path $RepoWinDir "ouc_common.py"))) {
    Die "source folder (src\ or windows\) not found next to install.ps1"
}

# ---------------------------------------------------------------- Python 3
$PyExe = $null
foreach ($cmd in @("python.exe", "python")) {
    $found = Get-Command $cmd -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($found -and $found.Source -notlike "*\WindowsApps\*") {
        $ver = & $found.Source -c "import sys; print(sys.version_info[:2] >= (3, 10))" 2>$null
        if ($ver -eq "True") { $PyExe = $found.Source; break }
    }
}
if (-not $PyExe) {
    $pyLauncher = Get-Command "py.exe" -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($pyLauncher) {
        $resolved = & $pyLauncher.Source -3 -c "import sys; print(sys.executable if sys.version_info[:2] >= (3, 10) else '')" 2>$null
        if ($resolved -and (Test-Path $resolved)) { $PyExe = $resolved }
    }
}
if (-not $PyExe) {
    if (Get-Command winget -ErrorAction SilentlyContinue) {
        Say "Python 3.10+ not found - attempting install via winget..."
        winget install --id Python.Python.3.12 -e --silent --accept-package-agreements --accept-source-agreements | Out-Null
        $env:PATH = [Environment]::GetEnvironmentVariable("Path", "Machine") + ";" + [Environment]::GetEnvironmentVariable("Path", "User")
        $found = Get-Command python.exe -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($found -and $found.Source -notlike "*\WindowsApps\*") {
            $ver = & $found.Source -c "import sys; print(sys.version_info[:2] >= (3, 10))" 2>$null
            if ($ver -eq "True") { $PyExe = $found.Source }
        }
    }
}
if (-not $PyExe) { Die "Python 3.10+ is required. Install from https://www.python.org/downloads/ and re-run." }

$PyDir = Split-Path $PyExe -Parent
$PywCandidate = Join-Path $PyDir "pythonw.exe"
$PywExe = if (Test-Path $PywCandidate) { $PywCandidate } else { $PyExe }
Ok "python: $PyExe"

# ---------------------------------------------------------------- OpenCode CLI
$OcCandidates = @(
    (Join-Path $env:LOCALAPPDATA "Programs\ai.opencode.desktop\resources\opencode-cli.exe"),
    (Join-Path $env:USERPROFILE ".opencode\bin\opencode.exe"),
    (Join-Path $env:LOCALAPPDATA "opencode\opencode.exe"),
    (Join-Path $env:USERPROFILE ".bun\bin\opencode.exe"),
    (Join-Path $env:APPDATA "npm\opencode.cmd")
)
$DesktopCliRoot = Join-Path $env:APPDATA "ai.opencode.desktop\cli"
if (Test-Path $DesktopCliRoot) {
    $DesktopCli = Get-ChildItem -Path $DesktopCliRoot -Recurse -Filter "opencode-cli.exe" -ErrorAction SilentlyContinue |
        Sort-Object LastWriteTime -Descending | Select-Object -First 1
    if ($DesktopCli) { $OcCandidates = @($DesktopCli.FullName) + $OcCandidates }
}
$OcReal = $OcCandidates | Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $OcReal) {
    $onPath = Get-Command opencode -All -ErrorAction SilentlyContinue | Where-Object {
        $_.Source -notlike "*$Brand*" -and $_.Source -notlike "*opencode-infinite*"
    } | Select-Object -First 1
    if ($onPath) { $OcReal = $onPath.Source }
}
if (-not $OcReal) {
    Die "opencode CLI not found - install OpenCode from https://opencode.ai first, then re-run install.bat."
}
Ok "opencode found: $OcReal"

# ---------------------------------------------------------------- warp-cli.exe
$WarpCandidates = @(
    "C:\Program Files\Cloudflare\Cloudflare WARP\warp-cli.exe",
    "C:\Program Files (x86)\Cloudflare\Cloudflare WARP\warp-cli.exe",
    (Join-Path $env:LOCALAPPDATA "Cloudflare\Cloudflare WARP\warp-cli.exe")
)
$WarpBin = $WarpCandidates | Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $WarpBin) {
    $wCmd = Get-Command warp-cli.exe -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($wCmd) { $WarpBin = $wCmd.Source }
}
if (-not $WarpBin) {
    if (Get-Command winget -ErrorAction SilentlyContinue) {
        Say "Cloudflare WARP not found - installing via winget..."
        winget install --id Cloudflare.Warp -e --silent --accept-package-agreements --accept-source-agreements | Out-Null
        Start-Sleep -Seconds 3
        $WarpBin = $WarpCandidates | Where-Object { Test-Path $_ } | Select-Object -First 1
    }
}
if (-not $WarpBin) { Die "warp-cli.exe not found - install Cloudflare WARP from https://1.1.1.1/ and re-run." }
Ok "warp-cli found: $WarpBin"

# ---------------------------------------------------------------- Stop existing workers
Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object {
    $_.ProcessId -ne $PID -and
    ($_.Name -ieq "python.exe" -or $_.Name -ieq "pythonw.exe") -and
    $_.CommandLine -and (
        $_.CommandLine -like "*$Brand*warp_keeper.py*" -or
        $_.CommandLine -like "*$Brand*zen_guard.py*" -or
        $_.CommandLine -like "*$Brand*ouc_watchdog.py*" -or
        $_.CommandLine -like "*$Brand*zen_proxy.py*"
    )
} | ForEach-Object {
    Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue
}

# ---------------------------------------------------------------- Copy scripts & create wrappers
New-Item -ItemType Directory -Force -Path $ScriptsDest, $BinDest | Out-Null
Get-ChildItem -LiteralPath $RepoWinDir -Filter "*.py" -File | ForEach-Object {
    Copy-FileAtomic -Source $_.FullName -Destination (Join-Path $ScriptsDest $_.Name)
}
if (Test-Path -LiteralPath $RepoVersionFile) {
    Copy-FileAtomic -Source $RepoVersionFile -Destination (Join-Path $ScriptsDest "VERSION")
    Copy-FileAtomic -Source $RepoVersionFile -Destination (Join-Path $Dest "VERSION")
}
if (Test-Path -LiteralPath $RepoBuildInfoFile) {
    Copy-FileAtomic -Source $RepoBuildInfoFile -Destination (Join-Path $ScriptsDest "build_info.json")
    Copy-FileAtomic -Source $RepoBuildInfoFile -Destination (Join-Path $Dest "build_info.json")
}

$PyArg = Quote-CmdPath $PyExe
$PywArg = Quote-CmdPath $PywExe
$LaneArg = Quote-CmdPath (Join-Path $ScriptsDest "zen_lane.py")
$HopArg = Quote-CmdPath (Join-Path $ScriptsDest "zen_hop.py")
$DoctorArg = Quote-CmdPath (Join-Path $ScriptsDest "doctor.py")
$KeeperArg = Quote-CmdPath (Join-Path $ScriptsDest "warp_keeper.py")
$GuardArg = Quote-CmdPath (Join-Path $ScriptsDest "zen_guard.py")
$Wrappers = @{
    "opencode.cmd"                  = "@echo off`r`n$PyArg $LaneArg %*`r`nexit /b %ERRORLEVEL%`r`n"
    "opencode-desktop.cmd"          = "@echo off`r`nstart `"`" $PywArg $LaneArg --ouc-desktop %*`r`n"
    "opencode-unlimited-hop.cmd"    = "@echo off`r`n$PyArg $HopArg %*`r`nexit /b %ERRORLEVEL%`r`n"
    "opencode-unlimited-doctor.cmd" = "@echo off`r`n$PyArg $DoctorArg %*`r`nexit /b %ERRORLEVEL%`r`n"
    "opencode-unlimited-keeper.cmd" = "@echo off`r`n$PyArg $KeeperArg %*`r`nexit /b %ERRORLEVEL%`r`n"
    "opencode-unlimited-guard.cmd"  = "@echo off`r`n$PyArg $GuardArg %*`r`nexit /b %ERRORLEVEL%`r`n"
}
foreach ($kv in $Wrappers.GetEnumerator()) {
    Write-CmdShim -Path (Join-Path $BinDest $kv.Key) -Content $kv.Value
}
Ok "scripts & shims installed in $Dest"

# ---------------------------------------------------------------- Canonical exe + shortcuts + installed.json
$CanonicalExe = Join-Path $Dest "Switchback.exe"
$ExeCandidates = @(
    (Join-Path $PSScriptRoot "Switchback.exe"),
    (Join-Path $PSScriptRoot "Switchback-Avatar.exe"),
    (Join-Path $env:USERPROFILE "Downloads\Switchback.exe"),
    (Join-Path $env:USERPROFILE "Downloads\Switchback-Avatar.exe")
)
$ExeSource = $ExeCandidates | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
$ExeReady = $false
if ($ExeSource) {
    $SrcResolved = (Resolve-Path -LiteralPath $ExeSource).Path
    $DstResolved = [IO.Path]::GetFullPath($CanonicalExe)
    if ($SrcResolved -ieq $DstResolved) {
        $ExeReady = $true
    } else {
        try {
            Copy-FileAtomic -Source $ExeSource -Destination $CanonicalExe
            $ExeReady = $true
        } catch {
            Warn "could not replace ${CanonicalExe} (close Switchback and re-run): $_"
            if (Test-Path -LiteralPath $CanonicalExe) {
                $ExeReady = $true
                Warn "kept existing $CanonicalExe"
            }
        }
    }
    if ($ExeReady) {
        if ($SrcResolved -match "(?i)\\Downloads\\") {
            Ok "migrated portable Switchback.exe from Downloads to $Dest"
        } else {
            Ok "Switchback.exe installed in $Dest"
        }
    }
} else {
    Warn "Switchback.exe not found next to install.ps1 or in Downloads - scripts installed without the app binary"
}

function New-SwitchbackShortcut([string]$LinkPath, [string]$TargetPath) {
    $LinkDir = Split-Path -Parent $LinkPath
    if (-not (Test-Path -LiteralPath $LinkDir)) {
        New-Item -ItemType Directory -Force -Path $LinkDir | Out-Null
    }
    $ws = New-Object -ComObject WScript.Shell
    $sc = $ws.CreateShortcut($LinkPath)
    $sc.TargetPath = $TargetPath
    $sc.WorkingDirectory = Split-Path -Parent $TargetPath
    $sc.Description = "Switchback control center"
    $sc.Save()
}

if ($ExeReady) {
    $ShortcutTargets = @(
        @{ Label = "Desktop"; Path = (Join-Path ([Environment]::GetFolderPath("Desktop")) "Switchback.lnk") },
        @{ Label = "Start Menu"; Path = (Join-Path ([Environment]::GetFolderPath("Programs")) "Switchback.lnk") }
    )
    foreach ($st in $ShortcutTargets) {
        try {
            New-SwitchbackShortcut -LinkPath $st.Path -TargetPath $CanonicalExe
            Ok "shortcut created: $($st.Label)"
        } catch {
            Warn "could not create $($st.Label) shortcut: $_"
        }
    }
}

# Manual install/repair supersedes any pending updater state, helper, or staging.
$UpdatesDir = Join-Path $Dest "updates"
if (Test-Path -LiteralPath $UpdatesDir) {
    foreach ($sub in @("staging", "downloads", "helper", "backup")) {
        $SubPath = Join-Path $UpdatesDir $sub
        if (Test-Path -LiteralPath $SubPath) {
            Remove-Item -LiteralPath $SubPath -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
    foreach ($leaf in @("state.json", "state.lock", "health.json", "apply.lock")) {
        $LeafPath = Join-Path $UpdatesDir $leaf
        if (Test-Path -LiteralPath $LeafPath) {
            Remove-Item -LiteralPath $LeafPath -Force -ErrorAction SilentlyContinue
        }
    }
}
$ExeHash = ""
if ($ExeReady) {
    $ExeHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $CanonicalExe).Hash.ToLowerInvariant()
}
$InstalledInfo = [ordered]@{
    version           = $Version
    channel           = $Channel
    state_schema      = $StateSchema
    installed_at      = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
    executable        = $(if ($ExeReady) { $CanonicalExe } else { "" })
    executable_sha256 = $ExeHash
    source            = "installer"
}
Write-FileTextAtomic -Path (Join-Path $Dest "installed.json") `
    -Text ($InstalledInfo | ConvertTo-Json) `
    -Encoding (New-Object System.Text.UTF8Encoding($false))

# ---------------------------------------------------------------- Update User PATH (prepend so shim wins)
$UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
$Parts = @()
if ($UserPath) {
    $Parts = $UserPath -split ";" | Where-Object { $_ -and ($_.TrimEnd("\") -ine $BinDest.TrimEnd("\")) }
}
$NewUserPath = (@($BinDest) + $Parts) -join ";"
[Environment]::SetEnvironmentVariable("Path", $NewUserPath, "User")
$env:PATH = "$BinDest;" + (($env:PATH -split ";" | Where-Object { $_ -and ($_.TrimEnd("\") -ine $BinDest.TrimEnd("\")) }) -join ";")
try {
    Add-Type -Namespace Win32 -Name NativeMethods -MemberDefinition '[DllImport("user32.dll", SetLastError=true, CharSet=CharSet.Auto)] public static extern IntPtr SendMessageTimeout(IntPtr hWnd, uint Msg, UIntPtr wParam, string lParam, uint fuFlags, uint uTimeout, out UIntPtr lpdwResult);' -ErrorAction SilentlyContinue
    $res = [UIntPtr]::Zero
    [Win32.NativeMethods]::SendMessageTimeout([IntPtr]0xffff, 0x001A, [UIntPtr]::Zero, "Environment", 2, 2000, [ref]$res) | Out-Null
} catch {}
Ok "User PATH updated (prepended $BinDest)"

# ---------------------------------------------------------------- Optional Firewall Kill-Switch (when elevated)
if (Test-IsAdmin) {
    $fwOut = & $PyExe (Join-Path $ScriptsDest "ouc_firewall.py") install 2>&1
    if ($LASTEXITCODE -eq 0) {
        Ok "firewall kill-switch: $fwOut"
    } else {
        Warn "firewall kill-switch skipped: $fwOut"
    }
} else {
    Warn "not elevated - skipping optional Windows Firewall rule (zen-proxy still fails closed via WARP IPv6 bind)"
}

# ---------------------------------------------------------------- Connect WARP in the selected mode (before starting keeper so they never race)
function Invoke-Warp([string[]]$WarpArgs) {
    $prev = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        $out = & $WarpBin --accept-tos @WarpArgs 2>&1
        if ($LASTEXITCODE -eq 0) { return $out }
        $out = & $WarpBin @WarpArgs 2>&1
        return $out
    } finally {
        $ErrorActionPreference = $prev
    }
}

if (-not $SkipWarmCheck) {
    Say "checking Cloudflare WARP configuration..."

    # Keep a working registration. Creating a new one on every install
    # invalidates the existing device and drops the tunnel.
    $regOut = (Invoke-Warp @("registration", "show") | Out-String)
    if ($LASTEXITCODE -ne 0 -or $regOut -match "registration missing|not registered|no registration") {
        Say "no WARP registration found - creating one..."
        Invoke-Warp @("registration", "new") | Out-Null
    }

    $settingsRaw = (Invoke-Warp @("-j", "settings") | Out-String)
    $protocol = ""
    $opMode = ""
    try {
        $settings = $settingsRaw | ConvertFrom-Json
        $protocol = [string]$settings.settings.warp_tunnel_protocol
        $opMode = [string]$settings.settings.operation_mode
    } catch {}

    if ($protocol -and $protocol -ne "wireguard") {
        Say "switching WARP tunnel protocol to WireGuard..."
        Invoke-Warp @("tunnel", "protocol", "set", "wireguard") | Out-Null
    }

    # Keep the scope and egress mode the user selected in the dashboard.
    # A reinstall must not silently switch an App-Only setup to full TUN.
    $EgressCfg = Join-Path $env:LOCALAPPDATA "opencode-unlimited\lane\egress_mode.json"
    $WarpScope = "tun"
    $EgressMode = "warp"
    if (Test-Path $EgressCfg) {
        try {
            $ec = Get-Content -LiteralPath $EgressCfg -Raw | ConvertFrom-Json
            if ($ec.warp_scope) { $WarpScope = [string]$ec.warp_scope }
            if ($ec.mode) { $EgressMode = [string]$ec.mode }
        } catch {}
    }
    $DesiredOpMode = if ($WarpScope -eq "isolated" -or $EgressMode -in @("tor", "custom")) { "proxy" } else { "warp" }
    if ($DesiredOpMode -eq "proxy") {
        Invoke-Warp @("proxy", "port", "40000") | Out-Null
    }
    if ($opMode -and $opMode -ne $DesiredOpMode) {
        Say "switching WARP operating mode to $DesiredOpMode..."
        Invoke-Warp @("mode", $DesiredOpMode) | Out-Null
    }

    $st = (Invoke-Warp @("status") | Select-Object -First 1 | Out-String)
    if ($st -match "Connected" -and $st -notmatch "Disconnected") {
        Ok "warp tunnel: already connected"
    } else {
        Invoke-Warp @("connect") | Out-Null
        $Connected = $false
        for ($i = 0; $i -lt 10; $i++) {
            Start-Sleep -Seconds 2
            $st = (Invoke-Warp @("status") | Select-Object -First 1 | Out-String)
            if ($st -match "Connected" -and $st -notmatch "Disconnected") {
                $Connected = $true
                break
            }
        }
        if ($Connected) {
            Ok "warp tunnel: connected"
        } else {
            Warn "warp tunnel still connecting - warp-keeper will keep retrying"
        }
    }
}

# ---------------------------------------------------------------- Background Tasks (Logon + Immediate)
# A fresh install/repair starts the lane; a leftover stop marker from a manual
# stop would make the watchdog and dashboard skip recovery.
Remove-Item -LiteralPath (Join-Path $Dest "lane\workers_off.flag") -ErrorAction SilentlyContinue

function Register-BgTask([string]$TaskName, [string]$ScriptFile, [string]$Desc) {
    $ScriptPath = Join-Path $ScriptsDest $ScriptFile
    $Action = New-ScheduledTaskAction -Execute $PywExe -Argument "`"$ScriptPath`""
    $Trigger = New-ScheduledTaskTrigger -AtLogOn -User "$env:USERDOMAIN\$env:USERNAME"
    # A worker that is killed or exits mid-session must come back without a
    # logon or a dashboard click. The repetition starts it again every minute;
    # IgnoreNew makes that a no-op while the live process holds its mutex.
    $Watchdog = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) `
        -RepetitionInterval (New-TimeSpan -Minutes 1) `
        -RepetitionDuration (New-TimeSpan -Days 3650)
    $Settings = New-ScheduledTaskSettingsSet `
        -AllowStartIfOnBatteries `
        -DontStopIfGoingOnBatteries `
        -StartWhenAvailable `
        -ExecutionTimeLimit (New-TimeSpan -Seconds 0) `
        -RestartCount 3 `
        -RestartInterval (New-TimeSpan -Minutes 1) `
        -MultipleInstances IgnoreNew

    try {
        Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue
        Register-ScheduledTask -TaskName $TaskName -Action $Action -Trigger @($Trigger, $Watchdog) -Settings $Settings -Description $Desc -ErrorAction Stop | Out-Null
        Start-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
        return $true
    } catch {
        Warn "ScheduledTask $TaskName registration failed ($_); falling back to Run key + direct spawn"
        $RunKey = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run"
        if (-not (Test-Path -LiteralPath $RunKey)) {
            New-Item -Path $RunKey -Force | Out-Null
        }
        Set-ItemProperty -Path $RunKey -Name $TaskName -Value "`"$PywExe`" `"$ScriptPath`"" -ErrorAction SilentlyContinue
        Start-Process -FilePath $PywExe -ArgumentList "`"$ScriptPath`"" -WindowStyle Hidden -ErrorAction SilentlyContinue
        return $false
    }
}

$tk1 = Register-BgTask -TaskName $TaskKeeper -ScriptFile "warp_keeper.py" -Desc "Switchback - WARP keeper"
$tk2 = Register-BgTask -TaskName $TaskGuard  -ScriptFile "zen_guard.py"  -Desc "Switchback - quota wall auto-rotator"
$tk3 = Register-BgTask -TaskName $TaskWatchdog -ScriptFile "ouc_watchdog.py" -Desc "Switchback - restarts a dead keeper or guard"
$RegResults = @(
    @{ Name = $TaskKeeper; Ok = $tk1 },
    @{ Name = $TaskGuard; Ok = $tk2 },
    @{ Name = $TaskWatchdog; Ok = $tk3 }
)
# Only remove the Run fallback for tasks that actually registered. A failed
# task keeps its Run value so logon still starts that worker.
foreach ($rr in $RegResults) {
    if ($rr.Ok) {
        Remove-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run" -Name $rr.Name -ErrorAction SilentlyContinue
    }
}
$RegisteredTasks = @($RegResults | Where-Object { $_.Ok } | ForEach-Object { $_.Name })
$FallbackTasks = @($RegResults | Where-Object { -not $_.Ok } | ForEach-Object { $_.Name })
if ($RegisteredTasks.Count -gt 0) {
    Ok ("scheduled background tasks registered & started: " + ($RegisteredTasks -join ", "))
}
if ($FallbackTasks.Count -gt 0) {
    Warn ("scheduled task registration failed for " + ($FallbackTasks -join ", ") + "; Run key fallback kept")
}

# ---------------------------------------------------------------- Wire OpenCode Desktop / background service
$ServiceProxyUrl = "http://127.0.0.1:41987"
$ProxyReady = $false
for ($i = 0; $i -lt 10; $i++) {
    try {
        $tcp = New-Object System.Net.Sockets.TcpClient
        $tcp.Connect("127.0.0.1", 41987)
        $tcp.Close()
        $ProxyReady = $true
        break
    } catch {
        Start-Sleep -Milliseconds 500
    }
}
if ($ProxyReady) {
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        # Merge proxy variables into service.json so the background service
        # keeps every other key (password, model, theme, etc.). A damaged file
        # is left untouched instead of being replaced with an empty object.
        $ServiceCfg = Join-Path $env:USERPROFILE ".config\opencode\service.json"
        $cfg = $null
        $cfgValid = $true
        if (Test-Path -LiteralPath $ServiceCfg) {
            try {
                $rawCfg = Get-Content -LiteralPath $ServiceCfg -Raw -ErrorAction Stop
                $cfg = $rawCfg | ConvertFrom-Json -ErrorAction Stop
            } catch {
                $cfgValid = $false
                Warn "service.json is not valid JSON; left unchanged"
            }
            if ($cfgValid -and ($null -eq $cfg -or $cfg -is [array] -or $cfg -is [string] -or $cfg -is [ValueType])) {
                $cfgValid = $false
                Warn "service.json is not a JSON object; left unchanged"
            }
        } else {
            $cfg = [pscustomobject]@{}
        }
        if ($cfgValid) {
            if (-not $cfg.PSObject.Properties["env"] -or $null -eq $cfg.env -or $cfg.env -isnot [pscustomobject]) {
                $cfg | Add-Member -NotePropertyName "env" -NotePropertyValue ([pscustomobject]@{}) -Force
            }
            $EnvValues = @(
                @("HTTPS_PROXY", $ServiceProxyUrl),
                @("HTTP_PROXY", $ServiceProxyUrl),
                @("https_proxy", $ServiceProxyUrl),
                @("http_proxy", $ServiceProxyUrl),
                @("NO_PROXY", "127.0.0.1,localhost,::1"),
                @("no_proxy", "127.0.0.1,localhost,::1")
            )
            foreach ($pair in $EnvValues) {
                $cfg.env | Add-Member -NotePropertyName $pair[0] -NotePropertyValue $pair[1] -Force
            }
            Write-FileTextAtomic -Path $ServiceCfg -Text ($cfg | ConvertTo-Json -Depth 10) -Encoding (New-Object System.Text.UTF8Encoding($false))

            $svcStatus = (& $OcReal service status 2>&1 | Out-String)
            if ($svcStatus -match "http://127\.0\.0\.1") {
                & $OcReal service restart *> $null
            } else {
                & $OcReal service start *> $null
            }
            Ok "OpenCode Desktop & background service wired to WARP lane ($ServiceProxyUrl)"
        }
    } catch {
        Warn "could not configure opencode background service: $_"
    } finally {
        $ErrorActionPreference = $prevEap
    }
} else {
    Warn "service proxy not yet listening on 127.0.0.1:41987 - CLI still works via per-launch zen-lane"
}

# ---------------------------------------------------------------- Wire model traffic to the relay
# The client dials the inference host itself and ignores proxy variables, so
# the provider entry is what actually puts model calls on the selected egress.
try {
    $wireOut = (& $PyExe (Join-Path $ScriptsDest "zen_relay.py") --wire 2>&1 | Out-String).Trim()
    if ($LASTEXITCODE -eq 0) {
        Ok "model traffic wired: $wireOut"
    } else {
        Warn "model relay wiring failed: $wireOut"
    }
} catch {
    Warn "could not wire the model relay: $_"
}

# ---------------------------------------------------------------- Run Doctor
& $PyExe (Join-Path $ScriptsDest "doctor.py")

Write-Host "  Open a NEW terminal window and run:  opencode"
Write-Host "  Manual rotate:  opencode-unlimited-hop    Health check:  opencode-unlimited-doctor"
Write-Host ""
