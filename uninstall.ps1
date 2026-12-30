<#
.SYNOPSIS
    Switchback - clean Windows uninstaller.
#>
[CmdletBinding()]
param()

$ErrorActionPreference = "Continue"

$Brand = "opencode-unlimited"
$Dest = Join-Path $env:LOCALAPPDATA $Brand
$BinDest = Join-Path $Dest "bin"
$ScriptsDest = Join-Path $Dest "scripts"
$LaneDir = Join-Path $Dest "lane"
$TaskKeeper = "OpencodeUnlimited-Keeper"
$TaskGuard = "OpencodeUnlimited-Guard"
$TaskWatchdog = "OpencodeUnlimited-Watchdog"

$Failures = New-Object System.Collections.Generic.List[string]

function Ok([string]$Msg) { Write-Host "  [OK] $Msg" -ForegroundColor Green }
function Warn([string]$Msg) { Write-Host "  [!]  $Msg" -ForegroundColor Yellow }
function Fail([string]$Msg) { Write-Host "  [X]  $Msg" -ForegroundColor Red; $script:Failures.Add($Msg) }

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

function Find-Python {
    foreach ($cmd in @("python.exe", "python")) {
        $found = Get-Command $cmd -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($found -and $found.Source -notlike "*\WindowsApps\*") { return $found.Source }
    }
    $pyLauncher = Get-Command "py.exe" -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($pyLauncher) {
        $resolved = & $pyLauncher.Source -3 -c "import sys; print(sys.executable)" 2>$null
        if ($resolved -and (Test-Path -LiteralPath $resolved)) { return $resolved }
    }
    return $null
}

function Get-LaneWorkerProcesses {
    Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object {
        $_.ProcessId -ne $PID -and
        ($_.Name -ieq "python.exe" -or $_.Name -ieq "pythonw.exe") -and
        $_.CommandLine -and (
            $_.CommandLine -like "*$Brand*warp_keeper.py*" -or
            $_.CommandLine -like "*$Brand*zen_guard.py*" -or
            $_.CommandLine -like "*$Brand*zen_proxy.py*" -or
            $_.CommandLine -like "*$Brand*ouc_watchdog.py*" -or
            $_.CommandLine -like "*--worker keeper*" -or
            $_.CommandLine -like "*--worker guard*" -or
            $_.CommandLine -like "*--worker watchdog*"
        )
    }
}

Write-Host ""
Write-Host "  removing Switchback (Windows)..."
Write-Host ""

# 0. Mark the lane as intentionally stopped before touching tasks or processes
#    so a watchdog tick cannot restart a worker we just killed.
if (Test-Path -LiteralPath $Dest) {
    try {
        $stamp = [string][DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
        Write-FileTextAtomic -Path (Join-Path $LaneDir "workers_off.flag") -Text $stamp -Encoding ([System.Text.Encoding]::ASCII)
    } catch {
        Fail "could not write workers_off.flag: $_"
    }
}

# 1. Stop and remove Scheduled Tasks & HKCU Run entries, then verify they are gone
$TaskProblems = $false
foreach ($tn in @($TaskWatchdog, $TaskGuard, $TaskKeeper)) {
    if (Get-ScheduledTask -TaskName $tn -ErrorAction SilentlyContinue) {
        Stop-ScheduledTask -TaskName $tn -ErrorAction SilentlyContinue
        Unregister-ScheduledTask -TaskName $tn -Confirm:$false -ErrorAction SilentlyContinue
    }
    if (Get-ScheduledTask -TaskName $tn -ErrorAction SilentlyContinue) {
        Fail "scheduled task $tn is still registered (run as administrator)"
        $TaskProblems = $true
    }
    $runValue = $null
    try {
        $runValue = (Get-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run" -Name $tn -ErrorAction SilentlyContinue).$tn
    } catch {}
    if ($runValue) {
        Remove-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run" -Name $tn -ErrorAction SilentlyContinue
        $still = $null
        try {
            $still = (Get-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run" -Name $tn -ErrorAction SilentlyContinue).$tn
        } catch {}
        if ($still) {
            Fail "Run entry $tn is still present"
            $TaskProblems = $true
        }
    }
}
if (-not $TaskProblems) { Ok "background tasks removed" }

# 2. Terminate active worker processes (keeper, guard, watchdog, proxy)
$procs = @(Get-LaneWorkerProcesses)
foreach ($proc in $procs) {
    Stop-Process -Id $proc.ProcessId -Force -ErrorAction SilentlyContinue
}
if ($procs.Count -gt 0) {
    Start-Sleep -Milliseconds 400
    $remaining = @(Get-LaneWorkerProcesses)
    if ($remaining.Count -gt 0) {
        Fail ("background worker process(es) still running: " + (($remaining | ForEach-Object { $_.ProcessId }) -join ", "))
    } else {
        Ok "background workers stopped"
    }
} else {
    Ok "background workers stopped (none running)"
}

# 2b. Restore the client's model provider entry (undo the relay wire)
$PyExe = Find-Python
$RelayScript = Join-Path $ScriptsDest "zen_relay.py"
if (-not (Test-Path -LiteralPath $RelayScript)) {
    $RelayScript = Join-Path $PSScriptRoot "src\zen_relay.py"
}
if ($PyExe -and (Test-Path -LiteralPath $RelayScript)) {
    $unwireOut = (& $PyExe $RelayScript --unwire 2>&1 | Out-String).Trim()
    if ($LASTEXITCODE -eq 0 -and $unwireOut -notmatch "could not|is not valid JSON|is not a JSON object") {
        Ok "model provider restored: $unwireOut"
    } else {
        Fail "model provider could not be restored: $unwireOut"
    }
} elseif (-not $PyExe) {
    Fail "python not found - model provider could not be unwired"
} else {
    Fail "zen_relay.py not found - model provider could not be unwired"
}

# 2c. Unwire OpenCode background service proxy env vars (CLI + service.json)
$OcCandidates = @(
    (Join-Path $env:LOCALAPPDATA "Programs\ai.opencode.desktop\resources\opencode-cli.exe"),
    (Join-Path $env:USERPROFILE ".opencode\bin\opencode.exe"),
    (Join-Path $env:LOCALAPPDATA "opencode\opencode.exe"),
    (Join-Path $env:USERPROFILE ".bun\bin\opencode.exe"),
    (Join-Path $env:APPDATA "npm\opencode.cmd")
)
$OcReal = $OcCandidates | Where-Object { Test-Path $_ } | Select-Object -First 1
if ($OcReal) {
    foreach ($k in @("HTTPS_PROXY", "HTTP_PROXY", "https_proxy", "http_proxy", "NO_PROXY", "no_proxy")) {
        & $OcReal service unset env $k *> $null
    }
    $svcStatus = (& $OcReal service status 2>&1 | Out-String)
    if ($svcStatus -match "http://127\.0\.0\.1") {
        & $OcReal service restart *> $null
    }
    Ok "OpenCode background service restored to direct egress"
}
$ServiceCfg = Join-Path $env:USERPROFILE ".config\opencode\service.json"
if (Test-Path -LiteralPath $ServiceCfg) {
    try {
        $rawSvc = Get-Content -LiteralPath $ServiceCfg -Raw -ErrorAction Stop
        $svcCfg = $rawSvc | ConvertFrom-Json -ErrorAction Stop
        if ($null -eq $svcCfg -or $svcCfg -is [array] -or $svcCfg -is [string] -or $svcCfg -is [ValueType]) {
            throw "service.json is not a JSON object"
        }
        $changedSvc = $false
        if ($svcCfg.PSObject.Properties["env"] -and $null -ne $svcCfg.env) {
            $envObj = $svcCfg.env
            if ($envObj -is [pscustomobject]) {
                foreach ($k in @("HTTPS_PROXY", "HTTP_PROXY", "https_proxy", "http_proxy", "NO_PROXY", "no_proxy")) {
                    if ($envObj.PSObject.Properties[$k]) {
                        $envObj.PSObject.Properties.Remove($k)
                        $changedSvc = $true
                    }
                }
                if ($changedSvc -and @($envObj.PSObject.Properties).Count -eq 0) {
                    $svcCfg.PSObject.Properties.Remove("env")
                }
            }
        }
        if ($changedSvc) {
            Write-FileTextAtomic -Path $ServiceCfg -Text ($svcCfg | ConvertTo-Json -Depth 10) -Encoding (New-Object System.Text.UTF8Encoding($false))
        }
    } catch {
        Fail "service.json could not be cleaned: $_"
    }
}

# 3. Remove firewall rules if present
$FwShow = netsh advfirewall firewall show rule name=OUC_LEAKGUARD_CLI 2>&1
if ($LASTEXITCODE -eq 0 -and ($FwShow -match "OUC_LEAKGUARD_CLI")) {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $p = New-Object Security.Principal.WindowsPrincipal($id)
    if ($p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        netsh advfirewall firewall delete rule name=OUC_LEAKGUARD_CLI | Out-Null
        if ($LASTEXITCODE -eq 0) {
            Ok "firewall kill-switch removed"
        } else {
            Fail "OUC_LEAKGUARD_CLI firewall rule could not be removed"
        }
    } else {
        Fail "OUC_LEAKGUARD_CLI firewall rule exists - re-run uninstall.bat as Administrator to remove it"
    }
}
$FwDesktopShow = netsh advfirewall firewall show rule name=OUC_LEAKGUARD_DESKTOP 2>&1
if ($LASTEXITCODE -eq 0 -and ($FwDesktopShow -match "OUC_LEAKGUARD_DESKTOP")) {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $p = New-Object Security.Principal.WindowsPrincipal($id)
    if ($p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        netsh advfirewall firewall delete rule name=OUC_LEAKGUARD_DESKTOP | Out-Null
        if ($LASTEXITCODE -eq 0) {
            Ok "firewall desktop kill-switch removed"
        } else {
            Fail "OUC_LEAKGUARD_DESKTOP firewall rule could not be removed"
        }
    } else {
        Fail "OUC_LEAKGUARD_DESKTOP firewall rule exists - re-run uninstall.bat as Administrator to remove it"
    }
}

# 4. Remove from User PATH and verify
$UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
if ($UserPath) {
    $Cleaned = ($UserPath -split ";" | Where-Object { $_ -and ($_.TrimEnd("\") -ine $BinDest.TrimEnd("\")) }) -join ";"
    [Environment]::SetEnvironmentVariable("Path", $Cleaned, "User")
    $VerifyPath = [Environment]::GetEnvironmentVariable("Path", "User")
    $stillOnPath = @(($VerifyPath -split ";") | Where-Object { $_ -and ($_.TrimEnd("\") -ine $BinDest.TrimEnd("\")) })
    if ($stillOnPath.Count -gt 0) {
        Fail "could not remove $BinDest from User PATH"
    } else {
        Ok "removed $BinDest from User PATH"
    }
}

# 5. Disconnect WARP
$WarpCandidates = @(
    "C:\Program Files\Cloudflare\Cloudflare WARP\warp-cli.exe",
    "C:\Program Files (x86)\Cloudflare\Cloudflare WARP\warp-cli.exe",
    (Join-Path $env:LOCALAPPDATA "Cloudflare\Cloudflare WARP\warp-cli.exe")
)
$WarpBin = $WarpCandidates | Where-Object { Test-Path $_ } | Select-Object -First 1
if ($WarpBin) {
    & $WarpBin disconnect *> $null
    if ($LASTEXITCODE -eq 0) {
        Ok "warp tunnel disconnected (package left installed)"
    } else {
        Warn "warp-cli disconnect returned $LASTEXITCODE (tunnel may already be disconnected)"
    }
}

# 6. Remove shortcuts, staged updates, then delete local app data directory
$ShortcutPaths = @(
    (Join-Path ([Environment]::GetFolderPath("Desktop")) "Switchback.lnk"),
    (Join-Path ([Environment]::GetFolderPath("Programs")) "Switchback.lnk")
)
foreach ($lnk in $ShortcutPaths) {
    if (Test-Path -LiteralPath $lnk) {
        Remove-Item -LiteralPath $lnk -Force -ErrorAction SilentlyContinue
        if (Test-Path -LiteralPath $lnk) {
            Fail "could not remove shortcut $lnk"
        } else {
            Ok "removed shortcut $lnk"
        }
    }
}
$UpdatesDir = Join-Path $Dest "updates"
if (Test-Path -LiteralPath $UpdatesDir) {
    Remove-Item -LiteralPath $UpdatesDir -Recurse -Force -ErrorAction SilentlyContinue
    if (Test-Path -LiteralPath $UpdatesDir) {
        Warn "could not fully remove $UpdatesDir"
    } else {
        Ok "removed staged updates"
    }
}
if (Test-Path -LiteralPath $Dest) {
    Remove-Item -LiteralPath $Dest -Recurse -Force -ErrorAction SilentlyContinue
    if (Test-Path -LiteralPath $Dest) {
        Fail "could not remove $Dest (close OpenCode, then re-run uninstall.bat as Administrator)"
    } else {
        Ok "removed $Dest"
    }
}

Write-Host ""
if ($Failures.Count -gt 0) {
    Write-Host "  [X] uninstall incomplete; the following steps failed:" -ForegroundColor Red
    foreach ($f in $Failures) {
        Write-Host "      - $f" -ForegroundColor Red
    }
    Write-Host ""
    exit 1
}
Ok "gone. OpenCode itself and your sessions are untouched."
Write-Host ""
exit 0
