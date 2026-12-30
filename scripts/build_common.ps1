<#
.SYNOPSIS
    Shared helpers for building and publishing the Switchback executables.
#>

function Get-OucProjectVersion {
    param([Parameter(Mandatory)][string]$Root)

    $versionFile = Join-Path $Root "VERSION"
    if (-not (Test-Path -LiteralPath $versionFile)) {
        throw "VERSION file is missing next to the build script: $versionFile"
    }
    $version = (Get-Content -LiteralPath $versionFile -Raw).Trim()
    if (-not $version) {
        throw "VERSION file is empty: $versionFile"
    }
    return $version
}

function Get-OucGitCommit {
    param(
        [Parameter(Mandatory)][string]$Root,
        [int]$Length = 12
    )

    try {
        $output = & git -C $Root rev-parse "--short=$Length" HEAD 2>$null
        if ($LASTEXITCODE -eq 0 -and $output) {
            return ([string]($output | Select-Object -First 1)).Trim()
        }
    } catch {
    }
    return ""
}

function Test-OucGitDirty {
    param([Parameter(Mandatory)][string]$Root)

    try {
        $output = @(& git -C $Root status --porcelain 2>$null)
        return ($LASTEXITCODE -eq 0 -and $output.Count -gt 0)
    } catch {
        return $false
    }
}

function Get-OucDevVersion {
    param([Parameter(Mandatory)][string]$Root)

    # Local baseline builds intentionally ignore release VERSION files. The
    # identity is a non-publishable dev prerelease derived from git HEAD.
    $commit = Get-OucGitCommit -Root $Root
    if (-not $commit) {
        $commit = "local"
    }
    # A short SHA made only of digits is a valid SemVer numeric identifier, but
    # one with a leading zero is not. Prefixing it keeps the dev version valid.
    if ($commit -match '^[0-9]+$') {
        $commit = "g$commit"
    }
    $version = "0.0.0-dev.$commit"
    if (Test-OucGitDirty -Root $Root) {
        $version = "$version.dirty"
    }
    return $version
}

function New-OucBuildInfoFile {
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$Root,
        [Parameter(Mandatory)][string]$Version,
        [string]$Channel = "stable",
        [ValidateSet("release", "dev")][string]$BuildKind = "release",
        [int]$StateSchema = 1,
        [string]$Commit = "",
        [string]$BuiltAt = ""
    )

    $channels = @("stable", "beta")
    if ($channels -notcontains $Channel) {
        throw "Unknown release channel '$Channel'; expected stable or beta."
    }
    if ($StateSchema -lt 1) {
        throw "State schema must be at least 1."
    }
    if ($Version -notmatch '^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$') {
        throw "Version '$Version' is not a valid SemVer string."
    }
    if (-not $Commit) {
        $Commit = Get-OucGitCommit -Root $Root
    }
    if (-not $BuiltAt) {
        $BuiltAt = [DateTime]::UtcNow.ToString("yyyy-MM-ddTHH:mm:ss") + "Z"
    }
    # Write the JSON directly instead of importing src/versioning.py: importing
    # it reads the repository's release VERSION/build_info.json, and the dev
    # builder must not depend on or touch release identity files. Keep the field
    # order and types in sync with versioning.BuildInfo.to_dict().
    $payload = [ordered]@{
        version = $Version
        channel = $Channel
        state_schema = $StateSchema
        build_kind = $BuildKind
        built_at = $BuiltAt
    }
    if ($Commit) {
        $payload["git_commit"] = $Commit
    }
    $json = ($payload | ConvertTo-Json -Depth 3) + "`n"
    [IO.File]::WriteAllText(
        $Path,
        $json,
        (New-Object System.Text.UTF8Encoding($false))
    )
}

function New-OucVersionFile {
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$ExeName,
        [string]$Description = "Switchback",
        [string]$ProductName = "Switchback",
        [string]$Company = "Avatar",
        [string]$Version = "0.0.1"
    )

    # Windows fixed-version fields are numeric; SemVer prerelease/build labels
    # still go into FileVersion/ProductVersion as text.
    $numeric = ($Version -split "[-+]", 2)[0]
    $parts = @($numeric.Split(".") | ForEach-Object { [int]$_ })
    if ($parts.Count -lt 3) {
        throw "Version '$Version' must be SemVer major.minor.patch."
    }
    while ($parts.Count -lt 4) { $parts += 0 }
    $tuple = "(" + ($parts[0..3] -join ", ") + ")"
    $internal = [IO.Path]::GetFileNameWithoutExtension($ExeName)

    # PyInstaller reads this file with eval(), so it must be a VSVersionInfo
    # expression rather than .rc syntax.
    $lit = {
        param([string]$value)
        $value.Replace("\", "\\").Replace("'", "\'")
    }

    $content = @"
# UTF-8
VSVersionInfo(
  ffi=FixedFileInfo(
    filevers=$tuple,
    prodvers=$tuple,
    mask=0x3f,
    flags=0x0,
    OS=0x40004,
    fileType=0x1,
    subtype=0x0,
    date=(0, 0)
  ),
  kids=[
    StringFileInfo([
      StringTable(
        '040904B0',
        [StringStruct('CompanyName', '$(& $lit $Company)'),
         StringStruct('FileDescription', '$(& $lit $Description)'),
         StringStruct('FileVersion', '$(& $lit $Version)'),
         StringStruct('InternalName', '$(& $lit $internal)'),
         StringStruct('OriginalFilename', '$(& $lit $ExeName)'),
         StringStruct('ProductName', '$(& $lit $ProductName)'),
         StringStruct('ProductVersion', '$(& $lit $Version)')])
    ]),
    VarFileInfo([VarStruct('Translation', [1033, 1200])])
  ]
)
"@

    [IO.File]::WriteAllText(
        $Path,
        $content,
        (New-Object System.Text.UTF8Encoding($false))
    )
}

function Invoke-OucCodeSign {
    param([Parameter(Mandatory)][string]$Path)

    $signtool = Get-Command signtool.exe -ErrorAction SilentlyContinue |
        Select-Object -First 1 -ExpandProperty Source
    if (-not $signtool) {
        if ($env:OUC_SIGN_PFX -or $env:OUC_SIGN_THUMBPRINT) {
            Write-Warning "signtool.exe not found; skipping code signing."
        }
        return $false
    }

    if ($env:OUC_SIGN_PFX) {
        $signArgs = @("sign", "/fd", "SHA256", "/f", $env:OUC_SIGN_PFX)
        if ($env:OUC_SIGN_PASSWORD) {
            $signArgs += @("/p", $env:OUC_SIGN_PASSWORD)
        }
        $signArgs += @(
            "/tr", "http://timestamp.digicert.com", "/td", "SHA256", $Path
        )
    } elseif ($env:OUC_SIGN_THUMBPRINT) {
        $signArgs = @(
            "sign", "/fd", "SHA256",
            "/sha1", $env:OUC_SIGN_THUMBPRINT,
            "/tr", "http://timestamp.digicert.com",
            "/td", "SHA256",
            $Path
        )
    } else {
        Write-Host "Code signing skipped (set OUC_SIGN_PFX or OUC_SIGN_THUMBPRINT to sign)."
        return $false
    }

    & $signtool @signArgs
    if ($LASTEXITCODE -ne 0) {
        throw "signtool failed with exit code $LASTEXITCODE"
    }
    return $true
}

function Publish-OucExe {
    param(
        [Parameter(Mandatory)][string]$BuiltExe,
        [Parameter(Mandatory)][string]$TargetExe,
        [int]$Attempts = 60
    )

    if (-not (Test-Path $BuiltExe)) {
        throw "Built executable is missing: $BuiltExe"
    }

    $targetDir = Split-Path -Parent $TargetExe
    New-Item -ItemType Directory -Force -Path $targetDir | Out-Null

    # Stage next to the target so the final swap stays on one volume.
    $staged = "$TargetExe.new"
    Copy-Item -Path $BuiltExe -Destination $staged -Force

    $lastError = ""
    for ($attempt = 1; $attempt -le $Attempts; $attempt++) {
        try {
            if (Test-Path $TargetExe) {
                # [NullString]::Value passes a real null backup path; a PowerShell
                # $null becomes "" and File.Replace rejects it as an illegal path.
                [IO.File]::Replace($staged, $TargetExe, [NullString]::Value)
            } else {
                [IO.File]::Move($staged, $TargetExe)
            }
            return
        } catch {
            $lastError = $_.Exception.Message
            if (-not (Test-Path $staged)) {
                throw "Publishing stopped because the staged executable disappeared. Build again."
            }
            if ($attempt -eq $Attempts) {
                Remove-Item $staged -Force -ErrorAction SilentlyContinue
                throw "Cannot replace ${TargetExe}: $lastError Close the running app and build again."
            }
            Start-Sleep -Milliseconds 750
        }
    }
}

function Build-OucExecutable {
    <#
    .SYNOPSIS
        Builds one Windows GUI executable with a shared PyInstaller recipe.

    .DESCRIPTION
        The caller supplies the version and build kind. Release metadata,
        VERSION files, and build_info.json are generated inside a temporary
        work directory; neither the repository VERSION nor root build_info.json
        is modified here.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Root,
        [Parameter(Mandatory)][string]$SrcDir,
        [Parameter(Mandatory)][string]$ExeName,
        [Parameter(Mandatory)][string]$Description,
        [Parameter(Mandatory)][string]$Version,
        [ValidateSet("stable", "beta")][string]$Channel = "stable",
        [ValidateSet("release", "dev")][string]$BuildKind = "release",
        [int]$StateSchema = 1,
        [Parameter(Mandatory)][string]$OutputExe
    )

    if (-not (Test-Path -LiteralPath (Join-Path $SrcDir "avatar_ui.py"))) {
        throw "Source directory does not contain avatar_ui.py: $SrcDir"
    }
    $pyinstaller = Get-Command pyinstaller.exe -ErrorAction SilentlyContinue |
        Select-Object -First 1 -ExpandProperty Source
    if (-not $pyinstaller) {
        throw "pyinstaller.exe not found in PATH."
    }

    $specWork = Join-Path $env:TEMP (
        "ouc-build-" + $ExeName + "-" + [Guid]::NewGuid().ToString("N")
    )
    $stageDir = Join-Path $specWork "dist"
    $result = $null
    try {
        New-Item -ItemType Directory -Force -Path $specWork, $stageDir | Out-Null

        # Dynamically locate webview, pythonnet, and clr_loader packages.
        $webviewDir = (& python -c "import webview, os; print(os.path.dirname(webview.__file__))" 2>$null | Select-Object -Last 1)
        if ($LASTEXITCODE -ne 0 -or -not $webviewDir) {
            throw "Python package 'webview' is not importable."
        }
        $webviewDir = ([string]$webviewDir).Trim()
        $pythonnetDir = (& python -c "import pythonnet, os; print(os.path.dirname(pythonnet.__file__))" 2>$null | Select-Object -Last 1)
        if ($LASTEXITCODE -ne 0 -or -not $pythonnetDir) {
            throw "Python package 'pythonnet' is not importable."
        }
        $pythonnetDir = ([string]$pythonnetDir).Trim()
        $clrLoaderDir = (& python -c "import clr_loader, os; print(os.path.dirname(clr_loader.__file__))" 2>$null | Select-Object -Last 1)
        if ($LASTEXITCODE -ne 0 -or -not $clrLoaderDir) {
            throw "Python package 'clr_loader' is not importable."
        }
        $clrLoaderDir = ([string]$clrLoaderDir).Trim()

        $wvHooks = Join-Path $webviewDir "__pyinstaller"
        $pnHooks = Join-Path $pythonnetDir "_pyinstaller"

        $excludes = @(
            "torch", "torchvision", "ultralytics", "cv2", "numpy", "pandas", "scipy",
            "matplotlib", "scikit-learn", "sklearn", "sympy", "pyarrow", "polars",
            "streamlit", "selenium", "frida", "PIL", "yfinance", "sqlalchemy",
            "uvicorn", "starlette", "Flask", "altair", "plotly", "networkx",
            "webview.platforms.android", "webview.platforms.gtk", "webview.platforms.qt", "webview.platforms.cocoa"
        )

        $iconPath = Join-Path $SrcDir "assets\avatar.ico"
        if (-not (Test-Path -LiteralPath $iconPath)) {
            $iconPath = Join-Path $Root "windows\assets\avatar.ico"
        }
        if (-not (Test-Path -LiteralPath $iconPath)) {
            throw "Application icon not found: $iconPath"
        }

        $versionFilePath = Join-Path $specWork "VERSION"
        [IO.File]::WriteAllText(
            $versionFilePath,
            "$Version`n",
            (New-Object System.Text.UTF8Encoding($false))
        )
        $versionFile = Join-Path $specWork "version_$ExeName.txt"
        New-OucVersionFile -Path $versionFile -ExeName "$ExeName.exe" `
            -Description $Description -Version $Version

        $buildInfoFile = Join-Path $specWork "build_info.json"
        $buildCommit = Get-OucGitCommit -Root $Root
        $builtAt = [DateTime]::UtcNow.ToString("yyyy-MM-ddTHH:mm:ss") + "Z"
        New-OucBuildInfoFile -Path $buildInfoFile -Root $Root -Version $Version `
            -Channel $Channel -BuildKind $BuildKind -StateSchema $StateSchema `
            -Commit $buildCommit -BuiltAt $builtAt
        # Rebuild the result from strings instead of Get-Content | ConvertFrom-Json:
        # Windows PowerShell 5.1 turns the ISO built_at into a DateTime, and
        # stringifying that later emits a locale-formatted timestamp.
        $buildInfo = [pscustomobject]@{
            version = $Version
            channel = $Channel
            state_schema = $StateSchema
            build_kind = $BuildKind
            built_at = $builtAt
        }
        if ($buildCommit) {
            $buildInfo | Add-Member -NotePropertyName "git_commit" -NotePropertyValue $buildCommit
        }

        $argsList = @(
            "--noconfirm",
            "--clean",
            "--onefile",
            "--windowed",
            "--noupx",
            "--name", $ExeName,
            "--icon", $iconPath,
            "--version-file", $versionFile,
            "--distpath", $stageDir,
            "--workpath", (Join-Path $specWork "work"),
            "--specpath", $specWork,
            "--paths", $SrcDir,
            "--collect-all", "webview",
            "--collect-all", "pythonnet",
            "--collect-all", "clr_loader",
            "--add-data", ((Join-Path $SrcDir "ui\index.html") + ";src\ui"),
            "--add-data", ((Join-Path $SrcDir "ui\index.html") + ";windows\ui"),
            "--add-data", ((Join-Path $SrcDir "ui\index.html") + ";ui"),
            "--add-data", ((Join-Path $SrcDir "assets\avatar.ico") + ";src\assets"),
            "--add-data", ((Join-Path $SrcDir "assets\avatar.ico") + ";windows\assets"),
            "--add-data", ((Join-Path $SrcDir "assets\avatar.ico") + ";assets"),
            "--add-data", ((Join-Path $SrcDir "*.py") + ";src"),
            "--add-data", ((Join-Path $SrcDir "*.py") + ";windows"),
            "--add-data", ($versionFilePath + ";."),
            "--add-data", ($buildInfoFile + ";."),
            "--add-data", ((Join-Path $webviewDir "lib") + ";webview\lib"),
            "--add-data", ((Join-Path $webviewDir "js") + ";webview\js"),
            "--add-data", ((Join-Path $webviewDir "lib\runtimes") + ";runtimes"),
            "--add-data", ((Join-Path $webviewDir "lib\Microsoft.Web.WebView2.Core.dll") + ";."),
            "--add-data", ((Join-Path $webviewDir "lib\Microsoft.Web.WebView2.WinForms.dll") + ";."),
            "--add-data", ((Join-Path $webviewDir "lib\WebBrowserInterop.x64.dll") + ";."),
            "--add-data", ((Join-Path $webviewDir "lib\runtimes\win-x64\native\WebView2Loader.dll") + ";."),
            "--hidden-import", "webview",
            "--hidden-import", "webview.platforms.winforms",
            "--hidden-import", "webview.platforms.edgechromium",
            "--hidden-import", "clr",
            "--hidden-import", "pythonnet",
            "--hidden-import", "clr_loader",
            "--hidden-import", "bottle",
            "--hidden-import", "psutil",
            "--hidden-import", "ouc_common",
            "--hidden-import", "ouc_firewall",
            "--hidden-import", "edge_pool",
            "--hidden-import", "zen_proxy",
            "--hidden-import", "zen_relay",
            "--hidden-import", "zen_lane",
            "--hidden-import", "ouc_watchdog",
            "--hidden-import", "warp_keeper",
            "--hidden-import", "zen_guard",
            "--hidden-import", "zen_hop",
            "--hidden-import", "doctor",
            "--hidden-import", "tor_manager",
            "--hidden-import", "proxy_chain",
            "--hidden-import", "clean_endpoint",
            "--hidden-import", "auto_resume",
            "--hidden-import", "desktop_brand",
            "--hidden-import", "versioning",
            "--hidden-import", "update_trust",
            "--hidden-import", "updater"
        )

        if (Test-Path -LiteralPath $wvHooks) {
            $argsList += @("--additional-hooks-dir", $wvHooks)
        }
        if (Test-Path -LiteralPath $pnHooks) {
            $argsList += @("--additional-hooks-dir", $pnHooks)
        }
        foreach ($ex in $excludes) {
            $argsList += @("--exclude-module", $ex)
        }
        $argsList += (Join-Path $SrcDir "avatar_ui.py")

        Write-Host "Building $ExeName.exe ($Version, $BuildKind)..." -ForegroundColor Cyan
        # Keep PyInstaller's console output visible without polluting the
        # function's success-stream return value (the result object).
        & $pyinstaller @argsList | Out-Host
        if ($LASTEXITCODE -ne 0) {
            throw "PyInstaller exited with code $LASTEXITCODE"
        }

        $builtExe = Join-Path $stageDir "$ExeName.exe"
        if (-not (Test-Path -LiteralPath $builtExe)) {
            throw "Expected output executable missing: $builtExe"
        }

        Invoke-OucCodeSign -Path $builtExe | Out-Null
        Publish-OucExe -BuiltExe $builtExe -TargetExe $OutputExe

        $finalItem = Get-Item -LiteralPath $OutputExe
        $result = [pscustomobject]@{
            ExePath = $finalItem.FullName
            Version = $Version
            Channel = $Channel
            BuildKind = $BuildKind
            StateSchema = $StateSchema
            BuildInfo = $buildInfo
            SizeBytes = $finalItem.Length
        }
    } finally {
        if (Test-Path -LiteralPath $specWork) {
            Remove-Item -LiteralPath $specWork -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
    return $result
}
