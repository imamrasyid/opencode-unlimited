<#
.SYNOPSIS
    Interactive Switchback release wizard: preflight, release build, offline
    bundle/manifest/sign package, confirmation, and GitHub publication.
.DESCRIPTION
    Releases are built from VERSION into dist\release\Switchback.exe without
    overwriting the root baseline Switchback.exe. The wizard never commits or
    pushes git history. Publishing requires an explicit default-No confirmation
    and can be retried with -PublishOnly without rebuilding.
#>
[CmdletBinding()]
param(
    [switch]$SkipTests,
    [switch]$PublishOnly,
    [string]$NotesFile = ""
)

$ErrorActionPreference = "Stop"
$Root = $PSScriptRoot
if ($Root) {
    $Root = Split-Path -Parent $Root
} else {
    $Root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
}

. (Join-Path $Root "scripts\build_common.ps1")

function Invoke-Tool {
    param(
        [Parameter(Mandatory)][string]$FilePath,
        [Parameter(Mandatory)][string[]]$Arguments,
        [Parameter(Mandatory)][string]$Label
    )

    $previous = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        & $FilePath @Arguments | Out-Host
        $code = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $previous
    }
    if ($code -ne 0) {
        throw "$Label failed (exit code $code)."
    }
}

function Invoke-ToolCapture {
    param(
        [Parameter(Mandatory)][string]$FilePath,
        [Parameter(Mandatory)][string[]]$Arguments
    )

    $previous = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        $lines = @(& $FilePath @Arguments 2>&1)
        $code = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $previous
    }
    $allLines = New-Object System.Collections.Generic.List[string]
    $stdoutLines = New-Object System.Collections.Generic.List[string]
    foreach ($item in $lines) {
        $text = $item.ToString()
        $allLines.Add($text)
        if ($item -isnot [System.Management.Automation.ErrorRecord]) {
            $stdoutLines.Add($text)
        }
    }
    return [pscustomobject]@{
        ExitCode = $code
        Output = (($allLines -join "`n").Trim())
        StdOut = (($stdoutLines -join "`n").Trim())
    }
}

function Get-GitHubReleaseInfo {
    param(
        [Parameter(Mandatory)][string]$Repo,
        [Parameter(Mandatory)][string]$Tag
    )

    $result = Invoke-ToolCapture "gh" @(
        "release", "view", $Tag,
        "--repo", $Repo,
        "--json", "isDraft,targetCommitish"
    )
    if ($result.ExitCode -ne 0) {
        if ($result.Output -match '(?i)not found') {
            return $null
        }
        throw "Cannot query GitHub release ${Tag}: $($result.Output)"
    }
    if (-not $result.StdOut) {
        throw "GitHub CLI returned no data for release ${Tag}."
    }
    try {
        return $result.StdOut | ConvertFrom-Json
    } catch {
        throw "Cannot parse gh release view output for ${Tag}: $($_.Exception.Message)"
    }
}

function Invoke-GitHubUploadWithRetry {
    param(
        [Parameter(Mandatory)][string]$Repo,
        [Parameter(Mandatory)][string]$Tag,
        [Parameter(Mandatory)][string]$AssetPath,
        [int]$Attempts = 5
    )

    $name = Split-Path -Leaf $AssetPath
    for ($attempt = 1; $attempt -le $Attempts; $attempt++) {
        try {
            Write-Host "  Uploading $name ($attempt/$Attempts)..." -ForegroundColor DarkGray
            Invoke-Tool "gh" @(
                "release", "upload", $Tag, $AssetPath,
                "--repo", $Repo, "--clobber"
            ) "gh release upload $Tag"
            return
        } catch {
            if ($attempt -ge $Attempts) {
                throw "Uploading $name failed after $Attempts attempts: $($_.Exception.Message) Draft release $Tag was kept; check the connection and run scripts\release.ps1 -PublishOnly to resume."
            }
            $delay = [Math]::Min(30, 5 * $attempt)
            Write-Warning "Upload of $name failed: $($_.Exception.Message). Retrying in $delay seconds..."
            Start-Sleep -Seconds $delay
        }
    }
}

function Get-FileSha256 {
    param([Parameter(Mandatory)][string]$Path)
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

function Get-ReleaseGitHubRepo {
    param([Parameter(Mandatory)][string]$RootDir)

    $result = Invoke-ToolCapture "git" @("-C", $RootDir, "remote", "get-url", "origin")
    if ($result.ExitCode -ne 0) {
        throw "Cannot read git origin remote: $($result.Output)"
    }
    $url = $result.StdOut.Trim()
    if ($url -notmatch 'github\.com[:/]([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?/?$') {
        throw "Git origin remote is not a GitHub repository: $url"
    }
    return "$($Matches[1])/$($Matches[2])"
}

function Get-ExeVersionSummary {
    param([Parameter(Mandatory)][string]$ExePath)

    if (-not (Test-Path -LiteralPath $ExePath -PathType Leaf)) {
        throw "Release executable not found: $ExePath"
    }
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $ExePath
    $psi.Arguments = "--version"
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.CreateNoWindow = $true
    $proc = [System.Diagnostics.Process]::Start($psi)
    $stdout = $proc.StandardOutput.ReadToEnd()
    $stderr = $proc.StandardError.ReadToEnd()
    $proc.WaitForExit()
    if ($proc.ExitCode -ne 0) {
        throw "Switchback.exe --version failed (exit $($proc.ExitCode)): $($stderr.Trim())"
    }
    $lines = @($stdout -split '\r?\n' | Where-Object { $_.Trim() })
    if ($lines.Count -eq 0) {
        throw "Switchback.exe --version produced no output."
    }
    return $lines[0].Trim()
}

function Write-ReleaseNotesFile {
    param(
        [Parameter(Mandatory)][string]$ReleaseDir,
        [Parameter(Mandatory)][string]$Version,
        [Parameter(Mandatory)][string]$Text
    )

    $text = $Text.Trim()
    if (-not $text) {
        throw "Release notes cannot be empty."
    }
    $target = Join-Path $ReleaseDir "notes-v$Version.md"
    [IO.File]::WriteAllText(
        $target,
        $text + "`n",
        (New-Object System.Text.UTF8Encoding($false))
    )
    return $target
}

function Read-ProvidedReleaseNotes {
    param(
        [Parameter(Mandatory)][string]$RootDir,
        [Parameter(Mandatory)][string]$ProvidedPath
    )

    $candidate = $ProvidedPath
    if (-not [IO.Path]::IsPathRooted($candidate)) {
        $fromCwd = Join-Path (Get-Location).Path $candidate
        if (Test-Path -LiteralPath $fromCwd -PathType Leaf) {
            $candidate = $fromCwd
        } else {
            $candidate = Join-Path $RootDir $candidate
        }
    }
    if (-not (Test-Path -LiteralPath $candidate -PathType Leaf)) {
        throw "Release notes file not found: $ProvidedPath"
    }
    $text = (Get-Content -LiteralPath $candidate -Raw -Encoding UTF8).Trim()
    if (-not $text) {
        throw "Release notes file is empty: $ProvidedPath"
    }
    return $text
}

function Resolve-ReleaseNotes {
    param(
        [Parameter(Mandatory)][string]$RootDir,
        [Parameter(Mandatory)][string]$ReleaseDir,
        [Parameter(Mandatory)][string]$Version,
        [string]$ProvidedPath = ""
    )

    if ($ProvidedPath) {
        $text = Read-ProvidedReleaseNotes -RootDir $RootDir -ProvidedPath $ProvidedPath
        return Write-ReleaseNotesFile -ReleaseDir $ReleaseDir -Version $Version -Text $text
    }
    $existingPath = Join-Path $ReleaseDir "notes-v$Version.md"
    if (Test-Path -LiteralPath $existingPath -PathType Leaf) {
        $existing = (Get-Content -LiteralPath $existingPath -Raw -Encoding UTF8).Trim()
        if ($existing) {
            Write-Host "Existing release notes:" -ForegroundColor Yellow
            Write-Host $existing
            $answer = Read-Host "Use these release notes? [Y/n]"
            if ($answer -notmatch '^\s*n(o)?\s*$') {
                return $existingPath
            }
        }
    }
    Write-Host "Enter release notes. Finish with a single '.' on its own line." -ForegroundColor Yellow
    Write-Host "(Use -NotesFile <path> on the command line to read a file instead.)" -ForegroundColor DarkGray
    $lines = New-Object System.Collections.Generic.List[string]
    while ($true) {
        $line = Read-Host ">"
        if ($line -eq ".") {
            break
        }
        $lines.Add([string]$line)
    }
    $text = ($lines -join "`n").Trim()
    return Write-ReleaseNotesFile -ReleaseDir $ReleaseDir -Version $Version -Text $text
}

function Test-ReleaseChecksums {
    param(
        [Parameter(Mandatory)][string]$ChecksumPath,
        [Parameter(Mandatory)][string]$ReleaseDir
    )

    $lines = @(Get-Content -LiteralPath $ChecksumPath -Encoding UTF8)
    if ($lines.Count -eq 0) {
        throw "SHA256SUMS is empty: $ChecksumPath"
    }
    $checked = 0
    foreach ($line in $lines) {
        if ([string]::IsNullOrWhiteSpace($line)) {
            continue
        }
        if ($line -notmatch '^([0-9a-fA-F]{64})  (.+)$') {
            throw "Invalid SHA256SUMS line: $line"
        }
        $expected = $Matches[1].ToLowerInvariant()
        $name = $Matches[2].Trim()
        if (-not $name -or $name -eq "." -or $name -eq ".." -or $name -match '[\\/]') {
            throw "Unsafe file name in SHA256SUMS: $name"
        }
        $target = Join-Path $ReleaseDir $name
        if (-not (Test-Path -LiteralPath $target -PathType Leaf)) {
            throw "SHA256SUMS references a missing file: $name"
        }
        $actual = Get-FileSha256 -Path $target
        if ($actual -ne $expected) {
            throw "SHA-256 mismatch for ${name}: SHA256SUMS has $expected, file has $actual."
        }
        $checked += 1
    }
    if ($checked -eq 0) {
        throw "SHA256SUMS has no entries: $ChecksumPath"
    }
}

function Get-ArtifactRows {
    param([Parameter(Mandatory)][string[]]$Paths)

    $rows = @()
    foreach ($path in $Paths) {
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
            throw "Missing release artifact: $path"
        }
        $item = Get-Item -LiteralPath $path
        $rows += [pscustomobject]@{
            Artifact = $item.Name
            SizeBytes = $item.Length
            SHA256 = Get-FileSha256 -Path $item.FullName
        }
    }
    return $rows
}

function Show-ArtifactTable {
    param([Parameter(Mandatory)][object[]]$Rows)

    Write-Host "`nRelease artifacts:" -ForegroundColor Cyan
    $Rows | Format-Table -AutoSize Artifact, SizeBytes, SHA256 |
        Out-String -Width 220 |
        Write-Host
}

function Publish-GitHubRelease {
    param(
        [Parameter(Mandatory)][string]$Repo,
        [Parameter(Mandatory)][string]$Version,
        [Parameter(Mandatory)][string]$Commit,
        [Parameter(Mandatory)][string]$NotesPath,
        [Parameter(Mandatory)][string[]]$Assets,
        [switch]$AllowExisting
    )

    $tag = "v$Version"
    $existing = Get-GitHubReleaseInfo -Repo $Repo -Tag $tag
    $isDraft = $false
    if ($null -eq $existing) {
        Write-Host "Creating draft release $tag..." -ForegroundColor Cyan
        $createArgs = @(
            "release", "create", $tag,
            "--repo", $Repo,
            "--title", "Switchback v$Version",
            "--notes-file", $NotesPath,
            "--target", $Commit,
            "--draft"
        )
        Invoke-Tool "gh" $createArgs "gh release create $tag"
        $isDraft = $true
    } else {
        $isDraft = [bool]$existing.isDraft
        if (-not $AllowExisting) {
            if ($isDraft) {
                throw "A draft GitHub release $tag already exists. Delete it first with 'gh release delete $tag --repo $Repo --yes', or resume with -PublishOnly if its artifacts match HEAD."
            }
            throw "GitHub release $tag already exists. Use -PublishOnly to retry uploading artifacts without rebuilding."
        }
        if ($isDraft) {
            $draftTarget = [string]$existing.targetCommitish
            if ($draftTarget -and $draftTarget -ne $Commit) {
                throw "GitHub draft release $tag targets commit $draftTarget, but HEAD is $Commit. Delete the stale draft and rebuild before publishing."
            }
            Write-Host "Resuming draft release $tag..." -ForegroundColor Yellow
        } else {
            Write-Host "GitHub release $tag exists; updating assets..." -ForegroundColor Yellow
        }
    }

    foreach ($asset in $Assets) {
        Invoke-GitHubUploadWithRetry -Repo $Repo -Tag $tag -AssetPath $asset
    }

    if ($isDraft) {
        Write-Host "Publishing release $tag..." -ForegroundColor Cyan
        Invoke-Tool "gh" @(
            "release", "edit", $tag,
            "--repo", $Repo,
            "--title", "Switchback v$Version",
            "--notes-file", $NotesPath,
            "--draft=false",
            "--latest"
        ) "gh release edit $tag"
    }
}

function Wait-ReleaseManifest {
    param(
        [Parameter(Mandatory)][string]$Repo,
        [Parameter(Mandatory)][string]$Version,
        [Parameter(Mandatory)][string]$LocalManifestPath,
        [Parameter(Mandatory)][string]$ReleaseToolPath,
        [Parameter(Mandatory)][string]$KeyId
    )

    $url = "https://github.com/$Repo/releases/latest/download/stable.json"
    $sigUrl = "$url.sig"
    $localHash = Get-FileSha256 -Path $LocalManifestPath
    $tmpDir = Join-Path ([IO.Path]::GetTempPath()) (
        "switchback-feed-" + [Guid]::NewGuid().ToString("N")
    )
    New-Item -ItemType Directory -Force -Path $tmpDir | Out-Null
    $downloadedManifest = Join-Path $tmpDir "stable.json"
    $downloadedSig = Join-Path $tmpDir "stable.json.sig"
    $lastError = ""
    try {
        for ($attempt = 1; $attempt -le 12; $attempt++) {
            try {
                Remove-Item -LiteralPath $downloadedManifest, $downloadedSig -Force -ErrorAction SilentlyContinue
                $headers = @{ "Cache-Control" = "no-cache" }
                # Invoke-WebRequest throws on non-2xx, and -OutFile avoids the
                # PowerShell 5.1 byte[]/string ambiguity for response content.
                Invoke-WebRequest -Uri $url -UseBasicParsing -TimeoutSec 20 -Headers $headers -OutFile $downloadedManifest
                Invoke-WebRequest -Uri $sigUrl -UseBasicParsing -TimeoutSec 20 -Headers $headers -OutFile $downloadedSig
                $data = Get-Content -LiteralPath $downloadedManifest -Raw -Encoding UTF8 | ConvertFrom-Json
                if ([string]$data.version -ne $Version -or [string]$data.channel -ne "stable") {
                    $lastError = "manifest reports version $($data.version), channel $($data.channel)"
                } elseif ((Get-FileSha256 -Path $downloadedManifest) -ne $localHash) {
                    $lastError = "published manifest bytes differ from the local signed manifest"
                } else {
                    $verify = Invoke-ToolCapture "python" @(
                        $ReleaseToolPath, "verify",
                        "--manifest", $downloadedManifest,
                        "--sig", $downloadedSig,
                        "--key-id", $KeyId
                    )
                    if ($verify.ExitCode -eq 0) {
                        return $url
                    }
                    $lastError = "published signature verification failed: $($verify.Output)"
                }
            } catch {
                $lastError = $_.Exception.Message
            }
            if ($attempt -lt 12) {
                Start-Sleep -Seconds 5
            }
        }
    } finally {
        Remove-Item -LiteralPath $tmpDir -Recurse -Force -ErrorAction SilentlyContinue
    }
    throw "Published release v$Version but $url did not return a verified 200 manifest ($lastError)."
}

function Invoke-ReleaseWizard {
    param(
        [switch]$SkipTests,
        [switch]$PublishOnly,
        [string]$NotesFile = ""
    )

    $ErrorActionPreference = "Stop"
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

    $Channel = "stable"
    $versionPath = Join-Path $Root "VERSION"
    if (-not (Test-Path -LiteralPath $versionPath -PathType Leaf)) {
        throw "VERSION file not found: $versionPath"
    }
    $Version = (Get-Content -LiteralPath $versionPath -Raw -Encoding UTF8).Trim()
    if ($Version -notmatch '^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$') {
        throw "Release wizard currently publishes stable X.Y.Z releases only (VERSION is '$Version'; beta feed publishing is not enabled yet)."
    }

    $SrcDir = Join-Path $Root "src"
    if (-not (Test-Path -LiteralPath (Join-Path $SrcDir "avatar_ui.py"))) {
        $SrcDir = Join-Path $Root "windows"
    }

    $python = Get-Command python -ErrorAction SilentlyContinue
    if (-not $python) {
        throw "python was not found on PATH."
    }
    $git = Get-Command git -ErrorAction SilentlyContinue
    if (-not $git) {
        throw "git was not found on PATH."
    }
    $gh = Get-Command gh -ErrorAction SilentlyContinue
    if (-not $gh) {
        throw "GitHub CLI (gh) was not found on PATH."
    }
    $openssl = Get-Command openssl -ErrorAction SilentlyContinue
    if (-not $openssl) {
        throw "openssl was not found on PATH."
    }

    Write-Host "`nSwitchback release wizard" -ForegroundColor Cyan
    Write-Host "Version: $Version ($Channel)  Mode: $(if ($PublishOnly) { 'publish-only' } else { 'build + package + publish' })"
    Write-Host "`n[1/6] Preflight checks..." -ForegroundColor Cyan

    $rootBuildInfoPath = Join-Path $Root "build_info.json"
    if (-not (Test-Path -LiteralPath $rootBuildInfoPath -PathType Leaf)) {
        throw "Root build_info.json is missing. Regenerate it from VERSION before releasing."
    }
    try {
        $rootInfo = Get-Content -LiteralPath $rootBuildInfoPath -Raw -Encoding UTF8 | ConvertFrom-Json
    } catch {
        throw "Root build_info.json is unreadable: $($_.Exception.Message)"
    }
    $regenHint = "python src\versioning.py --write-build-info build_info.json --version-string $Version --channel $Channel --build-kind release --commit <short-sha>"
    if ([string]$rootInfo.version -ne $Version) {
        throw "Root build_info.json version '$($rootInfo.version)' does not match VERSION '$Version'. Regenerate it: $regenHint"
    }
    if ([string]$rootInfo.channel -ne $Channel) {
        throw "Root build_info.json channel '$($rootInfo.channel)' does not match '$Channel'. Regenerate it: $regenHint"
    }
    $rootKind = "release"
    if ($null -ne $rootInfo.build_kind -and ([string]$rootInfo.build_kind).Trim()) {
        $rootKind = ([string]$rootInfo.build_kind).Trim().ToLowerInvariant()
    }
    if ($rootKind -ne "release") {
        throw "Root build_info.json build_kind '$($rootInfo.build_kind)' is not 'release'. Regenerate it: $regenHint"
    }
    try {
        $stateSchema = [int]$rootInfo.state_schema
    } catch {
        throw "Root build_info.json state_schema is invalid. Regenerate it: $regenHint"
    }
    if ($stateSchema -lt 1) {
        throw "Root build_info.json state_schema must be at least 1."
    }

    $versioningFile = Join-Path $SrcDir "versioning.py"
    $validate = Invoke-ToolCapture "python" @($versioningFile, "--validate-release", $Version, "--channel", $Channel)
    if ($validate.ExitCode -ne 0) {
        throw "VERSION validation failed: $($validate.Output)"
    }
    $metaCode = "import sys; sys.path.insert(0, sys.argv[1]); import update_trust, versioning; print(versioning.CURRENT_STATE_SCHEMA); print(update_trust.CURRENT_SIGNING_KEY_ID); print(','.join(update_trust.UPDATE_PUBLIC_KEYS))"
    $meta = Invoke-ToolCapture "python" @("-c", $metaCode, $SrcDir)
    if ($meta.ExitCode -ne 0) {
        throw "Cannot read versioning/update trust metadata: $($meta.Output)"
    }
    $metaLines = @($meta.Output -split '\r?\n')
    if ($metaLines.Count -lt 3) {
        throw "Unexpected versioning metadata output: $($meta.Output)"
    }
    $currentStateSchema = [int]$metaLines[0].Trim()
    $keyId = $metaLines[1].Trim()
    $embeddedKeys = @($metaLines[2].Trim() -split ',')
    if ($stateSchema -ne $currentStateSchema) {
        throw "Root build_info.json state_schema $stateSchema != current source schema $currentStateSchema. Regenerate build_info.json."
    }
    if ($embeddedKeys -notcontains $keyId) {
        throw "Signing key id '$keyId' is not embedded in update_trust.UPDATE_PUBLIC_KEYS."
    }

    $status = Invoke-ToolCapture "git" @("-C", $Root, "status", "--porcelain")
    if ($status.ExitCode -ne 0) {
        throw "git status failed: $($status.Output)"
    }
    if ($status.StdOut) {
        throw "Working tree is not clean. Commit or stash changes before releasing:`n$($status.StdOut)"
    }
    $commitFullResult = Invoke-ToolCapture "git" @("-C", $Root, "rev-parse", "HEAD")
    if ($commitFullResult.ExitCode -ne 0) {
        throw "Cannot resolve git HEAD: $($commitFullResult.Output)"
    }
    $commitFull = $commitFullResult.StdOut
    $commitShortResult = Invoke-ToolCapture "git" @("-C", $Root, "rev-parse", "--short=12", "HEAD")
    if ($commitShortResult.ExitCode -ne 0) {
        throw "Cannot resolve short git commit: $($commitShortResult.Output)"
    }
    $commitShort = $commitShortResult.StdOut

    $Repo = Get-ReleaseGitHubRepo -RootDir $Root
    $tag = "v$Version"
    if (-not $PublishOnly) {
        $tagResult = Invoke-ToolCapture "git" @("-C", $Root, "tag", "--list", $tag)
        if ($tagResult.ExitCode -ne 0) {
            throw "git tag lookup failed: $($tagResult.Output)"
        }
        if ($tagResult.StdOut) {
            throw "Git tag $tag already exists locally."
        }
    }

    $opensslVersion = Invoke-ToolCapture "openssl" @("version")
    if ($opensslVersion.ExitCode -ne 0) {
        throw "openssl check failed: $($opensslVersion.Output)"
    }

    $userProfile = [Environment]::GetFolderPath("UserProfile")
    if (-not $userProfile) {
        $userProfile = $env:USERPROFILE
    }
    $signingDir = Join-Path $userProfile ".switchback-signing"
    $keyPath = Join-Path $signingDir "$keyId.pem"
    if (-not (Test-Path -LiteralPath $keyPath -PathType Leaf)) {
        throw "Private signing key not found: $keyPath"
    }
    $rootFull = [IO.Path]::GetFullPath($Root)
    $rootPrefix = $rootFull.TrimEnd([char[]]@('\', '/')) + [IO.Path]::DirectorySeparatorChar
    $keyFull = [IO.Path]::GetFullPath($keyPath)
    if ($keyFull.StartsWith($rootPrefix, [StringComparison]::OrdinalIgnoreCase)) {
        throw "Refusing private signing key inside the repository: $keyPath"
    }

    $ghStatus = Invoke-ToolCapture "gh" @("auth", "status")
    if ($ghStatus.ExitCode -ne 0) {
        throw "GitHub CLI is not authenticated. Run 'gh auth login' first.`n$($ghStatus.Output)"
    }

    $repoView = Invoke-ToolCapture "gh" @(
        "repo", "view", $Repo,
        "--json", "isPrivate,visibility"
    )
    if ($repoView.ExitCode -ne 0) {
        throw "Cannot read GitHub repository metadata for ${Repo}: $($repoView.Output)"
    }
    try {
        $repoInfo = $repoView.StdOut | ConvertFrom-Json
    } catch {
        throw "Cannot parse gh repo view output for ${Repo}: $($_.Exception.Message)"
    }
    if ([bool]$repoInfo.isPrivate) {
        throw "GitHub repository $Repo is private. Switchback update checks fetch release assets without authentication, so the release feed must be public. Make the repository public (or switch to a public release host) before publishing."
    }

    if (-not $PublishOnly) {
        $existingRelease = Get-GitHubReleaseInfo -Repo $Repo -Tag $tag
        if ($null -ne $existingRelease) {
            if ([bool]$existingRelease.isDraft) {
                throw "A draft GitHub release $tag already exists (likely left by a failed upload). Delete it with 'gh release delete $tag --repo $Repo --yes' and rerun, or resume with -PublishOnly if its artifacts match HEAD."
            }
            throw "GitHub release $tag already exists. Use -PublishOnly to retry uploading existing artifacts without rebuilding."
        }
    } else {
        $existingRelease = Get-GitHubReleaseInfo -Repo $Repo -Tag $tag
        if ($null -ne $existingRelease -and [bool]$existingRelease.isDraft) {
            $draftTarget = [string]$existingRelease.targetCommitish
            if ($draftTarget -and $draftTarget -ne $commitFull) {
                throw "GitHub draft release $tag targets commit $draftTarget, but HEAD is $commitFull. Delete the stale draft and rebuild before publishing."
            }
        }
    }

    Write-Host "  VERSION: $Version ($Channel), schema $stateSchema"
    Write-Host "  Commit:  $commitFull ($commitShort)"
    Write-Host "  Repo:    $Repo"
    Write-Host "  Key:     $keyId ($keyPath)"
    Write-Host "  Clean tree, tag $tag unused, tools ready." -ForegroundColor Green

    $releaseDir = Join-Path $Root "dist\release"
    New-Item -ItemType Directory -Force -Path $releaseDir | Out-Null
    $releaseTool = Join-Path $Root "scripts\release_tool.py"
    $exePath = Join-Path $releaseDir "Switchback.exe"
    $bundlePath = Join-Path $releaseDir "Switchback-$Version-win64.zip"
    $manifestPath = Join-Path $releaseDir "stable.json"
    $manifestSigPath = "$manifestPath.sig"
    $checksumsPath = Join-Path $releaseDir "SHA256SUMS"
    $checksumsSigPath = "$checksumsPath.sig"
    $assets = @(
        $exePath,
        $bundlePath,
        $manifestPath,
        $manifestSigPath,
        $checksumsPath,
        $checksumsSigPath
    )
    $expectedVersionLine = "Switchback $Version ($Channel, state schema $stateSchema)"
    $notesPath = ""
    $manifestData = $null

    if ($PublishOnly) {
        Write-Host "`n[2/6] Reusing existing artifacts in $releaseDir ..." -ForegroundColor Cyan
        foreach ($file in $assets) {
            if (-not (Test-Path -LiteralPath $file -PathType Leaf)) {
                throw "Missing release artifact for -PublishOnly: $file"
            }
        }
        $diskInfoPath = Join-Path $releaseDir "build_info.json"
        if (-not (Test-Path -LiteralPath $diskInfoPath -PathType Leaf)) {
            throw "Missing release artifact for -PublishOnly: $diskInfoPath"
        }
        try {
            $diskInfo = Get-Content -LiteralPath $diskInfoPath -Raw -Encoding UTF8 | ConvertFrom-Json
        } catch {
            throw "Cannot parse ${diskInfoPath}: $($_.Exception.Message)"
        }
        if ([string]$diskInfo.version -ne $Version -or
            [string]$diskInfo.channel -ne $Channel -or
            [string]$diskInfo.build_kind -ne "release" -or
            [int]$diskInfo.state_schema -ne $stateSchema) {
            throw "Existing dist\release\build_info.json does not match VERSION $Version ($Channel, schema $stateSchema)."
        }
        if ([string]$diskInfo.git_commit -ne $commitShort) {
            throw "Existing artifacts were built from commit '$($diskInfo.git_commit)', not HEAD '$commitShort'. Rebuild before publishing."
        }
        if ([string]$diskInfo.built_at -notmatch '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$') {
            throw "Existing dist\release\build_info.json has invalid built_at '$($diskInfo.built_at)'. Rebuild before publishing."
        }
        $summary = Get-ExeVersionSummary -ExePath $exePath
        if ($summary -ne $expectedVersionLine) {
            throw "Release Switchback.exe --version mismatch: expected '$expectedVersionLine', got '$summary'."
        }
        try {
            $manifestData = Get-Content -LiteralPath $manifestPath -Raw -Encoding UTF8 | ConvertFrom-Json
        } catch {
            throw "Cannot parse ${manifestPath}: $($_.Exception.Message)"
        }
        if ([string]$manifestData.version -ne $Version -or [string]$manifestData.channel -ne $Channel) {
            throw "Existing manifest does not match VERSION $Version ($Channel)."
        }
        Invoke-Tool "python" @(
            $releaseTool, "verify",
            "--manifest", $manifestPath,
            "--sig", $manifestSigPath,
            "--key-id", $keyId
        ) "release_tool verify"
        $actualZipHash = Get-FileSha256 -Path $bundlePath
        if ($actualZipHash -ne [string]$manifestData.bundle.sha256) {
            throw "Release bundle SHA-256 does not match the signed manifest."
        }
        $actualZipSize = (Get-Item -LiteralPath $bundlePath).Length
        if ([int64]$actualZipSize -ne [int64]$manifestData.bundle.size) {
            throw "Release bundle size does not match the signed manifest."
        }
        Test-ReleaseChecksums -ChecksumPath $checksumsPath -ReleaseDir $releaseDir
        if ($NotesFile) {
            $notesText = Read-ProvidedReleaseNotes -RootDir $Root -ProvidedPath $NotesFile
            $notesPath = Write-ReleaseNotesFile -ReleaseDir $releaseDir -Version $Version -Text $notesText
        } else {
            $notesPath = Join-Path $releaseDir "notes-v$Version.md"
            if (-not (Test-Path -LiteralPath $notesPath -PathType Leaf)) {
                $fallbackNotes = [string]$manifestData.notes
                if (-not $fallbackNotes.Trim()) {
                    $fallbackNotes = "Switchback $Version"
                }
                $notesPath = Write-ReleaseNotesFile -ReleaseDir $releaseDir -Version $Version -Text $fallbackNotes
            }
        }
        Write-Host "  Existing artifacts verified." -ForegroundColor Green
    } else {
        if (-not $SkipTests) {
            Write-Host "`n[2/6] Running pre-release tests..." -ForegroundColor Cyan
            Invoke-Tool "python" @(
                "-m", "unittest", "discover",
                "-s", (Join-Path $Root "tests"),
                "-p", "test_*.py"
            ) "test suite"
        } else {
            Write-Host "`n[2/6] Pre-release tests skipped (-SkipTests)." -ForegroundColor Yellow
        }

        Write-Host "`n[3/6] Building release executable into dist\release ..." -ForegroundColor Cyan
        $built = Build-OucExecutable `
            -Root $Root `
            -SrcDir $SrcDir `
            -ExeName "Switchback" `
            -Description "Switchback multi-egress control center" `
            -Version $Version `
            -Channel $Channel `
            -BuildKind "release" `
            -StateSchema $stateSchema `
            -OutputExe $exePath
        if ($null -eq $built -or $null -eq $built.BuildInfo) {
            throw "Shared build engine did not return build metadata."
        }
        $info = $built.BuildInfo
        if ([string]$info.version -ne $Version) {
            throw "Generated build_info.json version '$($info.version)' != VERSION '$Version'."
        }
        if ([string]$info.channel -ne $Channel) {
            throw "Generated build_info.json channel '$($info.channel)' != '$Channel'."
        }
        if ([string]$info.build_kind -ne "release") {
            throw "Generated build_info.json build_kind '$($info.build_kind)' is not 'release'."
        }
        if ([int]$info.state_schema -ne $stateSchema) {
            throw "Generated build_info.json state_schema '$($info.state_schema)' != '$stateSchema'."
        }
        if ([string]$info.built_at -notmatch '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$') {
            throw "Generated build_info.json built_at '$($info.built_at)' is not an ISO-8601 UTC timestamp."
        }
        if (-not ([string]$info.git_commit).Trim()) {
            throw "Generated build_info.json is missing git_commit."
        }
        if ([string]$info.git_commit -ne $commitShort) {
            throw "Generated build_info.json commit '$($info.git_commit)' != HEAD '$commitShort'."
        }

        $diskInfoObject = [ordered]@{
            version = [string]$info.version
            channel = [string]$info.channel
            state_schema = [int]$info.state_schema
            build_kind = [string]$info.build_kind
            built_at = [string]$info.built_at
            git_commit = [string]$info.git_commit
        }
        $diskInfoPath = Join-Path $releaseDir "build_info.json"
        [IO.File]::WriteAllText(
            $diskInfoPath,
            (($diskInfoObject | ConvertTo-Json -Depth 3) + "`n"),
            (New-Object System.Text.UTF8Encoding($false))
        )
        $diskInfo = Get-Content -LiteralPath $diskInfoPath -Raw -Encoding UTF8 | ConvertFrom-Json
        if ([string]$diskInfo.version -ne $Version -or
            [string]$diskInfo.channel -ne $Channel -or
            [string]$diskInfo.build_kind -ne "release" -or
            [int]$diskInfo.state_schema -ne $stateSchema -or
            [string]$diskInfo.git_commit -ne $commitShort) {
            throw "dist\release\build_info.json failed verification."
        }

        $exeSummary = Get-ExeVersionSummary -ExePath $exePath
        if ($exeSummary -ne $expectedVersionLine) {
            throw "Release Switchback.exe --version mismatch: expected '$expectedVersionLine', got '$exeSummary'."
        }
        Write-Host "  Verified Switchback.exe --version: $exeSummary" -ForegroundColor Green
        Write-Host "  Verified build_info.json: $($info.built_at), commit $($info.git_commit)" -ForegroundColor Green

        Write-Host "`n[4/6] Release notes..." -ForegroundColor Cyan
        $notesPath = Resolve-ReleaseNotes `
            -RootDir $Root -ReleaseDir $releaseDir -Version $Version -ProvidedPath $NotesFile

        Write-Host "`n[5/6] Packaging, signing, and verifying artifacts..." -ForegroundColor Cyan
        $baseUrl = "https://github.com/$Repo/releases/download/v$Version"
        Invoke-Tool "python" @(
            $releaseTool, "bundle",
            "--version", $Version,
            "--channel", $Channel,
            "--state-schema", [string]$stateSchema,
            "--exe", $exePath,
            "--src-dir", $SrcDir,
            "--out", $bundlePath,
            "--commit", [string]$info.git_commit,
            "--built-at", [string]$info.built_at
        ) "release_tool bundle"
        Invoke-Tool "python" @(
            $releaseTool, "manifest",
            "--bundle", $bundlePath,
            "--version", $Version,
            "--channel", $Channel,
            "--state-schema", [string]$stateSchema,
            "--base-url", $baseUrl,
            "--notes-file", $notesPath,
            "--key-id", $keyId,
            "--out", $manifestPath
        ) "release_tool manifest"
        Invoke-Tool "python" @(
            $releaseTool, "sign",
            "--input", $manifestPath,
            "--key-id", $keyId,
            "--use-embedded-key"
        ) "release_tool sign"
        Invoke-Tool "python" @(
            $releaseTool, "verify",
            "--manifest", $manifestPath,
            "--sig", $manifestSigPath,
            "--key-id", $keyId
        ) "release_tool verify"
        $checksumArgs = @(
            $releaseTool, "checksums",
            "--out", $checksumsPath,
            "--key-id", $keyId,
            "--use-embedded-key",
            "--files", $exePath, $bundlePath, $manifestPath
        )
        Invoke-Tool "python" $checksumArgs "release_tool checksums"
        Test-ReleaseChecksums -ChecksumPath $checksumsPath -ReleaseDir $releaseDir
        $manifestData = Get-Content -LiteralPath $manifestPath -Raw -Encoding UTF8 | ConvertFrom-Json
        if ([string]$manifestData.version -ne $Version -or [string]$manifestData.channel -ne $Channel) {
            throw "Generated manifest does not match VERSION $Version ($Channel)."
        }
        Write-Host "  Manifest signature, checksums, and identity verified." -ForegroundColor Green
    }

    Write-Host "`n[6/6] Review and publish..." -ForegroundColor Cyan
    $rows = @(Get-ArtifactRows -Paths $assets)
    Show-ArtifactTable -Rows $rows

    $answer = Read-Host "Publish these artifacts to GitHub release $tag? [y/N]"
    if ($answer -notmatch '^\s*y(es)?\s*$') {
        Write-Host "Publish skipped. Artifacts remain in $releaseDir." -ForegroundColor Yellow
        Write-Host "Publish later without rebuilding: powershell -ExecutionPolicy Bypass -File .\scripts\release.ps1 -PublishOnly" -ForegroundColor DarkGray
        return
    }

    Publish-GitHubRelease `
        -Repo $Repo `
        -Version $Version `
        -Commit $commitFull `
        -NotesPath $notesPath `
        -Assets $assets `
        -AllowExisting:$PublishOnly

    Write-Host "`nVerifying the public update feed..." -ForegroundColor Cyan
    $manifestUrl = Wait-ReleaseManifest `
        -Repo $Repo `
        -Version $Version `
        -LocalManifestPath $manifestPath `
        -ReleaseToolPath $releaseTool `
        -KeyId $keyId
    Write-Host "Release v$Version published: https://github.com/$Repo/releases/tag/$tag" -ForegroundColor Green
    Write-Host "Manifest feed: $manifestUrl (HTTP 200, signature verified)" -ForegroundColor Green
    Write-Host "SHA-256:"
    foreach ($row in $rows) {
        Write-Host ("  {0}  {1}" -f $row.SHA256, $row.Artifact)
    }
}

if ($MyInvocation.InvocationName -ne ".") {
    Invoke-ReleaseWizard -SkipTests:$SkipTests -PublishOnly:$PublishOnly -NotesFile $NotesFile
}
