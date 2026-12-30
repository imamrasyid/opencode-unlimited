<#
.SYNOPSIS
    Builds the local Switchback.exe baseline from the current working tree.
.DESCRIPTION
    Dev/baseline builder. It does not read or modify the release VERSION or
    root build_info.json, and it does not create tags, release manifests,
    signatures, checksums, or GitHub releases. The executable embeds a
    non-publishable dev identity (0.0.0-dev.<commit>[.dirty]); automatic update
    checks are skipped for dev builds, while a manual update check can still
    offer a newer official release.
#>
[CmdletBinding()]
param(
    [switch]$SkipTests,
    [ValidateSet("stable", "beta")]
    [string]$Channel = "stable"
)

$ErrorActionPreference = "Stop"
$Root = $PSScriptRoot
if (-not $Root) {
    if ($MyInvocation.MyCommand.Path) {
        $Root = Split-Path -Parent $MyInvocation.MyCommand.Path
    } else {
        $Root = (Get-Location).Path
    }
}

. (Join-Path $Root "scripts\build_common.ps1")

$SrcDir = Join-Path $Root "src"
if (-not (Test-Path (Join-Path $SrcDir "avatar_ui.py"))) {
    $SrcDir = Join-Path $Root "windows"
}

if (-not $SkipTests) {
    Write-Host "Running pre-build test suite..." -ForegroundColor Cyan
    & python -m unittest discover -s (Join-Path $Root "tests") -p "test_*.py"
    if ($LASTEXITCODE -ne 0) {
        throw "Pre-build tests failed with exit code $LASTEXITCODE. Fix tests or pass -SkipTests."
    }
}

$Version = Get-OucDevVersion -Root $Root
$OutExe = Join-Path $Root "Switchback.exe"

Write-Host "Dev identity: $Version" -ForegroundColor DarkGray
$Result = Build-OucExecutable `
    -Root $Root `
    -SrcDir $SrcDir `
    -ExeName "Switchback" `
    -Description "Switchback multi-egress control center" `
    -Version $Version `
    -Channel $Channel `
    -BuildKind "dev" `
    -OutputExe $OutExe

$SizeMB = [math]::Round($Result.SizeBytes / 1MB, 2)
Write-Host "Built dev baseline: $($Result.ExePath) ($Version, $SizeMB MB)" -ForegroundColor Green
Write-Host "VERSION and root build_info.json were not modified." -ForegroundColor DarkGray
