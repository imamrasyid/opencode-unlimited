<#
.SYNOPSIS
    Builds the legacy Switchback-Avatar.exe from the current working tree.
.DESCRIPTION
    Uses the same shared build engine as build_multi_exe.ps1. Like the main
    baseline builder, it embeds a dev identity and never modifies the release
    VERSION or root build_info.json.
#>
[CmdletBinding()]
param(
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

$Version = Get-OucDevVersion -Root $Root
$OutExe = Join-Path $Root "Switchback-Avatar.exe"

$Result = Build-OucExecutable `
    -Root $Root `
    -SrcDir $SrcDir `
    -ExeName "Switchback-Avatar" `
    -Description "Switchback control center" `
    -Version $Version `
    -Channel $Channel `
    -BuildKind "dev" `
    -OutputExe $OutExe

# Replace the installed copy atomically when the app is closed.
$DestDir = Join-Path $env:LOCALAPPDATA "opencode-unlimited"
if (Test-Path $DestDir) {
    Publish-OucExe -BuiltExe $OutExe -TargetExe (Join-Path $DestDir "Switchback-Avatar.exe")
}

$SizeMB = [math]::Round($Result.SizeBytes / 1MB, 2)
Write-Host "Built: $($Result.ExePath) ($Version, $SizeMB MB)" -ForegroundColor Green
