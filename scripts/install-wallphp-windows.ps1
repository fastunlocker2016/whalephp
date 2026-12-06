<#
.SYNOPSIS
    One-command Windows Auto-Installer for WALLPHP Desktop (GUI), CLI, and Owner API.

.DESCRIPTION
    Builds production Wails v2 binaries (-tags desktop,production -H windowsgui) if not
    already built (or when -Rebuild is passed), installs wallphp.exe, wallphp-cli.exe,
    and wallphp-api.exe into %LOCALAPPDATA%\WALLPHP (zero admin privileges required,
    safe with spaces in usernames like "admin pc"), adds it to User PATH, creates
    Desktop & Start Menu shortcuts, and launches wallphp.exe --auto-bootstrap.

.PARAMETER InstallDir
    Target installation directory. Defaults to "$env:LOCALAPPDATA\WALLPHP".

.PARAMETER Rebuild
    Force fresh build via scripts\windows-setup-and-run.ps1 before installing.

.PARAMETER SkipTests
    Pass -SkipTests when building locally.

.PARAMETER NoLaunch
    Install without launching wallphp.exe at the end.

.EXAMPLE
    Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
    .\scripts\install-wallphp-windows.ps1
#>
[CmdletBinding()]
param(
    [string]$InstallDir = (Join-Path $env:LOCALAPPDATA "WALLPHP"),
    [switch]$Rebuild,
    [switch]$SkipTests,
    [switch]$NoLaunch
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$BinDir = Join-Path $RepoRoot "bin"
$GuiSrc = Join-Path $BinDir "wallphp.exe"
$CliSrc = Join-Path $BinDir "wallphp-cli.exe"
$ApiSrc = Join-Path $BinDir "wallphp-api.exe"

Write-Host "WALLPHP Windows Auto-Installer" -ForegroundColor Green
Write-Host "Target Install Dir: $InstallDir"

# 1. Build production binaries if missing or -Rebuild requested
$needsBuild = $Rebuild -or -not ((Test-Path $GuiSrc) -and (Test-Path $CliSrc) -and (Test-Path $ApiSrc))
if ($needsBuild) {
    Write-Host ""
    Write-Host "==> 1/4 Building production WALLPHP Windows executables (-tags desktop,production)..." -ForegroundColor Cyan
    $buildScript = Join-Path $PSScriptRoot "windows-setup-and-run.ps1"
    $buildArgs = @{}
    if ($SkipTests) { $buildArgs["SkipTests"] = $true }
    & $buildScript @buildArgs
} else {
    # Verify existing wallphp.exe was built with Wails production tags (not the tagless stub!)
    $stubMatch = Select-String -Path $GuiSrc -SimpleMatch "Wails applications will not build without the correct build tags" -Quiet
    if ($stubMatch) {
        Write-Warning "Existing bin\wallphp.exe was built without Wails production tags; rebuilding automatically..."
        $buildScript = Join-Path $PSScriptRoot "windows-setup-and-run.ps1"
        $buildArgs = @{}
        if ($SkipTests) { $buildArgs["SkipTests"] = $true }
        & $buildScript @buildArgs
    } else {
        Write-Host "==> 1/4 Using verified production binaries in $BinDir" -ForegroundColor Cyan
    }
}

# 2. Copy verified binaries into %LOCALAPPDATA%\WALLPHP
Write-Host ""
Write-Host "==> 2/4 Installing WALLPHP binaries into $InstallDir..." -ForegroundColor Cyan
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null

foreach ($file in @("wallphp.exe", "wallphp-cli.exe", "wallphp-api.exe", "SHA256SUMS.txt")) {
    $src = Join-Path $BinDir $file
    if (Test-Path $src) {
        Copy-Item -Path $src -Destination (Join-Path $InstallDir $file) -Force
    }
}
foreach ($doc in @("README.md", "PRIVACY.md")) {
    $src = Join-Path $RepoRoot $doc
    if (Test-Path $src) {
        Copy-Item -Path $src -Destination (Join-Path $InstallDir $doc) -Force
    }
}

# 3. Add InstallDir to User PATH + Create Desktop & Start Menu Shortcuts
Write-Host ""
Write-Host "==> 3/4 Updating User PATH and creating Desktop & Start Menu shortcuts..." -ForegroundColor Cyan
$curPath = [Environment]::GetEnvironmentVariable("Path", "User")
$entries = @()
if ($curPath) {
    $entries = $curPath -split ";" | Where-Object { $_ -and ($_.TrimEnd("\") -ine $InstallDir.TrimEnd("\")) }
}
$newPath = ($entries + $InstallDir) -join ";"
[Environment]::SetEnvironmentVariable("Path", $newPath, "User")

$installedGui = Join-Path $InstallDir "wallphp.exe"
$installedCli = Join-Path $InstallDir "wallphp-cli.exe"

$wsh = New-Object -ComObject WScript.Shell

$desktopDir = [Environment]::GetFolderPath("Desktop")
$desktopLnk = $wsh.CreateShortcut((Join-Path $desktopDir "WALLPHP Desktop.lnk"))
$desktopLnk.TargetPath = $installedGui
$desktopLnk.WorkingDirectory = $InstallDir
$desktopLnk.Description = "WALLPHP Secure Code Generation & Protection Platform"
$desktopLnk.Save()

$startMenuDir = Join-Path ([Environment]::GetFolderPath("Programs")) "WALLPHP"
New-Item -ItemType Directory -Force -Path $startMenuDir | Out-Null

$smLnk = $wsh.CreateShortcut((Join-Path $startMenuDir "WALLPHP Desktop.lnk"))
$smLnk.TargetPath = $installedGui
$smLnk.WorkingDirectory = $InstallDir
$smLnk.Save()

$smAutoLnk = $wsh.CreateShortcut((Join-Path $startMenuDir "WALLPHP Desktop (Auto-Bootstrap Runtimes).lnk"))
$smAutoLnk.TargetPath = $installedGui
$smAutoLnk.Arguments = "--auto-bootstrap"
$smAutoLnk.WorkingDirectory = $InstallDir
$smAutoLnk.Save()

Write-Host ""
Write-Host "==> 4/4 Installation Complete!" -ForegroundColor Green
Write-Host "  Desktop GUI : $installedGui"
Write-Host "  Terminal CLI: $installedCli"
Write-Host "  Desktop Icon: $(Join-Path $desktopDir 'WALLPHP Desktop.lnk')"
Write-Host "  Start Menu  : $startMenuDir"
Write-Host "  User PATH   : Added $InstallDir (open a new terminal to use 'wallphp-cli' anywhere)"

if (-not $NoLaunch) {
    Write-Host ""
    Write-Host "Launching WALLPHP Desktop with --auto-bootstrap..." -ForegroundColor Cyan
    Start-Process -FilePath $installedGui -ArgumentList "--auto-bootstrap" -WorkingDirectory $InstallDir
}
