<#
.SYNOPSIS
    Sets up the WALLPHP frontend + Go environment on Windows, runs tests,
    compiles bin\wallphp.exe, bin\wallphp-cli.exe, and bin\wallphp-api.exe,
    and optionally runs the live CLI PHP encryption demo or launches the Desktop GUI.

.DESCRIPTION
    Compiled .exe binaries are intentionally not committed to git (per AGENTS.md).
    This script automates building all three Windows x64 executables cleanly into .\bin\
    with SHA-256 checksums and zero shell-string interpolation.

.PARAMETER SkipTests
    Skip frontend Vitest and Go unit/integration test suites (faster build-only run).

.PARAMETER CleanNpm
    Delete frontend\node_modules before running `npm ci` (fixes corrupted or cross-OS node_modules).

.PARAMETER RunCliDemo
    Run `bin\wallphp-cli.exe demo-live-php` after building (requires PHP 8.3+ with openssl/sodium).

.PARAMETER LaunchGui
    Launch `bin\wallphp.exe` after building.

.EXAMPLE
    Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
    .\scripts\windows-setup-and-run.ps1 -LaunchGui

.EXAMPLE
    .\scripts\windows-setup-and-run.ps1 -CleanNpm -RunCliDemo -LaunchGui
#>
[CmdletBinding()]
param(
    [switch]$SkipTests,
    [switch]$CleanNpm,
    [switch]$RunCliDemo,
    [switch]$LaunchGui
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$FrontendDir = Join-Path $RepoRoot "frontend"
$BinDir = Join-Path $RepoRoot "bin"

function Write-Step([string]$Message) {
    Write-Host ""
    Write-Host "==> $Message" -ForegroundColor Cyan
}

function Require-Command([string]$Name, [string]$InstallHint) {
    $cmd = Get-Command $Name -ErrorAction SilentlyContinue
    if (-not $cmd) {
        throw "Required tool '$Name' was not found in PATH. $InstallHint"
    }
    return $cmd.Source
}

Write-Host "WALLPHP Windows Setup, Build & Test Runner" -ForegroundColor Green
Write-Host "Repository: $RepoRoot"

Write-Step "1/6 Checking prerequisites (Node.js, npm, Go, optional PHP)"
$nodeExe = Require-Command "node" "Install Node.js 22 LTS (>=22.22.2): winget install OpenJS.NodeJS.LTS"
$npmCmd = Get-Command "npm.cmd" -ErrorAction SilentlyContinue
if (-not $npmCmd) {
    $npmCmd = Get-Command "npm" -ErrorAction SilentlyContinue
}
if (-not $npmCmd) {
    throw "Required tool 'npm' was not found in PATH. Reinstall Node.js 22 LTS."
}
$npmExe = $npmCmd.Source
$goExe = Require-Command "go" "Install Go 1.24+: winget install GoLang.Go"

$nodeVersionRaw = (& $nodeExe -v).Trim()
$goVersionRaw = (& $goExe version).Trim()
Write-Host "  Node.js : $nodeVersionRaw ($nodeExe)"
Write-Host "  npm     : $(& $npmExe -v)"
Write-Host "  Go      : $goVersionRaw"

if ($nodeVersionRaw -match '^v(\d+)\.(\d+)\.(\d+)') {
    $maj = [int]$Matches[1]
    $min = [int]$Matches[2]
    $pat = [int]$Matches[3]
    $okBuild = ($maj -eq 20 -and $min -ge 19) -or ($maj -eq 22 -and $min -ge 12) -or ($maj -ge 24)
    $okTest  = ($maj -eq 22 -and ($min -gt 22 -or ($min -eq 22 -and $pat -ge 22))) -or ($maj -eq 24 -and $min -ge 15) -or ($maj -ge 26)
    if (-not $okBuild) {
        throw "Node.js $nodeVersionRaw is too old for Vite 8. Please upgrade to Node.js 22 LTS (>=22.22.2): winget install OpenJS.NodeJS.LTS"
    }
    if (-not $okTest -and -not $SkipTests) {
        Write-Warning "Node.js $nodeVersionRaw can build the UI, but Vitest 5 + jsdom 31 requires Node.js >=22.22.2 (or >=24.15.0). Re-run with -SkipTests or upgrade Node.js 22 LTS."
    }
}

$phpCmd = Get-Command "php" -ErrorAction SilentlyContinue
if ($phpCmd) {
    Write-Host "  PHP CLI : $((& $phpCmd.Source -v | Select-Object -First 1))"
} else {
    Write-Warning "PHP CLI not found in PATH. WALLPHP GUI will still build and run; install PHP 8.3+ (with openssl, sodium, pdo_sqlite) to run live PHP/Laravel encryption tests."
}

Write-Step "2/6 Installing frontend dependencies (frontend/package-lock.json)"
$nodeModulesPath = Join-Path $FrontendDir "node_modules"
if ($CleanNpm -and (Test-Path $nodeModulesPath)) {
    Write-Host "  Removing existing frontend\node_modules..."
    Remove-Item -Recurse -Force $nodeModulesPath
}

Push-Location $FrontendDir
try {
    & $npmExe ci --no-audit --no-fund
    if ($LASTEXITCODE -ne 0) {
        throw "npm ci failed (exit $LASTEXITCODE). Try re-running with -CleanNpm or verify Node.js >=22.22.2."
    }

    Write-Step "3/6 Typechecking, testing, and building Svelte 5 frontend bundle"
    & $npmExe run check
    if ($LASTEXITCODE -ne 0) { throw "npm run check failed (exit $LASTEXITCODE)" }

    if (-not $SkipTests) {
        & $npmExe test
        if ($LASTEXITCODE -ne 0) { throw "npm test failed (exit $LASTEXITCODE)" }
    } else {
        Write-Host "  Skipping frontend Vitest suite (-SkipTests)."
    }

    & $npmExe run build
    if ($LASTEXITCODE -ne 0) { throw "npm run build failed (exit $LASTEXITCODE)" }
} finally {
    Pop-Location
}

$distIndex = Join-Path $FrontendDir "dist\index.html"
if (-not (Test-Path $distIndex)) {
    throw "Expected built frontend asset missing: $distIndex"
}

Write-Step "4/6 Compiling hardened Windows executables into .\bin\"
New-Item -ItemType Directory -Force -Path $BinDir | Out-Null

$guiExe = Join-Path $BinDir "wallphp.exe"
$cliExe = Join-Path $BinDir "wallphp-cli.exe"
$apiExe = Join-Path $BinDir "wallphp-api.exe"

Push-Location $RepoRoot
try {
    & $goExe vet ./...
    if ($LASTEXITCODE -ne 0) { throw "go vet failed (exit $LASTEXITCODE)" }

    & $goExe vet -tags desktop,production ./cmd/wallphp
    if ($LASTEXITCODE -ne 0) { throw "go vet -tags desktop,production ./cmd/wallphp failed (exit $LASTEXITCODE)" }

    & $goExe build -tags desktop,production -trimpath -buildvcs=false "-ldflags=-s -w -H windowsgui" -o $guiExe ./cmd/wallphp
    if ($LASTEXITCODE -ne 0) { throw "go build -tags desktop,production ./cmd/wallphp failed (exit $LASTEXITCODE)" }

    if (Select-String -Path $guiExe -SimpleMatch "Wails applications will not build without the correct build tags" -Quiet) {
        throw "Regression detected: wallphp.exe was linked against Wails stub instead of production runtime!"
    }

    & $goExe build -trimpath -buildvcs=false "-ldflags=-s -w" -o $cliExe ./cmd/wallphp-cli
    if ($LASTEXITCODE -ne 0) { throw "go build ./cmd/wallphp-cli failed (exit $LASTEXITCODE)" }

    & $goExe build -trimpath -buildvcs=false "-ldflags=-s -w" -o $apiExe ./cmd/wallphp-api
    if ($LASTEXITCODE -ne 0) { throw "go build ./cmd/wallphp-api failed (exit $LASTEXITCODE)" }

    Write-Step "5/6 Running Go tests & generating SHA-256 checksums"
    if (-not $SkipTests) {
        & $goExe test -count=1 ./...
        if ($LASTEXITCODE -ne 0) { throw "go test failed (exit $LASTEXITCODE)" }
    } else {
        Write-Host "  Skipping Go test suite (-SkipTests)."
    }

    $sumsPath = Join-Path $BinDir "SHA256SUMS.txt"
    $hashLines = @()
    foreach ($binPath in @($guiExe, $cliExe, $apiExe)) {
        $h = (Get-FileHash -Path $binPath -Algorithm SHA256).Hash.ToLowerInvariant()
        $name = Split-Path -Leaf $binPath
        $hashLines += "$h  $name"
    }
    Set-Content -Path $sumsPath -Value ($hashLines -join "`n") -Encoding UTF8

    Write-Step "6/6 Build complete! Executable locations:"
    foreach ($binPath in @($guiExe, $cliExe, $apiExe)) {
        $sizeMB = [Math]::Round((Get-Item $binPath).Length / 1MB, 2)
        Write-Host "  [READY] $binPath ($sizeMB MiB)" -ForegroundColor Green
    }
    Write-Host "  [HASH ] $sumsPath"

    if ($RunCliDemo) {
        Write-Step "Running live terminal PHP encryption demo (wallphp-cli.exe demo-live-php)"
        & $cliExe demo-live-php
        if ($LASTEXITCODE -ne 0) { throw "wallphp-cli.exe demo-live-php failed (exit $LASTEXITCODE)" }
    }

    if ($LaunchGui) {
        Write-Step "Launching WALLPHP Desktop GUI ($guiExe)"
        Start-Process -FilePath $guiExe -WorkingDirectory $RepoRoot
        Write-Host "  WALLPHP Desktop window launched! Local SQLite DB: $env:USERPROFILE\.wallphp\wallphp.db" -ForegroundColor Green
    } else {
        Write-Host ""
        Write-Host "To launch the Desktop GUI now, run:" -ForegroundColor Yellow
        Write-Host "  & `"$guiExe`""
        Write-Host "Or run the live terminal PHP encryption demo:" -ForegroundColor Yellow
        Write-Host "  & `"$cliExe`" demo-live-php"
    }
} finally {
    Pop-Location
}
