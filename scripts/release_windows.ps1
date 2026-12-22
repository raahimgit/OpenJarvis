<#
.SYNOPSIS
    Repeatable Windows build, verification, and release packager for OpenJarvis.

.DESCRIPTION
    Builds OpenJarvis from the selected canonical checkout only, validates Git
    remote/branch/cleanliness, runs frontend/Rust/Python verification gates,
    packages the desktop executable and clean backend source bundle (excluding
    release output, secrets, credentials, local DBs, venvs, and build artifacts)
    under <ReleaseRoot>\builds\<id>\ (immutable), saves logs and a SHA-256
    manifest, and atomically promotes to <ReleaseRoot>\latest\ ONLY when every
    gate succeeds.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\scripts\release_windows.ps1
#>
[CmdletBinding()]
param(
    [string]$SourceRoot = "",
    [string]$ReleaseRoot = "",
    [string]$ExpectedRemoteSubstring = "raahimgit/OpenJarvis",
    [string]$ExpectedBranch = "main",
    [switch]$AllowDirty,
    [switch]$SkipRustTests,
    [switch]$SkipPythonTests,
    [switch]$SkipFrontendTests
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

function Invoke-Step {
    param(
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][scriptblock]$Command,
        [Parameter(Mandatory = $true)][string]$LogFile
    )
    Write-Host "==> $Name" -ForegroundColor Cyan
    $prevErrorAction = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        & $Command 2>&1 | Tee-Object -FilePath $LogFile
    } finally {
        $ErrorActionPreference = $prevErrorAction
    }
    if ($LASTEXITCODE -ne 0) {
        throw "Step '$Name' failed with exit code $LASTEXITCODE. See $LogFile"
    }
}

function Get-DirectoryManifestHash {
    param([Parameter(Mandatory = $true)][string]$Directory)
    $root = (Resolve-Path -LiteralPath $Directory).Path.TrimEnd('\') + '\'
    $files = Get-ChildItem -LiteralPath $Directory -Recurse -File | Sort-Object FullName
    $sb = New-Object System.Text.StringBuilder
    foreach ($file in $files) {
        $rel = $file.FullName.Substring($root.Length).Replace('\', '/')
        $hash = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash
        [void]$sb.AppendLine("$hash  $rel")
    }
    $bytes = [System.Text.Encoding]::UTF8.GetBytes($sb.ToString())
    $sha256 = [System.Security.Cryptography.SHA256]::Create()
    try {
        $digest = $sha256.ComputeHash($bytes)
        return ([System.BitConverter]::ToString($digest)).Replace("-", "")
    } finally {
        $sha256.Dispose()
    }
}

if ([string]::IsNullOrWhiteSpace($SourceRoot)) {
    $scriptDir = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
    $SourceRoot = (Resolve-Path -LiteralPath (Join-Path $scriptDir "..")).Path
}
$sourceRootResolved = (Resolve-Path -LiteralPath $SourceRoot).Path
if ([string]::IsNullOrWhiteSpace($ReleaseRoot)) {
    $ReleaseRoot = Join-Path $sourceRootResolved "release"
}
$frontendDir = Join-Path $sourceRootResolved "frontend"
$tauriManifest = Join-Path $frontendDir "src-tauri\Cargo.toml"
$tauriConfPath = Join-Path $frontendDir "src-tauri\tauri.conf.json"

# 0. Validate canonical Git remote, branch, HEAD, and cleanliness
$originUrl = (& git -C $sourceRootResolved remote get-url origin 2>$null)
if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($originUrl)) {
    throw "Failed to determine git 'origin' URL in $sourceRootResolved"
}
$originUrl = $originUrl.Trim()
if ($ExpectedRemoteSubstring -and ($originUrl -notlike "*$ExpectedRemoteSubstring*")) {
    throw "Refusing to build from unexpected origin '$originUrl' (expected substring '$ExpectedRemoteSubstring')."
}

$branch = (& git -C $sourceRootResolved branch --show-current 2>$null)
if ($LASTEXITCODE -ne 0) {
    throw "Failed to determine git branch in $sourceRootResolved"
}
$branch = $branch.Trim()
if ([string]::IsNullOrWhiteSpace($branch)) {
    throw "Refusing to build from detached HEAD in $sourceRootResolved. Check out '$ExpectedBranch' first."
}
if ($ExpectedBranch -and ($branch -ne $ExpectedBranch)) {
    throw "Refusing to build from branch '$branch' (expected '$ExpectedBranch')."
}

$gitShaFull = (& git -C $sourceRootResolved rev-parse HEAD).Trim()
$gitShaShort = (& git -C $sourceRootResolved rev-parse --short=12 HEAD).Trim()
if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($gitShaFull)) {
    throw "Failed to determine git HEAD in $sourceRootResolved"
}

$porcelain = (& git -C $sourceRootResolved status --porcelain=v1)
if ($LASTEXITCODE -ne 0) {
    throw "Failed to inspect git status in $sourceRootResolved"
}
$isDirty = -not [string]::IsNullOrWhiteSpace(($porcelain -join "`n").Trim())
if ($isDirty -and -not $AllowDirty) {
    throw "Refusing to build from dirty working tree in $sourceRootResolved. Commit/stash changes or pass -AllowDirty explicitly."
}

$venvPython = Join-Path $sourceRootResolved ".venv\Scripts\python.exe"
if (-not (Test-Path -LiteralPath $venvPython)) {
    $venvPython = Join-Path $sourceRootResolved ".venv-windows\Scripts\python.exe"
}
if (-not (Test-Path -LiteralPath $venvPython)) {
    throw "No Windows Python virtualenv found under .venv or .venv-windows in $sourceRootResolved"
}

$tauriConf = Get-Content -LiteralPath $tauriConfPath -Raw | ConvertFrom-Json
$version = [string]$tauriConf.version
$timestamp = (Get-Date).ToUniversalTime().ToString("yyyyMMddTHHmmssZ")
$dirtySuffix = if ($isDirty) { "-dirty" } else { "" }
$buildId = "$version-$gitShaShort$dirtySuffix-$timestamp"

$buildsDir = Join-Path $ReleaseRoot "builds"
$buildDir = Join-Path $buildsDir $buildId
$logsDir = Join-Path $buildDir "logs"
$srcStageDir = Join-Path $buildDir "src"
if (Test-Path -LiteralPath $buildDir) {
    throw "Immutable build directory already exists: $buildDir"
}
New-Item -ItemType Directory -Force -Path $logsDir | Out-Null
New-Item -ItemType Directory -Force -Path $srcStageDir | Out-Null

Write-Host "Release build ID: $buildId" -ForegroundColor Green
Write-Host "Source checkout : $sourceRootResolved"
Write-Host "Git origin      : $originUrl"
Write-Host "Git branch/SHA  : $branch @ $gitShaFull (dirty=$isDirty)"
Write-Host "Build directory : $buildDir"

# 1. Frontend tests & Tauri production build
Push-Location $frontendDir
try {
    if (-not $SkipFrontendTests) {
        Invoke-Step -Name "Frontend tests (Vitest)" -LogFile (Join-Path $logsDir "frontend-test.log") -Command {
            & npm test -- --run
        }
    }
    Invoke-Step -Name "Frontend Tauri build" -LogFile (Join-Path $logsDir "frontend-build.log") -Command {
        & npm run build:tauri
    }
} finally {
    Pop-Location
}

# Verify PWA assets are omitted from Tauri dist
$distDir = Join-Path $frontendDir "dist"
foreach ($forbidden in @("sw.js", "manifest.webmanifest")) {
    if (Test-Path -LiteralPath (Join-Path $distDir $forbidden)) {
        throw "Forbidden PWA asset present in Tauri dist: $forbidden"
    }
}

# 2. Rust/Tauri tests & release build
Push-Location $frontendDir
try {
    if (-not $SkipRustTests) {
        Invoke-Step -Name "Tauri Rust tests" -LogFile (Join-Path $logsDir "rust-test.log") -Command {
            & cargo test --locked --target x86_64-pc-windows-msvc --manifest-path $tauriManifest
        }
    }
    Invoke-Step -Name "Tauri release build" -LogFile (Join-Path $logsDir "rust-build.log") -Command {
        & cargo build --locked --release --target x86_64-pc-windows-msvc --manifest-path $tauriManifest --bin openjarvis-desktop
    }
} finally {
    Pop-Location
}

# 3. Focused Python backend, credential ACL, and Jarvis integration tests
if (-not $SkipPythonTests) {
    Push-Location $sourceRootResolved
    try {
        Invoke-Step -Name "Python acceptance & security tests" -LogFile (Join-Path $logsDir "python-test.log") -Command {
            & $venvPython -W default -m pytest `
                tests/server/test_jarvis_integration.py `
                tests/core/test_credentials.py `
                tests/jarvis_core/test_windows_notepad_mutation.py `
                -q --tb=short
        }
    } finally {
        Pop-Location
    }
}

# 4. Copy release executable and clean backend source bundle (no release/secrets/DBs/venvs)
$exeSource = Join-Path $frontendDir "src-tauri\target\x86_64-pc-windows-msvc\release\openjarvis-desktop.exe"
if (-not (Test-Path -LiteralPath $exeSource)) {
    $exeSource = Join-Path $frontendDir "src-tauri\target\release\openjarvis-desktop.exe"
}
if (-not (Test-Path -LiteralPath $exeSource)) {
    throw "Built executable not found: $exeSource"
}
$exeDest = Join-Path $buildDir "openjarvis-desktop.exe"
Copy-Item -LiteralPath $exeSource -Destination $exeDest -Force

$includeDirs = @(
    "src",
    "rust",
    "scripts\install",
    "deploy\windows",
    "configs\openjarvis\examples"
)
$includeFiles = @(
    "pyproject.toml",
    "uv.lock",
    "README.md",
    "LICENSE"
)
foreach ($relFile in $includeFiles) {
    $full = Join-Path $sourceRootResolved $relFile
    if (Test-Path -LiteralPath $full) {
        Copy-Item -LiteralPath $full -Destination (Join-Path $srcStageDir $relFile) -Force
    }
}
foreach ($relDir in $includeDirs) {
    $srcPath = Join-Path $sourceRootResolved $relDir
    if (Test-Path -LiteralPath $srcPath) {
        $dstPath = Join-Path $srcStageDir $relDir
        New-Item -ItemType Directory -Force -Path $dstPath | Out-Null
        & robocopy $srcPath $dstPath /E /R:2 /W:1 /NFL /NDL /NJH /NJS /NC /NS `
            /XD .git .venv .venv-windows __pycache__ .pytest_cache node_modules target release `
            /XF *.pyc *.pyo *.db *.db-wal *.db-shm *.sqlite *.sqlite3 *.keyring credentials.toml .env *.log | Out-Null
        if ($LASTEXITCODE -ge 8) {
            throw "robocopy failed for $relDir with exit code $LASTEXITCODE"
        }
        $global:LASTEXITCODE = 0
    }
}

# Safety check: ensure no secrets/local DBs/nested release folder leaked into staged source
$leaks = Get-ChildItem -LiteralPath $srcStageDir -Recurse -File -ErrorAction SilentlyContinue |
    Where-Object { $_.Name -in @("credentials.toml", ".env") -or $_.Extension -in @(".db", ".sqlite", ".sqlite3", ".keyring") }
if ($leaks) {
    throw "Refusing to promote release; sensitive/state files detected in package: $($leaks.FullName -join ', ')"
}
if (Test-Path -LiteralPath (Join-Path $srcStageDir "release")) {
    throw "Refusing to promote release; nested 'release' directory detected in staged source bundle."
}

# 5. Write release manifest with SHA-256 and backend identity
$exeHash = (Get-FileHash -LiteralPath $exeDest -Algorithm SHA256).Hash
$backendManifestHash = Get-DirectoryManifestHash -Directory $srcStageDir
$manifest = [ordered]@{
    build_id                = $buildId
    version                 = $version
    git_sha                 = $gitShaFull
    git_sha_short           = $gitShaShort
    branch                  = $branch
    origin_url              = $originUrl
    is_dirty                = $isDirty
    built_at_utc            = $timestamp
    source_root             = $sourceRootResolved
    executable              = "openjarvis-desktop.exe"
    executable_sha256       = $exeHash
    backend_manifest_sha256 = $backendManifestHash
}
$manifest | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $buildDir "manifest.json") -Encoding UTF8

# 6. Atomically promote to release\latest\ with rollback via release\latest.prev\
$latestDir = Join-Path $ReleaseRoot "latest"
$latestPrev = Join-Path $ReleaseRoot "latest.prev"
$latestNext = Join-Path $ReleaseRoot "latest.next"
if (Test-Path -LiteralPath $latestNext) {
    Remove-Item -LiteralPath $latestNext -Recurse -Force
}
Copy-Item -LiteralPath $buildDir -Destination $latestNext -Recurse -Force
if (Test-Path -LiteralPath $latestPrev) {
    Remove-Item -LiteralPath $latestPrev -Recurse -Force
}
if (Test-Path -LiteralPath $latestDir) {
    Move-Item -LiteralPath $latestDir -Destination $latestPrev
}
try {
    Move-Item -LiteralPath $latestNext -Destination $latestDir
} catch {
    if ((Test-Path -LiteralPath $latestPrev) -and -not (Test-Path -LiteralPath $latestDir)) {
        Move-Item -LiteralPath $latestPrev -Destination $latestDir
    }
    throw
}
if (Test-Path -LiteralPath $latestPrev) {
    Remove-Item -LiteralPath $latestPrev -Recurse -Force
}

Write-Host "Release promoted successfully to $latestDir" -ForegroundColor Green
Write-Host "Immutable build preserved at : $buildDir"
Write-Host "Executable SHA-256           : $exeHash"
Write-Host "Backend manifest SHA-256     : $backendManifestHash"
