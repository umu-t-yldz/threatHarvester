#!/usr/bin/env pwsh
# ThreatHarvester launcher.
#
# Sets up the toolchain PATH (cargo + mingw linker), builds a release binary when
# needed, then forwards all arguments to it. It rebuilds automatically whenever a
# source file (src\, Cargo.toml, Cargo.lock) is newer than the binary, so code
# changes are always picked up; unchanged launches are instant. With no arguments
# it opens the interactive TUI.
#
#   .\th.ps1                    # launch the TUI (rebuilds first if sources changed)
#   .\th.ps1 serve              # start the web dashboard
#   .\th.ps1 enrich 1.2.3.4     # any CLI subcommand
#   .\th.ps1 -Build enrich ...  # force a rebuild even if nothing changed

param([switch]$Build)

$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$exe = Join-Path $root 'target\release\threatharvester.exe'

# The mingw linker and cargo are only needed to BUILD; prepend them for that step.
$env:Path = "$env:USERPROFILE\.cargo\bin;C:\ProgramData\mingw64\mingw64\bin;$env:Path"

# Rebuild when the exe is missing, forced, or any source file is newer than it.
# `cargo build` is itself incremental, so this only pays the compile cost when
# something actually changed — the check just decides whether to invoke it.
function Test-Stale {
    if (-not (Test-Path $exe)) { return $true }
    $exeTime = (Get-Item $exe).LastWriteTime
    $sources = @(Get-ChildItem -Path (Join-Path $root 'src') -Recurse -File -ErrorAction SilentlyContinue)
    foreach ($name in 'Cargo.toml', 'Cargo.lock') {
        $p = Join-Path $root $name
        if (Test-Path $p) { $sources += Get-Item $p }
    }
    foreach ($f in $sources) {
        if ($f.LastWriteTime -gt $exeTime) { return $true }
    }
    return $false
}

if ($Build -or (Test-Stale)) {
    if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) {
        Write-Error "cargo not found. Install Rust from https://rustup.rs/ first."
        exit 1
    }
    Write-Host "Building ThreatHarvester (release) - sources changed, recompiling..." -ForegroundColor Cyan
    Push-Location $root
    try {
        cargo build --release
        if ($LASTEXITCODE -ne 0) { Write-Error "Build failed."; exit 1 }
    } finally {
        Pop-Location
    }
}

# No subcommand -> open the interactive terminal UI. Splat the real $args array
# directly; routing it through a variable can unwrap a single arg into a string.
if ($args.Count -eq 0) {
    & $exe tui
} else {
    & $exe @args
}
exit $LASTEXITCODE
