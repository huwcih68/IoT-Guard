# Project-local Windows development tools. No elevation or user PATH edits.
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot\env.ps1"
Push-Location $project
try {
    if (-not (Test-Path -LiteralPath '.tools\node\node_modules\.bin\pnpm.cmd')) {
        New-Item -ItemType Directory -Force '.tools\node' | Out-Null
        npm.cmd install --prefix .tools/node pnpm@10.34.10 --no-audit --no-fund
        if ($LASTEXITCODE -ne 0) {throw 'pnpm bootstrap failed'}
    }
    if (-not (Test-Path -LiteralPath '.tools\cargo\bin\rustc.exe')) {
        $source = 'https://static.rust-lang.org/rustup/dist/x86_64-pc-windows-msvc/rustup-init.exe'
        $file = Join-Path $project '.tools\rustup-init.exe'
        curl.exe -fsSL $source -o $file
        if ($LASTEXITCODE -ne 0) {throw 'Rust bootstrap download failed'}
        $digest = (curl.exe -fsSL "$source.sha256") -split '\s+'
        if ($LASTEXITCODE -ne 0 -or (Get-FileHash -Algorithm SHA256 -LiteralPath $file).Hash -ne $digest[0]) {throw 'Rust bootstrap checksum mismatch'}
        & $file -y --no-modify-path --profile minimal --default-toolchain stable --component rustfmt,clippy
        if ($LASTEXITCODE -ne 0) {throw 'Local Rust setup failed'}
    }
    pnpm.cmd install --frozen-lockfile
    if ($LASTEXITCODE -ne 0) {throw 'Frontend dependency installation failed'}
    rustc -V
    if ($LASTEXITCODE -ne 0) {throw 'Cannot run project Rust compiler'}
    pnpm.cmd -v
} finally {
    Pop-Location
}
