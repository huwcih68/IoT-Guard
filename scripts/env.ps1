$project = (Resolve-Path "$PSScriptRoot\..").Path
$env:CARGO_HOME="$project\.tools\cargo"
$env:RUSTUP_HOME="$project\.tools\rustup"
$env:UV_CACHE_DIR="$project\ml\.uv-cache"
$env:MPLCONFIGDIR="$project\ml\.mpl"
$env:PLAYWRIGHT_BROWSERS_PATH="$project\.tools\browsers"
$env:npm_config_cache="$project\.tools\npm-cache"
$env:PNPM_HOME="$project\.tools\pnpm"
$env:TEMP="$project\.tools\tmp"
$env:TMP=$env:TEMP
New-Item -ItemType Directory -Force $env:TEMP | Out-Null
$env:Path="$env:CARGO_HOME\bin;$project\.tools\node\node_modules\.bin;C:\Program Files\Wireshark;$env:Path"
$env:CARGO_BUILD_JOBS="5"
$env:CARGO_PROFILE_DEV_DEBUG="0"
$env:CARGO_PROFILE_TEST_DEBUG="0"
$env:WEBVIEW2_USER_DATA_FOLDER="$project\.data\webview"
