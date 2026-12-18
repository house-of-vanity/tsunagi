#requires -Version 7.2
param(
    [Parameter(Mandatory)][string]$Immich,
    [string]$Directory = (Join-Path $PSScriptRoot '../../target/renshi')
)

$ErrorActionPreference = 'Stop'
if (!$IsWindows -or [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture -ne 'X64') {
    throw 'Build Renshi on Windows x64 with the MSVC Rust toolchain'
}
$commit = 'a703878dd77033f004c065951ab13622e35190bf'
$actual = git -C $Immich rev-parse --verify "v4.0.0-rc.0^{commit}"
if ($actual -ne $commit) { throw 'Immich v4.0.0-rc.0 does not resolve to the pinned commit' }
if (Test-Path -LiteralPath $Directory) { throw 'Use an unused staging directory to exclude stale binaries' }
$root = (New-Item -ItemType Directory -Path $Directory).FullName
$src=Join-Path $root 'src'
$env:MISE_TRUSTED_CONFIG_PATHS=$src
$env:MISE_DATA_DIR="$root\tools"
$env:MISE_CACHE_DIR="$root\cache"
$env:MISE_STATE_DIR="$root\state"
$env:MISE_CONFIG_DIR="$root\config"
$env:MISE_AUTO_INSTALL="0"
$env:MISE_DISABLE_TOOLS="flutter,rust,java,ruby,npm:@openapitools/openapi-generator-cli,npm:oazapfts"
$env:CI="1"
$mise="$root\tools\mise\bin\mise.exe"

function Get-Archive([string]$Name,[string]$Url,[string]$Hash,[string]$To) {
    $archive = Join-Path $root $Name
    curl.exe --fail --silent --show-error --location --retry 2 --proto '=https' $Url -o $archive
    if ($LASTEXITCODE -or (Get-FileHash $archive -Algorithm SHA256).Hash -ne $Hash) { throw "Cannot verify $Name" }
    New-Item -ItemType Directory -Force $To | Out-Null
    tar.exe -xf $archive -C $To
    if ($LASTEXITCODE) { throw "Cannot extract $Name" }
}

function Invoke-MiseTask {
    & $mise @args
    if ($LASTEXITCODE) { throw "Failed to run mise $args" }
}

New-Item -ItemType Directory -Force $src | Out-Null
git -C $Immich archive --format=tar --output "$root\source.tar" $commit -- .mise mise.toml mise.lock package.json pnpm-lock.yaml pnpm-workspace.yaml .pnpmfile.cjs native server web i18n packages machine-learning LICENSE
if ($LASTEXITCODE) { throw 'Cannot archive Immich' }
tar.exe -xf "$root\source.tar" -C $src
if ($LASTEXITCODE) { throw 'Cannot extract Immich' }

Get-Archive mise.zip 'https://github.com/jdx/mise/releases/download/v2026.12.0/mise-v2026.12.0-windows-x64.zip' 'D944E6A35C05C52426B4461621ACC181A97C92E48630D4E15F6C8364D1E85EB5' "$root\tools"
Get-Archive vips.zip 'https://github.com/libvips/build-win64-mxe/releases/download/v8.19.0/vips-dev-x64-all-8.19.0.zip' '93ec360ed025340fc50772a1cf708713c2b2f0031f79aaa56887073ec9ca49e9' $root
Get-Archive redis.zip 'https://github.com/redis-windows/redis-windows/releases/download/8.12.2/Redis-8.12.2-Windows-x64-msys2.zip' '885bbe7c561448d65b7330a74b173a215a9003ef6299eaf765d6e0f9f775c16a' "$root\redis"
Get-Archive python.tar.gz 'https://github.com/astral-sh/python-build-standalone/releases/download/20260901/cpython-3.12.14+20260901-x86_64-pc-windows-msvc-install_only_stripped.tar.gz' '7c45c9622400d578709a9b2cddbe8124cc21d382409d9f13406d706d28e31b14' $root
Get-Archive walkrs.tar.gz 'https://codeload.github.com/immich-app/walkrs/tar.gz/92a1516cc347726670848f26bcfcbe5dc343a5b8' 'D57143AAE8C4744AC7000A991F7E1CC6764FCDCBE12854CDEF73329B0F9176BF' $root

# Follow base-images/server/Dockerfile. GeoNames publishes rolling data files.
$geo=Join-Path $root 'geodata'
New-Item -ItemType Directory -Force $geo | Out-Null
foreach ($item in @("cities500.zip","admin1CodesASCII.txt","admin2Codes.txt","countryInfo.txt","ne_10m_admin_0_countries.geojson")) {
    $base = if ($item.EndsWith('.geojson')) { "https://raw.githubusercontent.com/nvkelso/natural-earth-vector/v5.1.2/geojson" } else { "https://download.geonames.org/export/dump" }
    if (!(Test-Path "$geo\$item")) { curl.exe -fsSL --retry 2 --proto '=https' "$base/$item" -o "$geo\$item" }
    if ($LASTEXITCODE -or !(Test-Path "$geo\$item")) { throw "missing $item" }
    Write-Output "$item $((Get-FileHash "$geo\$item").Hash)"
}
Expand-Archive "$geo\cities500.zip" -DestinationPath $geo -Force
[System.IO.File]::WriteAllText("$geo\geodata-date.txt",(Get-Item "$geo\cities500.txt").LastWriteTimeUtc.ToString("yyyy-MM-ddTHH:mm:ssZ"))

Set-Location $src
Invoke-MiseTask install --locked node pnpm uv@0.8.15 github:extism/js-pdk github:webassembly/binaryen github:jellyfin/jellyfin-ffmpeg
Set-Location "$src\native"
Invoke-MiseTask install --locked conda:nasm@2.16.03
$env:PATH="$root\tools\installs\conda-nasm\2.16.03\Library\bin;$env:PATH"
$env:CARGO_BUILD_JOBS='4'
$extism=Get-ChildItem "$root\tools\installs\github-extism-js-pdk" -File -Filter extism-js -Recurse | Select-Object -First 1
if ($extism) { Copy-Item $extism.FullName ($extism.FullName+'.exe') -Force }
Set-Location $src

$filepath="native/crates/native_core_node/package.json"
$file=Get-Content $filepath -Raw
$file.Replace('"x86_64-unknown-linux-gnu"', '"x86_64-unknown-linux-gnu","x86_64-pc-windows-msvc"') | Set-Content $filepath -Encoding utf8NoBOM
$filepath="server/src/dtos/env.dto.ts"
$file=Get-Content $filepath -Raw
$file.Replace("regex(/^\//, 'Must be an absolute path')", "refine(isAbsolute, 'Must be an absolute path')").Insert(0,"import { isAbsolute } from 'node:path';`n") | Set-Content $filepath -Encoding utf8NoBOM

Invoke-MiseTask run //server:install --filter immich-web --filter @immich/sdk --filter @immich/plugin-sdk --filter @immich/plugin-core --filter @immich/native-core
Invoke-MiseTask run //:plugins
$env:IMMICH_BUILD='v4.0.0-rc.0'
Invoke-MiseTask exec '--' node "$PSScriptRoot\..\..\crates\tsunagi-renshi\immich\web.mjs" $src
Invoke-MiseTask run //web:build

# The upstream walkrs npm tarball contains no Windows binary.
$walkrs = "$root\walkrs-92a1516cc347726670848f26bcfcbe5dc343a5b8"
if (!(Select-String -Path "$walkrs/Cargo.toml" -SimpleMatch '[workspace]')) { Add-Content "$walkrs/Cargo.toml" "`n[workspace]" }
Set-Location $src

Copy-Item "$PSScriptRoot\walkrs.lock" "$walkrs\Cargo.lock"
Invoke-MiseTask exec '--' cargo build --manifest-path "$walkrs\Cargo.toml" --locked --release -j 4
$env:_LINK_='/LIBPATH:"'+$root+'\vips-dev-8.19\lib" libglib-2.0.lib libgobject-2.0.lib'
$env:PATH="$root\vips-dev-8.19\bin;$env:PATH"
(Get-Item "$src/native/crates/native_core/src/lib.rs").LastWriteTimeUtc=[DateTime]::UtcNow

Invoke-MiseTask run //server:build
Invoke-MiseTask exec '--' pnpm --filter immich --config.node-linker=hoisted --prod deploy "$root\bundle\server"

Set-Location "$src\machine-learning"
$uv = "$root\tools\installs\uv\0.8.15\uv.exe"
& $uv export --no-dev --frozen --extra cpu --no-emit-project -o "$root\requirements.txt" | Out-Null
if ($LASTEXITCODE) { throw 'Failed exporting CPU dependencies' }
& $uv pip install --python "$root\python\python.exe" --target "$root\ml-lib" -r "$root\requirements.txt"
if ($LASTEXITCODE) { throw 'Failed installing CPU dependencies' }

& "$PSScriptRoot\stage.ps1" -Root $root
& "$PSScriptRoot\finish.ps1" -Root $root
& "$root\bundle\node.exe" "$PSScriptRoot\probe.cjs" "$root\bundle"
if ($LASTEXITCODE) { throw 'Redis and ML checks failed' }
Write-Host "Renshi bundle prepared in $root\bundle"
