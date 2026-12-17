param([Parameter(Mandatory)][string]$Root)
$ErrorActionPreference='Stop'
$root = (Resolve-Path $Root).Path
$out = Join-Path $root 'bundle'
$src = Join-Path $root 'src'
$walk = Join-Path $root 'walkrs-92a1516cc347726670848f26bcfcbe5dc343a5b8'
Copy-Item "$PSScriptRoot\launch.cjs" $out -Force
Copy-Item "$walk\target\release\walkrs.dll" "$out\server\node_modules\@immich\walkrs\dist\walkrs.win32-x64-msvc.node" -Force
$native = "$out\server\node_modules\@immich\native-core\dist"
New-Item -ItemType Directory -Force $native | Out-Null
Copy-Item "$src\native\crates\native_core_node\dist\*" $native -Force
& robocopy.exe "$src\server\dist" "$out\server\dist" /E /XJ /R:1 /W:1 /NFL /NDL /NJH /NJS /NP | Out-Null
if ($LASTEXITCODE -ge 8) { throw 'Copying the Immich server failed' }
& "$out\node.exe" "$PSScriptRoot\paths.mjs" $out
if ($LASTEXITCODE) {throw 'Renshi Windows paths overlay failed'}
& "$out\node.exe" "$PSScriptRoot\..\..\crates\tsunagi-renshi\immich\prepare.mjs" $out
if ($LASTEXITCODE) {throw 'Renshi authentication overlay failed'}
@{
    entry = 'launch.cjs'
    ref = 'v4.0.0-rc.0'
    commit = 'a703878dd77033f004c065951ab13622e35190bf'
} | ConvertTo-Json | Set-Content "$out\manifest.json" -Encoding utf8NoBOM
& "$out\node.exe" "$PSScriptRoot\verify.cjs" $out
if ($LASTEXITCODE) {throw 'Renshi verification failed'}
