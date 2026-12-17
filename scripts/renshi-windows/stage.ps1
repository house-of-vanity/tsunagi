param([Parameter(Mandatory)][string]$Root)
$ErrorActionPreference='Stop'
$root = (Resolve-Path $Root).Path
$out = Join-Path $root 'bundle'
$src = Join-Path $root 'src'
$site = Join-Path $out 'python\Lib\site-packages'
function Copy-PayloadTree([string]$From,[string]$To) {
    & robocopy.exe $From $To /E /XJ /R:1 /W:1 /NFL /NDL /NJH /NJS /NP /XD __pycache__ "$root\ml-lib\onnx\backend\test" "$root\ml-lib\onnxruntime\datasets" "$root\ml-lib\rapidocr\models" /XF *.pyc *.onnx *.safetensors | Out-Null
    if ($LASTEXITCODE -ge 8) { throw "Copy failed for $From" }
}
New-Item -ItemType Directory -Force "$out\bin","$out\build\geodata","$out\redis","$out\licenses","$out\build\plugins\immich-plugin-core" | Out-Null
Copy-Item "$PSScriptRoot\launch.cjs" $out
Copy-Item "$src\LICENSE" "$out\licenses\immich.txt"
Copy-Item "$root\tools\installs\node\26.13.1\node.exe" $out
Copy-Item "$root\tools\installs\node\26.13.1\LICENSE" "$out\licenses\node.txt"
Copy-Item "$root\vips-dev-8.19\LICENSE" "$out\licenses\libvips.txt"
Copy-Item "$root\tools\installs\github-jellyfin-jellyfin-ffmpeg\8.1.3-2\*.exe" "$out\bin"
Copy-PayloadTree "$root\vips-dev-8.19\bin" "$out\bin"
Copy-PayloadTree "$root\vips-dev-8.19\share" "$out\share"
$redis = "$root\redis\Redis-8.12.2-Windows-x64-msys2"
Copy-Item "$redis\*.dll","$redis\redis-server.exe","$redis\README.md" "$out\redis"
Copy-Item "$root\geodata\*.txt","$root\geodata\*.geojson" "$out\build\geodata"
Copy-Item "$src\packages\plugin-core\manifest.json" "$out\build\plugins\immich-plugin-core"
Copy-PayloadTree "$src\packages\plugin-core\dist" "$out\build\plugins\immich-plugin-core\dist"
Copy-PayloadTree "$src\web\build" "$out\build\www"
Copy-PayloadTree "$root\python" "$out\python"
Copy-PayloadTree "$root\ml-lib" $site
Copy-PayloadTree "$src\machine-learning\immich_ml" "$site\immich_ml"
Copy-Item "$PSScriptRoot\progress.py" "$site\immich_ml\progress.py"
& "$out\node.exe" "$PSScriptRoot\ml-overlay.cjs" "$site\immich_ml"
if ($LASTEXITCODE) {throw 'ML overlay failed'}
& "$out\python\python.exe" -I -B -c "from immich_ml.main import app; assert app"
if ($LASTEXITCODE) {throw 'ML import failed'}
