param([Parameter(Mandatory)][string]$BinaryDirectory)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true

python -m pip install uv==0.13.13
uv python install 3.12.16
$python = uv python find --managed-python 3.12.16
$runtime = Split-Path $python
$packages = Join-Path $env:RUNNER_TEMP webui-packages
$archive = Join-Path $env:RUNNER_TEMP webui.zip
uv pip install --python $python --target $packages -r "$PSScriptRoot/webui-requirements.lock"
python "$PSScriptRoot/pack-webui.py" pack $runtime $packages $archive
$tray = Join-Path $BinaryDirectory tsunagi-tray.exe
$bundled = Join-Path $BinaryDirectory tsunagi-tray-bundled.exe
python "$PSScriptRoot/pack-webui.py" attach $tray $archive $bundled
Move-Item -Force -LiteralPath $bundled -Destination $tray
