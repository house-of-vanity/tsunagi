# Exercise real component changes on an empty, disposable Windows runner.
param([Parameter(Mandatory)][string]$Installer)
$ErrorActionPreference = 'Stop'
if ((Get-Service Tsunagi -ErrorAction SilentlyContinue) -or
    (Get-Process tsng, tsunagi-tray -ErrorAction SilentlyContinue)) {
    throw 'Component installation tests require a machine without an existing Tsunagi agent or tray'
}
$setup = (Resolve-Path $Installer).Path
$destination = Join-Path $env:RUNNER_TEMP 'Tsunagi component test'
function Check-Installation([string]$selection, [bool]$tray, [bool]$web) {
    $argsList = @('/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART', "/DIR=`"$destination`"")
    if ($selection) { $argsList += "/COMPONENTS=`"$selection`"" }
    $result = Start-Process $setup -ArgumentList $argsList -Wait -PassThru -WindowStyle Hidden
    if ($result.ExitCode -ne 0) { throw "Setup failed: $($result.ExitCode)" }
    $files = @{
        'tsng.exe' = $true
        'wintun.dll' = $true
        'tsunagi-tray.exe' = $tray
        'openwebui/python/python.exe' = $web
        'openwebui/packages/open_webui/main.py' = $web
    }
    foreach ($file in $files.Keys) {
        if ((Test-Path -LiteralPath (Join-Path $destination $file)) -ne $files[$file]) {
            throw "Unexpected installed file state: $selection / $file"
        }
    }
    if ($web) {
        python "$PSScriptRoot/../webui/test-runtime.py" "$destination/openwebui"
        if ($LASTEXITCODE -ne 0) { throw 'Installed Open WebUI did not serve its frontend' }
    }
}
try {
    Check-Installation '' $true $true
    Check-Installation 'agent,agent\tray' $true $false
    Check-Installation 'agent' $false $false
} finally {
    $uninstaller = Join-Path $destination 'unins000.exe'
    if (Test-Path -LiteralPath $uninstaller) {
        $uninstall = Start-Process $uninstaller -ArgumentList '/VERYSILENT /SUPPRESSMSGBOXES /NORESTART' -PassThru -Wait -WindowStyle Hidden
        if ($uninstall.ExitCode -ne 0) { throw "Uninstall failed: $($uninstall.ExitCode)" }
    }
}
