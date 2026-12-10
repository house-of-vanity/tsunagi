# Exercise real component changes on an empty, disposable Windows runner.
param([Parameter(Mandatory)][string]$Installer)
$ErrorActionPreference = 'Stop'
if ((Get-Service Tsunagi -ErrorAction SilentlyContinue) -or
    (Get-Process tsng, tsunagi-tray -ErrorAction SilentlyContinue)) {
    throw 'Component installation tests require a machine without an existing Tsunagi agent or tray'
}
$setup = (Resolve-Path $Installer).Path
$destination = Join-Path $env:RUNNER_TEMP 'Tsunagi component test'
function Check-Installation([string]$selection, [bool]$tray) {
    $argsList = @('/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART', "/DIR=`"$destination`"")
    if ($selection) { $argsList += "/COMPONENTS=`"$selection`"" }
    $result = Start-Process $setup -ArgumentList $argsList -Wait -PassThru -WindowStyle Hidden
    if ($result.ExitCode -ne 0) { throw "Setup failed: $($result.ExitCode)" }
    $files = @{
        'tsng.exe' = $true
        'wintun.dll' = $true
        'tsunagi-tray.exe' = $tray
    }
    foreach ($file in $files.Keys) {
        if ((Test-Path -LiteralPath (Join-Path $destination $file)) -ne $files[$file]) {
            throw "Unexpected installed file state: $selection / $file"
        }
    }
}
try {
    Check-Installation '' $true
    Check-Installation 'agent,agent\tray' $true
    Check-Installation 'agent' $false
} finally {
    $uninstaller = Join-Path $destination 'unins000.exe'
    if (Test-Path -LiteralPath $uninstaller) {
        $uninstall = Start-Process $uninstaller -ArgumentList '/VERYSILENT /SUPPRESSMSGBOXES /NORESTART' -PassThru -Wait -WindowStyle Hidden
        if ($uninstall.ExitCode -ne 0) { throw "Uninstall failed: $($uninstall.ExitCode)" }
    }
}
