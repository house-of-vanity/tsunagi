#Requires -Version 7.0
param(
    [Parameter(Mandatory)][string]$ProfileId,
    [Parameter(Mandatory)][string]$PhoneId,
    [Parameter(Mandatory)][string]$DatabaseHelper,
    [string]$Root = (Join-Path $PSScriptRoot '../../target/renshi-preview')
)
$ErrorActionPreference = 'Stop'
if ($ProfileId -cnotmatch '\A[0-9a-f]{64}\z') { throw 'Invalid profile ID' }
if ($PhoneId -cnotmatch '\A[0-9a-f]{64}\z') { throw 'Invalid phone endpoint ID' }
foreach ($file in 'tsng.exe','tsunagi-tray.exe','renshi/launch.cjs','renshi/manifest.json') {
    if (!(Test-Path -LiteralPath (Join-Path $Root $file) -PathType Leaf)) { throw "Incomplete preview, missing $file" }
}
$Root = (Resolve-Path -LiteralPath $Root).Path
$tray = Join-Path $Root 'tsunagi-tray.exe'
$agent = Join-Path $Root 'tsng.exe'
if (Get-Process -Name tsunagi-tray -ErrorAction SilentlyContinue | Where-Object Path -eq $tray) {
    Write-Output 'Preview is running. Use Open Immich from its tray icon.'
    return
}
# The caller supplies the trusted local provisioning helper. No credentials in arguments.
. (Resolve-Path -LiteralPath $DatabaseHelper).Path
$profileRoot = Join-Path $env:LOCALAPPDATA 'tsunagi/renshi-preview'
$env:TSUNAGI_CONTROL_SOCKET = Join-Path $profileRoot 'agent.sock'
$env:TSUNAGI_STATE_DIR = Join-Path $profileRoot 'state'
$env:TSUNAGI_CACHE_DIR = Join-Path $profileRoot 'cache'
if (!(Test-Path -LiteralPath $env:TSUNAGI_STATE_DIR -PathType Container)) { throw 'Missing existing preview identity' }
if (!(Get-Process -Name tsng -ErrorAction SilentlyContinue | Where-Object Path -eq $agent)) {
    Start-Process -FilePath $agent -WorkingDirectory $Root -WindowStyle Hidden -ArgumentList @(
        'up','--no-tun','--no-dns','--interface','renshi-preview','--hostname','renshi-preview'
    )
}
$deadline = (Get-Date).AddSeconds(30)
do {
    $profiles = & $agent profile list 2>$null
    if ($LASTEXITCODE -eq 0) { break }
    Start-Sleep -Milliseconds 250
} while ((Get-Date) -lt $deadline)
if ($LASTEXITCODE -ne 0 -or !($profiles -cmatch "^\*\s+.*\s+$ProfileId\s*$")) { throw 'Unexpected active preview profile' }
$settings = [Diagnostics.ProcessStartInfo]::new($tray,'--open --open-immich')
$settings.WorkingDirectory = $Root
$settings.UseShellExecute = $false
$settings.CreateNoWindow = $true
foreach ($name in @($settings.Environment.Keys)) {
    if ($name -like 'RENSHI_*') { [void]$settings.Environment.Remove($name) }
}
$settings.Environment['RENSHI_PREVIEW_PEER'] = $PhoneId
$settings.Environment['RENSHI_PREVIEW_FILE'] = Join-Path $Root 'host.json'
$forward = Start-RenshiPreviewDatabase $settings
try {
    $settings.Environment["RENSHI_DB_URL_$ProfileId"] = $settings.Environment['RENSHI_DB_URL']
    [void]$settings.Environment.Remove('RENSHI_DB_URL')
    $process = [Diagnostics.Process]::Start($settings)
    [void]$settings.Environment.Remove("RENSHI_DB_URL_$ProfileId")
    $process.WaitForExit()
} finally {
    if ($forward -and !$forward.HasExited) { Stop-Process -InputObject $forward }
}
