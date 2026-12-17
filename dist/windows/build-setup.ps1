param(
    [Parameter(Mandatory)][string]$Version,
    [Parameter(Mandatory)][string]$BinaryDirectory,
    [string]$RenshiDirectory
)
$ErrorActionPreference = 'Stop'
$extraDefines = @()
if ($RenshiDirectory) {
    $bundle = (Resolve-Path -LiteralPath $RenshiDirectory).Path
    foreach ($file in 'manifest.json', 'node.exe', 'launch.cjs') {
        if (!(Test-Path -LiteralPath (Join-Path $bundle $file) -PathType Leaf)) { throw "Renshi is missing $file" }
    }
    & (Join-Path $bundle 'node.exe') (Join-Path $PSScriptRoot '../../scripts/renshi-windows/verify.cjs') $bundle
    if ($LASTEXITCODE) { throw 'Invalid Renshi payload' }
    $extraDefines += "/DRenshiDir=$bundle"
}
Invoke-WebRequest -Uri https://www.wintun.net/builds/wintun-0.14.1.zip -OutFile wintun.zip
$hash = (Get-FileHash wintun.zip -Algorithm SHA256).Hash
if ($hash -ne '07C256185D6EE3652E09FA55C0B673E2624B565E02C4B9091C79CA7D2F24EF51') {
  throw "wintun.zip has an unexpected hash: $hash"
}
Expand-Archive wintun.zip -DestinationPath wintun-dl
$compiler = Join-Path $PWD 'inno-portable'
$download = Join-Path $PWD 'inno-7.1.1.exe'
Invoke-WebRequest -Uri 'https://github.com/jrsoftware/issrc/releases/download/is-7_1_1/innosetup-7.1.1-x64.exe' -OutFile $download
if ((Get-FileHash $download -Algorithm SHA256).Hash -ne '8a5a6711c3766a6e5fb74f280ba0e3551e719ce94538d901fdbd1f8f9920b3f0') {
  throw 'Inno Setup compiler checksum mismatch'
}
$result = Start-Process $download -ArgumentList "/PORTABLE=1 /CURRENTUSER /VERYSILENT /NOICONS /SUPPRESSMSGBOXES /NORESTART /DIR=`"$compiler`"" -Wait -PassThru -WindowStyle Hidden
if ($result.ExitCode -ne 0) { throw "Cannot prepare Inno Setup: $($result.ExitCode)" }
$iscc = Join-Path $compiler 'ISCC.exe'
$stage = (Resolve-Path $BinaryDirectory).Path
& $iscc @extraDefines "/DAppVersion=$version" "/DSourceDir=$stage" `
  "/DWintunDir=$(Join-Path $PWD 'wintun-dl/wintun/bin/amd64')" `
  "/O$PWD" (Join-Path $PSScriptRoot 'tsunagi.iss')
if ($LASTEXITCODE -ne 0) { throw "ISCC failed with $LASTEXITCODE" }
& "$PSScriptRoot/test-icons.ps1" "$stage/tsng.exe" "$stage/tsunagi-tray.exe" "$PWD/tsunagi-setup-$version-x86_64.exe"
