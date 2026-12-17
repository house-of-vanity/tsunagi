$ErrorActionPreference = 'Stop'
$script = Join-Path $PSScriptRoot 'start-preview.ps1'
$root = Join-Path ([IO.Path]::GetTempPath()) ([Guid]::NewGuid().ToString('N'))
$valid = 'ab' * 32
foreach ($case in @(
    @('wrong', $valid, 'Invalid profile'),
    @($valid, 'wrong', 'Invalid phone'),
    @($valid, $valid, 'Incomplete preview')
)) {
    try {
        & $script -ProfileId $case[0] -PhoneId $case[1] -Root $root -DatabaseHelper 'missing.ps1'
        throw 'Unexpected success'
    } catch {
        if ($_.Exception.Message -notlike ($case[2] + '*')) { throw }
    }
}
Write-Output 'Preview launch rejects invalid identities and missing binaries before starting services.'
