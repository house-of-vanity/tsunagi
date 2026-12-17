#Requires -Version 7.0
[CmdletBinding()]
param(
    [string] $Source = (Join-Path $PSScriptRoot '../../../immich'),
    [switch] $Preview,
    [string] $LlvmPath
)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$work = Join-Path $PSScriptRoot 'build'
$project = Join-Path $work 'src'
$mobile = Join-Path $project 'mobile'
$Source = (Resolve-Path $Source).Path

function Invoke-RenshiStep([string] $Exe) {
    & $Exe @args
    if ($LASTEXITCODE -ne 0) { throw "$Exe failed ($LASTEXITCODE)" }
}

function Set-RenshiToolPath([string] $Path) {
    if (Test-Path $Path) { $env:PATH = "$Path;$env:PATH" }
}

$previousPath = $env:PATH
$previousMode = $env:TSUNAGI_PREVIEW
$previousJar = $env:OPENAPI_JAR
Push-Location $PSScriptRoot
try {
    Set-RenshiToolPath "$work/flutter/bin"
    Set-RenshiToolPath "$work/nasm-2.16.03"
    Set-RenshiToolPath "$env:ProgramFiles/Git/bin"
    if ($env:JAVA_HOME) { Set-RenshiToolPath "$env:JAVA_HOME/bin" }
    $env:TSUNAGI_PREVIEW = $Preview.IsPresent.ToString().ToLowerInvariant()
    Invoke-RenshiStep node ./prepare.mjs $Source

    $version = (Get-Content "$project/open-api/openapitools.json" -Raw | ConvertFrom-Json).'generator-cli'.version
    $jar = Join-Path $work 'openapi.jar'
    if (!(Test-Path $jar)) {
        Invoke-RenshiStep curl.exe -fsSLo $jar "https://repo.maven.apache.org/maven2/org/openapitools/openapi-generator-cli/$version/openapi-generator-cli-$version.jar"
    }
    if ((Get-FileHash $jar).Hash -ne '5790E99B92FB0D3C423AEBE524222FBB7B835E7088BAFCC4F241F93F73845B00') {
        throw 'Unexpected OpenAPI generator. Verify the pinned Immich revision and generator checksum.'
    }
    $env:OPENAPI_JAR = $jar
    Set-Location "$project/open-api"
    Invoke-RenshiStep bash.exe -c 'function openapi-generator-cli { java -Dfile.encoding=UTF-8 -Dline.separator=$''\n'' -jar "$OPENAPI_JAR" "$@"; }; export -f openapi-generator-cli; bash ./bin/generate-dart-sdk.sh'

    Set-Location "$project/native"
    Invoke-RenshiStep cargo build --locked -p native_core_ffi
    Set-Location "$project/native/native_core"
    Invoke-RenshiStep flutter.bat pub get
    if (!$LlvmPath -and (Test-Path "$work/libclang-18.1.1.data/platlib/clang/native/bin/libclang.dll")) {
        $LlvmPath = "$work/libclang-18.1.1.data/platlib/clang/native"
    }
    $ffi = 'ffigen.yaml'
    if ($LlvmPath) {
        $ffi = 'renshi-ffigen.yaml'
        Copy-Item ffigen.yaml $ffi -Force
        $llvm = (Resolve-Path $LlvmPath).Path.Replace('\', '/') | ConvertTo-Json -Compress
        Add-Content $ffi -Value "`nllvm-path:`n  - $llvm"
    }
    Invoke-RenshiStep dart.bat run ffigen --config $ffi

    Set-Location $mobile
    Invoke-RenshiStep flutter.bat pub get --enforce-lockfile
    Invoke-RenshiStep node ./scripts/build_runner_patch.mjs
    Invoke-RenshiStep dart.bat run drift_dev make-migrations
    Get-ChildItem pigeon/*.dart | ForEach-Object {
        Invoke-RenshiStep dart.bat run pigeon --input $_.FullName
    }
    Invoke-RenshiStep dart.bat run easy_localization:generate -S ../i18n
    Invoke-RenshiStep dart.bat run bin/generate_keys.dart
    Invoke-RenshiStep dart.bat run build_runner build
    Invoke-RenshiStep flutter.bat test --no-pub -j 2 test/renshi_test.dart test/services/foreground_upload.service_test.dart test/domain/services/background_worker_service_test.dart test/medium/repositories/backup_repository_test.dart test/providers/backup/backup_provider_test.dart
    Invoke-RenshiStep flutter.bat build apk --debug --target-platform android-arm64 --no-pub

    $variant = if ($Preview) { 'preview' } else { 'debug' }
    Copy-Item 'build/app/outputs/flutter-apk/app-debug.apk' "$work/renshi-$variant.apk" -Force
    Get-Item "$work/renshi-$variant.apk"
} finally {
    Pop-Location
    $env:PATH = $previousPath
    $env:TSUNAGI_PREVIEW = $previousMode
    $env:OPENAPI_JAR = $previousJar
}
