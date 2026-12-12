# Сборка релизного архива AllPass одной командой.
#
# Версия берётся из utils/constants.h (G_VERSION_LABEL) — тот же источник,
# что и у CMake, поэтому вручную дублировать номер нигде не нужно.
#
# Пример:
#   pwsh -File tools/release.ps1
#   pwsh -File tools/release.ps1 -SkipHub

param(
    [string]$QtBin = "C:\Qt\6.11.1\llvm-mingw_64\bin",
    [string]$MingwBin = "C:\Qt\Tools\llvm-mingw1706_64\bin",
    [string]$NinjaDir = "C:\Qt\Tools\Ninja",
    [string]$ReleaseDir = "C:\Users\naw19\YandexDisk\Shared\AllPass_last_release",
    [string]$HubDir = "C:\Users\naw19\qt_projects\_hub\apps\AllPass",
    [string]$SevenZip = "C:\Program Files\7-Zip\7z.exe",
    [string]$PasswordFile = "",
    [switch]$SkipHub
)

$ErrorActionPreference = "Stop"

$repo = Split-Path -Parent $PSScriptRoot

# --- Версия из единственного источника --------------------------------------
$constants = Get-Content (Join-Path $repo "utils\constants.h") -Raw
if ($constants -notmatch 'G_VERSION_LABEL\s*=\s*"#v([0-9]+\.[0-9]+)"') {
    throw "Не удалось прочитать G_VERSION_LABEL из utils/constants.h"
}
$version = $Matches[1]
$zipName = "AllPass_v${version}_bin.zip"
$stageRoot = Join-Path $env:TEMP "opencode\allpass-release-$version"
$stageDir = Join-Path $stageRoot "AllPass_v${version}_bin"
$buildDir = Join-Path $env:TEMP "opencode\allpass-release-build"

if (-not $PasswordFile) {
    $PasswordFile = Join-Path $ReleaseDir "password.txt"
}
if (-not (Test-Path $PasswordFile)) {
    throw "Нет файла с паролем архива: $PasswordFile"
}
$password = (Get-Content $PasswordFile -Raw).Trim()
if (-not $password) {
    throw "Пустой пароль архива в $PasswordFile"
}

Write-Host "AllPass $version" -ForegroundColor Cyan

# --- Сборка ------------------------------------------------------------------
$env:PATH = "$NinjaDir;$QtBin;$MingwBin;" + $env:PATH
$configure = @("-S", $repo, "-B", $buildDir, "-G", "Ninja", "-DCMAKE_BUILD_TYPE=Release")
& cmake @configure | Out-Null
if ($LASTEXITCODE -ne 0) { throw "cmake configure failed" }

& cmake --build $buildDir --target AllPass
if ($LASTEXITCODE -ne 0) { throw "cmake build failed" }

$exe = Join-Path $buildDir "AllPass.exe"
if (-not (Test-Path $exe)) { throw "Не найден $exe" }

# --- staging + windeployqt ---------------------------------------------------
Remove-Item $stageRoot -Recurse -Force -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force -Path $stageDir | Out-Null
Copy-Item $exe (Join-Path $stageDir "AllPass.exe")

& (Join-Path $QtBin "windeployqt.exe") --no-translations (Join-Path $stageDir "AllPass.exe")
if ($LASTEXITCODE -ne 0) { throw "windeployqt failed" }

# --- проверка, что собранное приложение запускается --------------------------
$helpOut = Join-Path $stageRoot "help.txt"
$helpErr = Join-Path $stageRoot "help.err"
$proc = Start-Process -FilePath (Join-Path $stageDir "AllPass.exe") -ArgumentList "--help" `
    -PassThru -Wait -RedirectStandardOutput $helpOut -RedirectStandardError $helpErr
if ($proc.ExitCode -ne 0) { throw "AllPass --help вернул код $($proc.ExitCode)" }
if ((Get-Item $helpErr).Length -gt 0) {
    Write-Warning "stderr при --help: $((Get-Content $helpErr -Raw).Trim())"
}

# --- архив, контрольная сумма ------------------------------------------------
if (-not (Test-Path $SevenZip)) { throw "Не найден 7-Zip: $SevenZip" }
New-Item -ItemType Directory -Force -Path $ReleaseDir | Out-Null
$zip = Join-Path $ReleaseDir $zipName
Remove-Item $zip -Force -ErrorAction SilentlyContinue

Push-Location $stageRoot
try {
    & $SevenZip a -tzip "-p$password" -mem=AES256 -mx=9 $zip "AllPass_v${version}_bin" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "7z failed" }
}
finally {
    Pop-Location
}

$hash = (Get-FileHash $zip -Algorithm SHA256).Hash
"$hash *$zipName" | Set-Content -Encoding ASCII "$zip.sha256"

# --- hub ---------------------------------------------------------------------
if (-not $SkipHub -and (Test-Path $HubDir)) {
    Copy-Item $exe (Join-Path $HubDir "AllPass.exe") -Force
    Write-Host "Hub обновлён: $HubDir"
}

Write-Host ""
Write-Host "Готово:"
Write-Host "  архив : $zip ($([Math]::Round((Get-Item $zip).Length / 1MB, 1)) МБ)"
Write-Host "  sha256: $hash"
Write-Host "  версия: $version"
