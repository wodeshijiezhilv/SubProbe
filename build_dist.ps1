# Build standalone (--onedir) SubProbe.exe + zip + SHA256SUMS.txt + manifest.json with SHA256
# Run in PowerShell: .\build_dist.ps1 -Version "0.2.2"
param(
    [string]$Version = "0.2.2"
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $Root

$BuildDir = Join-Path $Root "build"
$DistDir  = Join-Path $Root "dist"
$OutDir   = Join-Path $DistDir "SubProbe"
$ZipName  = "SubProbe-v$Version-win64.zip"
$ZipPath  = Join-Path $DistDir $ZipName
$LatestZipName = "SubProbe-win64.zip"
$LatestZipPath = Join-Path $DistDir $LatestZipName

Write-Host "==> Cleaning previous build..."
if (Test-Path $BuildDir)      { Remove-Item $BuildDir -Recurse -Force }
if (Test-Path $OutDir)        { Remove-Item $OutDir -Recurse -Force }
if (Test-Path $ZipPath)       { Remove-Item $ZipPath -Force }
if (Test-Path $LatestZipPath) { Remove-Item $LatestZipPath -Force }

Write-Host "==> Running PyInstaller (--onedir, fast startup & low AV false-positive)..."
python -m PyInstaller `
    --noconfirm `
    --onedir `
    --name "SubProbe" `
    --collect-all curl_cffi `
    --collect-data certifi `
    --hidden-import yaml `
    --hidden-import socksio `
    --exclude-module numpy `
    --exclude-module PIL `
    --exclude-module pygame `
    --exclude-module matplotlib `
    --exclude-module tkinter `
    subprobe.py

if ($LASTEXITCODE -ne 0) { throw "PyInstaller build failed" }

Write-Host "==> Compressing to $ZipPath ..."
Compress-Archive -Path "$OutDir\*" -DestinationPath $ZipPath -Force
Copy-Item -LiteralPath $ZipPath -Destination $LatestZipPath -Force

$Hash = (Get-FileHash -Path $ZipPath -Algorithm SHA256).Hash.ToLowerInvariant()
$Size = (Get-Item $ZipPath).Length

$SumsPath = Join-Path $DistDir "SHA256SUMS.txt"
$SumsContent = "$Hash  $ZipName`n$Hash  $LatestZipName`n"
[System.IO.File]::WriteAllText($SumsPath, $SumsContent, (New-Object System.Text.UTF8Encoding($false)))

$Manifest = [ordered]@{
    schema_version = 1
    updated_at     = (Get-Date).ToString("yyyy-MM-ddTHH:mm:ssK")
    packages       = @(
        [ordered]@{
            id          = "subprobe"
            name        = "SubProbe 节点纯净度与AI解锁清洗引擎"
            version     = $Version
            filename    = $ZipName
            size_bytes  = $Size
            sha256      = $Hash
            entry_exe   = "SubProbe.exe"
            launch_args = "serve --open"
            urls        = @(
                "https://github.com/wodeshijiezhilv/SubProbe/releases/download/v$Version/$ZipName",
                "https://github.com/wodeshijiezhilv/SubProbe/releases/latest/download/SubProbe-win64.zip"
            )
        }
    )
}

$ManifestPath = Join-Path $DistDir "manifest.json"
$Manifest | ConvertTo-Json -Depth 6 | Set-Content -Path $ManifestPath -Encoding UTF8

Write-Host ""
Write-Host "Build completed!"
Write-Host "  Zip       : $ZipPath"
Write-Host "  LatestZip : $LatestZipPath"
Write-Host "  Size      : $([math]::Round($Size / 1MB, 2)) MB"
Write-Host "  SHA256    : $Hash"
Write-Host "  SHA256SUMS: $SumsPath"
Write-Host "  Manifest  : $ManifestPath"
