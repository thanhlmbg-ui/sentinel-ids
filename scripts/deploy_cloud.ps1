# Đóng gói và cập nhật website trên Railway. Cần đã đăng nhập: npx @railway/cli login
#   powershell -ExecutionPolicy Bypass -File scripts\deploy_cloud.ps1 [-BundleOnly]
param([string]$Project = "aef50086-677c-48a3-a7c4-fcae805791d4", [string]$Service = "sentinel-web", [string]$Environment = "production", [switch]$BundleOnly)
$ErrorActionPreference = "Stop"; $root = Split-Path $PSScriptRoot -Parent
$dir = Join-Path ([IO.Path]::GetTempPath()) ("sentinel_bundle_" + [guid]::NewGuid().ToString("N").Substring(0, 8))
try {
  & "$root\backend\.venv\Scripts\python.exe" "$root\scripts\make_bundle.py" $dir
  if ($LASTEXITCODE) { throw "Đóng gói thất bại." }
  if ($BundleOnly) { Write-Host "Gói nằm ở $dir"; return }
  $env:RAILWAY_NO_TELEMETRY = "1"; Push-Location $dir
  try { npx --yes "@railway/cli@5.91.2" up --ci --project $Project --environment $Environment --service $Service } finally { Pop-Location }
  if ($LASTEXITCODE) { throw "Deploy thất bại. Phiên bản đang chạy không bị thay thế." }
} finally { if (-not $BundleOnly -and (Test-Path $dir)) { Remove-Item -Recurse -Force $dir } }
