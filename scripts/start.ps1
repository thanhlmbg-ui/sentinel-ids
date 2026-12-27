# Khoi tao database (neu can), tao tai khoan admin lan dau, chay Sentinel IDS. Ctrl+C de dung.
# -Dev: chay them Vite dev server o http://127.0.0.1:5173    -NoBrowser: khong mo trinh duyet
param([switch]$Dev, [switch]$NoBrowser)
$ErrorActionPreference = "Stop"
[Console]::OutputEncoding = [Text.Encoding]::UTF8; $env:PYTHONIOENCODING = "utf-8"
$root = Split-Path $PSScriptRoot -Parent; $backend = Join-Path $root "backend"; $py = Join-Path $backend ".venv\Scripts\python.exe"
if (-not (Test-Path $py)) { throw "Chua cai dat. Chay scripts\setup.ps1 truoc." }
$me = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if ($me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw "Khong chay bang quyen Administrator: he thong doc file mang khong tin cay." }
& $py (Join-Path $root "scripts\check_env.py"); if ($LASTEXITCODE) { throw "Moi truong chua san sang." }
Push-Location $backend
try {
    & $py -m app.cli init-db; if ($LASTEXITCODE) { throw "Khoi tao database that bai" }
    & $py -m app.cli has-admin
    if ($LASTEXITCODE) { Write-Host "Tao tai khoan quan tri dau tien (admin)."; & $py -m app.cli create-admin; if ($LASTEXITCODE) { throw "Chua tao duoc tai khoan." } }
    $url = & $py -c "from app.config import get_settings as g; print(f'http://{g().host}:{g().port}')"
    $vite = $null
    if ($Dev) { $vite = Start-Process cmd -ArgumentList "/c", "npm run dev" -WorkingDirectory (Join-Path $root "frontend") -PassThru -NoNewWindow; $url = "http://127.0.0.1:5173" }
    Write-Host "Sentinel IDS: $url"
    if (-not $NoBrowser) { Start-Process powershell -WindowStyle Hidden -ArgumentList "-NoProfile", "-Command", "Start-Sleep 4; Start-Process '$url'" }
    & $py -m app
} finally { if ($vite) { taskkill /T /F /PID $vite.Id | Out-Null }; Pop-Location }
