# Tạo môi trường trong thư mục dự án. Không cần quyền Administrator, không đổi PATH hay Anaconda.
# Dùng: powershell -ExecutionPolicy Bypass -File scripts\setup.ps1 [-Python "đường dẫn python.exe 3.12+"]
param([string]$Python = "")
$ErrorActionPreference = "Stop"
$root = Split-Path $PSScriptRoot -Parent
$venv = Join-Path $root "backend\.venv\Scripts\python.exe"
if (-not (Test-Path $venv)) {
    if (-not $Python) { $c = Get-Command python -ErrorAction SilentlyContinue; if ($c) { $Python = $c.Source } else { throw "Khong thay Python. Truyen -Python <duong dan>." } }
    & $Python -m venv (Join-Path $root "backend\.venv"); if ($LASTEXITCODE) { throw "Tao venv that bai" }
}
& $venv -m pip install --disable-pip-version-check -r (Join-Path $root "backend\requirements.txt"); if ($LASTEXITCODE) { throw "Cai thu vien Python that bai" }
Push-Location (Join-Path $root "frontend")
try { npm ci; if ($LASTEXITCODE) { throw "npm ci that bai" }; npm run build; if ($LASTEXITCODE) { throw "Build frontend that bai" } } finally { Pop-Location }
& $venv (Join-Path $root "scripts\check_env.py")
