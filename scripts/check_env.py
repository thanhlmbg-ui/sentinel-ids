"""Kiểm tra môi trường trước khi chạy. Chỉ đọc, không cài đặt gì. Mã thoát 1 nếu thiếu thành phần bắt buộc."""
import importlib.metadata as im, os, shutil, socket, subprocess, sys
from pathlib import Path
R = Path(__file__).resolve().parents[1]; sys.stdout.reconfigure(encoding="utf-8"); bad = 0
def show(ok, name, note="", need=True):
    global bad; bad += not ok and need; print(f"[{'OK' if ok else 'LỖI' if need else '--'}] {name}{': ' + note if note else ''}")
show(sys.version_info >= (3, 12), "Python", sys.version.split()[0])
want = dict(l.strip().split("==") for l in (R / "backend/requirements.txt").read_text().splitlines() if "==" in l); wrong = []
for k, v in want.items():
    try: h = im.version(k.split("[")[0])
    except im.PackageNotFoundError: h = None
    if h != v: wrong.append(f"{k} cần {v}, đang có {h}")
show(not wrong, "Thư viện Python", "; ".join(wrong[:5]) or f"{len(want)} gói đúng phiên bản")
sys.path.insert(0, str(R / "backend"))
try:
    from app import poc; j = poc.cicflowmeter_service.find_java(); show(True, "Java", subprocess.run([str(j), "-version"], capture_output=True, text=True).stderr.splitlines()[0])
except Exception as e: show(False, "Java", f"{getattr(e, 'message', e)} (xem docs/INSTALLATION.md)")
show((R / "poc/extractor/build/flow-extractor.jar").is_file(), "Bộ trích xuất flow", "poc/extractor/build/flow-extractor.jar")
show((R / "Model/Random Forest/random_forest.joblib").is_file(), "Mô hình triển khai", "Random Forest")
gone = [m for m in ("Random Forest", "Decision Tree", "Logistic Regression", "Isolation Forest") if not (R / "Model" / m / "confusion_matrix.csv").is_file()]
show(not gone, "Kết quả đánh giá 4 mô hình (trang Hiệu suất mô hình)", "thiếu: " + ", ".join(gone) if gone else "")
show((R / "frontend/dist/index.html").is_file(), "Website đã build", "" if (R / "frontend/dist/index.html").is_file() else "chạy: cd frontend; npm ci; npm run build")
n = shutil.which("node"); show(bool(n), "Node.js (chỉ cần khi build lại frontend)", subprocess.run([n, "-v"], capture_output=True, text=True).stdout.strip() if n else "", need=False)
from app.config import get_settings
s = get_settings(); show((s.storage / "sentinel.db").is_file(), "Database", "" if (s.storage / "sentinel.db").is_file() else "sẽ được tạo khi chạy start", need=False)
with socket.socket() as k: show(k.connect_ex((s.host, s.port)) != 0, f"Cổng {s.port}", "" if k else "", need=False)
free = shutil.disk_usage(R).free / 2**30; show(free > 5, "Dung lượng trống", f"{free:.0f} GB")
sys.exit(1 if bad else 0)
