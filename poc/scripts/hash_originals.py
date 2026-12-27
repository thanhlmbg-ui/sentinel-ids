"""SHA-256 toàn bộ file gốc (ngoài poc/) để chứng minh PoC không sửa dataset, notebook, model."""
import hashlib, json, sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
ROOT = Path(__file__).resolve().parents[2]
def h(p):
    d = hashlib.sha256()
    with open(p, "rb") as f:
        while b := f.read(1 << 22): d.update(b)
    return p.relative_to(ROOT).as_posix(), d.hexdigest()
# Chỉ thư mục và notebook gốc; mã website (backend/, frontend/...) không thuộc phạm vi. File gốc bị xóa hoặc thêm đều bị báo.
files = [p for d in ("CIC_IDS_2017 Dataset", "IDS", "Model") for p in (ROOT / d).rglob("*") if p.is_file()] + list(ROOT.glob("*.ipynb"))
with ThreadPoolExecutor(4) as ex: cur = dict(sorted(ex.map(h, files)))
out = ROOT / "poc/reports/original_hashes.json"
if len(sys.argv) > 1 and sys.argv[1] == "check":
    old = json.loads(out.read_text("utf-8"))
    diff = sorted(k for k in old.keys() | cur.keys() if old.get(k) != cur.get(k))
    print("UNCHANGED" if not diff else f"CHANGED {diff}", len(cur), "files"); sys.exit(bool(diff))
out.write_text(json.dumps(cur, indent=1, ensure_ascii=False), "utf-8"); print("saved", len(cur))
