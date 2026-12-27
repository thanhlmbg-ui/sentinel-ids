"""Tạo gói triển khai chỉ gồm các file trong danh sách cho phép: python scripts/make_bundle.py <thư mục trống>. Không sửa hay xóa gì trong dự án."""
import hashlib, json, re, shutil, sys
from pathlib import Path
R = Path(__file__).resolve().parents[1]; sys.stdout.reconfigure(encoding="utf-8")
ALLOW = ["backend/app/**/*", "backend/migrations/**/*", "backend/alembic.ini", "backend/requirements.txt", "backend/requirements-prod.txt", "backend/tests/*.py", "backend/tests/golden_platform.json",
    "frontend/src/**/*", "frontend/public/**/*", "frontend/index.html", "frontend/package.json", "frontend/package-lock.json", "frontend/tsconfig*.json", "frontend/vite.config.ts",
    "poc/config/*.json", "poc/services/*.py", "poc/reports/dataset_facts.json", "poc/tests/*.py", "poc/run_analysis.py", "poc/extractor/src/**/*.java", "poc/extractor/upstream_a26aae2/**/*", "poc/tools/commons-math3-3.5.jar",
    "Model/Random Forest/random_forest.joblib", "Model/*/*.csv", "Model/*/*.json", "demo/synthetic_portscan.pcap", "deploy/*"]
SKIP = re.compile(r"__pycache__|\.pyc|\.bak$|top_1000_anomalies|~$")
DENY = re.compile(r"(^|/)(IDS|CIC_IDS_2017 Dataset|storage|node_modules|\.venv|jdk8|samples|outputs)/|\.ipynb$|\.db|\.pcapng$|(^|/)\.env|INITIAL_CREDENTIALS|(train|test|ids)\.csv$", re.I)
SECRET = re.compile(rb"-----BEGIN [A-Z ]*PRIVATE KEY|argon2id\$v=\d+\$m=\d+,t=\d+,p=\d+\$[A-Za-z0-9+/]{16,}\$|rlwy_[a-z]+_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}")
def main(out: Path) -> int:
    if out.exists() and any(out.iterdir()): print("Thư mục đích phải trống."); return 1
    files = sorted({f for g in ALLOW for f in R.glob(g) if f.is_file() and not SKIP.search(f.relative_to(R).as_posix())}); bad = []
    for f in files:
        n = f.relative_to(R).as_posix()
        if DENY.search(n) or (f.suffix == ".joblib" and "random_forest" not in f.name) or (f.suffix == ".pcap" and not f.name.startswith("synthetic_")): bad.append(f"không được phép: {n}")
        if f.stat().st_size < 5 << 20 and SECRET.search(f.read_bytes()): bad.append(f"có vẻ chứa secret: {n}")
    m = json.loads((R / "poc/config/model_registry.json").read_text("utf-8"))["models"]["Random Forest"]
    if hashlib.sha256((R / m["path"]).read_bytes()).hexdigest() != m["sha256"]: bad.append("SHA-256 của Random Forest không khớp")
    if bad: print("\n".join(bad)); return 1
    for f in files:
        d = out / f.relative_to(R); d.parent.mkdir(parents=True, exist_ok=True)
        if f.suffix in (".sh", "") and f.parent.name == "deploy": d.write_bytes(f.read_bytes().replace(b"\r\n", b"\n"))
        else: shutil.copyfile(f, d)
    shutil.move(out / "deploy/Dockerfile", out / "Dockerfile")
    top = {}
    for f in files: k = "/".join(f.relative_to(R).parts[:2]); a, b = top.get(k, (0, 0)); top[k] = (a + 1, b + f.stat().st_size)
    for k, (n, b) in sorted(top.items()): print(f"{n:5} file {b / 2**20:8.2f} MB  {k}")
    print(f"Tổng {len(files)} file, {sum(f.stat().st_size for f in files) / 2**20:.1f} MB → {out}"); return 0
if __name__ == "__main__": sys.exit(main(Path(sys.argv[1])))
