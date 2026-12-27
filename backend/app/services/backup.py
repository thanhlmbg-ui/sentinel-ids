"""Sao lưu và khôi phục database cùng file kết quả. Khôi phục chỉ được áp dụng ở lần khởi động kế tiếp, khi không tiến trình nào đang mở database."""
import json, shutil, sqlite3, tarfile
from contextlib import closing
from pathlib import Path
from ..config import get_settings
from ..db import now

DIRS = ("uploads", "analyses", "reports")
KEEP = 3
def db_file() -> Path: return Path(get_settings().db_url.removeprefix("sqlite:///"))
def folder() -> Path: p = get_settings().storage / "backups"; p.mkdir(exist_ok=True); return p
def _size(p: Path) -> int: return sum(f.stat().st_size for f in p.rglob("*") if f.is_file())

def snapshot(dst: Path):
    """Bản chụp nhất quán ngay cả khi website đang chạy (SQLite Online Backup API)."""
    with closing(sqlite3.connect(db_file())) as a, closing(sqlite3.connect(dst)) as b: a.backup(b)
    check(dst)
def check(p: Path) -> dict:
    with closing(sqlite3.connect(p)) as c:
        if (r := c.execute("PRAGMA integrity_check").fetchone()[0]) != "ok": raise ValueError(f"Database hỏng: {r}")
        return {t: c.execute(f"SELECT count(*) FROM {t}").fetchone()[0] for t in ("users", "analyses", "network_flows", "predictions", "alerts", "reports")}

def create(db_only: bool = False) -> Path:
    s = get_settings().storage; need = db_file().stat().st_size * 2 + (0 if db_only else sum(_size(s / d) for d in DIRS)); free = shutil.disk_usage(s).free
    if free < need: raise ValueError(f"Cần khoảng {need >> 20} MB trống để sao lưu, hiện có {free >> 20} MB. Thử --db-only hoặc xóa bớt dữ liệu.")
    name = f"sentinel-{now():%Y%m%d-%H%M%S}"; tmp = folder() / f"{name}.db"; out = folder() / f"{name}.tar.gz"; part = folder() / f"{name}.part"
    try:
        snapshot(tmp); info = folder() / f"{name}.json"; info.write_text(json.dumps({"created_at": now().isoformat(), "db_only": db_only, "counts": check(tmp)}), "utf-8")
        with tarfile.open(part, "w:gz", compresslevel=5) as t:
            t.add(tmp, "sentinel.db"); t.add(info, "backup.json")
            if not db_only:
                for d in DIRS: t.add(s / d, d)
        part.replace(out)
    finally:
        for p in (tmp, part, folder() / f"{name}.json"): p.unlink(missing_ok=True)
    for old in sorted(folder().glob("sentinel-*.tar.gz"))[:-KEEP]: old.unlink()
    return out

def stage_restore(src: Path) -> dict:
    """Giải nén và kiểm tra bản sao lưu vào vùng chờ. Dữ liệu hiện tại chưa bị đụng tới."""
    st = get_settings().storage / "restore"; shutil.rmtree(st, ignore_errors=True); st.mkdir()
    try:
        with tarfile.open(src) as t: t.extractall(st, filter="data")
        info = json.loads((st / "backup.json").read_text("utf-8")); got = check(st / "sentinel.db")
        if got != info["counts"]: raise ValueError("Số dòng không khớp với lúc sao lưu.")
    except BaseException: shutil.rmtree(st, ignore_errors=True); raise
    (st / "READY").touch(); return {**info, "counts": got}

def apply_pending() -> Path | None:
    """Gọi khi khởi động, trước khi mở database. Dữ liệu cũ được chuyển vào backups/before-restore-…, không bị xóa."""
    s = get_settings().storage; st = s / "restore"
    if not (st / "READY").is_file(): return None
    keep = folder() / f"before-restore-{now():%Y%m%d-%H%M%S}"; keep.mkdir(); db = db_file()
    for x in ("", "-wal", "-shm"):
        if (p := Path(f"{db}{x}")).exists(): shutil.move(p, keep / f"sentinel.db{x}")
    shutil.move(st / "sentinel.db", db)
    for d in DIRS:
        if (st / d).is_dir(): shutil.move(s / d, keep / d); shutil.move(st / d, s / d)
    shutil.rmtree(st); return keep
