import json, re, secrets, shutil, subprocess, sys, threading
from datetime import timedelta
from pathlib import Path
from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session
from .. import poc, sandbox
from ..config import ROOT, get_settings
from ..db import now
from ..errors import ApiError, not_found
from ..models import TERMINAL, Analysis, ProcessingJob, Report, UploadedFile, User
from ..pipeline import analysis_dir, clear_results, read_chunks
from ..poc import PipelineError
from ..security import is_admin
from .settings import get_config, severity_rules

def visible(user: User):
    """Điều kiện phạm vi: Analyst chỉ thấy phân tích của mình, Admin thấy tất cả."""
    return True if is_admin(user) else Analysis.owner_id == user.id
def scope_ids(user: User, analysis_id: str | None = None, completed=True):
    q = select(Analysis.id)
    if not is_admin(user): q = q.where(Analysis.owner_id == user.id)
    if completed: q = q.where(Analysis.status == "COMPLETED")
    if analysis_id: q = q.where(Analysis.id == analysis_id)
    return q
def get_analysis(db: Session, user: User, aid: str) -> Analysis:
    a = db.get(Analysis, aid)
    if not a or not (is_admin(user) or a.owner_id == user.id): raise not_found("Phân tích")
    return a

def safe_name(n: str) -> str:
    """Tên chỉ để hiển thị; file lưu trên đĩa luôn dùng tên ngẫu nhiên do hệ thống sinh."""
    n = re.sub(r"[\x00-\x1f\x7f<>:\"|?*]", "_", n.replace("\\", "/").rsplit("/", 1)[-1]).strip(" .")
    return n[-200:] or "upload"

EXTENSIONS = {"pcap": ("pcap", "cap"), "pcapng": ("pcapng", "ntar"), "csv": ("csv",)}
def extension_mismatch(name: str, fmt: str) -> bool:
    """So theo tên người dùng gửi; file trên đĩa luôn có đuôi .bin nên cờ của validate_file không dùng được ở đây."""
    return Path(name).suffix.lower().lstrip(".") not in EXTENSIONS[fmt]

_inspecting = threading.BoundedSemaphore(2)
def inspect_upload(path: Path, max_mb: int, max_flows: int) -> tuple[dict, dict]:
    """Trên Cloud, file lạ được đọc trong tiến trình cách ly thay vì trong tiến trình API."""
    if get_settings().sandbox == "off": return inspect_local(path, max_mb, max_flows)
    try:
        with _inspecting: r = subprocess.run([sys.executable, "-m", "app.inspect_file", str(path), str(max_mb), str(max_flows)], cwd=ROOT / "backend", env=sandbox.child_env(), stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=120)
        d = json.loads(r.stdout)
    except (subprocess.TimeoutExpired, ValueError): raise PipelineError("INSPECTION_FAILED", "Không kiểm tra được file này trong giới hạn cho phép.")
    if "code" in d: raise PipelineError(d["code"], d["message"], d["details"])
    return d["v"], d["i"]

def inspect_local(path: Path, max_mb: int, max_flows: int) -> tuple[dict, dict]:
    v = poc.file_validator.validate_file(path, max_mb << 20)
    if v["format"] == "csv":
        d = next(read_chunks(path, max_flows, 2000)); prof = poc.feature_mapper.detect_profile(d.columns); x, m, r = poc.feature_mapper.map_features(d)
        return v, {"kind": "csv", "profile": prof, "features_mapped": 70, "columns": len(d.columns), "metadata_available": r["metadata_available"], "has_ip": "Source IP" in m}
    i = poc.file_validator.inspect_capture(path).as_dict(); i.pop("content_digest")
    if i["linktypes"] != [1]: raise PipelineError("UNSUPPORTED_LINKTYPE", f"Chỉ hỗ trợ Ethernet (link type 1). File có: {i['linktypes']}.")
    return v, {"kind": "capture", **i}

def storage_used(db: Session, uid: int) -> int:
    """Dung lượng trên đĩa của một người: file tải lên, kết quả phân tích, báo cáo."""
    s = lambda c, o: int(db.scalar(select(func.coalesce(func.sum(c), 0)).where(o == uid)))
    n = s(UploadedFile.size_bytes, UploadedFile.owner_id) + s(Report.size_bytes, Report.owner_id)
    for aid in db.scalars(select(Analysis.id).where(Analysis.owner_id == uid)):
        for p in analysis_dir(aid).rglob("*"):
            try: n += p.stat().st_size if p.is_file() else 0
            except OSError: pass
    return n
def check_quota(db: Session, user: User, extra: int = 0):
    q = get_settings().user_quota_mb << 20
    if q and (used := storage_used(db, user.id)) + extra > q: raise ApiError(413, "QUOTA_EXCEEDED", f"Bạn đã dùng {used / 2**20:.0f}/{q >> 20} MB. Hãy xóa bớt phân tích, file hoặc báo cáo cũ.", {"used_bytes": used, "quota_bytes": q})
def check_active(db: Session, user: User):
    n = get_settings().user_active_jobs
    if n and db.scalar(select(func.count()).select_from(Analysis).where(Analysis.owner_id == user.id, Analysis.status.not_in(TERMINAL))) >= n: raise ApiError(429, "TOO_MANY_JOBS", f"Mỗi người chỉ có tối đa {n} phân tích đang chờ hoặc đang chạy. Hãy đợi một phân tích xong.")

SAMPLES = {"portscan": ("synthetic_portscan.pcap", "Quét cổng tổng hợp (PCAP)")}      # file do chương trình tạo, không phải lưu lượng thật
def add_sample(db: Session, user: User, key: str) -> UploadedFile:
    if key not in SAMPLES or not (src := ROOT / "demo" / SAMPLES[key][0]).is_file(): raise not_found("File mẫu")
    c = get_config(db); fid = secrets.token_hex(16); rel = f"uploads/{fid}.bin"; dst = get_settings().storage / rel; shutil.copyfile(src, dst); v, i = inspect_local(dst, c.upload_max_mb, c.max_flows)
    f = UploadedFile(id=fid, owner_id=user.id, original_name=src.name, stored_path=rel, format=v["format"], size_bytes=v["size_bytes"], sha256=v["sha256"], inspection={**i, "sample": key}); db.add(f); return f

def create_analysis(db: Session, user: User, file_id: str, normalize_padding: bool) -> Analysis:
    f = db.get(UploadedFile, file_id)
    if not f or f.owner_id != user.id: raise not_found("File")
    if normalize_padding and f.format == "csv": raise ApiError(422, "PADDING_NOT_APPLICABLE", "Padding Normalization chỉ áp dụng cho PCAP/PCAPNG.")
    check_active(db, user); check_quota(db, user)
    a = Analysis(id=f"AN-{now():%Y%m%d}-{secrets.token_hex(3).upper()}", owner_id=user.id, file_id=f.id, normalize_padding=normalize_padding, severity_snapshot=severity_rules(db))
    db.add(a); db.flush(); db.add(ProcessingJob(analysis_id=a.id, message="Đang chờ xử lý")); return a

def retry(db: Session, a: Analysis) -> ProcessingJob:
    if a.status not in ("FAILED", "CANCELLED"): raise ApiError(409, "NOT_RETRYABLE", "Chỉ thử lại được phân tích đã thất bại hoặc đã hủy.")
    if not (get_settings().storage / a.file.stored_path).is_file(): raise ApiError(409, "SOURCE_MISSING", "File gốc không còn trong kho lưu trữ.")
    j = ProcessingJob(analysis_id=a.id, attempt=len(a.jobs) + 1, message="Đang chờ xử lý"); db.add(j); a.status = "QUEUED"; a.use_deployed_model(); a.finished_at = a.started_at = a.elapsed_s = None; a.severity_snapshot = severity_rules(db); return j

def delete_analysis(db: Session, a: Analysis):
    if a.status not in TERMINAL: raise ApiError(409, "ANALYSIS_RUNNING", "Hãy hủy phân tích trước khi xóa.")
    f, aid = a.file, a.id; clear_results(db, aid); db.execute(delete(Analysis).where(Analysis.id == aid)); db.flush(); shutil.rmtree(analysis_dir(aid), ignore_errors=True)
    if not db.scalar(select(func.count()).select_from(Analysis).where(Analysis.file_id == f.id)): delete_file(db, f)
    db.commit(); db.expire_all()

def purge_unused(db: Session, hours: int) -> int:
    """Xóa file đã tải lên nhưng không được phân tích sau số giờ cho trước, và phần tải dở."""
    old = now() - timedelta(hours=hours); n = 0
    for f in db.scalars(select(UploadedFile).where(UploadedFile.created_at < old, UploadedFile.id.not_in(select(Analysis.file_id)))).all(): delete_file(db, f); n += 1
    db.commit()
    for p in (get_settings().storage / "uploads").glob("*.part"):
        try:
            if p.stat().st_mtime < old.timestamp(): p.unlink()
        except OSError: pass
    return n

def delete_file(db: Session, f: UploadedFile):
    (get_settings().storage / f.stored_path).unlink(missing_ok=True); db.execute(delete(UploadedFile).where(UploadedFile.id == f.id))
