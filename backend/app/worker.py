"""Bộ giám sát job: mỗi lúc chạy một job trong tiến trình con; xử lý hủy, timeout, giới hạn RAM, khôi phục sau khởi động lại, xóa theo thời hạn."""
import json, logging, subprocess, sys, threading, time
from datetime import timedelta
import psutil
from sqlalchemy import select
from . import sandbox
from .config import ROOT, get_settings
from .db import SessionLocal, now
from .models import TERMINAL, Analysis, JobEvent, ProcessingJob
from .pipeline import analysis_dir, mark_failed
from .services.settings import get_config

log = logging.getLogger("sentinel.worker")

def kill_tree(p: subprocess.Popen):
    try: kids = psutil.Process(p.pid).children(recursive=True)
    except psutil.Error: kids = []
    p.kill()
    for k in kids:
        try: k.kill()
        except psutil.Error: pass
    p.wait(30); psutil.wait_procs(kids, timeout=10)

class Worker(threading.Thread):
    def __init__(self): super().__init__(name="job-worker", daemon=True); self.stop_event = threading.Event(); self.wake = threading.Event(); self.current: int | None = None; self._cleanup_at = 0.0

    def recover(self):
        with SessionLocal() as db:
            for j in db.scalars(select(ProcessingJob).where(ProcessingJob.status.not_in((*TERMINAL, "QUEUED")))).all():
                mark_failed(db, j, "INTERRUPTED", "Hệ thống khởi động lại khi đang xử lý. Có thể bấm Thử lại."); log.warning("job %s interrupted", j.id)

    def run(self):
        self.recover()
        while not self.stop_event.is_set():
            try:
                if time.monotonic() > self._cleanup_at: self._cleanup_at = time.monotonic() + 3600; self.retention()
                with SessionLocal() as db: jid = db.scalar(select(ProcessingJob.id).where(ProcessingJob.status == "QUEUED").order_by(ProcessingJob.id).limit(1))
                if jid: self.process(jid); continue
            except Exception: log.exception("worker loop"); time.sleep(1)
            self.wake.wait(1); self.wake.clear()

    def process(self, jid: int):
        with SessionLocal() as db:
            j = db.get(ProcessingJob, jid)
            if j.cancel_requested: return mark_failed(db, j, "CANCELLED", "Đã hủy theo yêu cầu.", status="CANCELLED")
            c = get_config(db); a = db.get(Analysis, j.analysis_id); j.status = a.status = "VALIDATING"; j.message = "Khởi động tiến trình phân tích"; j.started_at = a.started_at = now(); db.commit()
            lim = {"max_bytes": max(c.upload_max_mb << 20, a.file.size_bytes), "timeout_s": c.processing_timeout_s, "max_flows": c.max_flows}; t0 = time.monotonic()
            env, st = None, get_settings(); max_rss = st.job_memory_mb << 20
            if st.sandbox != "off":
                env = sandbox.child_env(); src = st.storage / a.file.stored_path
                if sandbox.uploads_open(): analysis_dir(a.id).mkdir(parents=True, exist_ok=True); lim["sandbox"] = {"read": [str(src)], "write": [str(analysis_dir(a.id)), str(st.db_dir)]}; env["IDS_JAVA"] = str(ROOT / "deploy/java-sandbox")
                elif not a.file.inspection.get("sample"): return mark_failed(db, j, "UPLOADS_CLOSED", "Máy chủ chưa cách ly được tiến trình đọc file lạ nên chỉ phân tích file mẫu.")
            p = subprocess.Popen([sys.executable, "-m", "app.job_runner", str(jid), json.dumps(lim)], cwd=str(ROOT / "backend"), stdin=subprocess.DEVNULL, env=env,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0) | getattr(subprocess, "BELOW_NORMAL_PRIORITY_CLASS", 0))
            self.current, end = jid, None
            try:
                while p.poll() is None:
                    time.sleep(.2); db.expunge_all(); j = db.get(ProcessingJob, jid)
                    if j is None: break               # kết quả đã xong và bị xóa trước khi tiến trình con thoát hẳn
                    try: rss = psutil.Process(p.pid).memory_info().rss
                    except psutil.Error: rss = 0
                    if self.stop_event.is_set(): end = ("INTERRUPTED", "Hệ thống dừng khi đang xử lý. Có thể bấm Thử lại.", "FAILED")
                    elif j.cancel_requested and j.status not in TERMINAL: end = ("CANCELLED", "Đã hủy theo yêu cầu.", "CANCELLED")
                    elif time.monotonic() - t0 > c.processing_timeout_s: end = ("JOB_TIMEOUT", f"Vượt thời gian xử lý tối đa {c.processing_timeout_s} giây.", "FAILED")
                    elif rss > max_rss: end = ("JOB_MEMORY_LIMIT", f"Vượt giới hạn RAM {st.job_memory_mb} MB cho một job.", "FAILED")
                    db.commit()
                    if end: kill_tree(p); break
            finally: self.current = None
            db.expunge_all(); j = db.get(ProcessingJob, jid)
            if j is None or j.status in TERMINAL: return
            if not end: log.error("job %s: child exit code %s at stage %s", jid, p.returncode, j.status)
            code, msg, st = end or ("WORKER_CRASHED", "Tiến trình phân tích dừng bất thường.", "FAILED"); mark_failed(db, j, code, msg, status=st)

    def retention(self):
        from .services.analyses import delete_analysis, purge_unused
        with SessionLocal() as db:
            if h := get_settings().unused_upload_hours: purge_unused(db, h)
            d = get_config(db).retention_days
            if d:
                for a in db.scalars(select(Analysis).where(Analysis.status.in_(TERMINAL), Analysis.created_at < now() - timedelta(days=d))).all(): log.info("retention: %s", a.id); delete_analysis(db, a)
        self.backup()

    def backup(self):
        from .services import backup
        old = max((f.stat().st_mtime for f in backup.folder().glob("sentinel-*.tar.gz")), default=0); h = get_settings().backup_hours
        if not h or time.time() - old < h * 3600: return
        try: f = backup.create(db_only=True); log.info("backup: %s (%d KB)", f.name, f.stat().st_size >> 10)
        except (ValueError, OSError) as e: log.warning("backup failed: %s", e)

    def shutdown(self): self.stop_event.set(); self.wake.set(); self.join(60)
worker = Worker()
