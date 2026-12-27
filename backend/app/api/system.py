"""Mô hình, dataset, báo cáo, cấu hình, tình trạng hệ thống."""
import platform, secrets, shutil
from fastapi import APIRouter, Query, Request
from fastapi.responses import FileResponse
from sqlalchemy import func, select, text
from .. import __version__, poc, sandbox
from ..config import ROOT, get_settings
from ..errors import ApiError, not_found
from ..models import DEPLOYED_MODEL, TERMINAL, AuditLog, ModelEntry, ProcessingJob, Report, SeverityRule
from ..schemas import AuditOut, Page, ReportIn, ReportOut, ReportType, SeverityIn
from ..security import audit, is_admin, report_limit
from ..services import analytics, reports as rep
from ..services.exports import csv_stream
from ..services.settings import SystemConfig, get_config, save_config, severity_rules
from ..worker import worker
from .common import DB, P, Admin, Me, page, paginate
models = APIRouter(prefix="/models", tags=["models"]); reports = APIRouter(prefix="/reports", tags=["reports"]); settings = APIRouter(prefix="/settings", tags=["settings"]); health = APIRouter(prefix="/health", tags=["health"])

@models.get("")
def list_models(_: Me) -> list[dict]: return analytics.models()
@models.get("/dataset")
def dataset(_: Me) -> dict: return analytics.dataset()

ro = lambda r: ReportOut(**{k: getattr(r, k) for k in ReportOut.model_fields if k != "owner"}, owner=r.owner.username)
args = lambda b: b.model_dump(exclude={"type", "format"})
@reports.get("")
def list_reports(db: DB, me: Me, p: P, type: ReportType | None = None) -> Page[ReportOut]:
    q = select(Report)
    if not is_admin(me): q = q.where(Report.owner_id == me.id)
    if type: q = q.where(Report.type == type)
    r, n = paginate(db, q, p, (Report.id.desc(),)); return page([ro(x) for x in r], n, p)
@reports.post("/preview")
def preview(b: ReportIn, db: DB, me: Me) -> dict: return rep.build(db, me, b.type, **args(b), limit=50)
@reports.post("", status_code=201)
def create(b: ReportIn, request: Request, db: DB, me: Me) -> ReportOut:
    report_limit.check(me.id); report_limit.hit(me.id); d = rep.build(db, me, b.type, **args(b)); data = rep.pdf(d, me.full_name or me.username) if b.format == "pdf" else b"".join(csv_stream(rep.csv_rows(db, me, b.type, **args(b)))); rel = f"reports/{secrets.token_hex(16)}.{b.format}"; (get_settings().storage / rel).write_bytes(data)
    r = Report(owner_id=me.id, owner=me, type=b.type, format=b.format, title=f"{d['title']} – {d['subtitle']}"[:200], filters=b.model_dump(mode="json", exclude={"type", "format"}, exclude_none=True), stored_path=rel, size_bytes=len(data)); db.add(r); db.flush(); audit(db, request, me, "REPORT_CREATED", ("report", r.id), type=b.type, format=b.format); db.commit(); return ro(r)
def get_report(db, me, rid):
    r = db.get(Report, rid)
    if not r or not (is_admin(me) or r.owner_id == me.id): raise not_found("Báo cáo")
    return r
@reports.get("/{rid}/download")
def download(rid: int, request: Request, db: DB, me: Me):
    r = get_report(db, me, rid); p = get_settings().storage / r.stored_path
    if not p.is_file(): raise not_found("File báo cáo")
    audit(db, request, me, "REPORT_DOWNLOADED", ("report", rid)); db.commit(); return FileResponse(p, media_type="application/pdf" if r.format == "pdf" else "text/csv; charset=utf-8", filename=f"sentinel_{r.type.lower()}_{r.id}.{r.format}")
@reports.delete("/{rid}", status_code=204)
def remove(rid: int, request: Request, db: DB, me: Me): r = get_report(db, me, rid); (get_settings().storage / r.stored_path).unlink(missing_ok=True); db.delete(r); audit(db, request, me, "REPORT_DELETED", ("report", rid)); db.commit()

@settings.get("")
def get_settings_(db: DB, _: Me) -> dict: return {"config": get_config(db).model_dump(), "severity_rules": severity_rules(db), "caps": get_settings().config_caps, "uploads_open": sandbox.uploads_open()}
@settings.put("")
def put_settings(b: SystemConfig, request: Request, db: DB, me: Admin) -> SystemConfig:
    old = get_config(db).model_dump(); save_config(db, b); audit(db, request, me, "SETTINGS_UPDATED", None, changed={k: [old[k], v] for k, v in b.model_dump().items() if old[k] != v}); db.commit(); return b
@settings.put("/severity")
def put_severity(b: SeverityIn, request: Request, db: DB, me: Admin) -> dict[str, str]:
    """Chỉ áp dụng cho phân tích mới; cảnh báo cũ giữ mức độ theo quy tắc lúc phân tích."""
    rows = {r.label: r for r in db.scalars(select(SeverityRule)) if r.label != "ANOMALY"}
    if bad := set(b.rules) - set(rows): raise ApiError(422, "UNKNOWN_LABEL", "Nhãn không hợp lệ.", {"labels": sorted(bad)[:20]})
    ch = {l: [rows[l].severity, s] for l, s in b.rules.items() if rows[l].severity != s}
    for l, (_, s) in ch.items(): rows[l].severity, rows[l].updated_by = s, me.id
    audit(db, request, me, "SEVERITY_UPDATED", None, changed=ch); db.commit(); return severity_rules(db)
@settings.get("/audit")
def audit_logs(db: DB, _: Admin, p: P, action: str | None = Query(None, max_length=50)) -> Page[AuditOut]:
    q = select(AuditLog)
    if action: q = q.where(AuditLog.action == action)
    r, n = paginate(db, q, p, (AuditLog.id.desc(),)); return page([AuditOut.model_validate(x) for x in r], n, p)

@health.get("")
def live(db: DB) -> dict: db.execute(text("SELECT 1")); return {"status": "ok"}
@health.get("/details")
def details(db: DB, me: Me) -> dict:
    def chk(f):
        try: f(); return "ok"
        except Exception as e: return f"error: {getattr(e, 'code', type(e).__name__)}"
    def jar():
        if not (ROOT / "poc/extractor/build/flow-extractor.jar").is_file(): raise ApiError(500, "EXTRACTOR_NOT_BUILT", "")
    model = db.scalar(select(ModelEntry).where(ModelEntry.name == DEPLOYED_MODEL))
    def mdl():
        if not (ROOT / model.path).is_file(): raise ApiError(500, "MODEL_NOT_FOUND", "")
    c = {"database": chk(lambda: db.execute(text("SELECT 1"))), "worker": "ok" if worker.is_alive() else "error: stopped", "java": chk(poc.cicflowmeter_service.find_java), "extractor": chk(jar), "model": chk(mdl)}
    if get_settings().sandbox != "off": c["sandbox"] = "ok" if sandbox.uploads_open() else "error: NOT_ENFORCED"
    d = shutil.disk_usage(get_settings().storage); return {"status": "ok" if all(v == "ok" for v in c.values()) else "degraded", "components": c, "active_job": worker.current, "queued_jobs": db.scalar(select(func.count()).select_from(ProcessingJob).where(ProcessingJob.status.not_in(TERMINAL))), "disk_free_bytes": d.free,
        "versions": {"app": __version__, "python": platform.python_version(), "sklearn": model.sklearn_version, "extractor": poc.EXTRACTOR_VERSION, "editcap": "có" if poc.pcap_converter.find_editcap() else "không có (dùng bộ chuyển đổi nội bộ)"}, "model": {"name": model.name, "path": model.path, "sha256": model.sha256, "sklearn_version": model.sklearn_version}}
