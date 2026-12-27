import csv, itertools, os, secrets, shutil
from urllib.parse import unquote
from fastapi import APIRouter, Query, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import FileResponse, StreamingResponse
from sqlalchemy import func, or_, select
from .. import poc, sandbox
from ..config import get_settings
from ..db import SessionLocal, now
from ..errors import ApiError, not_found
from ..models import TERMINAL, Alert, Analysis, JobEvent, ModelRun, NetworkFlow as F, ProcessingJob, UploadedFile, User
from ..pipeline import analysis_dir
from ..poc import PipelineError
from ..schemas import AnalysisDetail, AnalysisIn, AnalysisOut, EventOut, FileOut, JobOut, Page, RunOut
from ..security import audit, is_admin, upload_limit
from ..services import analyses as svc
from ..services.exports import csv_stream, file_rows
from ..services.settings import get_config
from ..worker import worker
from .common import DB, P, Approved, Me, analysis_dict, contains, last_job, page, paginate, predictions_for, sorting
router = APIRouter(prefix="/analyses", tags=["analyses"]); jobs = APIRouter(prefix="/jobs", tags=["jobs"])
UPLOAD_STATUS = {"FILE_TOO_LARGE": 413, "EMPTY_FILE": 400, "UNSUPPORTED_FORMAT": 415}

@router.post("/uploads", status_code=201, openapi_extra={"requestBody": {"required": True, "content": {"application/octet-stream": {"schema": {"type": "string", "format": "binary"}}}}, "parameters": [{"in": "header", "name": "X-Filename", "required": True, "schema": {"type": "string"}, "description": "Tên file, mã hóa percent-encoding"}]})
async def upload(request: Request, db: DB, me: Approved) -> FileOut:
    """Nhận thân request thô và ghi theo dòng chảy, dừng ngay khi vượt giới hạn; sau đó kiểm tra nội dung file."""
    if not sandbox.uploads_open(): raise ApiError(503, "UPLOADS_CLOSED", "Máy chủ này chưa cách ly được tiến trình đọc file lạ nên chỉ nhận file mẫu có sẵn.")
    upload_limit.check(me.id); upload_limit.hit(me.id); await run_in_threadpool(svc.check_quota, db, me, int(x) if (x := request.headers.get("content-length", "")).isdigit() else 0); c = get_config(db); limit = c.upload_max_mb << 20; name = svc.safe_name(unquote(request.headers.get("x-filename", ""))); fid = secrets.token_hex(16); root = get_settings().storage; rel = f"uploads/{fid}.bin"; path = root / rel; part = path.with_suffix(".part")
    too_big = ApiError(413, "FILE_TOO_LARGE", f"File vượt giới hạn {c.upload_max_mb} MB.", {"limit_mb": c.upload_max_mb})
    if (cl := request.headers.get("content-length", "")).isdigit():
        if int(cl) > limit: raise too_big
        if shutil.disk_usage(root).free < int(cl) * 4 + (get_settings().min_free_mb << 20): raise ApiError(507, "INSUFFICIENT_STORAGE", "Ổ đĩa không đủ chỗ trống để xử lý file.")
    try:
        n = 0
        with open(part, "xb") as f:
            async for b in request.stream():
                n += len(b)
                if n > limit: raise too_big
                await run_in_threadpool(f.write, b)
        os.replace(part, path); v, info = await run_in_threadpool(svc.inspect_upload, path, c.upload_max_mb, c.max_flows)
        if svc.extension_mismatch(name, v["format"]): info["extension_mismatch"] = True
        u = UploadedFile(id=fid, owner_id=me.id, original_name=name, stored_path=rel, format=v["format"], size_bytes=v["size_bytes"], sha256=v["sha256"], inspection=info); db.add(u); audit(db, request, me, "FILE_UPLOADED", ("file", fid), format=v["format"], size=v["size_bytes"]); db.commit(); return FileOut.model_validate(u)
    except PipelineError as e: path.unlink(missing_ok=True); audit(db, request, me, "UPLOAD_REJECTED", code=e.code); db.commit(); raise ApiError(UPLOAD_STATUS.get(e.code, 422), e.code, e.message, e.details)
    except BaseException: path.unlink(missing_ok=True); raise
    finally: part.unlink(missing_ok=True)

@router.get("/samples")
def samples(_: Me) -> dict[str, str]: return {k: t for k, (_, t) in svc.SAMPLES.items()}
@router.post("/samples/{key}", status_code=201)
def use_sample(key: str, request: Request, db: DB, me: Approved) -> FileOut:
    """Dùng file mẫu đi kèm hệ thống thay cho việc tải file lên."""
    upload_limit.check(me.id); upload_limit.hit(me.id); svc.check_quota(db, me); f = svc.add_sample(db, me, key); audit(db, request, me, "SAMPLE_USED", ("file", f.id), sample=key); db.commit(); return FileOut.model_validate(f)

@router.get("/uploads")
def uploads(db: DB, me: Me, p: P) -> Page[FileOut]:
    q = select(UploadedFile)
    if not is_admin(me): q = q.where(UploadedFile.owner_id == me.id)
    r, n = paginate(db, q, p, (UploadedFile.created_at.desc(),)); return page([FileOut.model_validate(x) for x in r], n, p)

@router.delete("/uploads/{fid}", status_code=204)
def delete_upload(fid: str, request: Request, db: DB, me: Me):
    f = db.get(UploadedFile, fid)
    if not f or not (is_admin(me) or f.owner_id == me.id): raise not_found("File")
    if db.scalar(select(func.count()).select_from(Analysis).where(Analysis.file_id == fid)): raise ApiError(409, "FILE_IN_USE", "File đang được một lần phân tích sử dụng. Hãy xóa phân tích đó.")
    svc.delete_file(db, f); audit(db, request, me, "FILE_DELETED", ("file", fid)); db.commit()

@router.post("", status_code=202)
def create(b: AnalysisIn, request: Request, db: DB, me: Approved) -> AnalysisOut:
    a = svc.create_analysis(db, me, b.file_id, b.normalize_padding); audit(db, request, me, "ANALYSIS_CREATED", ("analysis", a.id), normalize_padding=b.normalize_padding); db.commit(); worker.wake.set(); return AnalysisOut(**analysis_dict(a, last_job(db, a.id)))

@router.get("")
def list_analyses(db: DB, me: Me, p: P, q: str | None = Query(None, max_length=100), status: str | None = None, sort: str = "-created_at") -> Page[AnalysisOut]:
    s = select(Analysis).join(UploadedFile, UploadedFile.id == Analysis.file_id).where(svc.visible(me))
    if q: s = s.where(or_(contains(Analysis.id, q), contains(UploadedFile.original_name, q)))
    if status == "RUNNING": s = s.where(Analysis.status.not_in(TERMINAL))
    elif status: s = s.where(Analysis.status == status)
    o = sorting(sort, {"created_at": Analysis.created_at, "file": UploadedFile.original_name, "size": UploadedFile.size_bytes, "packets": Analysis.packet_count, "flows": Analysis.flow_count, "attacks": Analysis.attack_count, "alerts": Analysis.alert_count, "elapsed": Analysis.elapsed_s, "status": Analysis.status}, Analysis.created_at)
    r, n = paginate(db, s, p, o); return page([AnalysisOut(**analysis_dict(a, last_job(db, a.id))) for a in r], n, p)

@router.get("/{aid}")
def detail(aid: str, db: DB, me: Me) -> AnalysisDetail:
    a = svc.get_analysis(db, me, aid); runs = db.scalars(select(ModelRun).where(ModelRun.analysis_id == aid).order_by(ModelRun.id))
    return AnalysisDetail(**analysis_dict(a, last_job(db, aid)), summary=a.summary, severity_snapshot=a.severity_snapshot, runs=[RunOut(model=r.model.name, role=r.role, rows=r.rows, load_s=r.load_s, predict_s=r.predict_s, label_counts=r.label_counts) for r in runs])

@router.post("/{aid}/retry", status_code=202)
def retry(aid: str, request: Request, db: DB, me: Approved) -> JobOut:
    a = svc.get_analysis(db, me, aid); svc.check_active(db, a.owner); j = svc.retry(db, a); audit(db, request, me, "ANALYSIS_RETRIED", ("analysis", aid)); db.commit(); worker.wake.set(); return JobOut.model_validate(j)

@router.delete("/{aid}", status_code=204)
def delete(aid: str, request: Request, db: DB, me: Me):
    a = svc.get_analysis(db, me, aid); audit(db, request, me, "ANALYSIS_DELETED", ("analysis", aid)); svc.delete_analysis(db, a)

def completed(db, me, aid) -> Analysis:
    a = svc.get_analysis(db, me, aid)
    if a.status != "COMPLETED": raise ApiError(409, "NOT_COMPLETED", "Phân tích chưa hoàn thành.")
    return a

@router.get("/{aid}/features")
def features(aid: str, db: DB, me: Me) -> dict:
    a = completed(db, me, aid); m, p = a.summary["mapping"], a.summary["preprocessing"]; rq = m["raw_quality"]; prof = m["profile"]
    rows = [{"index": f["index"], "source_feature": f["sources"][prof], "model_feature": (n := f["model_feature"]), "dtype": f["dataset_dtype"], "unit": f["unit"], "rule": f["rule"] if prof != "cicids2017" else "identity", "schema_status": f["schema_status"], "semantic_status": f["semantic_status"], "true_meaning": f.get("true_meaning"), "note": f.get("note"),
        "nan": rq["nan"].get(n, 0) + rq["non_numeric"].get(n, 0), "infinity": rq["infinity"].get(n, 0), "negative": p["issues"].get("negative", {}).get(n, 0), "imputed": p["imputed_cells"].get(n, {}).get("cells", 0), "median": poc.preprocessing_service.MEDIANS[n]} for f in poc.feature_mapper.MAPPING["features"]]
    return {"analysis_id": aid, "profile": prof, "profile_description": poc.feature_mapper.MAPPING["profiles"][prof]["description"], "rows": m["rows"], "features_mapped": m["features_mapped"], "features_missing": m["features_missing"], "order_correct": m["order_correct"], "semantic_status": a.semantic_status, "rows_with_imputation": p["rows_with_imputation"], "issues": p["issues"], "features": rows}

FILES = {"extracted_flows.csv", "processed_features.csv", "preprocessing_report.json", "analysis_summary.json"}
@router.get("/{aid}/preview")
def preview(aid: str, db: DB, me: Me, file: str = "extracted_flows.csv", rows: int = Query(20, ge=1, le=100)) -> dict:
    completed(db, me, aid)
    if file not in ("extracted_flows.csv", "processed_features.csv"): raise not_found("File")
    r = list(itertools.islice(file_rows(analysis_dir(aid) / file), rows + 1)); return {"columns": r[0], "rows": r[1:]}

def db_rows(kind: str, aid: str):
    from ..services.reports import csv_rows
    with SessionLocal() as db:
        a = db.get(Analysis, aid)
        if kind == "alerts.csv": yield from csv_rows(db, a.owner, "ALERTS", analysis_id=aid); return
        old = a.mode != "RF"      # phân tích lịch sử nhiều mô hình: xuất đủ vai trò và Anomaly Score
        yield ["Internal Flow ID", "Flow", "Source IP", "Destination IP", "Source Port", "Destination Port", "Protocol", "Flow Timestamp (UTC)", "Timestamp (raw)", "Flow Duration (us)", "Model", *(["Role"] if old else []), "Predicted Label", "Model Confidence", *(["Anomaly Score"] if old else [])]; last = 0
        while fs := db.scalars(select(F).where(F.analysis_id == aid, F.seq > last).order_by(F.seq).limit(2000)).all():
            ps = {}; ids = [f.id for f in fs]
            for i in range(0, len(ids), 900): ps |= predictions_for(db, ids[i:i + 900])
            for f in fs:
                for x in ps[f.id]: yield [f.id, f"F{f.seq:08d}", f.src_ip, f.dst_ip, f.src_port, f.dst_port, f.protocol, f.started_at.isoformat() if f.started_at else None, f.timestamp_raw, f.duration_us, x.model, *([x.role] if old else []), x.label, x.confidence, *([x.anomaly_score] if old else [])]
            last = fs[-1].seq; db.expunge_all()

@router.get("/{aid}/files/{name}")
def download(aid: str, name: str, request: Request, db: DB, me: Me):
    completed(db, me, aid)
    if name not in FILES | {"predictions.csv", "alerts.csv"}: raise not_found("File")
    audit(db, request, me, "EXPORT", ("analysis", aid), file=name); db.commit(); h = {"Content-Disposition": f'attachment; filename="{aid}_{name}"'}
    if name.endswith(".json"): return FileResponse(analysis_dir(aid) / name, media_type="application/json", headers=h)
    return StreamingResponse(csv_stream(file_rows(analysis_dir(aid) / name) if name in FILES else db_rows(name, aid)), media_type="text/csv; charset=utf-8", headers=h)

def get_job(db, me, jid):
    j = db.get(ProcessingJob, jid)
    if not j: raise not_found("Job")
    svc.get_analysis(db, me, j.analysis_id); return j
@jobs.get("")
def list_jobs(db: DB, me: Me, p: P, active: bool = False) -> Page[JobOut]:
    s = select(ProcessingJob).join(Analysis, Analysis.id == ProcessingJob.analysis_id).where(svc.visible(me))
    if active: s = s.where(ProcessingJob.status.not_in(TERMINAL))
    r, n = paginate(db, s, p, (ProcessingJob.id.desc(),)); return page([JobOut.model_validate(j) for j in r], n, p)
@jobs.get("/{jid}")
def job(jid: int, db: DB, me: Me) -> JobOut: return JobOut.model_validate(get_job(db, me, jid))
@jobs.get("/{jid}/events")
def events(jid: int, db: DB, me: Me) -> list[EventOut]: get_job(db, me, jid); return [EventOut.model_validate(e) for e in db.scalars(select(JobEvent).where(JobEvent.job_id == jid).order_by(JobEvent.id))]
@jobs.post("/{jid}/cancel", status_code=202)
def cancel(jid: int, request: Request, db: DB, me: Me) -> JobOut:
    j = get_job(db, me, jid)
    if j.status in TERMINAL: raise ApiError(409, "JOB_FINISHED", "Job đã kết thúc.")
    j.cancel_requested = True; audit(db, request, me, "JOB_CANCEL_REQUESTED", ("job", jid)); db.commit(); worker.wake.set(); return JobOut.model_validate(j)
