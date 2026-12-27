"""Flow, dự đoán, IP, dashboard, thông báo."""
from datetime import datetime
from typing import Annotated, Literal
import numpy as np
from fastapi import APIRouter, Query
from fastapi.responses import StreamingResponse
from sqlalchemy import func, or_, select
from .. import poc
from ..db import SessionLocal, now
from ..errors import not_found
from ..models import SEVERITIES, Alert, Analysis, NetworkFlow as F, User
from ..pipeline import analysis_dir
from ..schemas import FeatureValue, FlowDetail, FlowOut, Page, PredictionRow
from ..services import stats
from ..services.analyses import get_analysis, scope_ids
from ..services.exports import csv_stream
from ..services.settings import get_config
from .common import DB, P, Me, contains, page, paginate, predictions_for, sorting
dash = APIRouter(prefix="/dashboard", tags=["dashboard"]); flows = APIRouter(prefix="/flows", tags=["flows"]); preds = APIRouter(prefix="/predictions", tags=["predictions"])

@dash.get("/summary")
def summary(db: DB, me: Me, analysis_id: str | None = None, date_from: datetime | None = None, date_to: datetime | None = None) -> dict: return stats.dashboard(db, me, analysis_id=analysis_id, date_from=date_from, date_to=date_to)

@dash.get("/notifications")
def notifications(db: DB, me: Me) -> dict:
    lv = SEVERITIES[:SEVERITIES.index(get_config(db).notify_min_severity) + 1]; ids = scope_ids(me); seen = me.notifications_seen_at
    al = db.execute(select(Alert.analysis_id, Alert.label, Alert.severity, func.count(), func.max(Alert.detected_at)).where(Alert.analysis_id.in_(ids), Alert.status == "NEW", Alert.severity.in_(lv)).group_by(Alert.analysis_id, Alert.label, Alert.severity).order_by(func.max(Alert.detected_at).desc()).limit(15)).all()
    fin = db.scalars(select(Analysis).where(Analysis.id.in_(scope_ids(me, completed=False)), Analysis.status.in_(("COMPLETED", "FAILED"))).order_by(Analysis.finished_at.desc()).limit(10)).all()
    it = [{"kind": "ALERT", "at": t, "severity": s, "title": f"{n} cảnh báo {l}", "analysis_id": a, "label": l} for a, l, s, n, t in al] + [{"kind": a.status, "at": a.finished_at, "severity": None, "title": f"{'Hoàn thành' if a.status == 'COMPLETED' else 'Thất bại'}: {a.file.original_name}", "analysis_id": a.id, "label": None} for a in fin]
    it.sort(key=lambda x: x["at"], reverse=True); return {"items": [{**i, "unread": seen is None or i["at"] > seen} for i in it[:20]], "unread": sum(seen is None or i["at"] > seen for i in it[:20])}
@dash.post("/notifications/seen", status_code=204)
def seen(db: DB, me: Me): me.notifications_seen_at = now(); db.commit()

SORT = {"seq": F.id, "src_ip": F.src_ip, "dst_ip": F.dst_ip, "src_port": F.src_port, "dst_port": F.dst_port, "protocol": F.protocol, "started_at": F.started_at, "duration": F.duration_us, "fwd_packets": F.fwd_packets, "bwd_packets": F.bwd_packets, "bytes_per_s": F.bytes_per_s, "packets_per_s": F.packets_per_s, "label": F.primary_label}
def flow_query(ids, ip=None, src_ip=None, dst_ip=None, port=None, protocol=None, label=None, result=None):
    q = select(F).where(F.analysis_id.in_(ids))
    if ip: q = q.where(or_(contains(F.src_ip, ip), contains(F.dst_ip, ip)))
    if src_ip: q = q.where(F.src_ip == src_ip)
    if dst_ip: q = q.where(F.dst_ip == dst_ip)
    if port is not None: q = q.where(or_(F.src_port == port, F.dst_port == port))
    if protocol is not None: q = q.where(F.protocol == protocol)
    if label: q = q.where(F.primary_label == label)
    if result == "ATTACK": q = q.where(F.primary_label != "BENIGN")
    elif result == "BENIGN": q = q.where(F.primary_label == "BENIGN")
    return q
# Dùng Annotated: một đối tượng Query dùng chung làm giá trị mặc định sẽ bị FastAPI gán trùng alias cho mọi tham số.
IP = Annotated[str | None, Query(max_length=45)]; Port = Annotated[int | None, Query(ge=0, le=65535)]; Proto = Annotated[int | None, Query(ge=0, le=255)]; Label = Annotated[str | None, Query(max_length=40)]
Result = Literal["ATTACK", "BENIGN"]

@flows.get("")
def list_flows(db: DB, me: Me, p: P, analysis_id: str | None = None, ip: IP = None, src_ip: IP = None, dst_ip: IP = None, port: Port = None, protocol: Proto = None, label: Label = None, result: Result | None = None, sort: str = "-seq") -> Page[FlowOut]:
    r, n = paginate(db, flow_query(scope_ids(me, analysis_id), ip, src_ip, dst_ip, port, protocol, label, result), p, sorting(sort, SORT, F.id)); return page([FlowOut.model_validate(x) for x in r], n, p)

@flows.get("/export")
def export(me: Me, analysis_id: str | None = None, ip: IP = None, src_ip: IP = None, dst_ip: IP = None, port: Port = None, protocol: Proto = None, label: Label = None, result: Result | None = None):
    uid = me.id
    def rows():
        cols = list(FlowOut.model_fields); yield cols
        with SessionLocal() as s:
            for f in s.scalars(flow_query(scope_ids(s.get(User, uid), analysis_id), ip, src_ip, dst_ip, port, protocol, label, result).order_by(F.id).execution_options(yield_per=2000)): yield [getattr(f, c).isoformat() if isinstance(getattr(f, c), datetime) else getattr(f, c) for c in cols]
    return StreamingResponse(csv_stream(rows()), media_type="text/csv; charset=utf-8", headers={"Content-Disposition": 'attachment; filename="network_flows.csv"'})

@flows.get("/ips")
def ips(db: DB, me: Me, analysis_id: str | None = None, limit: int = Query(15, ge=1, le=100)) -> dict: i = scope_ids(me, analysis_id); return {"sources": stats.top_ips(db, i, F.src_ip, limit), "destinations": stats.top_ips(db, i, F.dst_ip, limit)}
@flows.get("/ips/graph")
def graph(db: DB, me: Me, analysis_id: str | None = None) -> dict: return stats.ip_graph(db, me, analysis_id)
@flows.get("/ips/{ip}")
def ip_detail(ip: str, db: DB, me: Me, analysis_id: str | None = None) -> dict:
    if not (r := stats.ip_detail(db, me, ip, analysis_id)): raise not_found("Địa chỉ IP")
    return r

def flow_detail(db, me, f: F) -> FlowDetail:
    a = get_analysis(db, me, f.analysis_id); d = analysis_dir(a.id); row = lambda n: np.fromfile(d / n, dtype="float64", count=70, offset=(f.seq - 1) * 560); raw, pr = row("raw_features.f64"), row("processed_features.f64")
    def show(v): return "NaN" if np.isnan(v) else ("Infinity" if v > 0 else "-Infinity") if np.isinf(v) else float(v)
    fs = [FeatureValue(index=m["index"], name=m["model_feature"], unit=m["unit"], raw=show(r), processed=float(p), imputed=not r == p, true_meaning=m.get("true_meaning")) for m, r, p in zip(poc.feature_mapper.MAPPING["features"], raw, pr)]
    return FlowDetail(**FlowOut.model_validate(f).model_dump(), predictions=predictions_for(db, [f.id])[f.id], features=fs, alert_id=db.scalar(select(Alert.id).where(Alert.flow_id == f.id)), primary_model=a.primary_model, detected_at=a.finished_at)
@flows.get("/{fid}")
def one(fid: int, db: DB, me: Me) -> FlowDetail:
    if not (f := db.get(F, fid)): raise not_found("Flow")
    return flow_detail(db, me, f)

@preds.get("")
def predictions(db: DB, me: Me, p: P, analysis_id: str | None = None, label: Label = None, ip: IP = None, protocol: Proto = None, result: Result | None = None, sort: str = "-seq") -> Page[PredictionRow]:
    """Một dòng cho một flow. Phân tích lịch sử nhiều mô hình vẫn trả đủ dự đoán đã lưu; lọc theo nhãn dùng mô hình chính của lần phân tích đó."""
    q = flow_query(scope_ids(me, analysis_id), ip, protocol=protocol, result=result, label=label)
    r, n = paginate(db, q, p, sorting(sort, SORT, F.id)); ps = predictions_for(db, [f.id for f in r]); an = {a.id: a for a in db.scalars(select(Analysis).where(Analysis.id.in_({f.analysis_id for f in r})))}
    return page([PredictionRow(flow=FlowOut.model_validate(f), predictions=ps[f.id], detected_at=an[f.analysis_id].finished_at, primary_model=an[f.analysis_id].primary_model) for f in r], n, p)
