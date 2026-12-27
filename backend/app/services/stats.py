"""Thống kê từ kết quả đã lưu. Mỗi flow đếm đúng một lần theo mô hình chính; phân tích lịch sử nhiều mô hình có thêm kết quả ở analysis_model_runs."""
from datetime import datetime
from sqlalchemy import case, func, or_, select
from sqlalchemy.orm import Session
from ..models import ALERT_STATUSES, SEVERITIES, Alert, Analysis, NetworkFlow as F, User
from .analyses import scope_ids, visible

PROTO = {0: "Khác (0)", 1: "ICMP", 2: "IGMP", 6: "TCP", 17: "UDP"}
proto_name = lambda p: "Không có dữ liệu" if p is None else PROTO.get(p, f"Protocol {p}")

def analysis_filter(user, analysis_id=None, date_from: datetime | None = None, date_to: datetime | None = None):
    q = scope_ids(user, analysis_id)
    if date_from: q = q.where(Analysis.finished_at >= date_from)
    if date_to: q = q.where(Analysis.finished_at <= date_to)
    return q

def top_ips(db: Session, ids, col, limit=10):
    att = func.sum(case((F.primary_label != "BENIGN", 1), else_=0))
    return [{"ip": ip, "flows": n, "attack_flows": int(a or 0)} for ip, n, a in db.execute(select(col, func.count(), att).where(F.analysis_id.in_(ids), col.is_not(None)).group_by(col).order_by(func.count().desc(), col).limit(limit))]

def dashboard(db: Session, user: User, **flt) -> dict:
    ids = analysis_filter(user, **flt); A = Analysis; s = lambda c: func.coalesce(func.sum(c), 0)
    keys = ["analyses", "files", "packets", "packets_skipped", "packets_not_in_flows", "flows", "benign", "attacks", "alerts"]
    t = dict(zip(keys, map(int, db.execute(select(func.count(), func.count(func.distinct(A.file_id)), s(A.packet_count), s(A.packets_skipped), s(A.packets_not_in_flows), s(A.flow_count), s(A.benign_count), s(A.attack_count), s(A.alert_count)).where(A.id.in_(ids))).one())))
    t["unpredicted_flows"] = t["flows"] - t["benign"] - t["attacks"]; t["attack_ratio"] = t["attacks"] / t["flows"] if t["flows"] else None
    grp = lambda col, *w: db.execute(select(col, func.count()).where(Alert.analysis_id.in_(ids), *w).group_by(col)).all()
    sev, st = dict(grp(Alert.severity)), dict(grp(Alert.status)); t["open_alerts"] = st.get("NEW", 0) + st.get("INVESTIGATING", 0)
    lab = db.execute(select(F.primary_label, func.count()).where(F.analysis_id.in_(ids), F.primary_label != "BENIGN").group_by(F.primary_label).order_by(func.count().desc())).all()
    pr = db.execute(select(F.protocol, func.count()).where(F.analysis_id.in_(ids)).group_by(F.protocol).order_by(func.count().desc())).all()
    by = db.execute(select(A.id, A.finished_at, A.primary_model, A.benign_count, A.attack_count, A.alert_count).where(A.id.in_(ids)).order_by(A.finished_at.desc()).limit(20)).all()
    day = func.date(A.finished_at); tl = db.execute(select(day, s(A.benign_count), s(A.attack_count), s(A.alert_count)).where(A.id.in_(ids)).group_by(day).order_by(day)).all()
    return {"totals": t, "attack_types": [{"key": k, "count": n} for k, n in lab], "severity": [{"key": k, "count": sev.get(k, 0)} for k in SEVERITIES], "alert_status": [{"key": k, "count": st.get(k, 0)} for k in ALERT_STATUSES],
        "protocols": [{"key": proto_name(p), "count": n} for p, n in pr], "top_sources": top_ips(db, ids, F.src_ip), "top_destinations": top_ips(db, ids, F.dst_ip),
        "by_analysis": [{"id": i, "finished_at": f, "primary_model": m, "benign": b, "attacks": k, "alerts": x} for i, f, m, b, k, x in by], "timeline": [{"date": d, "benign": b, "attacks": k, "alerts": x} for d, b, k, x in tl]}

def ip_detail(db: Session, user: User, ip: str, analysis_id=None) -> dict | None:
    ids = scope_ids(user, analysis_id); w = (F.analysis_id.in_(ids), or_(F.src_ip == ip, F.dst_ip == ip)); one = lambda *c: db.execute(select(*c).where(*w)).one()
    n, src, by = one(func.count(), func.sum(case((F.src_ip == ip, 1), else_=0)), func.sum(F.fwd_packets + F.bwd_packets))
    if not n: return None
    grp = lambda c, k=10: [(a, b) for a, b in db.execute(select(c, func.count()).where(*w).group_by(c).order_by(func.count().desc()).limit(k))]
    peer = case((F.src_ip == ip, F.dst_ip), else_=F.src_ip); att = func.sum(case((F.primary_label != "BENIGN", 1), else_=0))
    al = db.execute(select(Alert.severity, func.count()).join(F, F.id == Alert.flow_id).where(*w).group_by(Alert.severity)).all()
    return {"ip": ip, "flows": n, "as_source": int(src), "as_destination": n - int(src), "packets": int(by), "first_seen": one(func.min(F.started_at))[0], "last_seen": one(func.max(F.started_at))[0],
        "ports": [{"key": str(a), "count": b} for a, b in grp(F.dst_port)], "protocols": [{"key": proto_name(a), "count": b} for a, b in grp(F.protocol)], "labels": [{"key": a or "Chưa dự đoán", "count": b} for a, b in grp(F.primary_label, 20)], "alerts": [{"key": a, "count": b} for a, b in al],
        "peers": [{"ip": a, "flows": b, "attack_flows": int(c or 0)} for a, b, c in db.execute(select(peer, func.count(), att).where(*w).group_by(peer).order_by(func.count().desc()).limit(15))]}

def ip_graph(db: Session, user: User, analysis_id=None, limit=60) -> dict:
    ids = scope_ids(user, analysis_id); att = func.sum(case((F.primary_label != "BENIGN", 1), else_=0))
    e = db.execute(select(F.src_ip, F.dst_ip, func.count(), att).where(F.analysis_id.in_(ids), F.src_ip.is_not(None), F.dst_ip.is_not(None)).group_by(F.src_ip, F.dst_ip).order_by(func.count().desc()).limit(limit + 1)).all()
    links = [{"source": a, "target": b, "flows": n, "attack_flows": int(k or 0)} for a, b, n, k in e[:limit]]; deg = {}
    for l in links:
        for k in ("source", "target"): deg[l[k]] = deg.get(l[k], 0) + l["flows"]
    return {"nodes": [{"ip": k, "flows": v} for k, v in deg.items()], "links": links, "truncated": len(e) > limit}
