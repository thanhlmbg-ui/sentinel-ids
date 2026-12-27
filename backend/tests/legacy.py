"""Dựng dữ liệu lịch sử giống bản nhiều mô hình từ một phân tích đã xong: python tests/legacy.py <analysis_id>. Chỉ dùng cho kiểm thử."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from sqlalchemy import select
from app.db import SessionLocal, now
from app.models import Alert, Analysis, ModelEntry, ModelRun, NetworkFlow, Prediction, SeverityRule

def make_legacy(aid: str, mode="COMPARE", anomalies=5):
    with SessionLocal() as db:
        a = db.get(Analysis, aid); ids = {m.name: m.id for m in db.scalars(select(ModelEntry))}; fl = db.scalars(select(NetworkFlow).where(NetworkFlow.analysis_id == aid).order_by(NetworkFlow.seq)).all(); n = len(fl)
        def run(name, role, lab, **k):
            r = ModelRun(analysis_id=aid, model_id=ids[name], role=role, rows=n, load_s=.1, predict_s=.1, label_counts={}); db.add(r); db.flush(); db.add_all([Prediction(flow_id=f.id, run_id=r.id, label=lab(i), **{c: v(i) for c, v in k.items()}) for i, f in enumerate(fl)])
        run("Decision Tree", "COMPARISON", lambda i: "BENIGN", confidence=lambda i: 1.0); run("Logistic Regression", "COMPARISON", lambda i: "BOT", confidence=lambda i: .5)
        run("Isolation Forest", "SUPPLEMENTARY", lambda i: "ANOMALY" if i < anomalies else "NORMAL", anomaly_score=lambda i: .6 if i < anomalies else .4)
        for i, f in enumerate(fl):
            f.is_anomaly = i < anomalies
            if i < anomalies: db.add(Alert(analysis_id=aid, flow_id=f.id, model_id=ids["Isolation Forest"], type="ANOMALY_SIGNAL", label="ANOMALY", severity="Low", anomaly_score=.6, detected_at=now()))
        a.mode, a.anomaly_alerts, a.anomaly_count, a.alert_count = mode, True, anomalies, a.alert_count + anomalies; a.severity_snapshot = {**a.severity_snapshot, "ANOMALY": "Low"}
        if not db.scalar(select(SeverityRule).where(SeverityRule.label == "ANOMALY")): db.add(SeverityRule(label="ANOMALY", severity="Low"))
        db.commit()
if __name__ == "__main__": make_legacy(sys.argv[1])
