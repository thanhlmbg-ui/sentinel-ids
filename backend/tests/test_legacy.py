"""Dữ liệu của bản nhiều mô hình phải còn nguyên và xem được sau khi hệ thống chỉ dùng Random Forest."""
import csv, io
import pytest
from sqlalchemy import func, select
from app.db import SessionLocal
from app.models import Analysis, Prediction, ProcessingJob, SeverityRule, SystemSetting
from app.services.settings import seed
from conftest import SAMPLES
from legacy import make_legacy
rows = lambda r: list(csv.reader(io.StringIO(r.content.decode("utf-8-sig"))))

@pytest.fixture(scope="module")
def old(an): i = an.analyze(SAMPLES / "x01.pcap")["id"]; make_legacy(i); return an.get(f"/api/analyses/{i}").json()

def test_history_readable(old, an):
    i = old["id"]; assert old["mode"] == "COMPARE" and len(old["runs"]) == 4 and old["anomaly_count"] == 5; assert [a["mode"] for a in an.get("/api/analyses").json()["items"]] == ["COMPARE"]
    p = an.get("/api/predictions", params={"analysis_id": i, "sort": "seq"}).json(); assert p["total"] == 281 and [x["model"] for x in p["items"][0]["predictions"]][0] == "Random Forest" and len(p["items"][0]["predictions"]) == 4
    f = an.get(f"/api/flows/{p['items'][0]['flow']['id']}").json(); assert {x["model"]: x["anomaly_score"] for x in f["predictions"]}["Isolation Forest"] == .6
    al = an.get("/api/alerts", params={"analysis_id": i}).json(); assert al["total"] == 5 and {(a["model"], a["label"], a["type"]) for a in al["items"]} == {("Isolation Forest", "ANOMALY", "ANOMALY_SIGNAL")}
    d = an.patch(f"/api/alerts/{al['items'][0]['id']}", json={"status": "RESOLVED", "note": "xem lại"}).json(); assert d["status"] == "RESOLVED" and d["anomaly_score"] == .6 and any("khác thường" in g for g in d["guidance"])
    t = an.get("/api/dashboard/summary").json()["totals"]; assert t["flows"] == 281 and t["alerts"] == 5
def test_history_exports_complete(old, an):
    w = rows(an.get(f"/api/analyses/{old['id']}/files/predictions.csv")); assert len(w) == 1 + 281 * 4 and {"Role", "Anomaly Score"} <= set(w[0]) and all(len(r) == len(w[0]) for r in w)
    w = rows(an.get(f"/api/analyses/{old['id']}/files/alerts.csv")); assert len(w) == 6 and w[1][w[0].index("Anomaly Score")] == "0.6"
    assert "Isolation Forest" in str(an.post("/api/reports/preview", json={"type": "ANALYSIS", "analysis_id": old["id"]}).json()); assert an.post("/api/reports", json={"type": "ANALYSIS", "analysis_id": old["id"]}).status_code == 201
@pytest.mark.parametrize("status", ["FAILED", "QUEUED"])
def test_unfinished_old_job_runs_random_forest(status, an, monkeypatch):
    """Job chưa có kết quả tạo ở bản cũ: thử lại hoặc chạy tiếp đều chỉ dùng Random Forest."""
    from app.worker import worker
    i = an.analyze(SAMPLES / "x01.pcap")["id"]
    with SessionLocal() as db:
        a = db.get(Analysis, i); a.mode, a.primary_model, a.anomaly_alerts = "DT", "Decision Tree", True
        if status == "FAILED": a.status = a.jobs[-1].status = "FAILED"
        else: db.add(ProcessingJob(analysis_id=i, attempt=2)); a.status = "QUEUED"
        db.commit()
    if status == "FAILED": assert an.post(f"/api/analyses/{i}/retry").status_code == 202
    worker.wake.set(); a = an.wait(i); assert a["status"] == "COMPLETED" and a["job"]["attempt"] == 2 and (a["mode"], a["primary_model"], a["anomaly_alerts"]) == ("RF", "Random Forest", False) and [r["model"] for r in a["runs"]] == ["Random Forest"]
def test_upgrade_keeps_old_rows(old, root):
    """Khởi động lại trên database cũ: cấu hình thừa bị bỏ qua, không dòng nào bị xóa."""
    with SessionLocal() as db:
        db.merge(SystemSetting(key="default_mode", value="COMPARE")); db.merge(SystemSetting(key="anomaly_alerts", value=True)); db.commit(); n = db.scalar(select(func.count()).select_from(Prediction)); seed(db)
        assert db.scalar(select(func.count()).select_from(Prediction)) == n and db.get(SystemSetting, "default_mode") and db.scalar(select(SeverityRule).where(SeverityRule.label == "ANOMALY"))
    s = root.get("/api/settings").json(); assert "default_mode" not in s["config"] and "ANOMALY" not in s["severity_rules"]; assert root.put("/api/settings", json=s["config"]).status_code == 200
