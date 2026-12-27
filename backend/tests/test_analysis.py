import csv, io, json, time
from collections import Counter
from pathlib import Path
import numpy as np, pandas as pd, pytest
import capture_factory as cf
from sqlalchemy import func, select
from app import worker as W
from app.config import get_settings
from app.db import SessionLocal
from app.models import Alert, Analysis, NetworkFlow, Prediction, ProcessingJob, UploadedFile
from app.pipeline import Run, analysis_dir
from conftest import ROOT, SAMPLES, client, scan
X = cf.reference_packets()
count = lambda m: SessionLocal().scalar(select(func.count()).select_from(m))
rows = lambda r: list(csv.reader(io.StringIO(r.content.decode("utf-8-sig"))))

@pytest.fixture(scope="module")
def x01(an): return an.analyze(SAMPLES / "x01.pcap")
@pytest.fixture(scope="module")
def portscan(an, tmp_path_factory): return an.analyze(scan(tmp_path_factory.mktemp("p") / "scan.pcap"))

def test_x01_same_as_poc(x01, an, tmp_path):
    """Pipeline theo khối của website phải cho đúng kết quả của PoC đã kiểm chứng."""
    from run_analysis import analyze
    assert x01["status"] == "COMPLETED", x01["job"]; assert (x01["packet_count"], x01["flow_count"], x01["attack_count"]) == (8129, 281, 0)
    r = analyze(SAMPLES / "x01.pcap", tmp_path, models=("Random Forest",)); d = Path(r["job_dir"]); p = pd.read_csv(d / "predictions.csv"); mine = analysis_dir(x01["id"])
    a, b = (pd.read_csv(q / "processed_features.csv", float_precision="round_trip").iloc[:, 1:].to_numpy(float) for q in (d, mine)); assert np.array_equal(a, b) and np.array_equal(np.fromfile(mine / "processed_features.f64").reshape(-1, 70), a)
    w = pd.DataFrame(rows(an.get(f"/api/analyses/{x01['id']}/files/predictions.csv"))); w.columns = w.iloc[0]; w = w.iloc[1:]; assert len(w) == 281 and "Anomaly Score" not in w and set(w["Model"]) == {"Random Forest"}
    assert w["Predicted Label"].tolist() == p["Predicted Label"].tolist() and np.allclose(w["Model Confidence"].astype(float), p["Prediction Confidence"], rtol=0, atol=1e-9)
@pytest.mark.parametrize("name,path", [("x01", SAMPLES / "x01.pcap"), ("demo", ROOT / "demo/synthetic_portscan.pcap"), ("csv_ddos", SAMPLES / "cicids2017_ddos_sample.csv")])
def test_same_as_multi_model_version(name, path, an):
    """Bỏ các mô hình khác không được làm đổi dự đoán của Random Forest. Sai số chỉ do cộng số thực song song."""
    g = json.loads((Path(__file__).parent / "golden_rf.json").read_text("utf-8"))[name]; w = rows(an.get(f"/api/analyses/{an.analyze(path)['id']}/files/predictions.csv")); h = w[0]; assert [r[h.index("Predicted Label")] for r in w[1:]] == [x[0] for x in g]
    assert np.allclose([float(r[h.index("Model Confidence")]) for r in w[1:]], [x[1] for x in g], rtol=0, atol=1e-12)
def test_small_chunks_same(x01, an, server):
    a = an.start(SAMPLES / "x01.pcap"); an.wait(a["id"])
    with SessionLocal() as db: j = ProcessingJob(analysis_id=a["id"], attempt=99, status="VALIDATING"); db.add(j); db.commit(); jid = j.id
    r = Run(jid, chunk=17); r.execute({"max_bytes": 1 << 30, "timeout_s": 60, "max_flows": 10**6}); r.db.close()
    for f in ("processed_features.f64", "processed_features.csv", "raw_features.f64"): assert (analysis_dir(a["id"]) / f).read_bytes() == (analysis_dir(x01["id"]) / f).read_bytes(), f
    m, n = (json.loads((analysis_dir(i) / "preprocessing_report.json").read_text("utf-8")) for i in (a["id"], x01["id"])); assert m == n
def test_x01_not_hidden(x01, an):
    w = {v["code"] for v in x01["warnings"]}; assert {"PACKETS_SKIPPED", "PACKETS_NOT_IN_FLOWS", "SUSPICIOUS_TIMESTAMPS"} <= w and x01["packets_skipped"] >= 2850 and x01["semantic_status"] == "UNVERIFIED"
    assert x01["normalize_padding"] is False and [(r["model"], r["role"]) for r in x01["runs"]] == [("Random Forest", "PRIMARY")]
def test_only_random_forest(x01, an):
    """x01 từng có 16 cảnh báo từ Isolation Forest; nay chỉ Random Forest sinh cảnh báo."""
    d = an.get("/api/dashboard/summary", params={"analysis_id": x01["id"]}).json()["totals"]; assert d["flows"] == 281 and d["alerts"] == 0 and x01["anomaly_count"] is None and x01["mode"] == "RF"
    r = an.get("/api/predictions", params={"analysis_id": x01["id"], "page_size": 200}).json(); assert r["total"] == 281 and all([p["model"] for p in i["predictions"]] == ["Random Forest"] and i["predictions"][0]["anomaly_score"] is None and i["flow"]["is_anomaly"] is None for i in r["items"])
    f = x01["file"]["id"]
    for k in ({"mode": "COMPARE"}, {"mode": "DT"}, {"anomaly_alerts": True}): assert an.post("/api/analyses", json={"file_id": f, **k}).status_code == 422
def test_only_rf_artifact_loaded(x01, monkeypatch):
    import joblib
    from app import poc
    seen = []; real = joblib.load; monkeypatch.setattr(joblib, "load", lambda p, *a, **k: seen.append(Path(p).name) or real(p, *a, **k)); monkeypatch.setattr(poc, "_model", None)
    with SessionLocal() as db: j = ProcessingJob(analysis_id=x01["id"], attempt=98, status="VALIDATING"); db.add(j); db.commit(); jid = j.id
    for _ in range(2): r = Run(jid); r.execute({"max_bytes": 1 << 30, "timeout_s": 60, "max_flows": 10**6}); r.db.close()
    assert seen == ["random_forest.joblib"]          # một file, nạp một lần cho cả tiến trình
def test_stages_real(x01, an):
    ev = [e["stage"] for e in an.get(f"/api/jobs/{x01['job']['id']}/events").json()]; order = list(dict.fromkeys(ev)); assert order == ["VALIDATING", "CONVERTING", "EXTRACTING", "MAPPING", "PREPROCESSING", "PREDICTING", "GENERATING_ALERTS", "COMPLETED"]
    assert all(d is None or t is None or d <= t for _, d, t in x01["_seen"])

def test_portscan_to_alert(portscan, an):
    assert portscan["status"] == "COMPLETED" and portscan["attack_count"] > 0, portscan; al = an.get("/api/alerts", params={"analysis_id": portscan["id"], "label": "PORTSCAN"}).json(); assert al["total"] == portscan["attack_count"]
    a = al["items"][0]; d = an.get(f"/api/alerts/{a['id']}").json(); assert d["severity"] == "Low" and len(d["flow_detail"]["features"]) == 70 and d["flow"]["dst_ip"] == cf.S and d["guidance"]
    f = {x["name"]: x for x in d["flow_detail"]["features"]}; assert f["Destination Port"]["raw"] == d["flow"]["dst_port"]
    r = an.patch(f"/api/alerts/{a['id']}", json={"status": "INVESTIGATING", "note": "<script>alert(1)</script>"}).json(); assert r["acknowledged_by"] == "an" and r["notes"][0]["body"].startswith("<script>")
    r = an.patch(f"/api/alerts/{a['id']}", json={"status": "FALSE_POSITIVE"}).json(); assert [(h["old_status"], h["new_status"]) for h in r["history"]] == [("NEW", "INVESTIGATING"), ("INVESTIGATING", "FALSE_POSITIVE")]
    ids = [x["id"] for x in al["items"][1:4]]; assert an.post("/api/alerts/bulk-status", json={"ids": ids, "status": "RESOLVED"}).json()["updated"] == 3; assert an.patch(f"/api/alerts/{a['id']}", json={}).status_code == 422
    n = an.get("/api/dashboard/notifications").json(); assert any(i["analysis_id"] == portscan["id"] for i in n["items"])
def test_alert_unique_per_flow(portscan):
    with SessionLocal() as db: assert db.scalar(select(func.count()).select_from(select(Alert.flow_id).group_by(Alert.flow_id).having(func.count() > 1).subquery())) == 0

def test_reports(portscan, x01, an, binh):
    for t in ("ANALYSIS", "ALERTS", "ATTACKS", "MODELS"):
        for f in ("pdf", "csv"):
            b = {"type": t, "format": f, "analysis_id": portscan["id"] if t != "MODELS" else None}; assert an.post("/api/reports/preview", json=b).status_code == 200; r = an.post("/api/reports", json=b); assert r.status_code == 201, r.text
            d = an.get(f"/api/reports/{r.json()['id']}/download"); assert d.content[:4] == b"%PDF" if f == "pdf" else len(rows(d)) > 3; assert binh.get(f"/api/reports/{r.json()['id']}/download").status_code == 404
    al = an.post("/api/reports", json={"type": "ALERTS", "format": "csv", "severity": "Low"}).json(); w = rows(an.get(f"/api/reports/{al['id']}/download")); assert len(w) - 1 == an.get("/api/alerts", params={"severity": "Low"}).json()["total"] and "Anomaly Score" not in w[0]
    assert an.post("/api/reports", json={"type": "ALERTS", "format": "csv", "model": "Isolation Forest"}).status_code == 422 and an.post("/api/reports/preview", json={"type": "MODELS", "model": "Isolation Forest"}).status_code == 200
    assert an.post("/api/reports", json={"type": "ANALYSIS"}).status_code == 422 and an.delete(f"/api/reports/{al['id']}").status_code == 204
def test_dashboard_sums(portscan, x01, an):
    d = an.get("/api/dashboard/summary").json(); t = d["totals"]; assert t["flows"] == t["benign"] + t["attacks"] == sum(p["count"] for p in d["protocols"]) and sum(s["count"] for s in d["severity"]) == t["alerts"] == sum(s["count"] for s in d["alert_status"]) and sum(x["count"] for x in d["attack_types"]) == t["attacks"]
def test_sort_filter(portscan, an):
    g = lambda **k: an.get("/api/flows", params={"analysis_id": portscan["id"], "page_size": 200, **k}).json(); v = [i["dst_port"] for i in g(sort="-dst_port")["items"]]; assert v == sorted(v, reverse=True) and g(port=1005)["total"] == 1 and g(protocol=17)["total"] == 0 and g(result="BENIGN")["total"] + g(result="ATTACK")["total"] == 120
    a, b = g(page=1, page_size=50), g(page=2, page_size=50); assert not {i["id"] for i in a["items"]} & {i["id"] for i in b["items"]}

