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
from conftest import SAMPLES, client, scan
X = cf.reference_packets()
count = lambda m: SessionLocal().scalar(select(func.count()).select_from(m))
rows = lambda r: list(csv.reader(io.StringIO(r.content.decode("utf-8-sig"))))

@pytest.fixture(scope="module")
def portscan(an, tmp_path_factory): return an.analyze(scan(tmp_path_factory.mktemp("p") / "scan.pcap"))

def test_isolation_between_analysts(portscan, an, binh, root):
    i = portscan["id"]; al = an.get("/api/alerts", params={"analysis_id": i}).json()["items"][0]; fl = al["flow"]["id"]
    for p in (f"/api/analyses/{i}", f"/api/analyses/{i}/features", f"/api/analyses/{i}/files/alerts.csv", f"/api/jobs/{portscan['job']['id']}", f"/api/flows/{fl}", f"/api/alerts/{al['id']}", f"/api/flows/ips/{cf.C}"): assert binh.get(p).status_code == 404, p
    assert binh.patch(f"/api/alerts/{al['id']}", json={"status": "RESOLVED"}).status_code == binh.delete(f"/api/analyses/{i}").status_code == binh.post("/api/alerts/bulk-status", json={"ids": [al["id"]], "status": "RESOLVED"}).status_code == 404
    for p in ("/api/analyses", "/api/flows", "/api/alerts", "/api/predictions", "/api/analyses/uploads"): assert binh.get(p).json()["total"] == 0, p
    assert binh.post("/api/analyses", json={"file_id": portscan["file"]["id"]}).status_code == 404 and binh.get("/api/dashboard/summary").json()["totals"]["flows"] == 0 and len(rows(binh.get("/api/flows/export"))) == 1
    assert binh.post("/api/reports", json={"type": "ANALYSIS", "analysis_id": i}).status_code == 404 and root.get(f"/api/analyses/{i}").status_code == 200
def test_exports_and_paths(portscan, an):
    i = portscan["id"]
    for n in ("extracted_flows.csv", "processed_features.csv", "predictions.csv", "alerts.csv"): r = an.get(f"/api/analyses/{i}/files/{n}"); assert r.status_code == 200 and len(rows(r)) >= 121, n
    j = an.get(f"/api/analyses/{i}/files/analysis_summary.json").json(); assert j["counts"]["flows"] == 120 and "Accuracy" in j["disclaimer"]
    for n in ("..%2f..%2fsentinel.db", "raw_features.f64", "../../sentinel.db"): assert an.get(f"/api/analyses/{i}/files/{n}").status_code == 404
    assert len(an.get(f"/api/analyses/{i}/preview").json()["rows"]) == 20
def test_padding_toggle(an, tmp_path):
    p = scan(tmp_path / "u.pcap", pad=False); off, on = an.analyze(p), an.analyze(p, normalize_padding=True)
    assert off["attack_count"] == 0 and "UNPADDED_FRAMES" in {w["code"] for w in off["warnings"]}; assert on["normalize_padding"] and on["attack_count"] > 0 and on["summary"]["extraction"]["frames_padding_normalized"] > 0 and "PADDING_NORMALIZED" in {w["code"] for w in on["warnings"]}
def test_ip_search(portscan, an):
    n = lambda q, p="flows": an.get(f"/api/{p}", params={"analysis_id": portscan["id"], "ip": q}).json()["total"]
    assert n(cf.S) == n("10.0.0") == n("0.0.2") == 120 and n("10.0.0.9") == n("1_.0") == n("%") == 0 and n(cf.S, "alerts") > 0 and n(cf.S, "predictions") == 120

def test_totals_without_filter(portscan, an, root):
    """Danh sách không có điều kiện lọc phải đếm đúng số dòng, nếu không quản trị viên không sang được trang sau."""
    for u in ("/api/users", "/api/settings/audit", "/api/analyses", "/api/analyses/uploads", "/api/jobs", "/api/flows", "/api/predictions", "/api/alerts", "/api/reports"):
        d = root.get(u, params={"page_size": 200}).json(); n = len(d["items"]); assert d["total"] == n or (n == 200 and d["total"] > 200), (u, d["total"], n)
    a, b = (root.get("/api/users", params={"page": i, "page_size": 1}).json() for i in (1, 2)); assert a["total"] == b["total"] >= 3 and a["items"][0]["id"] != b["items"][0]["id"]
