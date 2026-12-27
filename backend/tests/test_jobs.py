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

def test_timeout(an, monkeypatch):
    from app.services.settings import get_config
    monkeypatch.setattr(W, "get_config", lambda db: get_config(db).model_copy(update={"processing_timeout_s": .3})); a = an.analyze(SAMPLES / "x01.pcap"); assert a["status"] == "FAILED" and a["job"]["error_code"] in ("JOB_TIMEOUT", "EXTRACTOR_TIMEOUT")
def test_restart_recovers(an, portscan):
    a = an.start(SAMPLES / "x01.pcap"); an.wait(a["id"])
    with SessionLocal() as db: x = db.get(Analysis, a["id"]); x.status = x.jobs[-1].status = "PREDICTING"; db.commit()
    W.Worker().recover(); r = an.get(f"/api/analyses/{a['id']}").json(); assert r["status"] == "FAILED" and r["job"]["error_code"] == "INTERRUPTED" and r["job"]["failed_stage"] == "PREDICTING"
    assert an.get(f"/api/analyses/{portscan['id']}").json()["status"] == "COMPLETED"; an.post(f"/api/analyses/{a['id']}/retry"); assert an.wait(a["id"])["status"] == "COMPLETED"
def test_retention(an, root):
    from datetime import timedelta
    from app.db import now
    a = an.analyze(SAMPLES / "x01.pcap"); c = root.get("/api/settings").json()["config"]
    with SessionLocal() as db: db.get(Analysis, a["id"]).created_at = now() - timedelta(days=40); db.commit()
    W.Worker().retention(); assert an.get(f"/api/analyses/{a['id']}").status_code == 200        # 0 = không tự xóa
    root.put("/api/settings", json={**c, "retention_days": 30}); W.Worker().retention(); root.put("/api/settings", json=c); assert an.get(f"/api/analyses/{a['id']}").status_code == 404
def test_no_payload_in_db_or_events(an, tmp_path):
    s = b"BI-MAT-PAYLOAD-123"; a = an.analyze(cf.pcap(tmp_path / "s.pcap", [(cf.T0, cf.udp(cf.C, cf.S, 1, 2, s)), (cf.T0 + 50, cf.udp(cf.S, cf.C, 2, 1, s))])); assert a["status"] == "COMPLETED", a["job"]["error_message"]
    st = get_settings().storage; files = [p for p in st.rglob("*") if p.is_file() and p.parent.name != "uploads"]; assert files and not any(s in p.read_bytes() for p in files)
def test_too_many_flows_and_memory_messages(an, monkeypatch, tmp_path):
    from app.services.settings import get_config
    from app.pipeline import extractor_heap_mb as h
    assert h(1000, 8000) == 768 and h(400_000, 8000) == 1953 and h(10**7, 16000) == 4096 and h(10**7, 3000) == 1500 and h(10**7, 500) == 256
    monkeypatch.setattr(W, "get_config", lambda db: get_config(db).model_copy(update={"max_flows": 50})); a = an.analyze(scan(tmp_path / "s.pcap")); assert a["status"] == "FAILED" and a["job"]["error_code"] == "TOO_MANY_FLOWS" and "50" in a["job"]["error_message"]
