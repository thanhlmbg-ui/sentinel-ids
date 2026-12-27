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

def test_cancel_then_retry_then_delete(an, tmp_path):
    big = cf.pcap(tmp_path / "b.pcap", [(cf.T0 + i * 50, p) for i, p in enumerate(q for k in range(25000) for q in (cf.tcp(f"10.{k >> 8 & 255}.{k & 255}.1", cf.S, 1000 + k % 60000, 80, "SYN", 100), cf.tcp(cf.S, f"10.{k >> 8 & 255}.{k & 255}.1", 80, 1000 + k % 60000, "ACK", 100)))])
    a = an.start(big); q = an.start(SAMPLES / "x01.pcap"); j = an.wait(a["id"], until=("EXTRACTING", "MAPPING", "PREPROCESSING", "PREDICTING"))["job"]["id"]
    assert an.get(f"/api/analyses/{q['id']}").json()["status"] == "QUEUED" and an.delete(f"/api/analyses/{a['id']}").status_code == 409          # một job nặng tại một thời điểm
    assert an.post(f"/api/jobs/{j}/cancel").status_code == 202; r = an.wait(a["id"]); assert r["status"] == "CANCELLED" and r["job"]["error_code"] == "CANCELLED" and not analysis_dir(a["id"]).exists()
    with SessionLocal() as db: assert not db.scalar(select(func.count()).select_from(NetworkFlow).where(NetworkFlow.analysis_id == a["id"]))
    assert an.wait(q["id"])["status"] == "COMPLETED" and an.post(f"/api/jobs/{j}/cancel").status_code == 409
    assert an.post(f"/api/analyses/{a['id']}/retry").json()["attempt"] == 2; r = an.wait(a["id"]); assert r["status"] == "COMPLETED" and r["flow_count"] >= 25000, r["job"]
    assert an.post(f"/api/analyses/{a['id']}/retry").status_code == 409; n = count(Prediction); assert an.delete(f"/api/analyses/{a['id']}").status_code == 204 and count(Prediction) == n - r["flow_count"] and not analysis_dir(a["id"]).exists() and an.get(f"/api/analyses/{a['id']}").status_code == 404
