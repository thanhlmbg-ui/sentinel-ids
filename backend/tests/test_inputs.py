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

def test_pcapng_and_ips(an, tmp_path):
    a = an.analyze(cf.pcapng(tmp_path / "r.pcapng", X)); assert a["status"] == "COMPLETED" and a["flow_count"] == 2 and a["file"]["format"] == "pcapng" and a["primary_model"] == "Random Forest"
    f = an.get("/api/flows", params={"analysis_id": a["id"], "sort": "seq"}).json()["items"]; assert {x["protocol"] for x in f} == {6, 17} and all(x["started_at"].startswith("2023-11-14") for x in f)
    d = an.get(f"/api/flows/ips/{cf.C}", params={"analysis_id": a["id"]}).json(); assert d["flows"] == 2 and d["peers"][0]["ip"] == cf.S; g = an.get("/api/flows/ips/graph", params={"analysis_id": a["id"]}).json(); assert sum(l["flows"] for l in g["links"]) == 2
    assert an.get("/api/flows/ips/9.9.9.9").status_code == 404
def test_csv_without_ip(an):
    a = an.analyze(SAMPLES / "cicids2017_ddos_sample.csv"); assert (a["flow_count"], a["attack_count"]) == (2000, 866) and a["packet_count"] is None
    f = an.get("/api/flows", params={"analysis_id": a["id"]}).json()["items"][0]; assert f["src_ip"] is None and f["started_at"] is None and f["protocol"] is None       # không bịa metadata
    k = an.get(f"/api/analyses/{a['id']}/features").json(); assert k["features_mapped"] == 70 and k["semantic_status"] == "UNVERIFIED" and len(k["features"]) == 70
    d = an.get("/api/dashboard/summary", params={"analysis_id": a["id"]}).json(); assert d["top_sources"] == [] and {x["key"]: x["count"] for x in d["attack_types"]} == {"DDOS": 862, "BOT": 4}

def good(): 
    d = pd.read_csv(SAMPLES / "cicids2017_ddos_sample.csv", nrows=40); d.columns = [c.strip() for c in d.columns]; return d
def wcsv(t, d): p = t / "c.csv"; d.to_csv(p, index=False); return p
def test_nan_infinity_imputed(an, tmp_path):
    d = good().astype(object); c = "Flow Bytes/s"; d.loc[0, c] = "Infinity"; d.loc[1, c] = "NaN"; d.loc[2, c] = "-inf"; a = an.analyze(wcsv(tmp_path, d)); assert a["status"] == "COMPLETED" and a["summary"]["preprocessing"]["imputed_cells"][c]["cells"] == 3
    i = {f["model_feature"]: f for f in an.get(f"/api/analyses/{a['id']}/features").json()["features"]}[c]; assert i["infinity"] == 2 and i["nan"] == 1 and i["imputed"] == 3
    f = an.get("/api/flows", params={"analysis_id": a["id"], "sort": "seq"}).json()["items"][0]; x = {z["name"]: z for z in an.get(f"/api/flows/{f['id']}").json()["features"]}[c]; assert x["raw"] == "Infinity" and x["imputed"] and x["processed"] == i["median"]
B = cf.pcap
BAD = {"EMPTY_FILE": lambda t: (t / "e.pcap", b""), "UNSUPPORTED_FORMAT": lambda t: (t / "e.pcap", b"MZ\x90\0" + b"\0" * 200), "CORRUPT_FILE": lambda t: (t / "e.pcap", B(t / "g", X).read_bytes()[:15]), "NO_PACKETS": lambda t: (t / "e.pcap", B(t / "g", []).read_bytes()),
       "UNSUPPORTED_LINKTYPE": lambda t: (t / "e.pcap", B(t / "g", X, link=113).read_bytes()), "MISSING_FEATURES": lambda t: (t / "e.csv", good().drop(columns=["Flow Duration"]).to_csv(index=False).encode())}
@pytest.mark.parametrize("code", BAD)
def test_bad_upload(code, an, tmp_path):
    n = count(UploadedFile); p, b = BAD[code](tmp_path); p.write_bytes(b); r = an.upload(p); assert r.status_code in (400, 415, 422) and r.json()["code"] == code, r.text; assert count(UploadedFile) == n and not list((get_settings().storage / "uploads").glob("*.part"))
def test_no_flows(an, tmp_path): a = an.analyze(B(tmp_path / "s.pcap", X[:1])); assert a["status"] == "FAILED" and a["job"]["error_code"] == "NO_SUPPORTED_FLOWS" and a["job"]["failed_stage"] == "EXTRACTING" and a["flow_count"] is None
def test_too_large(root, an):
    c = root.get("/api/settings").json()["config"]; root.put("/api/settings", json={**c, "upload_max_mb": 1})
    try: assert an.upload(SAMPLES / "x01.pcap").status_code == 413; r = an.post("/api/analyses/uploads", content=iter([b"x" * 700_000] * 2), headers={"X-Filename": "a.pcap"}); assert r.status_code == 413
    finally: root.put("/api/settings", json=c)
def test_filename_is_only_a_label(an):
    r = an.upload(SAMPLES / "x01.pcap", "..\\..\\a;calc&<b>.pcap").json(); assert r["original_name"] == "a;calc&_b_.pcap"
    with SessionLocal() as db: assert db.get(UploadedFile, r["id"]).stored_path == f"uploads/{r['id']}.bin"
    assert an.delete(f"/api/analyses/uploads/{r['id']}").status_code == 204


@pytest.mark.parametrize("sample,name,bad", [("x01.pcap", "x01.pcap", False), ("x01.pcap", "x01.CAP", False), ("x01_generated.pcapng", "a.pcapng", False), ("cicids2017_ddos_sample.csv", "a.csv", False), ("x01.pcap", "a.csv", True), ("x01.pcap", "a", True)])
def test_extension_warning_uses_original_name(an, sample, name, bad):
    r = an.upload(SAMPLES / sample, name); assert r.status_code == 201, r.text; assert bool(r.json()["inspection"].get("extension_mismatch")) is bad
