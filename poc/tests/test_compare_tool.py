"""Kiểm tra CÔNG CỤ đối chiếu bằng tham chiếu giả lập từ chính output (KHÔNG phải bằng chứng cho Test 05)."""
import sys
from pathlib import Path
import numpy as np, pandas as pd, pytest
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from compare_reference import compare
from services import cicflowmeter_service as cfm, feature_mapper as fm
@pytest.fixture(scope="module")
def pair(x01, tmp_path_factory):
    t = tmp_path_factory.mktemp("c"); out, _ = cfm.extract(x01, t); x, m, _ = fm.map_features(pd.read_csv(out)); r = x.copy()
    sig = lambda v: float(f"{v:.3g}") if abs(v) >= 1e7 else v
    for c in x.columns[1:]: r[c] = x[c].astype(float).map(sig)
    for c in ("Flow ID", "Source IP", "Source Port", "Destination IP", "Protocol"): r[c] = m[c]
    r["Timestamp"] = (pd.to_datetime(m["Flow Start Epoch us"], unit="us") - pd.Timedelta(hours=3)).dt.strftime("%d/%m/%Y %I:%M"); r["Label"] = "BENIGN"; return out, r, t
def test_rounded_reference_passes(pair):
    out, r, t = pair; r.sample(frac=1, random_state=1).to_csv(t / "r.csv", index=False); o = compare(out, t / "r.csv", min_matched=200, predict=True); assert o["verdict"] == "PASS" and o["matched"] == 281, o
def test_semantic_change_fails(pair):
    out, r, t = pair; q = r.copy(); q["PSH Flag Count"], q["SYN Flag Count"] = r["SYN Flag Count"], r["PSH Flag Count"]; q["Fwd Header Length"] = 8 * r["Total Fwd Packets"]; q.to_csv(t / "q.csv", index=False)
    o = compare(out, t / "q.csv", min_matched=200); assert o["verdict"] == "FAIL" and {"PSH Flag Count", "SYN Flag Count", "Fwd Header Length"} <= set(o["features_failed"])
def test_too_few_matches_is_unverified(pair):
    out, r, t = pair; r.to_csv(t / "s.csv", index=False); assert compare(out, t / "s.csv")["verdict"] == "UNVERIFIED"
