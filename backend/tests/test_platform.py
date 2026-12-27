"""Cùng mã, cùng file, khác hệ điều hành phải cho cùng kết quả. golden_platform.json ghi trên Windows (python tests/test_platform.py), so lại khi build image Linux.
Chỉ dùng file bắt gói do chương trình tạo."""
import csv, hashlib, io, json, sys
from pathlib import Path
import numpy as np, pytest
import conftest  # noqa: F401  (đặt kho lưu trữ tạm và sys.path)
import capture_factory as cf
from app.config import ROOT
from app.pipeline import analysis_dir
GOLD = Path(__file__).with_name("golden_platform.json")
CASES = ("demo", "demo_padding", "reference", "reference_pcapng", "csv")

def measure(c, tmp: Path) -> dict:
    X = cf.reference_packets(); demo = ROOT / "demo/synthetic_portscan.pcap"; out = {}
    src = {"demo": (demo, {}), "demo_padding": (demo, {"normalize_padding": True}), "reference": (cf.pcap(tmp / "r.pcap", X), {}), "reference_pcapng": (cf.pcapng(tmp / "r.pcapng", X), {})}
    def one(p, k):
        a = c.analyze(p, **k); assert a["status"] == "COMPLETED", a["job"]; d = analysis_dir(a["id"]); f = lambda n: np.fromfile(d / n).reshape(-1, 70)
        r = list(csv.DictReader(io.StringIO(c.get(f"/api/analyses/{a['id']}/files/predictions.csv").content.decode("utf-8-sig"))))
        return a, {"flows": a["flow_count"], "alerts": a["alert_count"], "raw_sha256": hashlib.sha256(f("raw_features.f64").tobytes()).hexdigest(), "processed_sha256": hashlib.sha256(f("processed_features.f64").tobytes()).hexdigest(), "labels": [x["Predicted Label"] for x in r], "confidence": [float(x["Model Confidence"]) for x in r]}
    for n, (p, k) in src.items():
        a, out[n] = one(p, k)
        if n == "demo": q = tmp / "flows.csv"; q.write_bytes(c.get(f"/api/analyses/{a['id']}/files/extracted_flows.csv").content)
    out["csv"] = one(q, {})[1]; return out

@pytest.fixture(scope="module")
def got(an, tmp_path_factory): return measure(an, tmp_path_factory.mktemp("g"))
@pytest.mark.parametrize("n", CASES)
def test_same_as_windows(got, n):
    g, w = got[n], json.loads(GOLD.read_text("utf-8"))[n]
    assert g["flows"] == w["flows"] and g["alerts"] == w["alerts"] and g["labels"] == w["labels"]; assert (g["raw_sha256"], g["processed_sha256"]) == (w["raw_sha256"], w["processed_sha256"]); assert np.allclose(g["confidence"], w["confidence"], rtol=0, atol=1e-12)

if __name__ == "__main__":
    import tempfile
    t = conftest; from fastapi.testclient import TestClient
    t.init_db(); t.add_user("an")
    with TestClient(t.app, base_url="http://localhost") as s, tempfile.TemporaryDirectory() as d: GOLD.write_text(json.dumps(measure(t.client(s, "an"), Path(d))), "utf-8")
    print({k: (v["flows"], v["alerts"]) for k, v in json.loads(GOLD.read_text("utf-8")).items()})
