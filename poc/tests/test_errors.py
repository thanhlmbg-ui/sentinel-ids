"""Test 06: mọi đầu vào hỏng phải FAILED với mã lỗi rõ ràng, không có dự đoán."""
import csv, json
from pathlib import Path
import numpy as np, pandas as pd, pytest
import capture_factory as cf
from run_analysis import analyze
from services import feature_mapper as fm, preprocessing_service as pp
from services.cicflowmeter_service import ExtractorLimits
from services.errors import PipelineError
X = cf.reference_packets()
def w(p, b): p.write_bytes(b); return p
def good_bytes(t): return cf.pcap(t / "g.pcap", X).read_bytes()
CASES = {
 "EMPTY_FILE": lambda t: w(t / "a.pcap", b""),
 "UNSUPPORTED_FORMAT": lambda t: w(t / "a.pcap", b"MZ\x90\0" + b"\0" * 200),
 "UNSUPPORTED_FORMAT#text": lambda t: w(t / "a.pcapng", b"hello world"),
 "CORRUPT_FILE#header": lambda t: w(t / "a.pcap", good_bytes(t)[:15]),
 "CORRUPT_FILE#record": lambda t: w(t / "a.pcap", good_bytes(t)[:24 + 16 + 60] + b"\xff" * 300),
 "CORRUPT_FILE#pcapng": lambda t: w(t / "a.pcapng", (lambda b: b[:60] + b"\xff" * 8 + b[68:])(cf.pcapng(t / "g.pcapng", X).read_bytes())),
 "NO_PACKETS": lambda t: cf.pcap(t / "a.pcap", []),
 "UNSUPPORTED_LINKTYPE": lambda t: cf.pcap(t / "a.pcap", X, link=113),
 "NO_SUPPORTED_FLOWS#ipv6": lambda t: cf.pcap(t / "a.pcap", [(cf.T0 + i, cf.eth(b"\x60" + b"\0" * 60, 0x86DD)) for i in range(4)]),
 "NO_SUPPORTED_FLOWS#single": lambda t: cf.pcap(t / "a.pcap", X[:1]),
 "FILE_NOT_FOUND": lambda t: t / "none.pcap",
}
@pytest.mark.parametrize("case", CASES)
def test_bad_capture(case, tmp_path):
    r = analyze(CASES[case](tmp_path), tmp_path / "out"); job = Path(r["job_dir"])
    assert r["status"] == "FAILED" and r["error"]["code"] == case.split("#")[0], r["error"]
    assert not (job / "predictions.csv").exists() and json.loads((job / "analysis_summary.json").read_text("utf-8"))["status"] == "FAILED"

def test_file_too_large(x01, tmp_path): assert analyze(x01, tmp_path, max_mb=1)["error"]["code"] == "FILE_TOO_LARGE"
@pytest.mark.parametrize("lim,code", [(dict(timeout_s=0.01), "EXTRACTOR_TIMEOUT"), (dict(rss_mb=1), "EXTRACTOR_MEMORY"), (dict(max_flows=5), "EXTRACTOR_LIMIT")])
def test_extractor_limits(lim, code, x01, tmp_path):
    r = analyze(x01, tmp_path, limits=ExtractorLimits(**lim)); assert r["error"]["code"] == code and "extracted_flows.csv" not in r["output_files"]
def test_truncated_tail_warns(tmp_path):
    r = analyze(w(tmp_path / "t.pcap", good_bytes(tmp_path)[:-10]), tmp_path / "o", models=("Random Forest",)); assert r["status"] == "COMPLETED" and any(v["code"] == "TRUNCATED_FILE" for v in r["warnings"])

def base(n=5):
    d = pd.DataFrame({f: np.arange(1, n + 1, dtype=float) for f in fm.FEATURES})
    for a, b in pp.META["min_max_pairs"]: d[b] = d[a] + 1
    return d
def test_csv_missing_feature_not_filled(tmp_path):
    p = tmp_path / "m.csv"; base().drop(columns=["Idle Max", "Flow Duration"]).to_csv(p, index=False); r = analyze(p, tmp_path / "o")
    assert r["error"]["code"] == "MISSING_FEATURES" and set(r["error"]["details"]["missing"]) == {"Idle Max", "Flow Duration"}
def test_v4_profile_blocked_by_default(tmp_path):
    p = tmp_path / "v4.csv"; base().rename(columns={f["model_feature"]: f["sources"]["cicflowmeter_v4"] for f in fm.MAPPING["features"] if f["model_feature"] != "Fwd Header Length.1"}).drop(columns="Fwd Header Length.1").to_csv(p, index=False)
    assert analyze(p, tmp_path / "o")["error"]["code"] == "INCOMPATIBLE_PROFILE"
def test_infinity_nan_negative_use_training_median():
    d = base(); d.loc[0, "Flow Bytes/s"] = np.inf; d.loc[1, "Flow Packets/s"] = -np.inf; d.loc[2, "Flow IAT Mean"] = np.nan; d.loc[3, "Init_Win_bytes_forward"] = -1; d.loc[4, "Destination Port"] = 70000
    o, r = pp.preprocess(d); assert (o.loc[0, "Flow Bytes/s"], o.loc[1, "Flow Packets/s"], o.loc[2, "Flow IAT Mean"], o.loc[3, "Init_Win_bytes_forward"]) == (3715.430745, 69.7641970141, 20426.6666666667, 1024)
    assert r["rows_with_imputation"] == 5 and set(r["issues"]) == {"infinity", "missing", "negative", "invalid_port"} and r["rows_removed"] == 0
def test_text_cell_and_dead_column():
    d = base().astype(object); d.loc[0, "Idle Max"] = "abc"; assert pp.preprocess(d)[1]["issues"]["non_numeric"] == {"Idle Max": 1}
    d["Idle Max"] = np.nan
    with pytest.raises(PipelineError) as e: pp.preprocess(d)
    assert e.value.code == "EMPTY_FEATURE"
