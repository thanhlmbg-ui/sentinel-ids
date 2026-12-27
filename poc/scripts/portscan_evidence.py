"""Bằng chứng gián tiếp: PCAP TỔNG HỢP kiểu SYN scan (chỉ ghi file) -> 48 feature không phụ thuộc thời gian -> tìm dòng giống hệt trong CSV PortScan thật."""
import json, sys, tempfile
from pathlib import Path
import numpy as np, pandas as pd
P = Path(__file__).resolve().parents[1]; sys.path[:0] = [str(P), str(P / "tests")]
import capture_factory as cf
from services import cicflowmeter_service as cfm, feature_mapper as fm, preprocessing_service as pp, prediction_service as ps
f = next((P.parent / "CIC_IDS_2017 Dataset").glob("Friday*PortScan*.csv")); d = pd.read_csv(f, low_memory=False, encoding="latin1"); d.columns = d.columns.str.strip()
time_dep = lambda n: "IAT" in n or n.endswith("/s") or n in ("Destination Port", "Flow Duration")
cols = [c for c in fm.FEATURES if not time_dep(c)]; T = Path(tempfile.mkdtemp()); out = {}
def variant(pad, hdr=24, win=1024, norm=False):
    ps_ = []
    for i in range(300):
        t = cf.T0 + i * 1000; ps_ += [(t, cf.tcp(cf.C, cf.S, 40000 + i, 1000 + i, "SYN", win, hdr=hdr, pad=pad)), (t + 47, cf.tcp(cf.S, cf.C, 1000 + i, 40000 + i, "RST+ACK", 0, pad=pad))]
    x, m, _ = fm.map_features(pd.read_csv(cfm.extract(cf.pcap(T / "s.pcap", ps_), T, cfm.ExtractorLimits(normalize_padding=norm))[0])); return x, m
rf, dt = ps.ModelService("Random Forest"), ps.ModelService("Decision Tree")
def swap(x):   # nếu ghép cột cờ theo đúng tên thật thay vì theo lỗi lệch của dataset
    y = x.copy(); M = {"FIN": "URG", "SYN": "PSH", "RST": "FIN", "PSH": "SYN", "URG": "CWE", "CWE": "ECE", "ECE": "RST"}
    for a, b in M.items(): y[f"{a} Flag Count"] = x[f"{b} Flag Count"]
    return y
for name, (x, m) in {"padded_like_cic": variant(True), "no_padding_like_local_capture": variant(False), "no_padding_with_normalize_padding": variant(False, norm=True)}.items():
    v = x[cols].iloc[0]; hit = np.isclose(d[cols].astype(float), v.astype(float).to_numpy(), rtol=1e-8, atol=1e-8).all(axis=1)   # CSV làm tròn 10 chữ số
    r = out[name] = {"non_time_features": len(cols), "identical_rows_in_portscan_csv": int(hit.sum()), "labels_of_identical_rows": {str(k): int(n) for k, n in d.loc[hit, "Label"].value_counts().items()}}
    for tag, z in (("", x), ("_if_flags_mapped_by_name", swap(x))):
        z = pp.preprocess(z)[0]
        for s in (rf, dt): r[s.name + tag] = s.predict(z, m)[0]["Predicted Label"].value_counts().to_dict()
(P / "reports/portscan_evidence.json").write_text(json.dumps(out, indent=1), "utf-8"); print(json.dumps(out, indent=1))
