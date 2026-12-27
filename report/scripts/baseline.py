"""Mốc so sánh đơn giản: luôn đoán BENIGN và tra bảng theo cổng đích (không huấn luyện mô hình học máy)."""
import json
from pathlib import Path
import numpy as np, pandas as pd
ROOT = Path(__file__).resolve().parents[2]; D = ROOT / "IDS" / "Random Forest"; EV = ROOT / "report" / "evidence"
tr = pd.read_csv(D / "train.csv", usecols=["Destination Port", "Label"]); te = pd.read_csv(D / "test.csv", usecols=["Destination Port", "Label"])
labels = sorted(tr.Label.unique()); y = te.Label.to_numpy(); out = dict(train=len(tr), test=len(te))
def score(p):
    f = []
    for k in labels:
        tp = np.sum((p == k) & (y == k)); f.append(2 * tp / (np.sum(p == k) + np.sum(y == k)) if tp else 0.0)
    b, q = y == "BENIGN", p == "BENIGN"
    return dict(accuracy=float(np.mean(p == y)), macro_f1=float(np.mean(f)), false_alarm=int(np.sum(b & ~q)), missed=int(np.sum(~b & q)), wrong_type=int(np.sum(~b & ~q & (p != y))), f1=dict(zip(labels, map(float, f))))
out["luon_BENIGN"] = score(np.full(len(y), "BENIGN", dtype=object))
g = tr.groupby(["Destination Port", "Label"]).size().unstack(fill_value=0)
out["cong_nhan_dong_nhat"] = score(te["Destination Port"].map(g.idxmax(axis=1)).fillna("BENIGN").to_numpy())
w = g / tr.Label.value_counts()[g.columns]                    # mỗi nhãn có tổng trọng số bằng nhau
out["cong_co_trong_so"] = score(te["Destination Port"].map(w.idxmax(axis=1)).fillna("BENIGN").to_numpy())
(EV / "baseline.json").write_text(json.dumps(out, ensure_ascii=False, indent=1), encoding="utf-8")
for k, v in out.items(): print(k, {a: b for a, b in v.items() if a != "f1"} if isinstance(v, dict) else v)
print({k: round(v, 3) for k, v in out["cong_nhan_dong_nhat"]["f1"].items()}); print({k: round(v, 3) for k, v in out["cong_co_trong_so"]["f1"].items()})
