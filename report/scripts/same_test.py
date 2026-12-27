"""Bốn mô hình có dùng cùng tập train, tập test hay không: so các dòng, không phụ thuộc thứ tự (chỉ đọc)."""
import json
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
import numpy as np, pandas as pd
R = Path(__file__).resolve().parents[2]
def load(a):
    m, s = a; f = R / f"IDS/{m}/{s}.csv"
    if not f.exists(): return a, None
    d = pd.read_csv(f); lab = [c for c in d.columns if c.strip().lower() == "label"]; l = d.pop(lab[0]).astype(str).str[:12].to_numpy() if lab else np.array([""] * len(d)); d = d[sorted(d.columns)].astype(np.float64)
    h = pd.util.hash_pandas_object(d.astype(np.float32) + np.float32(0), index=False).to_numpy() ^ pd.util.hash_array(l.astype(object)); return a, (len(d), d.shape[1], h[:5].tolist(), np.sort(h))
if __name__ == "__main__":
    M = ["Random Forest", "Decision Tree", "Logistic Regression", "Isolation Forest"]; out = {}
    for s in ("test", "train"):
        with ProcessPoolExecutor(2) as ex: r = dict(ex.map(load, [(m, s) for m in M]))
        b = r[("Random Forest", s)]
        for m in M:
            x = r[(m, s)]; out[f"{m}/{s}"] = None if x is None else dict(rows=x[0], features=x[1], same_rows_as_RF=bool(x[0] == b[0] and (x[3] == b[3]).all()), same_order=bool(x[2] == b[2]), rows_not_in_RF=int((~np.isin(x[3], b[3])).sum()))
            print(f"{m}/{s}", out[f"{m}/{s}"], flush=True)
    (R / "report/evidence/same_split.json").write_text(json.dumps(out, ensure_ascii=False, indent=1), encoding="utf-8")
