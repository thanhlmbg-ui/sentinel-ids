"""Số liệu EDA từ IDS/ids.csv và 8 CSV gốc (chỉ đọc)."""
import json, sys
from pathlib import Path
import numpy as np, pandas as pd
sys.stdout.reconfigure(encoding="utf-8"); R = Path(__file__).resolve().parents[2]; O = R / "report/evidence"; out = {}
h = pd.read_csv(R / "IDS/ids.csv", nrows=0).columns; d = pd.read_csv(R / "IDS/ids.csv", dtype={c: "float32" for c in h if c != "Label"}); y = d.pop("Label").str.replace("\ufffd", "–"); a = (y != "BENIGN").to_numpy(); print(d.shape, flush=True)
# Hai dòng cùng 70 đặc trưng nhưng khác nhãn
k = pd.util.hash_pandas_object(d, index=False); g = pd.DataFrame({"k": k, "y": y}).groupby("k").y.agg(["size", "nunique"]); amb = g[g["nunique"] > 1].index; m = k.isin(amb).to_numpy(); out["conflict"] = {"rows": int(m.sum()), "groups": len(amb), "by_label": y[m].value_counts().to_dict(), "share_by_label": (y[m].value_counts() / y.value_counts()).dropna().to_dict()}
pairs = pd.DataFrame({"k": k[m], "y": y[m]}).groupby("k").y.agg(lambda s: " / ".join(sorted(set(s)))).value_counts(); out["conflict"]["pairs"] = pairs.head(12).to_dict(); print(out, flush=True)
F = ["Flow Duration", "Flow Bytes/s", "Flow Packets/s", "Packet Length Mean", "Total Fwd Packets", "Bwd Packet Length Max"]; Q = {}
for f in F: v = np.log1p(d[f].clip(lower=0)); Q[f] = {n: np.percentile(v[s], [5, 25, 50, 75, 95]).tolist() for n, s in (("BENIGN", ~a), ("ATTACK", a))}; Q[f]["hist"] = {n: np.histogram(v[s], 60, (0, float(v.max())))[0].tolist() for n, s in (("BENIGN", ~a), ("ATTACK", a))}; Q[f]["max"] = float(v.max()); Q[f]["raw_median"] = {"BENIGN": float(d[f][~a].median()), "ATTACK": float(d[f][a].median())}; Q[f]["skew"] = float(d[f].astype(float).skew())
out["dist"] = Q; c = np.corrcoef(d.sample(500000, random_state=42).to_numpy(np.float64).T); c = pd.DataFrame(c, d.columns, d.columns); c.to_csv(O / "correlation.csv"); i, j = np.triu_indices(70, 1); v = c.to_numpy()[i, j]; out["corr"] = {"pairs_ge_0.95": int((np.abs(v) >= .95).sum()), "pairs_ge_0.8": int((np.abs(v) >= .8).sum()), "constant": [x for x in d.columns if d[x].nunique() < 2], "top": [[d.columns[i[z]], d.columns[j[z]], float(v[z])] for z in np.argsort(-np.nan_to_num(np.abs(v)))[:14]]}
out["port_by_label"] = {l: {str(int(p)): int(n) for p, n in d["Destination Port"][y == l].value_counts().head(3).items()} | {"_unique": int(d["Destination Port"][y == l].nunique())} for l in y.unique()}
out["init_win_median"] = {c: float(d[c].median()) for c in ("Init_Win_bytes_forward", "Init_Win_bytes_backward")}
(O / "eda.json").write_text(json.dumps(out, indent=1, ensure_ascii=False), "utf-8"); print(json.dumps({k: v for k, v in out.items() if k != "dist"}, ensure_ascii=False)[:4500]); print({f: (Q[f]["raw_median"], round(Q[f]["skew"], 1)) for f in F})
