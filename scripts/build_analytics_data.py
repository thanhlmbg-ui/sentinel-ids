"""Tính một lần (chỉ đọc dataset và model gốc): thống kê dataset và phân bố anomaly score trên tập test. Ghi backend/app/data/*.json."""
import json, sys
from pathlib import Path
import numpy as np, pandas as pd
ROOT = Path(__file__).resolve().parents[1]; sys.path.insert(0, str(ROOT / "poc")); OUT = ROOT / "backend/app/data"
def dataset():
    before, files = {}, []
    for f in sorted((ROOT / "CIC_IDS_2017 Dataset").rglob("*.csv")):
        y = pd.read_csv(f, usecols=lambda c: c.strip() == "Label", encoding="utf-8", encoding_errors="replace").iloc[:, 0].astype(str).str.strip().str.upper().str.replace(r"\s+", " ", regex=True).str.replace("\ufffd", "-")
        files.append({"name": f.name, "rows": len(y), "size_bytes": f.stat().st_size})
        for k, v in y.value_counts().items(): before[k] = before.get(k, 0) + int(v)
    y = pd.read_csv(ROOT / "IDS/ids.csv", usecols=["Label"])["Label"].str.replace("\ufffd", "-"); after = {k: int(v) for k, v in y.value_counts().items()}
    d = {"name": "CIC-IDS2017", "raw_columns": 79, "features": 70, "rows_before": sum(before.values()), "rows_after": len(y), "files": files, "labels": [{"label": k, "before": before[k], "after": after[k]} for k in sorted(after, key=after.get, reverse=True)]}
    (OUT / "dataset_summary.json").write_text(json.dumps(d, ensure_ascii=False, indent=1), "utf-8"); print(d["rows_before"], d["rows_after"], len(after))
def scores():
    from sklearn.metrics import roc_auc_score
    from services.prediction_service import ModelService
    d = pd.read_csv(ROOT / "IDS/Isolation Forest/test.csv"); y = (d.pop("Label") != "BENIGN").to_numpy(); s = ModelService("Isolation Forest"); a = np.concatenate([-s.pipe.score_samples(d.iloc[i:i + 50000].astype("float32")) for i in range(0, len(d), 50000)])
    e = np.linspace(np.floor(a.min() * 50) / 50, np.ceil(a.max() * 50) / 50, 41); r = {"source": "IDS/Isolation Forest/test.csv", "rows": len(a), "roc_auc_check": float(roc_auc_score(y, a)), "threshold": float(-s.pipe.steps[-1][1].offset_), "edges": [round(float(x), 5) for x in e], "benign": np.histogram(a[~y], e)[0].tolist(), "attack": np.histogram(a[y], e)[0].tolist()}
    (OUT / "anomaly_score_histogram.json").write_text(json.dumps(r), "utf-8"); print(r["roc_auc_check"], r["threshold"])
{"dataset": dataset, "scores": scores}[sys.argv[1]]()
