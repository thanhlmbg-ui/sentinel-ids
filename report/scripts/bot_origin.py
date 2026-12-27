"""Bảng chéo cổng đích và file gốc của các flow BENIGN bị Random Forest đoán thành Bot (chỉ đọc). Chạy bằng backend/.venv."""
import json, sys
from concurrent.futures import ProcessPoolExecutor
import joblib, numpy as np, pandas as pd
from trace_errors import R, cols, h, scan
if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8"); t = pd.read_csv(R / "IDS/Random Forest/test.csv"); y = t.pop("Label").astype(str).to_numpy(); b = y == "BENIGN"; m = joblib.load(R / "Model/Random Forest/random_forest.joblib"); m.set_params(**{k: 4 for k in m.get_params() if k.endswith("n_jobs")})
    q = t[b]; p = m.predict(q).astype(str); q = q[p == "BOT"]; k = h(q[cols()]); port = q["Destination Port"].to_numpy(); print("flow", len(q), flush=True)
    with ProcessPoolExecutor(4) as ex: r = dict(ex.map(scan, [(f, k) for f in sorted((R / "CIC_IDS_2017 Dataset").glob("*.csv"))]))
    o = {}
    for x, c in zip(k, port):
        src = "+".join(f.split(".")[0].replace("-WorkingHours", "").replace("-workingHours", "") for f, d in r.items() if (d.h[d.l == "BENIGN"] == x).any()) or "không tìm thấy"; g = o.setdefault("8080" if c == 8080 else "cổng khác", {}); g[src] = g.get(src, 0) + 1
    (R / "report/evidence/bot_origin.json").write_text(json.dumps(o, ensure_ascii=False, indent=1), encoding="utf-8"); print(json.dumps(o, ensure_ascii=False, indent=1))
