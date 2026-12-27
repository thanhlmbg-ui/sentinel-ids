"""Các dự đoán sai mà Random Forest rất tự tin rơi vào cặp nhãn nào (chỉ đọc)."""
import json
from pathlib import Path
import joblib,numpy as np,pandas as pd
R=Path(__file__).resolve().parents[2]; t=pd.read_csv(R/"IDS/Random Forest/test.csv"); y=t.pop("Label").astype(str).str.replace("\ufffd","–").to_numpy(); m=joblib.load(R/"Model/Random Forest/random_forest.joblib"); m=m.get("model",m.get("pipeline")) if isinstance(m,dict) else m
P=m.predict_proba(t); c=P.max(1); q=pd.Series(m.classes_[P.argmax(1)]).astype(str).str.replace("\ufffd","–").to_numpy(); d=pd.DataFrame(dict(y=y,p=q,c=c)); e=d[d.y!=d.p]; o=dict(errors=len(e),ge_098=int((e.c>=.98).sum()),ge_09=int((e.c>=.9).sum()),pairs_ge_098={f"{a} -> {b}":int(n) for (a,b),n in e[e.c>=.98].groupby(["y","p"]).size().sort_values(ascending=False).head(8).items()},median_by_pair={f"{a} -> {b}":[int(len(g)),round(float(g.c.median()),4)] for (a,b),g in e.groupby(["y","p"]) if len(g)>=20})
(R/"report/evidence/rf_high_conf_errors.json").write_text(json.dumps(o,ensure_ascii=False,indent=1),encoding="utf-8"); print(json.dumps(o,ensure_ascii=False,indent=1))
