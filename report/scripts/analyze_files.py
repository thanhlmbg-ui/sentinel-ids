"""Đếm nhãn theo từng file CSV gốc và lấy bảng nút gốc của cây (chỉ đọc)."""
import json
from pathlib import Path
import pandas as pd
R=Path(__file__).resolve().parents[2]; o={}
for f in sorted((R/"CIC_IDS_2017 Dataset").glob("*.csv")):
    c=[x for x in pd.read_csv(f,nrows=0,encoding="latin1").columns if x.strip()=="Label"]; s=pd.read_csv(f,usecols=c,encoding="latin1").iloc[:,0].str.strip(); o[f.name]=dict(rows=int(len(s)),labels={k.encode("latin1","ignore").decode("utf8","replace"):int(v) for k,v in s.value_counts().items()},mb=round(f.stat().st_size/2**20,1))
(R/"report/evidence/files_labels.json").write_text(json.dumps(o,ensure_ascii=False,indent=1),encoding="utf-8"); print(json.dumps(o,ensure_ascii=False,indent=0)); print(sum(v["rows"] for v in o.values()))
