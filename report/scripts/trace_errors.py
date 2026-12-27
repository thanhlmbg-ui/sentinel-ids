"""Truy các lưu lượng BENIGN bị Random Forest báo nhầm về file CSV gốc theo ngày (chỉ đọc)."""
import json
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
import joblib,numpy as np,pandas as pd
R=Path(__file__).resolve().parents[2]
DROP={"Init_Win_bytes_forward","Init_Win_bytes_backward","Flow IAT Min","Flow Duration","Flow Packets/s","Flow IAT Mean","Flow IAT Max","Flow Bytes/s","Fwd Header Length","Bwd Header Length","Fwd Header Length.1","min_seg_size_forward","Fwd IAT Min","Label"}
def cols():
    c=[x for x in pd.read_csv(R/"IDS/Random Forest/test.csv",nrows=0).columns if x not in DROP]; return c
def h(d): return pd.util.hash_pandas_object((d.astype(np.float32)+np.float32(0)),index=False).to_numpy()
def scan(a):
    f,want=a; c=cols(); raw=pd.read_csv(f,nrows=0,encoding="latin1").columns; m={x.strip():x for x in raw}
    d=pd.read_csv(f,usecols=[m[x] for x in c]+[m["Label"]],encoding="latin1",low_memory=False).rename(columns=str.strip); l=d.pop("Label").str.strip(); k=h(d[c]); w=np.isin(k,want); return f.name,pd.DataFrame(dict(h=k[w],l=l[w].to_numpy()))
if __name__=="__main__":
    t=pd.read_csv(R/"IDS/Random Forest/test.csv"); y=t.pop("Label").astype(str); m=joblib.load(R/"Model/Random Forest/random_forest.joblib"); m=m.get("model",m.get("pipeline")) if isinstance(m,dict) else m
    p=pd.Series(m.predict(t)).astype(str); e=(y=="BENIGN")&(p!="BENIGN"); q=t[e][cols()]; k=h(q); lab=p[e].to_numpy(); port=t[e]["Destination Port"].to_numpy(); print(e.sum(),flush=True)
    with ProcessPoolExecutor(4) as ex: r=dict(ex.map(scan,[(f,k) for f in sorted((R/"CIC_IDS_2017 Dataset").glob("*.csv"))]))
    o={}
    for L in ("PORTSCAN","BOT","DOS HULK"):
        S=k[lab==L]; o[L]=dict(n=int(len(S)),files={f:dict(any=int(np.isin(S,d.h).sum()),as_benign=int(np.isin(S,d.h[d.l=="BENIGN"]).sum()),as_attack=int(np.isin(S,d.h[d.l!="BENIGN"]).sum())) for f,d in r.items() if np.isin(S,d.h).any()})
        only={}
        for x in S:
            fs="+".join(sorted(f.split("-")[0]+("-"+f.split("-")[-1].split(".")[0] if f.count("-")>1 else "") for f,d in r.items() if (d.h[d.l=="BENIGN"]==x).any())) or "không tìm thấy"; only[fs]=only.get(fs,0)+1
        o[L]["benign_origin"]=dict(sorted(only.items(),key=lambda z:-z[1])); o[L]["ports"]={str(int(a)):int(b) for a,b in pd.Series(port[lab==L]).value_counts().head(6).items()}
        o[L]["also_labelled_attack"]=int(sum(any((d.h[d.l!="BENIGN"]==x).any() for d in r.values()) for x in S))
    (R/"report/evidence/rf_false_alarm_origin.json").write_text(json.dumps(o,ensure_ascii=False,indent=1),encoding="utf-8"); print(json.dumps(o,ensure_ascii=False,indent=1))
