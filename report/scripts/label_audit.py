"""Đối chiếu nhãn giữa các ngày trong CSV gốc: lưu lượng BENIGN có đặc trưng trùng hệt lưu lượng mang nhãn tấn công; cổng 8080 theo ngày (chỉ đọc)."""
import json
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
import numpy as np,pandas as pd
from trace_errors import cols,h,R
def scan(f):
    c=cols(); raw=pd.read_csv(f,nrows=0,encoding="latin1").columns; m={x.strip():x for x in raw}
    d=pd.read_csv(f,usecols=[m[x] for x in c]+[m["Label"]],encoding="latin1",low_memory=False).rename(columns=str.strip); l=d.pop("Label").str.strip().to_numpy(); k=h(d[c]); p=d["Destination Port"].to_numpy()
    b=l=="BENIGN"; s=(p==8080)&(d["Total Fwd Packets"].to_numpy()==3)&(d["Total Backward Packets"].to_numpy()==3)
    return f.name,dict(benign=k[b],ps=np.unique(k[l=="PortScan"]),hulk=np.unique(k[l=="DoS Hulk"]),p8080_benign=int(((p==8080)&b).sum()),p8080_bot=int(((p==8080)&(l=="Bot")).sum()),p8080_33_benign=int((s&b).sum()),p8080_33_bot=int((s&(l=="Bot")).sum()))
if __name__=="__main__":
    with ProcessPoolExecutor(4) as ex: r=dict(ex.map(scan,sorted((R/"CIC_IDS_2017 Dataset").glob("*.csv"))))
    ps=np.concatenate([d["ps"] for d in r.values()]); hk=np.concatenate([d["hulk"] for d in r.values()]); o={}
    for f,d in r.items():
        o[f]=dict(benign=int(len(d["benign"])),benign_same_as_portscan=int(np.isin(d["benign"],ps).sum()),benign_same_as_hulk=int(np.isin(d["benign"],hk).sum()),**{k:v for k,v in d.items() if k.startswith("p8080")}); print(f,o[f])
    (R/"report/evidence/label_audit.json").write_text(json.dumps(o,ensure_ascii=False,indent=1),encoding="utf-8")
