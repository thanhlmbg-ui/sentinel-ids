"""Các đồng nhất thức trên CSV CIC-IDS2017 gốc (chỉ đọc) - bằng chứng ngữ nghĩa cho feature_mapping.json."""
import json
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
import numpy as np, pandas as pd
ROOT = Path(__file__).resolve().parents[2]
def one(f):
    d = pd.read_csv(f, encoding="latin1", low_memory=False); d.columns = d.columns.str.strip(); g = d.get
    r = {}
    def eq(k, m, base=None): r[k] = [int(m.sum()), int(len(d) if base is None else base.sum())]
    c = lambda a: d[a].astype(float)
    F, B = c("Total Fwd Packets"), c("Total Backward Packets"); dur = c("Flow Duration"); pos = dur > 0
    eq("Fwd Header Length.1 == Fwd Header Length", c("Fwd Header Length.1") == c("Fwd Header Length"))
    eq("Total Fwd Packets >= 1", F >= 1)
    eq("Total packets >= 2", F + B >= 2)
    eq("Flow Duration <= 120000000 us", dur <= 120000000)
    for a, b in (("Fwd Packets", "Total Fwd Packets"), ("Fwd Bytes", "Total Length of Fwd Packets"), ("Bwd Packets", "Total Backward Packets"), ("Bwd Bytes", "Total Length of Bwd Packets")):
        eq(f"Subflow {a} == {b}", c("Subflow " + a) == c(b))
    near = lambda a, b, t=1e-6: np.isclose(a, b, rtol=t, atol=1e-6)
    eq("Flow Packets/s == n/(dur/1e6)", pd.Series(near(c("Flow Packets/s"), (F + B) / (dur / 1e6), 1e-4)) & pos, pos)
    eq("Fwd Packets/s == fwd/(dur/1e6)", pd.Series(near(c("Fwd Packets/s"), F / (dur / 1e6), 1e-4)) & pos, pos)
    eq("Bwd Packets/s == bwd/(dur/1e6)", pd.Series(near(c("Bwd Packets/s"), B / (dur / 1e6), 1e-4)) & pos, pos)
    eq("Flow Bytes/s == bytes/(dur/1e6)", pd.Series(near(c("Flow Bytes/s"), (c("Total Length of Fwd Packets") + c("Total Length of Bwd Packets")) / (dur / 1e6), 1e-4)) & pos, pos)
    eq("Down/Up Ratio == floor(bwd/fwd)", c("Down/Up Ratio") == np.floor(B / F))
    eq("Average Packet Size == PktLenMean*(n+1)/n", pd.Series(near(c("Average Packet Size"), c("Packet Length Mean") * (F + B + 1) / (F + B), 1e-4)))
    eq("Avg Fwd Segment Size == Fwd Packet Length Mean", c("Avg Fwd Segment Size") == c("Fwd Packet Length Mean"))
    eq("Avg Bwd Segment Size == Bwd Packet Length Mean", c("Avg Bwd Segment Size") == c("Bwd Packet Length Mean"))
    eq("Fwd PSH Flags == 'SYN Flag Count' column", c("Fwd PSH Flags") == c("SYN Flag Count"))
    eq("Fwd URG Flags == 'CWE Flag Count' column", c("Fwd URG Flags") == c("CWE Flag Count"))
    fl = [x + " Flag Count" for x in "FIN SYN RST PSH ACK URG CWE ECE".split()]
    eq("all flag counts in {0,1}", (d[fl] <= 1).all(axis=1))
    eq("Fwd Packet Length Mean == TotFwdBytes/n", pd.Series(near(c("Fwd Packet Length Mean"), c("Total Length of Fwd Packets") / F, 1e-4)))
    eq("Flow IAT Mean == dur/(n-1)", pd.Series(near(c("Flow IAT Mean"), dur / (F + B - 1), 1e-4)))
    fw2 = F > 1; bw2 = B > 1
    eq("Fwd IAT Mean == Fwd IAT Total/(fwd-1)", pd.Series(near(c("Fwd IAT Mean"), c("Fwd IAT Total") / (F - 1), 1e-4)) & fw2, fw2)
    eq("Bwd IAT Mean == Bwd IAT Total/(bwd-1)", pd.Series(near(c("Bwd IAT Mean"), c("Bwd IAT Total") / (B - 1), 1e-4)) & bw2, bw2)
    idle = c("Idle Max") > 0
    eq("Idle Min > 5000000 us khi co idle", (c("Idle Min") > 5e6) & idle, idle)
    eq("Active Max=0 khi Idle Max=0", (c("Active Max") == 0) & ~idle, ~idle)
    p53 = c("Destination Port") == 53
    s = c("min_seg_size_forward")[p53].value_counts().to_dict()
    p0 = c("Destination Port") == 0
    ex = {"p53_minseg": {str(int(k)): int(v) for k, v in s.items()}, "port0_rows": int(p0.sum()), "port0_hdr0": int((p0 & (c("Fwd Header Length") == 0)).sum())}
    return r, ex
if __name__ == "__main__":
    tot, exs = {}, []
    with ProcessPoolExecutor(3) as ex:
        for r, e in ex.map(one, sorted((ROOT / "CIC_IDS_2017 Dataset").glob("*.csv"))):
            exs.append(e)
            for k, (a, b) in r.items(): t = tot.setdefault(k, [0, 0]); t[0] += a; t[1] += b
    ms = {}
    for e in exs:
        for k, v in e["p53_minseg"].items(): ms[k] = ms.get(k, 0) + v
    out = {"checks": {k: {"match": a, "total": b, "ratio": round(a / b, 6)} for k, (a, b) in tot.items()}, "port53_min_seg_size_forward": ms, "port0_rows": sum(e["port0_rows"] for e in exs), "port0_rows_header0": sum(e["port0_hdr0"] for e in exs)}
    (ROOT / "poc/reports/dataset_facts.json").write_text(json.dumps(out, indent=1, ensure_ascii=False), "utf-8")
    for k, v in out["checks"].items(): print(f"{v['ratio']:.6f} {v['total']:>8} {k}")
    print({k: v for k, v in out.items() if k != "checks"})
