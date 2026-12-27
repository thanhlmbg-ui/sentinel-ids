"""Padding Ethernet có bị tính vào payload trong CIC-IDS2017 không? Khung tối thiểu 60 byte: pad = 60-14-20-tcp_header."""
import json
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
import pandas as pd
ROOT = Path(__file__).resolve().parents[2]
C = ["Init_Win_bytes_forward", "min_seg_size_forward", "Fwd Packet Length Min", "Total Fwd Packets", "Total Length of Fwd Packets", "Fwd Header Length"]
def one(f):
    d = pd.read_csv(f, encoding="latin1", usecols=lambda c: c.strip() in C); d.columns = d.columns.str.strip()
    d = d[d["Init_Win_bytes_forward"] != -1]                    # chỉ TCP
    d = d[d["Fwd Header Length"] == d["min_seg_size_forward"] * d["Total Fwd Packets"]]  # mọi gói cùng cỡ header
    return d.groupby(["min_seg_size_forward", "Fwd Packet Length Min"]).size()
if __name__ == "__main__":
    with ProcessPoolExecutor(3) as ex: s = pd.concat(ex.map(one, (ROOT / "CIC_IDS_2017 Dataset").glob("*.csv")))
    s = s.groupby(level=[0, 1]).sum(); out = {}
    for h, g in s.groupby(level=0):
        if g.sum() < 100: continue
        pad = max(0, 60 - 14 - 20 - int(h)); t = g.droplevel(0)
        out[int(h)] = {"flows": int(t.sum()), "expected_padding": pad, "fwd_min_len_top": {int(k): int(v) for k, v in t.sort_values(ascending=False).head(4).items()}, "flows_min_len_eq_padding": int(t.get(pad, 0)), "flows_0<min_len<padding": int(t[(t.index > 0) & (t.index < pad)].sum())}
    (ROOT / "poc/reports/padding_evidence.json").write_text(json.dumps(out, indent=1), "utf-8")
    for k, v in out.items(): print(k, v)
