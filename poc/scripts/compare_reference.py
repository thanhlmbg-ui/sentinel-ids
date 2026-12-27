"""Test 05: so extracted_flows.csv (từ PCAP gốc CIC) với CSV GeneratedLabelledFlows cùng ngày.
  python scripts/compare_reference.py extracted_flows.csv ref.csv --out reports/semantic.json [--predict]
Ghép theo 5-tuple + thời điểm bắt đầu (tham chiếu chỉ chính xác tới phút, giờ 12 tiếng, múi giờ Halifax UTC-3), rồi thời lượng gần nhất.
Tiêu chí: mỗi feature đạt khi >= 99% flow đã ghép nằm trong dung sai. Tương đối 1% vì dataset làm tròn 3 chữ số có nghĩa."""
import argparse, json, sys
from pathlib import Path
import numpy as np, pandas as pd
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from services import feature_mapper as fm
def tol(n):
    if n == "Destination Port" or "Flag" in n: return "exact", 0, 0
    if "Packets" in n and "/s" not in n or n in ("act_data_pkt_fwd", "Down/Up Ratio"): return "count", 0, 0
    if n.startswith("Init_Win") or n == "min_seg_size_forward": return "exact", 0, 0
    if n.endswith("/s"): return "rate", .01, 1e-3
    if "IAT" in n or n.startswith(("Active", "Idle")) or n == "Flow Duration": return "time", .01, 1
    return "bytes", .01, .01
def key(m):
    a = m["Source IP"].astype(str) + ":" + m["Source Port"].astype(int).astype(str); b = m["Destination IP"].astype(str) + ":" + m["_dp"].astype(int).astype(str)
    return np.where(a < b, a + "|" + b, b + "|" + a) + "|" + m["Protocol"].astype(int).astype(str)
def load(path, ref, tz):
    d = fm.read_flow_csv(path)
    if ref: d = d.dropna(subset=["Source IP", "Destination IP"]).reset_index(drop=True)     # file gốc có dòng trống
    x, m, _ = fm.map_features(d); m["_dp"] = x["Destination Port"]; m["_dur"] = pd.to_numeric(x["Flow Duration"], errors="coerce")
    if ref: m["_t"] = (pd.to_datetime(m["Timestamp (raw)"], dayfirst=True, format="mixed") - pd.Timestamp(0)).dt.total_seconds() - tz * 3600
    else: m["_t"] = m["Flow Start Epoch us"] / 1e6
    m["_k"] = key(m); return x, m
def match(m, r, slack):
    used, out = np.zeros(len(r), bool), []; groups = r.groupby("_k").indices; H = 43200
    for i, (k, t, d) in enumerate(zip(m["_k"], m["_t"], m["_dur"])):
        c = groups.get(k)
        if c is None: continue
        dt = (t - r["_t"].to_numpy()[c] + H / 2) % H - H / 2          # bỏ qua lệch 12 giờ vì thiếu AM/PM
        ok = c[(dt > -slack) & (dt < 60 + slack) & ~used[c]]
        if len(ok): j = ok[np.argmin(np.abs(r["_dur"].to_numpy()[ok] - d))]; used[j] = True; out.append((i, j))
    return np.array(out, int).reshape(-1, 2)
def compare(ext, ref, tz=-3, slack=2, min_ratio=.99, min_matched=1000, predict=False):
    x, m = load(ext, False, tz); y, r = load(ref, True, tz); p = match(m, r, slack); res = {"extracted_flows": len(x), "reference_flows": len(y), "matched": len(p), "matched_ratio_of_extracted": round(len(p) / len(x), 4)}
    if len(p) < min_matched: return res | {"verdict": "UNVERIFIED", "reason": f"Chỉ ghép được {len(p)} flow, cần >= {min_matched}."}
    a, b = x.iloc[p[:, 0]].reset_index(drop=True), y.iloc[p[:, 1]].reset_index(drop=True); f = {}
    res["direction_agree"] = round(float((m["Source IP"].to_numpy()[p[:, 0]] == r["Source IP"].to_numpy()[p[:, 1]]).mean()), 4)
    for n in fm.FEATURES:
        g, rt, at = tol(n); u, v = (pd.to_numeric(s[n], errors="coerce").to_numpy(float) for s in (a, b)); ok = np.isclose(u, v, rtol=rt, atol=at, equal_nan=True)
        f[n] = {"group": g, "rtol": rt, "atol": at, "match_ratio": round(float(ok.mean()), 5), "semantic_status": "SEMANTIC_VERIFIED" if ok.mean() >= min_ratio else "INCOMPATIBLE"}
    res["features"] = f; bad = [n for n in f if f[n]["semantic_status"] != "SEMANTIC_VERIFIED"]
    if predict:
        from services import preprocessing_service as pp, prediction_service as ps
        s = ps.ModelService("Random Forest"); q = [s.predict(pp.preprocess(z)[0], pd.DataFrame({"Internal Flow ID": range(len(z))}))[0]["Predicted Label"].to_numpy() for z in (a, b)]; res["prediction_agreement_random_forest"] = round(float((q[0] == q[1]).mean()), 5)
    good = not bad and res["matched_ratio_of_extracted"] >= .95 and res["direction_agree"] >= .99 and res.get("prediction_agreement_random_forest", 1) >= .99
    return res | {"features_failed": bad, "verdict": "PASS" if good else "FAIL"}
if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8"); q = argparse.ArgumentParser(); q.add_argument("extracted"); q.add_argument("reference"); q.add_argument("--out", default="reports/semantic.json"); q.add_argument("--tz", type=float, default=-3); q.add_argument("--predict", action="store_true"); a = q.parse_args()
    o = compare(a.extracted, a.reference, a.tz, predict=a.predict); Path(a.out).write_text(json.dumps(o, indent=1, ensure_ascii=False), "utf-8"); print(json.dumps({k: v for k, v in o.items() if k != "features"}, indent=1, ensure_ascii=False))
