"""Dự đoán lại trên tập Test bằng các mô hình đã lưu (không huấn luyện) để phân tích sai số. Chạy bằng backend/.venv."""
import json, sys, warnings
from pathlib import Path
import joblib, numpy as np, pandas as pd
from sklearn.metrics import accuracy_score, confusion_matrix, f1_score
warnings.filterwarnings("ignore"); sys.stdout.reconfigure(encoding="utf-8")
R = Path(__file__).resolve().parents[2]; O = R / "report/evidence"; out = {}
clean = lambda s: s.str.replace("\ufffd", "–").str.replace("ï¿½", "–")
d = pd.read_csv(R / "IDS/Random Forest/test.csv"); y = clean(d.pop("Label").astype(str)).to_numpy(); n = len(y); C = sorted(set(y)); print(d.shape, len(C))
# Tập Test của các notebook có cùng dòng, cùng thứ tự hay không
for k in ("Decision Tree", "Logistic Regression"):
    e = pd.read_csv(R / f"IDS/{k}/test.csv"); l = clean(e.pop("Label").astype(str)).to_numpy(); out[f"same_test_{k}"] = bool((l == y).all() and np.allclose(e[d.columns].to_numpy(float), d.to_numpy(float), rtol=1e-9)); del e
P = {}
for k, f in {"DT": "Decision Tree/decision_tree", "RF": "Random Forest/random_forest", "LR": "Logistic Regression/logistic_regression"}.items():
    m = joblib.load(R / f"Model/{f}.joblib"); pr = m.predict_proba(d); cl = clean(pd.Series(m.classes_.astype(str))).to_numpy(); p = cl[pr.argmax(1)]; P[k] = p; a, b = y != "BENIGN", p != "BENIGN"
    if k == "RF": conf = pr.max(1); second = np.sort(pr, 1)[:, -2]; rf = m
    out[k] = {"accuracy": accuracy_score(y, p), "macro_f1": f1_score(y, p, average="macro", zero_division=0), "errors": int((p != y).sum()), "false_alarm": int((~a & b).sum()), "missed": int((a & ~b).sum()), "wrong_type": int((a & b & (p != y)).sum()), "benign": int((~a).sum()), "attack": int(a.sum()), "binary_precision": float((a & b).sum() / b.sum()), "binary_recall": float((a & b).sum() / a.sum())}; q = out[k]; q["binary_f1"] = 2 * q["binary_precision"] * q["binary_recall"] / (q["binary_precision"] + q["binary_recall"])
    cm = confusion_matrix(y, p, labels=C); sv = pd.read_csv(R / f"Model/{f.split('/')[0]}/confusion_matrix.csv", index_col=0).to_numpy(); q["cm_same_as_saved"] = bool(sv.shape == cm.shape and (sv == cm).all()); pd.DataFrame(cm, C, C).to_csv(O / f"cm_{k}.csv"); print(k, q, flush=True)
    # Bootstrap phân tầng theo lớp thật: lấy lại từng hàng của ma trận nhầm lẫn
    g = np.random.default_rng(42); B = np.stack([g.multinomial(cm[i].sum(), cm[i] / cm[i].sum(), 5000) for i in range(15)], 1); tp = np.einsum("bii->bi", B); f1 = 2 * tp / np.maximum(B.sum(1) + B.sum(2), 1); q["macro_f1_ci95"] = np.percentile(f1.mean(1), [2.5, 97.5]).tolist(); big = cm.sum(1) >= 100; q["macro_f1_ge100"] = float((2 * np.diag(cm) / (cm.sum(0) + cm.sum(1)))[big].mean()); q["n_ge100"] = int(big.sum()); P[k + "_boot"] = f1.mean(1)
r, t = P["RF"] == y, P["DT"] == y; b, c = int((r & ~t).sum()), int((~r & t).sum()); from scipy.stats import chi2, binomtest
out["mcnemar"] = {"rf_right_dt_wrong": b, "rf_wrong_dt_right": c, "chi2": (abs(b - c) - 1) ** 2 / (b + c), "p": float(chi2.sf((abs(b - c) - 1) ** 2 / (b + c), 1))}
a = y != "BENIGN"; mr, mt = a & (P["RF"] != "BENIGN"), a & (P["DT"] != "BENIGN"); b, c = int((mr & ~mt).sum()), int((~mr & mt).sum()); out["mcnemar_detect"] = {"rf_only": b, "dt_only": c, "p_exact": binomtest(b, b + c).pvalue}
e = pd.DataFrame({"y": y, "p": P["RF"]}); e = e[e.y != e.p].value_counts().reset_index(name="n"); e.to_csv(O / "rf_confusion_pairs.csv", index=False); print(e.head(20).to_string())
w = P["RF"] != y; out["confidence"] = {"right_median": float(np.median(conf[~w])), "wrong_median": float(np.median(conf[w])), "right_ge_0.9": float((conf[~w] >= .9).mean()), "wrong_ge_0.9": float((conf[w] >= .9).mean()), "bins": [{"lo": lo / 10, "n": int(k.sum()), "acc": float((~w)[k].mean()) if k.any() else None} for lo in range(10) if (k := (conf >= lo / 10) & (conf < (lo + 1) / 10 + (lo == 9))) is not None]}
np.savez_compressed(O / "rf_confidence.npz", right=np.histogram(conf[~w], 50, (0, 1))[0], wrong=np.histogram(conf[w], 50, (0, 1))[0])
cols = ["Destination Port", "Flow Duration", "Total Fwd Packets", "Total Backward Packets", "Fwd Packet Length Max", "Bwd Packet Length Max", "Init_Win_bytes_forward", "Init_Win_bytes_backward"]; x = d.assign(y=y, p=P["RF"], conf=conf, dt=P["DT"]); s = []
for (yy, pp) in [("WEB ATTACK – XSS", "WEB ATTACK – BRUTE FORCE"), ("WEB ATTACK – BRUTE FORCE", "WEB ATTACK – XSS"), ("BENIGN", "BOT"), ("BENIGN", "PORTSCAN"), ("BENIGN", "DOS HULK"), ("INFILTRATION", "BENIGN"), ("BOT", "BENIGN"), ("DOS HULK", "BENIGN"), ("PORTSCAN", "BENIGN")]:
    k = x[(x.y == yy) & (x.p == pp)]; s.append(k.assign(n=len(k)).sort_values("conf", ascending=False).iloc[[len(k) // 2]] if len(k) else k)
pd.concat(s)[["y", "p", "n", "conf", "dt"] + cols].to_csv(O / "rf_error_examples.csv", index=False)
g = x[x.y.isin(["BOT", "BENIGN"]) & (x.p == "BOT")].groupby("y")[cols].median(); g.to_csv(O / "bot_vs_benign_median.csv"); out["bot_false_ports"] = x[(x.y == "BENIGN") & (x.p == "BOT")]["Destination Port"].value_counts().head(5).to_dict(); out["bot_true_ports"] = x[x.y == "BOT"]["Destination Port"].value_counts().head(5).to_dict()
(O / "error_analysis.json").write_text(json.dumps(out, indent=1, ensure_ascii=False, default=float), "utf-8"); print(json.dumps(out, ensure_ascii=False, default=float)[:3500])
