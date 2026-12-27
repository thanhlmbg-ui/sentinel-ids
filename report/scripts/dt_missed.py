"""Vì sao Decision Tree bỏ sót nhiều tấn công hơn Random Forest: xem mẫu train nằm trong các nút lá gây bỏ sót (chỉ đọc)."""
import json
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor
from pathlib import Path
import joblib, numpy as np, pandas as pd
from trace_errors import cols, h, scan
R = Path(__file__).resolve().parents[2]; SMALL = 5
if __name__ == "__main__":
    get = lambda s: pd.read_csv(R / f"IDS/Decision Tree/{s}.csv")
    with ThreadPoolExecutor(2) as ex: t, tr = ex.map(get, ("test", "train"))
    fix = lambda s: s.astype(str).str.replace("\ufffd", "–").str.replace("ï¿½", "–").to_numpy()
    y = fix(t.pop("Label")); yt = fix(tr.pop("Label")); T, F = (joblib.load(R / f"Model/{p}.joblib") for p in ("Decision Tree/decision_tree", "Random Forest/random_forest")); clf = T.steps[-1][1]; pre = T[:-1]
    fx = lambda d: (pre.transform(d) if len(pre) else d); p = fix(pd.Series(T.predict(t))); q = fix(pd.Series(F.predict(t))); o = {}; lt, lr = clf.apply(fx(t)), clf.apply(fx(tr)); miss = (y != "BENIGN") & (p == "BENIGN"); c = cols(); want = {}; size = np.bincount(lr, minlength=clf.tree_.node_count)
    for L in ("PORTSCAN", "BOT", "DOS HULK"):
        m = miss & (y == L); s = m & (size[lt] <= SMALL); lv = np.unique(lt[s]); inl = np.isin(lr, lv); one = m & (size[lt] == 1)
        o[L] = dict(missed=int(m.sum()), rf_right=int((m & (q == L)).sum()), leaves=int(len(np.unique(lt[m]))), missed_in_single_sample_leaf=int(one.sum()), missed_in_small_leaf=int(s.sum()), small_leaves=int(len(lv)), train_in_small={k: int(v) for k, v in pd.Series(yt[inl]).value_counts().items()}); want[L] = h(tr[inl & (yt == "BENIGN")][c])
    # toàn cây: số nút lá chỉ có một mẫu train, theo nhãn
    single = size[lr] == 1; o["single_sample_leaves"] = {k: int(v) for k, v in pd.Series(yt[single]).value_counts().items()}; o["leaves"] = int(clf.get_n_leaves())
    allw = np.unique(np.concatenate(list(want.values())))
    with ProcessPoolExecutor(4) as ex: r = dict(ex.map(scan, [(f, allw) for f in sorted((R / "CIC_IDS_2017 Dataset").glob("*.csv"))]))
    for L, w in want.items():
        org = {}
        for x in w: k = "+".join(sorted(f.split(".")[0].replace("-WorkingHours", "").replace("-workingHours", "") for f, d in r.items() if (d.h[d.l == "BENIGN"] == x).any())) or "không tìm thấy"; org[k] = org.get(k, 0) + 1
        o[L]["benign_origin"] = dict(sorted(org.items(), key=lambda z: -z[1])); o[L]["benign_twin_of_attack"] = int(sum(any((d.h[d.l != "BENIGN"] == x).any() for d in r.values()) for x in w))
    (R / "report/evidence/dt_missed.json").write_text(json.dumps(o, ensure_ascii=False, indent=1), encoding="utf-8"); print(json.dumps(o, ensure_ascii=False, indent=1))
