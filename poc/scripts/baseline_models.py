"""Test 01: chạy lại model trên test.csv đã lưu, so với confusion matrix / metrics đã lưu. Không ghi vào Model/."""
import json, sys, time, warnings
from pathlib import Path
import joblib, numpy as np, pandas as pd, sklearn
from sklearn.metrics import accuracy_score, confusion_matrix, precision_recall_fscore_support, f1_score
ROOT = Path(__file__).resolve().parents[2]
FILES = {"Random Forest": "random_forest", "Decision Tree": "decision_tree", "Logistic Regression": "logistic_regression", "Isolation Forest": "isolation_forest"}
name = sys.argv[1]
r = {"model": name, "sklearn": sklearn.__version__}
with warnings.catch_warnings(record=True) as w:
    warnings.simplefilter("always")
    t = time.perf_counter(); m = joblib.load(ROOT / "Model" / name / f"{FILES[name]}.joblib"); r["load_s"] = round(time.perf_counter() - t, 2)
    r["load_warnings"] = [str(x.message)[:200] for x in w]
r["type"] = type(m).__name__
r["steps"] = [(k, type(v).__name__) for k, v in m.steps] if hasattr(m, "steps") else None
est = m.steps[-1][1] if hasattr(m, "steps") else m
r["n_features_in_"] = getattr(m, "n_features_in_", None)
fn = getattr(m, "feature_names_in_", None); r["has_feature_names"] = fn is not None
r["classes_"] = [str(c) for c in getattr(m, "classes_", [])]
r["methods"] = {k: hasattr(m, k) for k in ("predict", "predict_proba", "decision_function", "score_samples")}
if hasattr(m, "steps"):
    for k, v in m.steps[:-1]:
        if hasattr(v, "statistics_"): r["imputer_nan_medians"] = int(np.isnan(v.statistics_).sum())
d = pd.read_csv(ROOT / "IDS" / name / "test.csv", encoding="utf-8")
y = d.pop("Label").astype(str); X = d
if fn is not None: r["feature_order_equal"] = list(fn) == list(X.columns)
X = X.astype("float32") if name != "Decision Tree" else X
t = time.perf_counter(); p = m.predict(X); r["predict_s"] = round(time.perf_counter() - t, 2); r["rows"] = len(X)
if name == "Isolation Forest":
    yt = (y != "BENIGN").to_numpy().astype(int); yp = (p == -1).astype(int); cm = confusion_matrix(yt, yp)
else:
    labels = sorted(set(y)); p = p.astype(str); cm = confusion_matrix(y, p, labels=labels); yt, yp = y, p
    r["macro_f1"] = f1_score(y, p, average="macro", zero_division=0)
r["accuracy"] = accuracy_score(yt, yp)
sv = pd.read_csv(ROOT / "Model" / name / "confusion_matrix.csv", index_col=0).to_numpy()
r["saved_cm_shape"] = sv.shape
r["confusion_matrix_identical"] = bool(sv.shape == cm.shape and (sv == cm).all())
if not r["confusion_matrix_identical"]: r["cells_diff_abs_sum"] = int(np.abs(sv - cm).sum()) if sv.shape == cm.shape else None; r["cm"]=cm.tolist()
(ROOT / "poc/reports" / f"baseline_{FILES[name]}.json").write_text(json.dumps(r, indent=1, ensure_ascii=False), "utf-8")
print(json.dumps(r, ensure_ascii=True))
