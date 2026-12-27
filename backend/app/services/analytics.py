"""Đọc kết quả đánh giá thật trong Model/ (chỉ đọc). Chỉ số không có trong file thì trả None, không tự tạo."""
import csv, json
from functools import lru_cache
from pathlib import Path
from ..config import ROOT
from ..models import DEPLOYED_MODEL
M, DATA = ROOT / "Model", Path(__file__).resolve().parents[1] / "data"
cl = lambda s: s.replace("\ufffd", "-")
def _csv(p: Path): 
    with open(p, encoding="utf-8", errors="replace", newline="") as f: return list(csv.reader(f))
def _num(v):
    try: return float(v)
    except (TypeError, ValueError): return None
def _json(p): return json.loads(Path(p).read_text("utf-8", "replace"))

def _matrix(name):
    r = _csv(M / name / "confusion_matrix.csv"); return {"labels": [cl(x) for x in r[0][1:]], "values": [[int(float(v)) for v in x[1:]] for x in r[1:]]}
def _report(name, cm):
    p = M / name / "classification_report.csv"
    if p.exists(): return {"source": "classification_report.csv", "rows": [{"label": cl(r[0]), "precision": _num(r[1]), "recall": _num(r[2]), "f1": _num(r[3]), "support": int(float(r[4]))} for r in _csv(p)[1:] if r[0] not in ("accuracy", "macro avg", "weighted avg")]}
    out, V = [], cm["values"]
    for i, l in enumerate(cm["labels"]):
        tp, sup, pred = V[i][i], sum(V[i]), sum(r[i] for r in V); p_, r_ = tp / pred if pred else 0.0, tp / sup if sup else 0.0; out.append({"label": l, "precision": p_, "recall": r_, "f1": 2 * p_ * r_ / (p_ + r_) if p_ + r_ else 0.0, "support": sup})
    return {"source": "tính từ confusion_matrix.csv đã lưu", "rows": out}
def _pairs(p): return [{"feature": r[0], "value": _num(r[1])} for r in _csv(p)[1:]] if p.exists() else None

@lru_cache
def models() -> list[dict]:
    reg = _json(ROOT / "poc/config/model_registry.json"); out = []
    for n, e in reg["models"].items():
        d = M / n; wide = d / "evaluation_metrics.csv"; r = _csv(wide if wide.exists() else d / "evaluation_results.csv"); kv = dict(zip(r[0], r[1])) if wide.exists() else {a: b for a, b in r[1:]}
        g = lambda *ks: next((_num(kv[k]) for k in ks if k in kv), None); cm = _matrix(n); multi = e["type"] == "classifier"
        met = {"accuracy": g("Accuracy"), "precision": g("Precision_Macro", "Precision Macro", "Precision ATTACK"), "recall": g("Recall_Macro", "Recall Macro", "Recall ATTACK"), "f1": g("F1_Macro", "F1-score Macro", "F1-score ATTACK"), "f1_weighted": g("F1_Weighted", "F1-score Weighted"),
            "balanced_accuracy": g("Balanced_Accuracy", "Balanced Accuracy"), "roc_auc": g("ROC-AUC"), "pr_auc": g("PR-AUC"), "training_time_s": g("Training_Time_Seconds", "Training Time (Seconds)"), "tuning_time_s": g("Tuning_Time_Seconds"), "prediction_time_s": g("Prediction_Time_Seconds", "Prediction Time (Seconds)")}
        b = [i for i, l in enumerate(cm["labels"]) if l == "BENIGN"][0]; V = cm["values"]; tot = sum(map(sum, V)); ben = sum(V[b]); fp = ben - V[b][b]; miss = sum(V[i][b] for i in range(len(V)) if i != b)
        out.append({"name": n, "deployed": n == DEPLOYED_MODEL, "task": "MULTICLASS" if multi else "BINARY_ANOMALY", "averaging": "macro 15 lớp" if multi else "lớp ATTACK", "test_samples": tot, "evaluated_on": "CIC-IDS2017, tập test 20%", "metrics": met,
            "derived": {"false_alarm_rate": fp / ben, "missed_attack_rate": miss / (tot - ben)}, "confusion_matrix": cm, "report": _report(n, cm) if multi else None,
            "feature_importance": _pairs(d / "feature_importance.csv"), "coefficient_importance": _pairs(d / "coefficient_importance.csv"),
            "detection_by_label": [{"label": cl(a), "samples": int(b_), "detected": int(c), "recall": _num(x)} for a, b_, c, x in _csv(d / "attack_detection_by_label.csv")[1:]] if not multi else None,
            "score_distribution": _json(DATA / "anomaly_score_histogram.json") if not multi else None, "artifact": {"path": e["path"], "sha256": e["sha256"], "sklearn_version": reg["sklearn_version"], "size_bytes": f.stat().st_size if (f := ROOT / e["path"]).is_file() else None}})
    return out

@lru_cache
def dataset() -> dict:
    p, c = ROOT / "poc", ROOT / "poc/config"; m = _json(c / "feature_mapping.json"); pre = _json(c / "preprocessing_metadata.json"); facts = _json(p / "reports/dataset_facts.json")["checks"]
    return {**_json(DATA / "dataset_summary.json"), "features_schema": [{k: f.get(k) for k in ("index", "model_feature", "unit", "dataset_dtype", "schema_status", "semantic_status", "semantic_reason", "true_meaning", "note", "dataset_evidence")} | {"source_feature": f["sources"]["cfm_a26aae2"], "median": pre["medians"][f["model_feature"]], "median_used_in_training": f["model_feature"] in pre["medians_used_in_training"]} for f in m["features"]],
        "status_definitions": m["status_definitions"], "preprocessing": {k: pre[k] for k in ("source", "verification", "steps_order", "not_applied_at_inference", "dropped_features", "medians_note", "model_dtype", "scaling")}, "facts": [{"check": k, **v} for k, v in facts.items()]}
