"""Sinh cảnh báo từ dự đoán. Severity lấy từ config/severity_rules.json, độc lập với confidence. Không có chức năng chặn IP."""
from __future__ import annotations
import pandas as pd
from .feature_mapper import load_config
RULES = load_config("severity_rules.json")

def make_alerts(pred: pd.DataFrame, rules: dict = RULES) -> pd.DataFrame:
    a = pred[~pred["Predicted Label"].isin(["BENIGN", "NORMAL"])].copy(); an = a["Predicted Label"] == "ANOMALY"
    a.insert(0, "Alert ID", [f"A{i:07d}" for i in range(1, len(a) + 1)])
    a["Alert Type"] = an.map({True: "ANOMALY_SIGNAL", False: "SUSPECTED_ATTACK"}).astype(object)
    a["Severity"] = [rules["anomaly_only"] if k else rules["by_label"].get(l, rules["default"]) for k, l in zip(an, a["Predicted Label"])]
    a["Severity Source"] = f"severity_rules.json v{rules['version']} (đề xuất)"; a["Status"] = "NEW"
    return a.reset_index(drop=True)
