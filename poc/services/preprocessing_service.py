"""Tiền xử lý đúng thứ tự của Data IDS.ipynb, dùng trung vị huấn luyện đã lưu. Không khử trùng lặp, không scale, không tính lại trung vị."""
from __future__ import annotations
import numpy as np, pandas as pd
from .errors import PipelineError
from .feature_mapper import FEATURES, load_config

META = load_config("preprocessing_metadata.json")
MEDIANS = META["medians"]

def preprocess(x: pd.DataFrame) -> tuple[pd.DataFrame, dict]:
    if list(x.columns) != FEATURES: raise PipelineError("FEATURE_SCHEMA", "Đầu vào tiền xử lý không đúng 70 feature hoặc sai thứ tự.")
    raw_na = x.isna(); o = x.apply(pd.to_numeric, errors="coerce").astype("float64"); r = {}
    def note(kind, mask):
        for c, n in mask.sum().items():
            if n: r.setdefault(kind, {})[c] = int(n)
    note("missing", raw_na); note("non_numeric", o.isna() & ~raw_na)
    inf = np.isinf(o); note("infinity", inf); o = o.mask(inf)
    neg = o < 0; note("negative", neg); o = o.mask(neg)
    p = o["Destination Port"]; bad = (p > 65535) | (p % 1 != 0) & p.notna(); note("invalid_port", bad.to_frame("Destination Port")); o.loc[bad, "Destination Port"] = np.nan
    for a, b in META["min_max_pairs"]:
        m = o[a] > o[b]
        if m.any(): r.setdefault("min_gt_max", {})[f"{a} > {b}"] = int(m.sum()); o.loc[m, [a, b]] = np.nan
    na = o.isna(); dead = [c for c in FEATURES if na[c].all() and not (neg | inf)[c].any()]
    if dead: raise PipelineError("EMPTY_FEATURE", "Có feature không chứa giá trị hợp lệ nào.", {"features": dead})
    imputed = {c: int(n) for c, n in na.sum().items() if n}
    o = o.fillna(MEDIANS)
    assert np.isfinite(o.to_numpy()).all()
    rows = na.any(axis=1); n = len(o)
    return o, {"rows_in": len(x), "rows_out": n, "rows_removed": 0, "issues": r, "imputed_cells": {c: {"cells": k, "ratio": round(k / n, 4), "median": MEDIANS[c], "used_in_training": c in META["medians_used_in_training"]} for c, k in imputed.items()},
        "rows_with_imputation": int(rows.sum()), "duplicate_feature_rows_kept": int(o.duplicated().sum()), "scaled_here": False, "median_source": META["source"], "feature_count": len(o.columns)}
