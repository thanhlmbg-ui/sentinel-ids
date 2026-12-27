"""Ánh xạ CSV flow -> đúng 70 feature + bảng metadata tách riêng. Không bao giờ tự điền feature thiếu."""
from __future__ import annotations
import json
from pathlib import Path
import pandas as pd
from .errors import PipelineError

CFG = Path(__file__).resolve().parents[1] / "config"
load_config = lambda name: json.loads((CFG / name).read_text("utf-8"))
MAPPING = load_config("feature_mapping.json")
FEATURES = [f["model_feature"] for f in MAPPING["features"]]
assert len(FEATURES) == 70 == len(set(FEATURES))

def _missing(columns, profile):
    return [f["model_feature"] for f in MAPPING["features"] if f["sources"][profile] not in columns]

def detect_profile(columns) -> str:
    columns = set(columns)
    for name, p in MAPPING["profiles"].items():
        if set(p["requires_columns"]) <= columns and not _missing(columns, name): return name
    best = min(MAPPING["profiles"], key=lambda n: len(_missing(columns, n)))
    raise PipelineError("MISSING_FEATURES", "CSV không đủ 70 feature của bất kỳ định dạng nào được hỗ trợ; không tự điền 0.", {"closest_profile": best, "missing": _missing(columns, best)})

def read_flow_csv(path: Path, max_rows: int = 5_000_000) -> pd.DataFrame:
    try: d = pd.read_csv(path, low_memory=False, encoding="utf-8", encoding_errors="replace", nrows=max_rows + 1)
    except (pd.errors.ParserError, pd.errors.EmptyDataError) as e: raise PipelineError("INVALID_CSV", f"Không đọc được CSV: {type(e).__name__}.")
    d.columns = [str(c).replace("\ufeff", "").strip() for c in d.columns]
    if len(d) == 0: raise PipelineError("NO_ROWS", "CSV không có dòng dữ liệu.")
    if len(d) > max_rows: raise PipelineError("TOO_MANY_ROWS", f"CSV vượt {max_rows} dòng.")
    return d

def map_features(d: pd.DataFrame, allow_incompatible: bool = False) -> tuple[pd.DataFrame, pd.DataFrame, dict]:
    prof = detect_profile(d.columns); allowed = MAPPING["profiles"][prof]["prediction_allowed"]
    if not allowed and not allow_incompatible:
        bad = [f["model_feature"] for f in MAPPING["features"] if f["v4_semantic_status"] == "INCOMPATIBLE"]
        raise PipelineError("INCOMPATIBLE_PROFILE", f"CSV đủ 70 cột nhưng thuộc định dạng {prof}, có ngữ nghĩa khác dữ liệu huấn luyện.", {"profile": prof, "incompatible_features": bad})
    x = pd.DataFrame({f["model_feature"]: d[f["sources"][prof]] for f in MAPPING["features"]}).reset_index(drop=True)
    m = pd.DataFrame({"Internal Flow ID": [f"F{i:08d}" for i in range(1, len(d) + 1)]})
    for target, cands in MAPPING["metadata_columns"].items():
        c = next((c for c in cands if c in d.columns), None)
        if c is None or (target.startswith("Ground Truth") and d[c].astype(str).str.strip().isin(["No Label", "NeedManualLabel"]).all()): continue
        m[target] = d[c].to_numpy()
    if "Flow Start Epoch us" in m:
        m["Flow Timestamp (UTC)"] = pd.to_datetime(m["Flow Start Epoch us"], unit="us", utc=True).dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    assert list(x.columns) == FEATURES
    sem = "v4_semantic_status" if prof == "cicflowmeter_v4" else "semantic_status"
    count = lambda k: pd.Series([f[k] for f in MAPPING["features"]]).value_counts().to_dict()
    rep = {"profile": prof, "prediction_allowed_by_profile": allowed, "override_used": bool(allow_incompatible and not allowed), "features_mapped": len(FEATURES), "features_missing": [], "order_correct": True,
           "schema_status": count("schema_status"), "semantic_status": count(sem) if prof != "cicids2017" else {"NATIVE_TRAINING_FORMAT": 70}, "metadata_available": [c for c in m.columns if c != "Internal Flow ID"], "rows": len(x)}
    return x, m, rep
