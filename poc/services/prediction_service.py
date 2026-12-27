"""Load model đã được xác nhận (đúng SHA-256) và dự đoán theo batch. Không nhận đường dẫn model từ người dùng."""
from __future__ import annotations
import hashlib, time, warnings
from datetime import datetime, timezone
from pathlib import Path
import joblib, numpy as np, pandas as pd, sklearn
from .errors import PipelineError
from .feature_mapper import FEATURES, load_config
from .preprocessing_service import META

ROOT = Path(__file__).resolve().parents[2]
REGISTRY = load_config("model_registry.json")
clean_label = lambda s: s.replace("\ufffd", "-")     # nhãn gốc chứa ký tự U+FFFD do lỗi mã hóa của dataset

class ModelService:
    def __init__(self, name: str, registry: dict = REGISTRY):
        if name not in registry["models"]: raise PipelineError("UNKNOWN_MODEL", f"Mô hình không có trong danh sách: {name}")
        if sklearn.__version__ != registry["sklearn_version"]: raise PipelineError("SKLEARN_VERSION", f"Cần scikit-learn {registry['sklearn_version']}, đang có {sklearn.__version__}.")
        self.name, e = name, registry["models"][name]; self.kind = e["type"]; path = ROOT / e["path"]
        if not path.is_file(): raise PipelineError("MODEL_NOT_FOUND", f"Không thấy {e['path']}.")
        if hashlib.sha256(path.read_bytes()).hexdigest() != e["sha256"]: raise PipelineError("MODEL_HASH_MISMATCH", f"{e['path']} khác bản đã xác nhận; từ chối load.")
        t = time.perf_counter()
        with warnings.catch_warnings():
            warnings.simplefilter("error"); self.pipe = joblib.load(path)
        self.load_s = time.perf_counter() - t
        if self.pipe.n_features_in_ != 70 or list(self.pipe.feature_names_in_) != FEATURES: raise PipelineError("MODEL_SCHEMA", "Mô hình không nhận đúng 70 feature theo thứ tự.")
        self.dtype = META["model_dtype"][name]

    def predict(self, x: pd.DataFrame, meta: pd.DataFrame, batch: int = 50_000) -> tuple[pd.DataFrame, dict]:
        if list(x.columns) != FEATURES: raise PipelineError("FEATURE_SCHEMA", "Sai 70 feature hoặc sai thứ tự.")
        lab, conf, score = [], [], []; t = time.perf_counter()
        for i in range(0, len(x), batch):
            b = x.iloc[i:i + batch].astype(self.dtype)
            if self.kind == "classifier":
                pr = self.pipe.predict_proba(b); k = pr.argmax(1); lab.append(self.pipe.classes_[k].astype(str)); conf.append(pr[np.arange(len(k)), k])
            else:   # như notebook: anomaly_score = -score_samples (càng cao càng bất thường); ngưỡng = offset_ đã học
                s = self.pipe.score_samples(b); off = self.pipe.steps[-1][1].offset_
                lab.append(np.where(s - off < 0, "ANOMALY", "NORMAL")); score.append(-s)
        dt = time.perf_counter() - t; n = len(x); lab = np.concatenate(lab)
        cols = ["Internal Flow ID", "Flow ID", "Source IP", "Destination IP", "Source Port", "Protocol", "Flow Timestamp (UTC)", "Timestamp (raw)"]
        o = meta[[c for c in cols if c in meta]].copy()
        o["Destination Port"] = x["Destination Port"].astype("int64").to_numpy(); o["Flow Duration (us)"] = x["Flow Duration"].astype("int64").to_numpy()
        o["Model Name"] = self.name; o["Predicted Label"] = [clean_label(s) for s in lab]
        o["Prediction Confidence"] = np.concatenate(conf) if conf else np.nan; o["Anomaly Score"] = np.concatenate(score) if score else np.nan
        o["Detection Time (UTC)"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
        return o, {"model": self.name, "rows": n, "load_s": round(self.load_s, 3), "predict_s": round(dt, 3), "rows_per_s": round(n / dt) if dt else None, "label_counts": {k: int(v) for k, v in o["Predicted Label"].value_counts().items()}}
