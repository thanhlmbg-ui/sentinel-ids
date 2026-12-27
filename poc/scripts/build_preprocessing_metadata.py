"""Chạy lại đúng bước 1-2 của `Data IDS.ipynb` trên CSV gốc (chỉ đọc), lấy trung vị và đối chiếu từng ô với IDS/ids.csv.
Tiết kiệm RAM: khử trùng lặp bằng hash 64-bit của toàn bộ 79 cột thay vì giữ cả bảng."""
import datetime, json, sys
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
import numpy as np, pandas as pd
ROOT = Path(__file__).resolve().parents[2]; SRC = ROOT / "CIC_IDS_2017 Dataset"; CFG = ROOT / "poc/config"
DROP = ["Bwd PSH Flags", "Bwd URG Flags", "Fwd Avg Bytes/Bulk", "Fwd Avg Packets/Bulk", "Fwd Avg Bulk Rate", "Bwd Avg Bytes/Bulk", "Bwd Avg Packets/Bulk", "Bwd Avg Bulk Rate"]
PAIRS = [["Fwd Packet Length Min", "Fwd Packet Length Max"], ["Bwd Packet Length Min", "Bwd Packet Length Max"], ["Min Packet Length", "Max Packet Length"]]
def load(f):
    d = pd.read_csv(f, low_memory=False, encoding="utf-8", encoding_errors="replace")
    d.columns = [str(c).replace("\ufeff", "").strip() for c in d.columns]
    y = d.pop("Label").astype(str).str.strip(); d = d.apply(pd.to_numeric, errors="coerce").astype("float64") + 0.0
    h = pd.util.hash_pandas_object(d.assign(_y=y), index=False).to_numpy()
    return d.drop(columns=DROP), y, h
def main():
    files = sorted(SRC.rglob("*.csv"))
    with ProcessPoolExecutor(3) as ex: parts = list(ex.map(load, files))
    h = np.concatenate([p[2] for p in parts]); keep = ~pd.Series(h).duplicated().to_numpy()
    cols = list(parts[0][0].columns); y = pd.concat([p[1] for p in parts], ignore_index=True)[keep]
    raw = len(h); med, used, nan_counts, col_equal = {}, [], {}, {}
    data = {c: np.concatenate([p[0][c].to_numpy() for p in parts])[keep] for c in cols}; del parts
    neg = {}
    for c, v in data.items():
        v[np.isinf(v)] = np.nan; m = v < 0
        if m.any(): neg[c] = int(m.sum()); v[m] = np.nan
    p = data["Destination Port"]; p[(p > 65535) | (p % 1 != 0)] = np.nan
    for a, b in PAIRS:
        m = data[a] > data[b]; data[a][m] = np.nan; data[b][m] = np.nan
    for c, v in data.items():
        k = np.isnan(v); med[c] = float(np.nanmedian(v))
        if k.any(): used.append(c); nan_counts[c] = int(k.sum()); v[k] = med[c]
    ids = pd.read_csv(ROOT / "IDS/ids.csv", low_memory=False, encoding="utf-8")
    order = [c for c in ids.columns if c != "Label"]
    for c in order: col_equal[c] = bool(len(ids) == keep.sum() and np.allclose(ids[c].to_numpy("float64"), data[c], rtol=1e-12, atol=0))
    lab = y.str.upper().str.replace(r"\s+", " ", regex=True).to_numpy()
    lab_eq = bool((lab == ids["Label"].astype(str).to_numpy()).all())
    for m in ("Random Forest", "Logistic Regression"):
        assert json.loads((ROOT / "Model" / m / "model_metadata.json").read_text("utf-8"))["features"] == order, m
    for m in ("Random Forest", "Decision Tree", "Logistic Regression", "Isolation Forest"):
        assert list(pd.read_csv(ROOT / "IDS" / m / "test.csv", nrows=1).columns)[:70] == order, m
    ok = all(col_equal.values()) and lab_eq
    meta = {"schema_version": 1, "generated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
        "source": {"procedure": "Data IDS.ipynb, cell [7] (cleaning) + cell [9] (drop 8 features)", "data": "CIC_IDS_2017 Dataset/*.csv", "script": "poc/scripts/build_preprocessing_metadata.py"},
        "verification": {"raw_rows": raw, "rows_after_dedup": int(keep.sum()), "reproduces_ids_csv": ok, "feature_columns_equal": sum(col_equal.values()), "labels_equal": lab_eq, "tolerance": "rtol 1e-12"},
        "steps_order": ["strip column names", "to_numeric(errors=coerce)", "+/-Infinity -> NaN", "negative -> NaN", "invalid Destination Port -> NaN", "min > max pair -> NaN", "NaN -> training median", "order 70 features", "cast per model"],
        "not_applied_at_inference": {"drop_duplicates": "Chỉ dùng khi huấn luyện. Hai flow khác nhau có thể trùng 70 feature nên không được xóa."},
        "dropped_features": DROP, "min_max_pairs": PAIRS,
        "medians": med, "medians_used_in_training": sorted(used), "nan_cells_in_training": nan_counts, "negative_cells_in_training": neg,
        "medians_note": "Trung vị toàn bộ dữ liệu đã khử trùng lặp (trước khi chia train/test), đúng như notebook. 13 cột thực sự được điền khi huấn luyện; 57 cột còn lại chỉ dùng khi CSV tải lên có ô lỗi.",
        "model_dtype": {"Random Forest": "float32", "Logistic Regression": "float32", "Isolation Forest": "float32", "Decision Tree": "float64"},
        "scaling": "Không scale ở bước này. StandardScaler của Logistic Regression nằm trong Pipeline đã lưu."}
    (CFG / "preprocessing_metadata.json").write_text(json.dumps(meta, indent=1, ensure_ascii=False), "utf-8")
    (CFG / "_ids_dtypes.json").write_text(json.dumps({c: str(ids[c].dtype) for c in order}), "utf-8")
    print(json.dumps(meta["verification"])); print({c: med[c] for c in used}); print([c for c, e in col_equal.items() if not e])
    return 0 if ok else 1
if __name__ == "__main__": sys.exit(main())
