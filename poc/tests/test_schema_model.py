"""Test 04 (schema), tái tạo ids.csv, model qua service, alert."""
import json
import numpy as np, pandas as pd, pytest
from pathlib import Path
from run_analysis import analyze
from services import feature_mapper as fm, preprocessing_service as pp, prediction_service as ps, alert_service as al
from services.errors import PipelineError
ROOT = ps.ROOT; NAMES = list(ps.REGISTRY["models"])
def test_schema_is_70_everywhere():
    s = json.loads((ROOT / "poc/config/feature_schema.json").read_text("utf-8")); order = [f["name"] for f in s["features"]]
    heads = [pd.read_csv(p, nrows=1).columns.tolist() for p in [ROOT / "IDS/ids.csv", *(ROOT / "IDS" / n / "test.csv" for n in NAMES)]]
    assert order == fm.FEATURES and len(order) == 70 and "Label" not in order and all(h == order + ["Label"] for h in heads) and set(pp.MEDIANS) == set(order)
@pytest.fixture(scope="module")
def raw():
    f = sorted((ROOT / "CIC_IDS_2017 Dataset").rglob("*.csv"))[0]; d = pd.read_csv(f, nrows=60000, low_memory=False, encoding="utf-8", encoding_errors="replace"); d.columns = d.columns.str.strip()
    return d.drop_duplicates().reset_index(drop=True)
def test_service_reproduces_ids_csv(raw):
    """CSV CIC gốc -> mapper -> tiền xử lý của PoC == các dòng tương ứng trong IDS/ids.csv."""
    x, m, r = fm.map_features(raw); o, _ = pp.preprocess(x); ref = pd.read_csv(ROOT / "IDS/ids.csv", nrows=len(o))
    assert r["profile"] == "cicids2017" and np.allclose(o.to_numpy(), ref[fm.FEATURES].to_numpy("float64"), rtol=1e-12, atol=0) and "Source IP" not in m
@pytest.mark.parametrize("name", NAMES)
def test_service_equals_pipeline_predict(name, raw):
    x = pp.preprocess(fm.map_features(raw.iloc[::15])[0])[0]; s = ps.ModelService(name); p, r = s.predict(x, pd.DataFrame({"Internal Flow ID": range(len(x))}), batch=777)
    want = s.pipe.predict(x.astype(s.dtype))
    if name == "Isolation Forest": want = np.where(want == -1, "ANOMALY", "NORMAL"); assert np.array_equal(p["Anomaly Score"], -s.pipe.score_samples(x.astype(s.dtype))) and p["Prediction Confidence"].isna().all()
    else: want = [ps.clean_label(v) for v in want]; assert p["Prediction Confidence"].between(0, 1).all() and p["Anomaly Score"].isna().all()
    assert list(p["Predicted Label"]) == list(want) and "Source IP" not in p
def test_scaler_only_inside_lr_pipeline():
    k = {n: [type(v).__name__ for _, v in ps.ModelService(n).pipe.steps] for n in NAMES}; assert [n for n in NAMES if "StandardScaler" in k[n]] == ["Logistic Regression"]
def test_model_hash_and_name_guard():
    bad = json.loads(json.dumps(ps.REGISTRY)); bad["models"]["Decision Tree"]["sha256"] = "0" * 64
    for a, c in ((("Decision Tree", bad), "MODEL_HASH_MISMATCH"), (("../evil.joblib",), "UNKNOWN_MODEL")):
        with pytest.raises(PipelineError) as e: ps.ModelService(*a)
        assert e.value.code == c
def test_alert_rules():
    lab = ["BENIGN", "NORMAL", "ANOMALY", "DDOS", "HEARTBLEED", "NEW THING"]; a = al.make_alerts(pd.DataFrame({"Predicted Label": lab, "Prediction Confidence": [.9, None, None, .3, .4, .5]}))
    assert list(zip(a["Predicted Label"], a["Severity"], a["Alert Type"])) == [("ANOMALY", "Low", "ANOMALY_SIGNAL"), ("DDOS", "High", "SUSPECTED_ATTACK"), ("HEARTBLEED", "Critical", "SUSPECTED_ATTACK"), ("NEW THING", "Medium", "SUSPECTED_ATTACK")]
    labels = {ps.clean_label(str(c)) for c in ps.ModelService("Random Forest").pipe.classes_} - {"BENIGN"}; assert labels == set(al.RULES["by_label"])
def test_end_to_end(x01, tmp_path):
    before = x01.read_bytes(); r = analyze(x01, tmp_path, models=NAMES); j = Path(r["job_dir"]); assert r["status"] == "COMPLETED" and x01.read_bytes() == before
    p, a, f = (pd.read_csv(j / n) for n in ("predictions.csv", "alerts.csv", "processed_features.csv"))
    assert list(f.columns) == ["Internal Flow ID"] + fm.FEATURES and np.isfinite(f[fm.FEATURES].to_numpy()).all() and len(p) == 4 * len(f) == 4 * r["flows"]
    assert len(a) == (~p["Predicted Label"].isin(["BENIGN", "NORMAL"])).sum() and "Ground Truth Label (input)" not in p and "accuracy" not in {k.lower() for k in r}
