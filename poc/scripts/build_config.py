"""Sinh feature_schema.json, feature_mapping.json, model_registry.json từ metadata mô hình + bằng chứng đã đo trong reports/."""
import hashlib, json
from pathlib import Path
ROOT = Path(__file__).resolve().parents[2]; P = ROOT / "poc"; CFG = P / "config"
facts = json.loads((P / "reports/dataset_facts.json").read_text("utf-8"))["checks"]
order = json.loads((ROOT / "Model/Random Forest/model_metadata.json").read_text("utf-8"))["features"]
dt = json.loads((CFG / "_ids_dtypes.json").read_text("utf-8"))
def unit(n):
    if n == "Destination Port": return "port"
    if n.endswith("Packets/s"): return "packets/s"
    if n.endswith("Bytes/s"): return "bytes/s"
    if "Flag" in n: return "flag of first packet (0/1)"
    if n == "Down/Up Ratio": return "integer ratio"
    if n == "Packet Length Variance": return "bytes^2"
    if "IAT" in n or n.startswith(("Active", "Idle")) or n == "Flow Duration": return "microseconds"
    if n in ("Total Fwd Packets", "Total Backward Packets", "Subflow Fwd Packets", "Subflow Bwd Packets", "act_data_pkt_fwd"): return "packets"
    return "bytes"
# tên cột của lõi a26aae2 (nhãn cột cờ giữ nguyên lỗi lệch như dataset, nên ánh xạ đồng nhất)
def short(n):
    x = {"Destination Port": "Dst Port", "Total Fwd Packets": "Tot Fwd Pkts", "Total Backward Packets": "Tot Bwd Pkts", "Total Length of Fwd Packets": "TotLen Fwd Pkts", "Total Length of Bwd Packets": "TotLen Bwd Pkts",
        "Flow Bytes/s": "Flow Byts/s", "Flow Packets/s": "Flow Pkts/s", "Fwd IAT Total": "Fwd IAT Tot", "Bwd IAT Total": "Bwd IAT Tot", "Fwd Header Length": "Fwd Header Len", "Bwd Header Length": "Bwd Header Len", "Fwd Header Length.1": "Fwd Header Len",
        "Fwd Packets/s": "Fwd Pkts/s", "Bwd Packets/s": "Bwd Pkts/s", "Min Packet Length": "Pkt Len Min", "Max Packet Length": "Pkt Len Max", "Packet Length Mean": "Pkt Len Mean", "Packet Length Std": "Pkt Len Std", "Packet Length Variance": "Pkt Len Var",
        "CWE Flag Count": "CWE Flag Count", "Average Packet Size": "Pkt Size Avg", "Avg Fwd Segment Size": "Fwd Seg Size Avg", "Avg Bwd Segment Size": "Bwd Seg Size Avg", "Init_Win_bytes_forward": "Init Fwd Win Byts", "Init_Win_bytes_backward": "Init Bwd Win Byts",
        "act_data_pkt_fwd": "Fwd Act Data Pkts", "min_seg_size_forward": "Fwd Seg Size Min"}
    if n in x: return x[n]
    if n.startswith("Subflow"): return n.replace("Packets", "Pkts").replace("Bytes", "Byts")
    if "Packet Length" in n: return n.replace("Packet Length", "Pkt Len")
    if n.endswith("Flag Count"): return n.replace("Count", "Cnt")
    return n
MEAN = {"FIN": "RST", "SYN": "PSH", "RST": "ECE", "PSH": "SYN", "ACK": "ACK", "URG": "FIN", "CWE": "URG", "ECE": "CWR"}   # cột dataset -> cờ thật
v4x = {"Destination Port": "Dst Port", "Total Fwd Packets": "Total Fwd Packet", "Total Backward Packets": "Total Bwd packets", "Total Length of Fwd Packets": "Total Length of Fwd Packet", "Total Length of Bwd Packets": "Total Length of Bwd Packet",
    "Min Packet Length": "Packet Length Min", "Max Packet Length": "Packet Length Max", "Avg Fwd Segment Size": "Fwd Segment Size Avg", "Avg Bwd Segment Size": "Bwd Segment Size Avg", "Init_Win_bytes_forward": "FWD Init Win Bytes", "Init_Win_bytes_backward": "Bwd Init Win Bytes",
    "act_data_pkt_fwd": "Fwd Act Data Pkts", "min_seg_size_forward": "Fwd Seg Size Min", "Fwd Header Length.1": "Fwd Header Length"}
for ds, true in MEAN.items(): v4x[f"{ds} Flag Count"] = f"{true} Flag Count"
EV = {"Flow Packets/s": "Flow Packets/s == n/(dur/1e6)", "Fwd Packets/s": "Fwd Packets/s == fwd/(dur/1e6)", "Bwd Packets/s": "Bwd Packets/s == bwd/(dur/1e6)", "Flow Bytes/s": "Flow Bytes/s == bytes/(dur/1e6)", "Down/Up Ratio": "Down/Up Ratio == floor(bwd/fwd)",
    "Average Packet Size": "Average Packet Size == PktLenMean*(n+1)/n", "Avg Fwd Segment Size": "Avg Fwd Segment Size == Fwd Packet Length Mean", "Avg Bwd Segment Size": "Avg Bwd Segment Size == Bwd Packet Length Mean",
    "Fwd Header Length.1": "Fwd Header Length.1 == Fwd Header Length", "Subflow Fwd Packets": "Subflow Fwd Packets == Total Fwd Packets", "Subflow Fwd Bytes": "Subflow Fwd Bytes == Total Length of Fwd Packets", "Subflow Bwd Packets": "Subflow Bwd Packets == Total Backward Packets",
    "Subflow Bwd Bytes": "Subflow Bwd Bytes == Total Length of Bwd Packets", "Fwd Packet Length Mean": "Fwd Packet Length Mean == TotFwdBytes/n", "Fwd PSH Flags": "Fwd PSH Flags == 'SYN Flag Count' column", "SYN Flag Count": "Fwd PSH Flags == 'SYN Flag Count' column",
    "Fwd URG Flags": "Fwd URG Flags == 'CWE Flag Count' column", "CWE Flag Count": "Fwd URG Flags == 'CWE Flag Count' column", "Flow Duration": "Flow Duration <= 120000000 us", "Flow IAT Mean": "Flow IAT Mean == dur/(n-1)"}
V4BAD = {"Subflow Fwd Packets", "Subflow Fwd Bytes", "Subflow Bwd Packets", "Subflow Bwd Bytes", "Fwd PSH Flags", "Fwd URG Flags"} | {n for n in order if n.endswith("Flag Count")}
feats = []
for i, n in enumerate(order, 1):
    f = {"index": i, "model_feature": n, "unit": unit(n), "dataset_dtype": dt[n], "sources": {"cfm_a26aae2": short(n), "cicids2017": n, "cicflowmeter_v4": v4x.get(n, n)},
         "rule": "copy_of:Fwd Header Length" if n == "Fwd Header Length.1" else "rename", "schema_status": "SCHEMA_MATCH", "semantic_status": "UNVERIFIED",
         "semantic_reason": "Chưa đối chiếu giá trị với PCAP gốc CIC-IDS2017 (Test 05 bị chặn)."}
    if n in EV: f["dataset_evidence"] = {"check": EV[n], **facts[EV[n]]}
    if n.endswith("Flag Count"): f["true_meaning"] = f"{MEAN[n.split()[0]]} flag of the first packet"; f["note"] = "Tên cột trong dataset sai do thứ tự HashMap; mô hình đã học theo cột sai tên này."
    if n in ("Fwd Header Length", "Fwd Header Length.1", "Bwd Header Length", "min_seg_size_forward"): f["note"] = "UDP dùng độ dài header TCP gần nhất (mô phỏng lỗi trong dataset)."
    if n in V4BAD or "Header Length" in n or n in ("min_seg_size_forward", "Init_Win_bytes_forward", "Init_Win_bytes_backward"): f["v4_semantic_status"] = "INCOMPATIBLE"
    else: f["v4_semantic_status"] = "UNVERIFIED"
    feats.append(f)
meta = {"Flow ID": ["Flow ID"], "Source IP": ["Src IP", "Source IP"], "Destination IP": ["Dst IP", "Destination IP"], "Source Port": ["Src Port", "Source Port"], "Protocol": ["Protocol"], "Timestamp (raw)": ["Timestamp"], "Flow Start Epoch us": ["Flow Start Epoch us"], "Ground Truth Label (input)": ["Label"]}
prof = {"cfm_a26aae2": {"description": "poc/extractor: lõi CICFlowMeter a26aae2 + bộ đọc PCAP kiểu jNetPcap 1.3.0", "requires_columns": ["Flow Start Epoch us"], "prediction_allowed": True},
    "cicids2017": {"description": "CSV CIC-IDS2017 (MachineLearningCSV hoặc GeneratedLabelledFlows); cột cờ đã lệch sẵn, không hoán vị lần nữa", "requires_columns": [], "prediction_allowed": True},
    "cicflowmeter_v4": {"description": "CICFlowMeter V4 bản hiện tại. Khớp tên nhưng KHÁC ngữ nghĩa: ranh giới flow, đếm cờ, subflow, init window, header UDP", "requires_columns": [], "prediction_allowed": False}}
J = lambda p, o: (CFG / p).write_text(json.dumps(o, indent=1, ensure_ascii=False), "utf-8")
J("feature_mapping.json", {"schema_version": 1, "status_definitions": {"SCHEMA_MATCH": "khớp tên, số lượng, thứ tự, kiểu, đơn vị", "SEMANTIC_VERIFIED": "đã kiểm chứng cách tính VÀ giá trị với dữ liệu tham chiếu", "UNVERIFIED": "chưa đủ bằng chứng", "INCOMPATIBLE": "biết là khác"}, "profiles": prof, "metadata_columns": meta, "features": feats})
J("feature_schema.json", {"schema_version": 1, "count": len(order), "label_column_excluded": "Label", "source": ["Data IDS.ipynb", "IDS/ids.csv", "Model/*/metadata"], "features": [{"index": f["index"], "name": f["model_feature"], "dtype": f["dataset_dtype"], "unit": f["unit"]} for f in feats]})
reg = {"trust": "Người dùng xác nhận tự huấn luyện các file này. Chỉ load đúng file có SHA-256 dưới đây.", "sklearn_version": "1.9.1", "default_model": "Random Forest", "models": {}}
for n, s, t in (("Random Forest", "random_forest", "classifier"), ("Decision Tree", "decision_tree", "classifier"), ("Logistic Regression", "logistic_regression", "classifier"), ("Isolation Forest", "isolation_forest", "anomaly")):
    p = ROOT / "Model" / n / f"{s}.joblib"; reg["models"][n] = {"path": p.relative_to(ROOT).as_posix(), "sha256": hashlib.sha256(p.read_bytes()).hexdigest(), "type": t}
J("model_registry.json", reg); (CFG / "_ids_dtypes.json").unlink()
print(len(feats), sum("dataset_evidence" in f for f in feats), sum(f["v4_semantic_status"] == "INCOMPATIBLE" for f in feats))
