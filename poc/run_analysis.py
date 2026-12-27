"""PCAP/PCAPNG/CSV -> flow -> 70 feature -> dự đoán -> cảnh báo.  Ví dụ:
  .venv/Scripts/python run_analysis.py samples/x01.pcap --models "Random Forest" "Isolation Forest" """
from __future__ import annotations
import argparse, json, shutil, sys, time, uuid
from datetime import datetime, timezone
from pathlib import Path
import pandas as pd
from services.errors import PipelineError
from services import file_validator, pcap_converter, cicflowmeter_service, feature_mapper, preprocessing_service, prediction_service, alert_service

POC = Path(__file__).resolve().parent
ALL_MODELS = list(prediction_service.REGISTRY["models"])

def analyze(source: Path, out_root: Path = POC / "outputs", models=("Random Forest", "Isolation Forest"), max_mb: int = 500, limits=None, allow_incompatible=False, use_editcap=True) -> dict:
    t0 = time.perf_counter(); source = Path(source); jid = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ-") + uuid.uuid4().hex[:8]
    job = Path(out_root) / jid; (job / "input").mkdir(parents=True); (job / "work").mkdir()
    s = {"job_id": jid, "status": "RUNNING", "analysis_type": "OFFLINE_FILE", "source_filename": source.name, "started_at": datetime.now(timezone.utc).isoformat(timespec="seconds"), "stages": [], "warnings": [], "error": None,
         "disclaimer": "Kết quả là DỰ ĐOÁN, không phải xác nhận tấn công. Không tính Accuracy vì file không có nhãn. Confidence chưa hiệu chỉnh và không phải mức độ nguy hiểm. Tương thích ngữ nghĩa 70 feature: UNVERIFIED."}
    warn = lambda code, msg: s["warnings"].append({"code": code, "message": msg})
    def stage(name, fn):
        t = time.perf_counter(); e = {"stage": name, "status": "RUNNING"}; s["stages"].append(e)
        try: r = fn(); e["status"] = "COMPLETED"; return r
        except BaseException: e["status"] = "FAILED"; raise
        finally: e["seconds"] = round(time.perf_counter() - t, 3)
    try:
        s["file"] = v = stage("VALIDATING", lambda: file_validator.validate_file(source, max_mb << 20))
        if v["extension_mismatch"]: warn("EXTENSION_MISMATCH", f"Phần mở rộng không khớp nội dung ({v['format']}).")
        src = job / "input" / f"capture.{v['format']}"; shutil.copyfile(source, src)       # làm việc trên bản sao, tên cố định
        csv = job / "extracted_flows.csv"
        if v["format"] == "csv": shutil.copyfile(src, csv)
        else:
            pcap, conv = stage("CONVERTING", lambda: pcap_converter.to_pcap(src, job / "work", use_editcap=use_editcap)); s["capture"] = conv; i = conv["input"]
            if i["truncated_packets"]: warn("TRUNCATED_PACKETS", f"{i['truncated_packets']} gói bị cắt theo snaplen; độ dài payload sẽ nhỏ hơn thực tế.")
            if i["truncated_tail"]: warn("TRUNCATED_FILE", "File bị cắt ở gói cuối; chỉ phân tích phần đọc được.")
            if i["zero_timestamps"] or i["last_ts_us"] - i["first_ts_us"] > 366 * 86400 * 10**6: warn("SUSPICIOUS_TIMESTAMPS", "Timestamp bằng 0 hoặc trải dài hơn 1 năm; các feature thời gian có thể không đáng tin.")
            if i["timestamp_backwards"]: warn("TIMESTAMPS_OUT_OF_ORDER", f"{i['timestamp_backwards']} gói có timestamp lùi.")
            csv, ex = stage("EXTRACTING_FLOWS", lambda: cicflowmeter_service.extract(pcap, job, limits or cicflowmeter_service.ExtractorLimits())); s["extraction"] = ex
            sk = {k: ex[k] for k in ("ipv6_skipped", "arp_skipped", "other_l2_skipped", "malformed_skipped") if ex[k]}
            if sk: warn("PACKETS_SKIPPED", f"{sum(sk.values())}/{ex['packets_total']} gói không được phân tích: {sk}")
            if ex["packets_not_in_flows"]: warn("PACKETS_NOT_IN_FLOWS", f"{ex['packets_not_in_flows']} gói thuộc flow chỉ có 1 gói nên không có dự đoán.")
            if ex["frames_padding_normalized"]: warn("PADDING_NORMALIZED", f"{ex['frames_padding_normalized']} khung < 60 byte được tính như có padding theo dữ liệu huấn luyện.")
            elif ex["frames_under_60_bytes"]: warn("UNPADDED_FRAMES", f"{ex['frames_under_60_bytes']} khung < 60 byte (thường do bắt gói ngay trên máy gửi); dataset huấn luyện luôn có padding.")
        def mapping():
            d = feature_mapper.read_flow_csv(csv); return feature_mapper.map_features(d, allow_incompatible)
        x, meta, s["mapping"] = stage("MAPPING_FEATURES", mapping)
        if s["mapping"]["override_used"]: warn("INCOMPATIBLE_PROFILE", "Người dùng cho phép định dạng khác ngữ nghĩa; dự đoán không đáng tin.")
        def prep():
            px, r = preprocessing_service.preprocess(x)
            pd.concat([meta[["Internal Flow ID"]], px], axis=1).to_csv(job / "processed_features.csv", index=False)
            (job / "preprocessing_report.json").write_text(json.dumps({"mapping": s["mapping"], **r}, indent=1, ensure_ascii=False), "utf-8"); return px, r
        px, pr = stage("PREPROCESSING", prep); s["preprocessing"] = {k: pr[k] for k in ("rows_in", "rows_out", "rows_with_imputation", "issues", "duplicate_feature_rows_kept")}
        def predict():
            fr, st = [], []
            for m in models:
                p, r = prediction_service.ModelService(m).predict(px, meta); fr.append(p); st.append(r)
            p = pd.concat(fr, ignore_index=True); p.to_csv(job / "predictions.csv", index=False, encoding="utf-8"); return p, st
        pred, s["predictions"] = stage("PREDICTING", predict)
        def alerts():
            a = alert_service.make_alerts(pred); a.to_csv(job / "alerts.csv", index=False, encoding="utf-8"); return a
        a = stage("GENERATING_ALERTS", alerts); g = lambda c: {str(k): int(v) for k, v in a[c].value_counts().items()}
        s["alerts"] = {"total": len(a), "by_model": g("Model Name"), "by_type": g("Alert Type"), "by_severity": g("Severity"), "by_label": g("Predicted Label")}
        s["flows"] = len(px); s["status"] = "COMPLETED"
    except PipelineError as e: s["status"] = "FAILED"; s["error"] = {"code": e.code, "message": e.message, "details": e.details}
    except Exception as e:
        s["status"] = "FAILED"; s["error"] = {"code": "INTERNAL_ERROR", "message": type(e).__name__, "details": {}}
        import traceback; (job / "error.log").write_text(traceback.format_exc(), "utf-8")
    finally:
        shutil.rmtree(job / "work", ignore_errors=True)
        s["elapsed_s"] = round(time.perf_counter() - t0, 2); s["output_files"] = sorted(p.name for p in job.iterdir() if p.is_file()) + ["analysis_summary.json"]
        (job / "analysis_summary.json").write_text(json.dumps(s, indent=1, ensure_ascii=False), "utf-8")
    return s | {"job_dir": str(job)}

if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    ap = argparse.ArgumentParser(); ap.add_argument("file", type=Path); ap.add_argument("--models", nargs="+", choices=ALL_MODELS, default=["Random Forest", "Isolation Forest"])
    ap.add_argument("--output", type=Path, default=POC / "outputs"); ap.add_argument("--max-mb", type=int, default=500); ap.add_argument("--allow-incompatible-profile", action="store_true"); ap.add_argument("--normalize-padding", action="store_true")
    a = ap.parse_args(); r = analyze(a.file, a.output, a.models, a.max_mb, cicflowmeter_service.ExtractorLimits(normalize_padding=a.normalize_padding), allow_incompatible=a.allow_incompatible_profile)
    print(json.dumps(r, indent=1, ensure_ascii=False)); sys.exit(0 if r["status"] == "COMPLETED" else 1)
