"""Pipeline phân tích, chạy trong tiến trình con (job_runner). Dùng lại service của poc/, xử lý theo khối để giới hạn RAM."""
from __future__ import annotations
import ipaddress, json, shutil, time
from datetime import timedelta, datetime, timezone
from pathlib import Path
import numpy as np, pandas as pd, psutil
from sqlalchemy import delete, insert, select
from . import poc
from .config import get_settings
from .db import SessionLocal, now
from .models import DEPLOYED_MODEL, Alert, Analysis, JobEvent, ModelEntry, ModelRun, NetworkFlow, Prediction, ProcessingJob, SystemSetting
from .poc import PipelineError

CHUNK = 50_000
FEATURES = poc.feature_mapper.FEATURES
EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)

def extractor_heap_mb(packets: int, available_mb: int) -> int:
    """CICFlowMeter giữ mọi flow đang mở trong RAM (khoảng 4 KB/flow). Trường hợp xấu nhất mỗi gói là một flow; không lấy quá nửa RAM trống."""
    return min(max(768, min(packets * 5 // 1024, 4096)), max(256, available_mb // 2))

def available_mb(root: Path = Path("/sys/fs/cgroup")) -> int:
    """RAM còn dùng được. Trong container phải theo giới hạn của cgroup, vì psutil báo RAM của cả máy chủ."""
    free = psutil.virtual_memory().available
    try:
        cap = (root / "memory.max").read_text().strip(); used = int((root / "memory.current").read_text()); stat = dict(l.split() for l in (root / "memory.stat").read_text().splitlines())
        if cap != "max": free = min(free, int(cap) - used + int(stat.get("inactive_file", 0)))
    except (OSError, ValueError): pass
    return max(free, 0) >> 20

def analysis_dir(aid: str) -> Path: return get_settings().storage / "analyses" / aid

def clear_results(db, aid: str):
    """Xóa kết quả dở dang; thứ tự con trước cha, theo lô nhỏ để không khóa database lâu."""
    for m in (Alert, ModelRun): db.execute(delete(m).where(m.analysis_id == aid)); db.commit()
    while ids := db.scalars(select(NetworkFlow.id).where(NetworkFlow.analysis_id == aid).limit(CHUNK)).all():
        db.execute(delete(NetworkFlow).where(NetworkFlow.id.between(min(ids), max(ids)), NetworkFlow.analysis_id == aid)); db.commit()

def read_chunks(path: Path, max_rows: int, size: int = CHUNK):
    """Như feature_mapper.read_flow_csv nhưng trả từng khối."""
    n = 0
    try:
        with pd.read_csv(path, low_memory=False, encoding="utf-8", encoding_errors="replace", chunksize=size) as r:
            for d in r:
                d.columns = [str(c).replace("\ufeff", "").strip() for c in d.columns]; n += len(d)
                if n > max_rows: raise PipelineError("TOO_MANY_ROWS", f"CSV vượt giới hạn {max_rows} flow.")
                if len(d): yield d
    except (pd.errors.ParserError, pd.errors.EmptyDataError) as e: raise PipelineError("INVALID_CSV", f"Không đọc được CSV: {type(e).__name__}.")
    if n == 0: raise PipelineError("NO_ROWS", "CSV không có dòng dữ liệu.")

def numeric(x: pd.DataFrame) -> pd.DataFrame: return x.apply(pd.to_numeric, errors="coerce").astype("float64")

def _ip(v):
    try: return str(ipaddress.ip_address(str(v).strip()))
    except ValueError: return None
def _int(v, hi):
    try: i = int(float(v)); return i if 0 <= i <= hi else None
    except (ValueError, TypeError, OverflowError): return None

def flow_meta(m: pd.DataFrame) -> pd.DataFrame:
    """Metadata đã kiểm tra kiểu; giá trị thiếu hoặc sai là None, không thay bằng giá trị giả."""
    col = lambda c: m[c] if c in m else pd.Series([None] * len(m), dtype=object)
    o = pd.DataFrame(index=range(len(m))); uniq = lambda s, f: s.map({k: f(k) for k in s.unique()}).astype(object)
    o["ext_flow_id"] = [str(v)[:120] if pd.notna(v) else None for v in col("Flow ID")]
    for t, s in (("src_ip", "Source IP"), ("dst_ip", "Destination IP")): o[t] = uniq(col(s), _ip)
    o["src_port"] = uniq(col("Source Port"), lambda v: _int(v, 65535)); o["protocol"] = uniq(col("Protocol"), lambda v: _int(v, 255))
    o["started_at"] = [EPOCH + timedelta(microseconds=u) if (u := _int(v, 253402300799999999)) else None for v in col("Flow Start Epoch us")]
    o["timestamp_raw"] = [str(v)[:40] if pd.notna(v) else None for v in col("Timestamp (raw)")]
    return o.astype(object).where(o.notna(), None)

class Run:
    def __init__(self, job_id: int, chunk: int = CHUNK):
        self.db = SessionLocal(); self.job = self.db.get(ProcessingJob, job_id); self.a = self.db.get(Analysis, self.job.analysis_id)
        self.dir = analysis_dir(self.a.id); self.work = self.dir / "work"; self.chunk = chunk; self.t0 = time.perf_counter(); self.timing = {}; self._last = 0.0; self.warnings = []

    def event(self, msg: str, level="INFO"): self.db.add(JobEvent(job_id=self.job.id, stage=self.job.status, level=level, message=msg[:500]))
    def warn(self, code, msg): self.warnings.append({"code": code, "message": msg}); self.event(f"{code}: {msg}", "WARNING")
    def stage(self, name: str, msg: str = ""):
        t = time.perf_counter()
        if self.job.status in self.timing: self.timing[self.job.status] = round(t - self.timing[self.job.status], 3)
        self.timing[name] = t; self.job.status = self.a.status = name; self.job.message, self.job.done_units, self.job.total_units = msg, None, None; self.event(msg or name); self.db.commit()
    def progress(self, done: int, total: int, msg: str | None = None):
        """Số đơn vị đã xử lý THẬT trong giai đoạn hiện tại; ghi tối đa 4 lần mỗi giây."""
        if time.monotonic() - self._last < .25 and done < total: return
        self._last = time.monotonic(); self.job.done_units, self.job.total_units = done, total
        if msg: self.job.message = msg
        self.db.commit()

    def execute(self, limits: dict):
        a, d = self.a, self.dir; shutil.rmtree(d, ignore_errors=True); self.work.mkdir(parents=True); clear_results(self.db, a.id)
        if a.use_deployed_model(): self.event("Phân tích được tạo với cấu hình nhiều mô hình cũ; nay chạy bằng Random Forest.")
        src = get_settings().storage / a.file.stored_path
        self.stage("VALIDATING", "Kiểm tra file")
        v = poc.file_validator.validate_file(src, limits["max_bytes"])
        if v["sha256"] != a.file.sha256: raise PipelineError("FILE_CHANGED", "File lưu trữ khác với file đã tải lên.")
        ext = {}; raw_csv = d / "extracted_flows.csv"
        if v["format"] == "csv":
            self.stage("CONVERTING", "Không cần: đầu vào là CSV"); self.stage("EXTRACTING", "Không cần: đầu vào đã là flow"); shutil.copyfile(src, raw_csv)
        else: ext = self._extract(src, limits)
        n, rep = self._map(raw_csv, limits["max_flows"]); prep = self._preprocess(n)
        lab, conf, run = self._predict(n); self._save(n, lab, conf, run, ext, rep, prep)

    def _extract(self, src: Path, limits: dict) -> dict:
        a = self.a; self.stage("CONVERTING", "Đọc cấu trúc file bắt gói")
        pcap, conv = poc.pcap_converter.to_pcap(src, self.work); i = conv["input"]
        if conv["converted"]: self.event(f"Đã chuyển sang PCAP bằng {conv['tool']}; {i['packets']} gói, nội dung trước và sau khớp.")
        if i["truncated_packets"]: self.warn("TRUNCATED_PACKETS", f"{i['truncated_packets']} gói bị cắt theo snaplen; độ dài payload sẽ nhỏ hơn thực tế.")
        if i["truncated_tail"]: self.warn("TRUNCATED_FILE", "File bị cắt ở gói cuối; chỉ phân tích phần đọc được.")
        if i["zero_timestamps"] or i["last_ts_us"] - i["first_ts_us"] > 366 * 86400 * 10**6: self.warn("SUSPICIOUS_TIMESTAMPS", "Timestamp bằng 0 hoặc trải dài hơn 1 năm; các feature thời gian có thể không đáng tin.")
        if i["timestamp_backwards"]: self.warn("TIMESTAMPS_OUT_OF_ORDER", f"{i['timestamp_backwards']} gói có timestamp lùi.")
        self.stage("EXTRACTING", f"Trích xuất flow từ {i['packets']:,} gói".replace(",", "."))
        heap = extractor_heap_mb(i["packets"], available_mb())
        L = poc.cicflowmeter_service.ExtractorLimits(timeout_s=limits["timeout_s"], max_flows=limits["max_flows"], normalize_padding=a.normalize_padding, heap_mb=heap, rss_mb=int(heap * 1.25) + 450, max_output_mb=4096)
        try: _, e = poc.cicflowmeter_service.extract(pcap, self.dir, L)
        except PipelineError as x:
            t = (x.details or {}).get("log_tail", "")
            if "heap space" in t or "GC overhead" in t or x.code == "EXTRACTOR_MEMORY": raise PipelineError("EXTRACTOR_MEMORY", f"File có quá nhiều kết nối mở cùng lúc so với {heap} MB RAM dành cho bộ trích xuất. Hãy chia nhỏ file rồi thử lại.")
            if "flow limit exceeded" in t: raise PipelineError("TOO_MANY_FLOWS", f"File có hơn {limits['max_flows']} flow, vượt giới hạn trong Cấu hình.")
            raise
        a.extractor_version = poc.EXTRACTOR_VERSION
        a.packet_count, a.packets_not_in_flows = e["packets_total"], e["packets_not_in_flows"]; sk = {k: e[k] for k in ("ipv6_skipped", "arp_skipped", "other_l2_skipped", "malformed_skipped")}; a.packets_skipped = sum(sk.values())
        if a.packets_skipped: self.warn("PACKETS_SKIPPED", f"{a.packets_skipped}/{e['packets_total']} gói không được phân tích: IPv6 {sk['ipv6_skipped']}, ARP {sk['arp_skipped']}, loại khác {sk['other_l2_skipped']}, hỏng {sk['malformed_skipped']}.")
        if a.packets_not_in_flows: self.warn("PACKETS_NOT_IN_FLOWS", f"{a.packets_not_in_flows} gói thuộc flow chỉ có 1 gói nên không có dự đoán.")
        if e["frames_padding_normalized"]: self.warn("PADDING_NORMALIZED", f"{e['frames_padding_normalized']} khung < 60 byte được tính như có padding theo dữ liệu huấn luyện.")
        elif e["frames_under_60_bytes"]: self.warn("UNPADDED_FRAMES", f"{e['frames_under_60_bytes']} khung < 60 byte không có padding, khác dữ liệu huấn luyện: mô hình có thể bỏ sót (ví dụ quét cổng). Cân nhắc bật Padding Normalization.")
        e.pop("elapsed_ms", None); return {"capture": conv, "extraction": e}

    def _map(self, path: Path, max_rows: int):
        self.stage("MAPPING", "Ánh xạ 70 feature"); n, rep = 0, None; valid = np.zeros(len(FEATURES), bool); q = {k: np.zeros(len(FEATURES), int) for k in ("nan", "infinity", "non_numeric")}
        with open(self.dir / "raw_features.f64", "wb") as f:
            for i, d in enumerate(read_chunks(path, max_rows, self.chunk)):
                x, m, r = poc.feature_mapper.map_features(d); x.to_pickle(self.work / f"x_{i:05d}.pkl"); flow_meta(m).to_pickle(self.work / f"meta_{i:05d}.pkl"); rep = rep or r; v = numeric(x); a = v.to_numpy(); na = x.isna().to_numpy()
                valid |= ~np.isnan(a).all(axis=0); q["nan"] += na.sum(0); q["infinity"] += np.isinf(a).sum(0); q["non_numeric"] += (np.isnan(a) & ~na).sum(0)
                a.tofile(f); n += len(d); self.job.done_units = n; self.job.message = f"Ánh xạ 70 feature: {n} flow"; self.db.commit()
        if not valid.all(): raise PipelineError("EMPTY_FEATURE", "Có feature không chứa giá trị hợp lệ nào.", {"features": [f for f, ok in zip(FEATURES, valid) if not ok]})
        rep["rows"] = n; rep["raw_quality"] = {k: {f: int(c) for f, c in zip(FEATURES, v) if c} for k, v in q.items()}
        self.event(f"Khớp schema {rep['features_mapped']}/70, định dạng nguồn: {rep['profile']}. Ngữ nghĩa: UNVERIFIED."); return n, rep

    def _preprocess(self, n: int) -> dict:
        self.stage("PREPROCESSING", "Tiền xử lý"); P = poc.preprocessing_service; med = P.MEDIANS; issues, imp, rows_imp, hashes, done = {}, {}, 0, [], 0; sentinel = pd.DataFrame([med])[FEATURES]
        with open(self.dir / "processed_features.f64", "wb") as f, open(self.dir / "processed_features.csv", "w", encoding="utf-8", newline="") as c:
            for i, xp in enumerate(sorted(self.work.glob("x_*.pkl"))):      # khối do bước ánh xạ lưu lại, không phải đọc CSV lần hai
                x = pd.read_pickle(xp); xp.unlink(); k = len(x)
                dead = numeric(x).isna().all().any()      # cột trống trong riêng khối này: thêm 1 dòng hợp lệ tạm để service không coi là cả cột hỏng
                o, r = P.preprocess(pd.concat([x, sentinel], ignore_index=True) if dead else x); o = o.iloc[:k]
                for kind, cols in r["issues"].items():
                    for a, b in cols.items(): issues.setdefault(kind, {}); issues[kind][a] = issues[kind].get(a, 0) + b
                for a, b in r["imputed_cells"].items(): imp[a] = imp.get(a, 0) + b["cells"]
                rows_imp += r["rows_with_imputation"]; hashes.append(pd.util.hash_pandas_object(o, index=False).to_numpy()); o.to_numpy("float64").tofile(f)
                o.insert(0, "Internal Flow ID", [f"F{s:08d}" for s in range(done + 1, done + k + 1)]); o.to_csv(c, index=False, header=i == 0)
                done += k; self.progress(done, n, "Tiền xử lý")
        used = P.META["medians_used_in_training"]
        rep = {"rows_in": n, "rows_out": done, "rows_removed": 0, "issues": issues, "imputed_cells": {c: {"cells": k, "ratio": round(k / n, 6), "median": med[c], "used_in_training": c in used} for c, k in imp.items()}, "rows_with_imputation": rows_imp,
               "duplicate_feature_rows_kept": int(pd.Series(np.concatenate(hashes)).duplicated().sum()), "scaled_here": False, "median_source": P.META["source"], "feature_count": 70}
        self.event(f"{rows_imp}/{n} flow có ít nhất một ô được thay bằng trung vị huấn luyện."); return rep

    def matrix(self, n): return np.memmap(self.dir / "processed_features.f64", dtype="float64", mode="r", shape=(n, 70))

    def _predict(self, n: int):
        self.stage("PREDICTING", f"Nạp {DEPLOYED_MODEL}"); svc = poc.deployed_model(); mm = self.matrix(n); lab, conf, t = [], [], 0.0
        for i in range(0, n, self.chunk):
            x = pd.DataFrame(np.asarray(mm[i:i + self.chunk]), columns=FEATURES); p, r = svc.predict(x, pd.DataFrame({"Internal Flow ID": range(len(x))})); t += r["predict_s"]
            lab.append(p["Predicted Label"].to_numpy(object)); conf.append(p["Prediction Confidence"].to_numpy(float)); self.progress(min(i + self.chunk, n), n, f"{svc.name}: {min(i + self.chunk, n)}/{n} flow")
        lab, conf = np.concatenate(lab), np.concatenate(conf); k, c = np.unique(lab.astype(str), return_counts=True); mid = self.db.scalar(select(ModelEntry.id).where(ModelEntry.name == svc.name))
        run = ModelRun(analysis_id=self.a.id, model_id=mid, role="PRIMARY", rows=n, load_s=round(svc.load_s, 3), predict_s=round(t, 3), label_counts=dict(zip(k.tolist(), c.tolist())))
        self.event(f"{svc.name}: {n} flow trong {t:.2f} giây."); self.db.add(run); self.db.commit(); return lab, conf, run

    def _save(self, n, lab, conf, run, ext, rep, prep):
        a, db = self.a, self.db; self.stage("GENERATING_ALERTS", "Sinh cảnh báo và lưu kết quả"); mm = self.matrix(n); ix = {f: i for i, f in enumerate(FEATURES)}; t = now()
        cnt = db.get(SystemSetting, "next_flow_id") or SystemSetting(key="next_flow_id", value=1); base = int(cnt.value); cnt.value = base + n; db.add(cnt); db.commit()      # ID flow không bao giờ dùng lại
        done = alerts = 0; rules = {"version": "db", "by_label": a.severity_snapshot, "anomaly_only": "Low", "default": "Medium"}
        for p in sorted(self.work.glob("meta_*.pkl")):
            m = pd.read_pickle(p).to_dict("records"); k = len(m); b = np.asarray(mm[done:done + k]); g = lambda f: b[:, ix[f]].tolist()
            cols = zip(m, g("Destination Port"), g("Flow Duration"), g("Total Fwd Packets"), g("Total Backward Packets"), g("Flow Bytes/s"), g("Flow Packets/s"))
            rows = [{**r, "id": base + done + i, "analysis_id": a.id, "seq": done + i + 1, "dst_port": int(dp), "duration_us": int(du), "fwd_packets": int(fw), "bwd_packets": int(bw), "bytes_per_s": bs, "packets_per_s": ps, "primary_label": lab[done + i], "is_anomaly": None}
                    for i, (r, dp, du, fw, bw, bs, ps) in enumerate(cols)]
            db.execute(insert(NetworkFlow), rows)
            db.execute(insert(Prediction), [{"flow_id": base + i, "run_id": run.id, "label": lab[i], "confidence": float(conf[i])} for i in range(done, done + k)])
            # Cảnh báo: mọi flow mà Random Forest dự đoán khác BENIGN; mỗi flow tối đa một cảnh báo
            al = poc.alert_service.make_alerts(pd.DataFrame({"i": range(done, done + k), "Predicted Label": lab[done:done + k].copy()}), rules)
            if len(al): db.execute(insert(Alert), [{"analysis_id": a.id, "flow_id": base + i, "model_id": run.model_id, "type": ty, "label": l, "severity": s, "confidence": float(conf[i]), "status": "NEW", "detected_at": t, "created_at": t, "updated_at": t} for i, l, ty, s in zip(al["i"], al["Predicted Label"], al["Alert Type"], al["Severity"])])
            alerts += len(al); done += k; self.progress(done, n, "Lưu kết quả")
        a.flow_count, a.benign_count, a.alert_count = n, int((lab == "BENIGN").sum()), alerts; a.attack_count = n - a.benign_count
        a.semantic_status = "UNVERIFIED"; a.warnings = self.warnings; a.finished_at = now(); a.elapsed_s = round(time.perf_counter() - self.t0, 2)
        self.timing[self.job.status] = round(time.perf_counter() - self.timing[self.job.status], 3); self.timing.pop("QUEUED", None)
        a.summary = {**ext, "mapping": rep, "preprocessing": prep, "stage_seconds": self.timing}
        out = {"analysis_id": a.id, "analysis_type": "OFFLINE_FILE", "source_filename": a.file.original_name, "sha256": a.file.sha256, "model": a.primary_model, "normalize_padding": a.normalize_padding, "extractor_version": a.extractor_version, "semantic_status": a.semantic_status,
               "counts": {"packets": a.packet_count, "packets_skipped": a.packets_skipped, "packets_not_in_flows": a.packets_not_in_flows, "flows": n, "benign": a.benign_count, "attack_predictions": a.attack_count, "alerts": alerts},
               "prediction": {"label_counts": run.label_counts, "predict_s": run.predict_s}, "severity_rules": a.severity_snapshot, "warnings": self.warnings, **a.summary,
               "disclaimer": "Kết quả là DỰ ĐOÁN từ phân tích file offline, không phải xác nhận tấn công. Không tính Accuracy vì file không có nhãn. Confidence chưa hiệu chỉnh và không phải mức độ nguy hiểm."}
        J = lambda f, o: (self.dir / f).write_text(json.dumps(o, indent=1, ensure_ascii=False), "utf-8"); J("analysis_summary.json", out); J("preprocessing_report.json", {"mapping": rep, **prep}); shutil.rmtree(self.work, ignore_errors=True)
        self.job.status = a.status = "COMPLETED"; self.job.message = f"Hoàn thành: {n} flow, {alerts} cảnh báo"; self.job.finished_at = now(); self.event(self.job.message); db.commit()

    def fail(self, code: str, msg: str, details: dict | None = None):
        db = self.db; db.rollback(); mark_failed(db, self.job, code, msg, details)

def mark_failed(db, job: ProcessingJob, code: str, msg: str, details: dict | None = None, status: str = "FAILED"):
    """Kết thúc job không thành công và dọn kết quả dở dang."""
    a = db.get(Analysis, job.analysis_id); clear_results(db, a.id); shutil.rmtree(analysis_dir(a.id), ignore_errors=True)
    if job.status not in ("FAILED", "CANCELLED"): job.failed_stage = job.status
    job.status = a.status = status; job.error_code, job.error_message, job.error_details, job.message = code, msg[:500], details or {}, msg[:300]; job.finished_at = a.finished_at = now(); job.worker_pid = None
    for c in ("packet_count", "packets_skipped", "packets_not_in_flows", "flow_count", "benign_count", "attack_count", "anomaly_count", "alert_count"): setattr(a, c, None)
    a.summary, a.warnings = {}, []; db.add(JobEvent(job_id=job.id, stage=job.failed_stage or "QUEUED", level="ERROR", message=f"{code}: {msg}"[:500])); db.commit()
