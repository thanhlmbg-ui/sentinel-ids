"""Gọi bộ trích xuất Java (lõi CICFlowMeter a26aae2) trong tiến trình riêng, có giới hạn tài nguyên."""
from __future__ import annotations
import csv, json, os, subprocess, time
from dataclasses import dataclass
from pathlib import Path
import psutil
from .errors import PipelineError

POC = Path(__file__).resolve().parents[1]
EXPECTED_FLAG_ORDER = "RST,PSH,ECE,SYN,ACK,FIN,URG,CWR"
EXIT = {2: "EXTRACTOR_BAD_ARGS", 3: "CORRUPT_FILE", 4: "EXTRACTOR_LIMIT", 5: "EXTRACTOR_FAILED"}

@dataclass
class ExtractorLimits:
    timeout_s: float = 900
    heap_mb: int = 768
    rss_mb: int = 1400
    cpus: int = 2
    max_output_mb: int = 2048
    max_flows: int = 3_000_000
    flow_timeout_us: int = 120_000_000      # không đổi: mô hình học với giá trị này
    activity_timeout_us: int = 5_000_000
    normalize_padding: bool = False         # xem README: khung < 60 byte

def find_java() -> Path:
    c = [Path(p) for p in [os.environ.get("IDS_JAVA")] if p] + sorted((POC / "tools/jdk8").glob("*/bin/java.exe")) + sorted((POC / "tools/jdk8").glob("*/bin/java"))
    for p in c:
        if p.is_file(): return p
    raise PipelineError("JAVA_NOT_FOUND", "Không tìm thấy JDK 8 trong poc/tools/jdk8 (hoặc biến IDS_JAVA).")

def extract(pcap: Path, job: Path, limits: ExtractorLimits = ExtractorLimits(), java: Path | None = None) -> tuple[Path, dict]:
    jar, math3 = POC / "extractor/build/flow-extractor.jar", POC / "tools/commons-math3-3.5.jar"
    for j in (jar, math3):
        if not j.is_file(): raise PipelineError("EXTRACTOR_NOT_BUILT", f"Thiếu {j.name}; chạy poc/extractor/build.sh.")
    out, stats, log = job / "extracted_flows.csv", job / "extractor_stats.json", job / "extractor.log"
    for p in (out, stats): p.unlink(missing_ok=True)
    cmd = [str(java or find_java()), f"-Xmx{limits.heap_mb}m", "-XX:GCTimeLimit=80", "-XX:GCHeapFreeLimit=10", f"-XX:ActiveProcessorCount={limits.cpus}", "-Djava.awt.headless=true", "-cp", os.pathsep.join((str(jar), str(math3))),
           "poc.Extract", str(Path(pcap).resolve()), str(out.resolve()), str(stats.resolve()), str(limits.flow_timeout_us), str(limits.activity_timeout_us), "stale_tcp", str(limits.max_flows), str(limits.normalize_padding).lower()]
    env = {k: os.environ[k] for k in ("SystemRoot", "TEMP", "TMP") if k in os.environ}      # không truyền biến môi trường của người dùng
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0) | getattr(subprocess, "BELOW_NORMAL_PRIORITY_CLASS", 0)
    t0, peak, kill = time.monotonic(), 0, None
    with open(log, "wb") as lf:
        p = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=lf, stderr=subprocess.STDOUT, cwd=job, env=env, creationflags=flags)
        try:
            ps = psutil.Process(p.pid)
            while p.poll() is None:
                try: rss = ps.memory_info().rss
                except psutil.Error: rss = 0
                peak = max(peak, rss); part = Path(str(out) + ".part")
                try: size = part.stat().st_size
                except OSError: size = 0
                if time.monotonic() - t0 > limits.timeout_s: kill = ("EXTRACTOR_TIMEOUT", f"Quá {limits.timeout_s} giây.")
                elif rss > limits.rss_mb << 20: kill = ("EXTRACTOR_MEMORY", f"Vượt {limits.rss_mb} MB RAM.")
                elif size > limits.max_output_mb << 20: kill = ("EXTRACTOR_OUTPUT_LIMIT", f"CSV vượt {limits.max_output_mb} MB.")
                if kill: break
                time.sleep(0.05)
        finally:
            if p.poll() is None: p.kill()
            p.wait(30)
    if kill:
        for f in (out, stats, Path(str(out) + ".part")): f.unlink(missing_ok=True)
        raise PipelineError(*kill)
    if p.returncode:
        tail = log.read_text("utf-8", "replace")[-500:].strip()
        raise PipelineError(EXIT.get(p.returncode, "EXTRACTOR_FAILED"), f"Bộ trích xuất thoát với mã {p.returncode}.", {"exit_code": p.returncode, "log_tail": tail})
    if not out.is_file() or not stats.is_file(): raise PipelineError("EXTRACTOR_NO_OUTPUT", "Tiến trình thoát 0 nhưng không tạo CSV.")
    s = json.loads(stats.read_text("utf-8")); s.update(exit_code=0, peak_rss_mb=round(peak / 2**20), wall_s=round(time.monotonic() - t0, 2))
    if s["flag_column_order"] != EXPECTED_FLAG_ORDER: raise PipelineError("EXTRACTOR_FLAG_ORDER", "Thứ tự cột cờ khác dữ liệu huấn luyện.", {"got": s["flag_column_order"]})
    with open(out, encoding="utf-8", newline="") as f:
        r = csv.reader(f); head = next(r, []); rows = 0
        for row in r:
            rows += 1
            if len(row) != len(head): raise PipelineError("EXTRACTOR_BAD_CSV", f"Dòng {rows} có {len(row)} cột, cần {len(head)}.")
    if rows != s["flows_written"]: raise PipelineError("EXTRACTOR_BAD_CSV", "Số dòng CSV khác số flow báo cáo.")
    if rows == 0: raise PipelineError("NO_SUPPORTED_FLOWS", "Không có flow IPv4 nào từ 2 gói trở lên.", {"stats": s})
    return out, s
