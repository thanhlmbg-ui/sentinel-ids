"""Đo hiệu năng trên server thật với kho lưu trữ tạm: python scripts/benchmark.py [số flow] [file kết quả]. Mặc định ghi docs/performance.json."""
import json, os, statistics, subprocess, sys, tempfile, time, shutil
from pathlib import Path
import httpx, psutil
R = Path(__file__).resolve().parents[1]; sys.path.insert(0, str(R / "poc/tests")); import capture_factory as cf
N = int(sys.argv[1]) if len(sys.argv) > 1 else 100_000; OUT = Path(sys.argv[2]) if len(sys.argv) > 2 else R / "docs/performance.json"; BODY = json.loads(sys.argv[3]) if len(sys.argv) > 3 else {}; T = Path(tempfile.mkdtemp(prefix="sentinel_bench_")); env = {**os.environ, "SENTINEL_STORAGE_DIR": str(T), "SENTINEL_PORT": "8011", "PYTHONIOENCODING": "utf-8"}; run = lambda *a: subprocess.run([sys.executable, *a], cwd=R / "backend", env=env, capture_output=True, text=True, encoding="utf-8", check=True).stdout
sys.stdout.reconfigure(encoding="utf-8")
def pk():
    for k in range(N):
        c = f"10.{k >> 16 & 7}.{k >> 8 & 255}.{k & 255}"; sp = 1024 + k % 60000; t = cf.T0 + k * 60; w = b"x" * (k % 700)
        yield t, cf.tcp(c, "10.9.0.1", sp, 443, "SYN", 29200, hdr=32); yield t + 20, cf.tcp("10.9.0.1", c, 443, sp, "PSH+ACK", 500, w)
f = cf.pcap(T / "bench.pcap", pk()); run("-m", "app.cli", "init-db"); tmp = run("-m", "app.cli", "create-admin", "--generate").split(": ")[-1].strip(); srv = subprocess.Popen([sys.executable, "-m", "app"], cwd=R / "backend", env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
try:
    c = httpx.Client(base_url="http://127.0.0.1:8011/api", timeout=120)
    for _ in range(100):
        try: c.get("/health"); break
        except httpx.HTTPError: time.sleep(.2)
    h = {"X-CSRF-Token": c.post("/auth/login", json={"username": "admin", "password": tmp}).json()["csrf_token"]}; h = {"X-CSRF-Token": c.post("/auth/password", headers=h, json={"current_password": tmp, "new_password": "Benchmark-2026-x"}).json()["csrf_token"]}
    t = time.perf_counter(); u = c.post("/analyses/uploads", headers={**h, "X-Filename": "bench.pcap"}, content=f.read_bytes()).json(); up = time.perf_counter() - t
    a = c.post("/analyses", headers=h, json={"file_id": u["id"], **BODY}).json()["id"]; t = time.perf_counter(); peak = {}; cpu = {}; lat = []; me = psutil.Process(srv.pid)
    while True:
        q = time.perf_counter(); d = c.get(f"/analyses/{a}").json(); lat.append(time.perf_counter() - q)
        for p in me.children(recursive=True):
            try: n = p.name().removesuffix(".exe"); peak[n] = max(peak.get(n, 0), p.memory_info().rss); k = p.cpu_times(); cpu[(n, p.pid)] = k.user + k.system
            except psutil.Error: pass
        if d["status"] in ("COMPLETED", "FAILED"): break
        time.sleep(.25)
    wall = time.perf_counter() - t; assert d["status"] == "COMPLETED", d["job"]
    def ms(p, n=3): 
        v = []
        for _ in range(n): q = time.perf_counter(); r = c.get(p); assert r.status_code == 200, r.text; v.append((time.perf_counter() - q) * 1000)
        return round(statistics.median(v))
    q = time.perf_counter(); ex = len(c.get(f"/analyses/{a}/files/predictions.csv").content); ext = time.perf_counter() - q
    out = {"machine": {"cpu_logical": psutil.cpu_count(), "ram_gb": round(psutil.virtual_memory().total / 2**30, 1)}, "file": {"mb": round(f.stat().st_size / 2**20, 1), "packets": d["packet_count"], "flows": d["flow_count"]}, "upload_s": round(up, 2), "job_wall_s": round(wall, 1), "stage_seconds": d["summary"]["stage_seconds"], "peak_rss_mb": {k: round(v / 2**20) for k, v in peak.items()}, "cpu_s": {n: round(sum(v for (m, _), v in cpu.items() if m == n), 1) for n in {m for m, _ in cpu}}, "api_ms_while_running": {"median": round(statistics.median(lat) * 1000), "max": round(max(lat) * 1000)},
        "api_ms_median": {p: ms(p) for p in ("/dashboard/summary", "/flows?page=1", "/flows?page=4000", "/flows?sort=-bytes_per_s", "/flows?ip=10.0.0.9", "/predictions?result=BENIGN", "/alerts", "/flows/ips", "/flows/ips/graph", "/models")}, "export_predictions": {"mb": round(ex / 2**20, 1), "s": round(ext, 1)}, "db_mb": round((T / "sentinel.db").stat().st_size / 2**20)}
    t = time.perf_counter(); assert c.delete(f"/analyses/{a}", headers=h).status_code == 204; out["delete_s"] = round(time.perf_counter() - t, 1)
    OUT.write_text(json.dumps(out, indent=1, ensure_ascii=False), "utf-8"); print(json.dumps(out, indent=1, ensure_ascii=False))
finally: srv.kill(); srv.wait(); time.sleep(1.5); shutil.rmtree(T, ignore_errors=True)
