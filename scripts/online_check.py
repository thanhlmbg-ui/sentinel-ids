"""Kiểm thử website đã triển khai, chỉ dùng dữ liệu tổng hợp.
  python scripts/online_check.py run    URL THƯ_MỤC_TẠM   (biến ONLINE_ADMIN, ONLINE_ADMIN_PW: một tài khoản quản trị dành riêng cho kiểm thử)
  python scripts/online_check.py snap   URL THƯ_MỤC_TẠM   ghi lại trạng thái hiện tại để so sau
  python scripts/online_check.py verify URL THƯ_MỤC_TẠM   so dữ liệu sau restart/redeploy với lúc chạy "run"
Thư mục tạm chứa mật khẩu của các tài khoản kiểm thử; không đặt trong dự án."""
import hashlib, json, os, secrets, sys, time
from pathlib import Path
from urllib.parse import quote
import httpx
R = Path(__file__).resolve().parents[1]; sys.path[:0] = [str(R / "poc/tests")]
import capture_factory as cf
mode, url, tmp = sys.argv[1], sys.argv[2].rstrip("/"), Path(sys.argv[3]); tmp.mkdir(exist_ok=True); state = tmp / "online_state.json"; bad = []
def ok(name, cond, info=""): print("ĐẠT " if cond else "LỖI ", name, info, flush=True); cond or bad.append(name); return cond
class C(httpx.Client):
    csrf = ""
    def __init__(s): super().__init__(base_url=url, timeout=90)
    def request(s, m, u, **k): k["headers"] = {"X-CSRF-Token": s.csrf, **(k.get("headers") or {})}; return super().request(m, u, **k)
    def login(s, u, p): r = s.post("/api/auth/login", json={"username": u, "password": p}); s.csrf = r.json().get("csrf_token", "") if r.status_code == 200 else ""; return r
    def upload(s, p): return s.post("/api/analyses/uploads", content=Path(p).read_bytes(), headers={"X-Filename": quote(Path(p).name)})
    def run(s, fid, **k):
        r = s.post("/api/analyses", json={"file_id": fid, **k}); assert r.status_code == 202, r.text; a = r.json()["id"]; t = time.time()
        while time.time() - t < 300:
            d = s.get(f"/api/analyses/{a}").json()
            if d["status"] in ("COMPLETED", "FAILED", "CANCELLED"): return d
            time.sleep(1)
        raise SystemExit("quá thời gian chờ phân tích")
def snapshot(c):
    A = c.get("/api/analyses?page_size=100").json(); L = c.get("/api/alerts?page_size=100").json(); f = {}
    for a in A["items"]: f[a["id"]] = [a["status"], a["flow_count"], a["alert_count"], hashlib.sha256(c.get(f"/api/analyses/{a['id']}/files/predictions.csv").content).hexdigest()]
    return {"me": c.get("/api/auth/me").json()["user"]["username"], "analyses": f, "alerts": L["total"], "alert_states": sorted([x["id"], x["status"]] for x in L["items"]), "reports": c.get("/api/reports").json()["total"], "storage": c.get("/api/auth/storage").json()["used_bytes"]}
if mode == "snap": s = json.loads(state.read_text("utf-8")); c = C(); assert c.login(s["user"], s["pw"]).status_code == 200; s["snap"] = snapshot(c); state.write_text(json.dumps(s), "utf-8"); print("đã ghi trạng thái"); sys.exit()
if mode == "verify":
    s = json.loads(state.read_text("utf-8")); c = C(); ok("đăng nhập lại bằng tài khoản cũ", c.login(s["user"], s["pw"]).status_code == 200); n = snapshot(c)
    for k in s["snap"]: ok(f"còn nguyên: {k}", n[k] == s["snap"][k], str(n[k])[:90])
    print("KẾT QUẢ", "ĐẠT" if not bad else bad); sys.exit(bool(bad))
A, AP = os.environ["ONLINE_ADMIN"], os.environ["ONLINE_ADMIN_PW"]; pw = secrets.token_urlsafe(14) + "9a"; anon, admin, u, v = C(), C(), C(), C(); tag = time.strftime("%m%d%H%M")
# 1. Lớp ngoài
r = anon.get("/api/health"); ok("health", r.json() == {"status": "ok"}); h = r.headers
ok("header bảo mật", all(x in h for x in ("strict-transport-security", "content-security-policy", "x-content-type-options")))
r = httpx.get(url.replace("https://", "http://") + "/login"); ok("HTTP chuyển sang HTTPS", r.status_code in (301, 302, 307, 308) and r.headers["location"].startswith("https://"), str(r.status_code))
html = anon.get("/login").text; import re
js = "".join(anon.get(p).text for p in re.findall(r'(?:src|href)="(/assets/[^"]+\.js)"', html)); ok("gói giao diện không gọi API ở localhost", not re.search(r"https?://(localhost|127\.0\.0\.1)[:/]\d*/?api", js) and len(js) > 1000)
for p in ("/api/analyses", "/api/users", "/api/alerts", "/api/docs", "/api/openapi.json", "/api/health/details"): ok(f"chưa đăng nhập bị chặn {p}", anon.get(p).status_code == 401)
for p in ("/data/db/sentinel.db", "/storage/sentinel.db", "/..%2f..%2fdata/db/sentinel.db", "/assets/..%2f..%2f..%2fapp/config.py", "/.env"):
    r = anon.get(p); ok(f"không lộ file {p}", b"SQLite format" not in r.content and b"import " not in r.content[:300] and (r.status_code in (400, 404) or "text/html" in r.headers.get("content-type", "")), str(r.status_code))
r = anon.get("/api/health", headers={"Origin": "https://evil.example"}); ok("CORS không mở cho nguồn lạ", "access-control-allow-origin" not in r.headers)
# 2. Đăng ký
user = f"kiemthu.dk{tag}"; body = {"username": user, "full_name": "Tài khoản kiểm thử", "email": f"{user}@example.com", "password": pw}
ok("tự gán vai trò bị từ chối", anon.post("/api/auth/register", json={**body, "role": "ADMIN"}).status_code == 422)
r = anon.post("/api/auth/register", json=body); ok("đăng ký", r.status_code == 201 and r.json()["is_approved"] is False, r.text[:120])
ok("trùng tên/email bị từ chối", anon.post("/api/auth/register", json=body).status_code == 409)
r = u.login(user, pw); ok("đăng nhập Analyst", r.status_code == 200 and r.json()["user"]["role"] == "ANALYST"); ck = r.headers.get("set-cookie", "").lower(); ok("cookie Secure, HttpOnly, SameSite", all(x in ck for x in ("secure", "httponly", "samesite")))
ok("chưa phê duyệt không được tải file", u.upload(R / "demo/synthetic_portscan.pcap").status_code == 403); ok("Analyst không vào quản lý người dùng", u.get("/api/users").status_code == 403)
t = u.csrf; u.csrf = "sai"; ok("sai CSRF bị chặn", u.patch("/api/auth/profile", json={"full_name": "x"}).status_code == 403); u.csrf = t
# 3. Quản trị viên
r = admin.login(A, AP); ok("đăng nhập Admin", r.status_code == 200 and r.json()["user"]["role"] == "ADMIN")
p = admin.get("/api/users", params={"q": user}).json()["items"][0]; ok("phê duyệt", admin.patch(f"/api/users/{p['id']}", json={"full_name": p["full_name"], "email": p["email"], "role": "ANALYST", "is_active": True, "is_approved": True}).json()["is_approved"])
D = admin.get("/api/health/details").json(); print("   chi tiết:", json.dumps(D, ensure_ascii=False)[:1500]); S = admin.get("/api/settings").json(); ok("hộp cách ly đang chặn được, cho phép tải file", S["uploads_open"] is True)
r = admin.post("/api/users", json={"username": f"kiemthu.b{tag}", "full_name": "Kiểm thử B", "role": "ANALYST"}); tp = r.json()["temporary_password"]; v.login(f"kiemthu.b{tag}", tp); ok("bắt đổi mật khẩu tạm", v.get("/api/analyses").status_code == 403); r = v.post("/api/auth/password", json={"current_password": tp, "new_password": pw}); v.csrf = r.json()["csrf_token"]; ok("đổi mật khẩu", v.get("/api/analyses").status_code == 200)
# 4. Phân tích; so với kết quả chuẩn trên Windows
G = json.loads((R / "backend/tests/golden_platform.json").read_text("utf-8")); X = cf.reference_packets(); files = {"demo": R / "demo/synthetic_portscan.pcap", "reference_pcapng": cf.pcapng(tmp / "reference.pcapng", X)}; first = None
def analyse(k, path):
    r = u.upload(path); 
    if not ok(f"tải lên {k}", r.status_code == 201, r.text[:160] if r.status_code != 201 else ""): return None
    t0 = time.time(); d = u.run(r.json()["id"]); ok(f"phân tích {k} khớp kết quả Windows", d["status"] == "COMPLETED" and (d["flow_count"], d["alert_count"]) == (G[k]["flows"], G[k]["alerts"]), f"{d['status']} flow={d['flow_count']} cảnh báo={d['alert_count']} {time.time() - t0:.1f}s {(d['job'] or {}).get('error_code') or ''}"); return d
for k, path in files.items():
    d = analyse(k, path)
    if k == "demo" and d and d["status"] == "COMPLETED":
        first = d["id"]; q = tmp / "flows.csv"; q.write_bytes(u.get(f"/api/analyses/{first}/files/extracted_flows.csv").content)
        F = u.get(f"/api/analyses/{first}/features").json(); ok("70 đặc trưng", "70" in json.dumps({x: (len(y) if isinstance(y, (list, dict)) else y) for x, y in F.items()})); ok("chỉ Random Forest chạy", [x["model"] for x in d["runs"]] == ["Random Forest"], str([x["model"] for x in d["runs"]])); ok("không có Accuracy khi thiếu nhãn", '"accuracy": 0' not in json.dumps(d["summary"]).lower())
if first: analyse("csv", q)
(tmp / "wrong.pcap").write_bytes(b"MZ\x90\0" + b"\0" * 300); (tmp / "a.joblib").write_bytes(b"x" * 100)
for n in ("wrong.pcap", "a.joblib"): r = u.upload(tmp / n); ok(f"file sai bị từ chối {n}", 400 <= r.status_code < 500, r.text[:90])
r = u.post("/api/analyses/uploads", content=X and b"", headers={"X-Filename": quote("../../etc/passwd.pcap")}); ok("tên file độc hại không gây lỗi máy chủ", 400 <= r.status_code < 500)
n = u.get("/api/analyses/uploads").json()["total"]
try: r = u.post("/api/analyses/uploads", content=b"\0" * (51 << 20), headers={"X-Filename": "big.pcap"}).status_code
except httpx.TransportError: r = "máy chủ đóng kết nối"      # từ chối theo Content-Length, trước khi nhận hết nội dung
ok("vượt 50 MB bị từ chối, không lưu gì", r in (413, "máy chủ đóng kết nối") and u.get("/api/analyses/uploads").json()["total"] == n, str(r))
# 5. Kết quả, cảnh báo, báo cáo
if first:
    L = u.get("/api/alerts", params={"analysis_id": first}).json(); i = L["items"][0]["id"]; ok("cảnh báo", L["total"] == G["demo"]["alerts"], str(L["total"])); r = u.patch(f"/api/alerts/{i}", json={"status": "INVESTIGATING", "note": "<script>alert(1)</script> kiểm thử"}); ok("đổi trạng thái và ghi chú cảnh báo", r.status_code == 200, r.text[:100] if r.status_code != 200 else "")
    ok("dashboard có số thật", str(G["demo"]["flows"]) in u.get("/api/dashboard/summary", params={"analysis_id": first}).text)
    for f in ("csv", "pdf"):
        r = u.post("/api/reports", json={"type": "ALERTS", "format": f, "analysis_id": first}); b = u.get(f"/api/reports/{r.json()['id']}/download").content if r.status_code == 201 else b""; ok(f"xuất {f}", len(b) > 500 and (f == "csv" or b[:4] == b"%PDF"), f"{len(b)} byte")
    ok("người khác không xem được (IDOR)", v.get(f"/api/analyses/{first}").status_code == 404 and v.get(f"/api/alerts/{i}").status_code == 404 and v.get(f"/api/analyses/{first}/files/predictions.csv").status_code == 404)
    r = u.get(f"/api/analyses/{first}/files/..%2f..%2f..%2fdb%2fsentinel.db"); ok("không đọc được file ngoài thư mục", b"SQLite format" not in r.content and r.status_code in (400, 404), str(r.status_code))
ok("trang so sánh 4 mô hình", len(u.get("/api/models").json()) == 4); ok("tài liệu API sau khi đăng nhập", u.get("/api/openapi.json").status_code == 200)
state.write_text(json.dumps({"user": user, "pw": pw, "first": first, "snap": snapshot(u)}), "utf-8")
# 6. Đăng xuất và chống dò mật khẩu; đổi header IP giả không được né giới hạn
ck = dict(v.cookies); v.post("/api/auth/logout"); ok("phiên bị hủy sau đăng xuất", httpx.get(url + "/api/auth/me", cookies=ck).status_code == 401)
c = [C().post("/api/auth/login", json={"username": f"kiemthu.b{tag}", "password": "sai"}, headers={"X-Real-IP": f"203.0.113.{n}", "X-Forwarded-For": f"203.0.113.{n}"}).status_code for n in range(12)]; ok("giới hạn thử mật khẩu, IP giả không né được", 429 in c, str(c))
print("KẾT QUẢ", "ĐẠT" if not bad else f"LỖI: {bad}"); sys.exit(bool(bad))
