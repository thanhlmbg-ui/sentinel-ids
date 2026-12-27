import re
import pytest
from sqlalchemy import select
from app.db import SessionLocal
from app.main import app
from app.models import AuditLog, User, UserSession
from app.services.exports import safe_cell
from conftest import PW, client

def test_every_api_needs_login(anon):
    """Quét toàn bộ OpenAPI: chỉ login, đăng ký và health được gọi khi chưa đăng nhập."""
    n = 0
    for path, ops in app.openapi()["paths"].items():
        for m in ops:
            if (path, m) in {("/api/auth/login", "post"), ("/api/auth/register", "post"), ("/api/auth/registration", "get"), ("/api/health", "get")}: continue
            r = anon.request(m.upper(), re.sub(r"\{[^}]+\}", "1", path), json={}); n += 1; assert r.status_code == 401, (m, path, r.status_code)
    assert n > 45
def test_admin_only(an):
    for m, p in (("GET", "/api/users"), ("POST", "/api/users"), ("PATCH", "/api/users/1"), ("POST", "/api/users/1/reset-password"), ("PUT", "/api/settings"), ("PUT", "/api/settings/severity"), ("GET", "/api/settings/audit")): assert an.request(m, p, json={}).status_code in (403,), p
def test_login_errors_same_and_limited(anon):
    a, b = anon.login("root", "sai-mat-khau"), anon.login("khong-co", "sai-mat-khau"); assert a.status_code == b.status_code == 401 and a.json() == b.json()
    for _ in range(5): r = anon.login("binh", "sai")
    assert anon.login("binh").status_code == 429
def test_cookie_and_hash(server):
    c = client(server); r = c.login("an"); ck = r.headers["set-cookie"]; assert "HttpOnly" in ck and "samesite=strict" in ck.lower()
    tok = c.cookies["sentinel_session"]
    with SessionLocal() as db: assert db.scalar(select(User.password_hash).where(User.username == "an")).startswith("$argon2id$") and not db.scalar(select(UserSession.id).where(UserSession.token_hash == tok))
def test_csrf(server):
    c = client(server, "an"); c.csrf = "sai"; assert c.patch("/api/auth/profile", json={"full_name": "x"}).json()["code"] == "CSRF"
def test_logout(server):
    c = client(server, "an"); t = c.cookies["sentinel_session"]; assert c.post("/api/auth/logout").status_code == 204; c.cookies.set("sentinel_session", t); assert c.get("/api/auth/me").status_code == 401
def test_headers_host_docs(anon):
    r = anon.get("/api/health"); assert "script-src 'self';" in r.headers["content-security-policy"] and r.headers["x-frame-options"] == "DENY" and r.headers["cache-control"] == "no-store"
    assert anon.get("/api/health", headers={"Host": "evil.example"}).status_code == 400 and anon.get("/api/docs").status_code == 200 and anon.get("/api/khong-co").status_code == 404
def test_spa_traversal(anon):
    for p in ("/../backend/app/config.py", "/%2e%2e/%2e%2e/.env.example", "/..%5c..%5cREADME.md"): r = anon.get(p); assert "SENTINEL_" not in r.text and "BaseSettings" not in r.text
def test_user_lifecycle(root, server):
    r = root.post("/api/users", json={"username": "Chi", "full_name": "Chi", "role": "ANALYST"}); assert r.status_code == 201; u, pw = r.json()["user"], r.json()["temporary_password"]
    assert root.post("/api/users", json={"username": "chi"}).status_code == 409
    c = client(server); assert c.login("chi", pw).json()["user"]["must_change_password"]; assert c.get("/api/analyses").json()["code"] == "PASSWORD_CHANGE_REQUIRED"
    assert c.post("/api/auth/password", json={"current_password": pw, "new_password": "ngan"}).status_code == 422
    r = c.post("/api/auth/password", json={"current_password": pw, "new_password": "Mat-khau-moi-9"}); assert r.status_code == 200; c.csrf = r.json()["csrf_token"]; assert c.get("/api/analyses").status_code == 200
    assert root.patch(f"/api/users/{u['id']}", json={"full_name": "Chi", "role": "ANALYST", "is_active": False}).status_code == 200; assert c.get("/api/analyses").status_code == 401 and c.login("chi", "Mat-khau-moi-9").status_code == 401
def test_concurrent_same_username(server):
    from concurrent.futures import ThreadPoolExecutor
    cs = [client(server, "root") for _ in range(6)]
    with ThreadPoolExecutor(6) as ex: rs = list(ex.map(lambda c: c.post("/api/users", json={"username": "cung.luc", "role": "ANALYST"}), cs))
    assert sorted(r.status_code for r in rs) == [201] + [409] * 5, [r.text for r in rs]
    assert {r.json()["code"] for r in rs if r.status_code == 409} == {"USERNAME_TAKEN"}
def test_admin_cannot_lock_self(root):
    me = root.get("/api/auth/me").json()["user"]; assert root.patch(f"/api/users/{me['id']}", json={"full_name": "", "role": "ANALYST", "is_active": True}).status_code == 409 and root.post(f"/api/users/{me['id']}/reset-password").status_code == 409
def test_settings(root, an):
    c = root.get("/api/settings").json(); assert c["config"]["normalize_padding_default"] is False
    s = c["severity_rules"]; assert s["HEARTBLEED"] == "Critical" and s["PORTSCAN"] == "Low" and len(s) == 14 and set(c["config"]) == {"normalize_padding_default", "upload_max_mb", "processing_timeout_s", "max_flows", "retention_days", "notify_min_severity"} and s["DDOS"] == "High"
    assert root.put("/api/settings", json={**c["config"], "upload_max_mb": 0}).status_code == 422 and root.put("/api/settings", json={**c["config"], "upload_max_mb": 300}).status_code == 200
    assert an.get("/api/settings").json()["config"]["upload_max_mb"] == 300; root.put("/api/settings", json=c["config"])
    assert root.put("/api/settings", json={**c["config"], "default_mode": "DT"}).status_code == 422 and root.put("/api/settings/severity", json={"rules": {"ANOMALY": "High"}}).status_code == 422
    assert root.put("/api/settings/severity", json={"rules": {"LA": "Low"}}).status_code == 422 and root.put("/api/settings/severity", json={"rules": {"BOT": "Critical"}}).json()["BOT"] == "Critical"; root.put("/api/settings/severity", json={"rules": {"BOT": "High"}})
def test_audit_has_no_secret(root, anon):
    anon.login("root", "mat-khau-bi-mat-xyz")
    with SessionLocal() as db: assert "mat-khau-bi-mat-xyz" not in str([(a.username, a.details) for a in db.scalars(select(AuditLog))])
    assert root.get("/api/settings/audit").json()["total"] > 0
@pytest.mark.parametrize("v,ok", [("=1+1", False), ("+cmd|' /C calc'!A0", False), ("@SUM(A1)", False), ("\t=1", False), (" =1+1", False), ("-1.5e-3", True), ("-5", True), ("+3", True), ("10.0.0.1", True), ("-Infinity", True), (-3.0, True), ("-2+3+cmd|' /C calc'!A0", False)])
def test_csv_injection(v, ok): assert (safe_cell(v) == v) is ok
def test_injection_params(an):
    for q in ("' OR 1=1 --", "%", "\"; DROP TABLE users; --"): assert an.get("/api/alerts", params={"label": q}).json()["total"] == 0 and an.get("/api/flows", params={"ip": q}).json()["total"] == 0
    assert an.get("/api/flows", params={"sort": "id; DROP TABLE users"}).status_code == 422 and an.get("/api/flows", params={"page_size": 10**6}).status_code == 422
def test_no_fake_data_when_empty(an):
    d = an.get("/api/dashboard/summary").json(); assert not any(v for k, v in d["totals"].items()) and d["totals"]["attack_ratio"] is None and d["attack_types"] == d["top_sources"] == d["timeline"] == []
def test_models_and_dataset(an):
    m = {x["name"]: x for x in an.get("/api/models").json()}; assert len(m) == 4 and [n for n, x in m.items() if x["deployed"]] == ["Random Forest"] and m["Isolation Forest"]["task"] == "BINARY_ANOMALY" and m["Isolation Forest"]["report"] is None and m["Decision Tree"]["metrics"]["training_time_s"] is None
    for x in m.values():
        cm = x["confusion_matrix"]["values"]; assert abs(sum(cm[i][i] for i in range(len(cm))) / x["test_samples"] - x["metrics"]["accuracy"]) < 1e-6, x["name"]; assert all(x["metrics"][k] is not None for k in ("accuracy", "precision", "recall", "f1"))
    d = an.get("/api/models/dataset").json(); assert len(d["features_schema"]) == 70 and "\ufffd" not in str(d) + str(m)
def test_query_names_unique():
    for path, ops in app.openapi()["paths"].items():
        for op in ops.values(): n = [(p["in"], p["name"]) for p in op.get("parameters", [])]; assert len(n) == len(set(n)), path
    n = {p["name"] for p in app.openapi()["paths"]["/api/flows"]["get"]["parameters"]}; assert {"ip", "src_ip", "dst_ip", "port", "protocol", "label"} <= n
