"""Đăng ký, phê duyệt, hạn mức, giới hạn máy chủ, sao lưu và phần cách ly kiểm được trên mọi hệ điều hành."""
import json, os, struct, subprocess, sys
import pytest
from sqlalchemy import select
import capture_factory as cf
from app import sandbox
from app.config import ROOT, get_settings
from app.db import SessionLocal
from app.models import AuditLog, UploadedFile, User
from app.pipeline import available_mb, extractor_heap_mb
from app.security import hash_password, register_all_limit, register_ip_limit
from conftest import PW, client
REG = {"username": "Dang.Ky", "full_name": "Đăng Ký", "email": "Dang.Ky@Example.com", "password": "Mat-khau-rieng-88"}
@pytest.fixture(autouse=True)
def _reg():
    for l in (register_ip_limit, register_all_limit): l.hits.clear()
@pytest.fixture
def cfg(monkeypatch):
    def put(**k):
        for a, v in k.items(): monkeypatch.setattr(get_settings(), a, v)
    return put
demo = lambda c: c.upload(ROOT / "demo/synthetic_portscan.pcap")

def test_register_login_and_no_self_admin(server):
    c = client(server); r = c.post("/api/auth/register", json=REG); assert r.status_code == 201 and r.json() == {"username": "dang.ky", "is_approved": True}, r.text
    assert "set-cookie" not in r.headers and c.get("/api/auth/me").status_code == 401
    u = c.login("dang.ky", REG["password"]).json()["user"]; assert u["role"] == "ANALYST" and u["email"] == "dang.ky@example.com"
    for bad in ({"role": "ADMIN"}, {"is_approved": True}, {"role_id": 1}): assert client(server).post("/api/auth/register", json={**REG, "username": "leo.quyen", "email": "l@x.vn", **bad}).status_code == 422
    assert c.patch("/api/auth/profile", json={"full_name": "x", "role": "ADMIN"}).status_code == 422 and c.get("/api/users").status_code == 403
    with SessionLocal() as db: assert db.scalar(select(User.password_hash).where(User.username == "dang.ky")).startswith("$argon2id$") and db.scalar(select(AuditLog.id).where(AuditLog.action == "REGISTERED"))
def test_register_duplicates_and_policy(server, an):
    p = lambda **k: client(server).post("/api/auth/register", json={**REG, "username": "nguoi.khac", "email": "khac@example.com", **k})
    assert p(username="BINH").json()["code"] == "USERNAME_TAKEN"; assert p(email="DANG.KY@example.com").json()["code"] == "EMAIL_TAKEN"
    assert an.patch("/api/auth/profile", json={"full_name": "An", "email": "dang.ky@EXAMPLE.com"}).status_code == 409
    register_ip_limit.hits.clear(); assert p(password="nguoi.khac-123").json()["code"] == "WEAK_PASSWORD" and p(email="sai").status_code == 422 and p(username="có dấu").status_code == 422
def test_register_concurrent(server):
    from concurrent.futures import ThreadPoolExecutor
    cs = [client(server) for _ in range(4)]
    with ThreadPoolExecutor(4) as ex: rs = list(ex.map(lambda i: cs[i].post("/api/auth/register", json={**REG, "username": "song.song", "email": f"s{i}@x.vn"}), range(4)))
    assert sorted(r.status_code for r in rs) == [201, 409, 409, 409]
def test_register_rate_limit_and_closed(server, cfg):
    for i in range(6): r = client(server).post("/api/auth/register", json={**REG, "username": f"nhieu{i}", "email": f"n{i}@x.vn"})
    assert r.status_code == 429 and "retry-after" in r.headers
    register_ip_limit.hits.clear(); cfg(registration_enabled=False); assert client(server).post("/api/auth/register", json=REG).status_code == 403 and client(server).get("/api/auth/registration").json()["enabled"] is False
def test_approval(server, root, cfg):
    cfg(registration_approval=True); c = client(server); assert c.post("/api/auth/register", json={**REG, "username": "cho.duyet", "email": "cho@x.vn"}).json()["is_approved"] is False
    u = c.login("cho.duyet", REG["password"]).json()["user"]; assert not u["is_approved"] and c.get("/api/models").status_code == 200
    for r in (demo(c), c.post("/api/analyses/samples/portscan"), c.post("/api/analyses", json={"file_id": "x"}), c.post("/api/analyses/x/retry")): assert r.status_code == 403 and r.json()["code"] == "ACCOUNT_PENDING"
    assert [x["username"] for x in root.get("/api/users?pending=true").json()["items"]] == ["cho.duyet"]
    b = {"full_name": "C", "email": "cho@x.vn", "role": "ANALYST", "is_active": True}; assert root.patch(f"/api/users/{u['id']}", json=b).json()["is_approved"] is False
    assert root.patch(f"/api/users/{u['id']}", json={**b, "is_approved": True}).json()["is_approved"] and c.post("/api/analyses/samples/portscan").status_code == 201
def test_client_ip_header(server, cfg):
    cfg(client_ip_header="X-Real-IP"); c = client(server)
    for _ in range(5): c.post("/api/auth/login", json={"username": "binh", "password": "sai"}, headers={"X-Real-IP": "203.0.113.5"})
    f = lambda ip: c.post("/api/auth/login", json={"username": "binh", "password": PW}, headers={"X-Real-IP": ip, "X-Forwarded-For": "1.1.1.1"}).status_code
    assert f("203.0.113.5") == 429 and f("203.0.113.6") == 200          # người khác đoán sai không khóa được chủ tài khoản
    with SessionLocal() as db: assert db.scalar(select(AuditLog.client_ip).where(AuditLog.action == "LOGIN").order_by(AuditLog.id.desc()).limit(1)) == "203.0.113.6"
def test_quota_and_active_limit(server, an, cfg):
    cfg(user_quota_mb=1); assert an.upload(ROOT / "backend/app/assets/DejaVuSans.ttf", "a.pcap").status_code in (413, 415)
    r = an.post("/api/analyses/uploads", content=b"x" * (2 << 20), headers={"X-Filename": "a.pcap"}); assert r.json()["code"] == "QUOTA_EXCEEDED"; s = an.get("/api/auth/storage").json(); assert s["quota_bytes"] == 1 << 20
    cfg(user_quota_mb=0, user_active_jobs=1); f = an.post("/api/analyses/samples/portscan").json()["id"]; a = an.post("/api/analyses", json={"file_id": f}).json()["id"]; r = an.post("/api/analyses", json={"file_id": f}); assert r.status_code == 429 and r.json()["code"] == "TOO_MANY_JOBS"
    assert an.wait(a)["alert_count"] == 200 and an.get("/api/auth/storage").json()["used_bytes"] > s["used_bytes"]
def test_caps(root, an, cfg):
    cfg(config_caps={"upload_max_mb": 50}, config_defaults={"max_flows": 5000}); s = an.get("/api/settings").json(); assert s["config"]["upload_max_mb"] == 50 and s["caps"] == {"upload_max_mb": 50}
    assert root.put("/api/settings", json={**s["config"], "upload_max_mb": 51}).json()["code"] == "ABOVE_LIMIT"
def test_uploads_closed_without_isolation(an, cfg, monkeypatch):
    cfg(sandbox="required"); monkeypatch.setattr(sandbox, "_status", {"enforced": False}); r = demo(an); assert r.status_code == 503 and r.json()["code"] == "UPLOADS_CLOSED"
    assert an.get("/api/settings").json()["uploads_open"] is False and an.post("/api/analyses/samples/portscan").status_code == 201 and an.post("/api/analyses/samples/khac").status_code == 404
def test_purge_unused(an):
    from datetime import timedelta
    from app.services.analyses import purge_unused
    f = demo(an).json()["id"]
    with SessionLocal() as db:
        db.get(UploadedFile, f).created_at -= timedelta(hours=30); db.commit(); used = {a["file"]["id"] for a in an.get("/api/analyses").json()["items"]}
        assert purge_unused(db, 24) == 1 and not db.get(UploadedFile, f) and all(db.get(UploadedFile, u) for u in used)
def test_memory_follows_cgroup(tmp_path):
    for n, v in (("memory.max", "1073741824"), ("memory.current", "536870912"), ("memory.stat", "anon 1\ninactive_file 104857600")): (tmp_path / n).write_text(v)
    assert available_mb(tmp_path) == 612 and available_mb(tmp_path / "khong-co") > 612; assert extractor_heap_mb(100, 612) == 306 and extractor_heap_mb(100, 8000) == 768

def run_bpf(code: bytes, nr: int, arch=0xC000003E, arg0=0) -> int:
    ins = [struct.unpack_from("HBBI", code, i) for i in range(0, len(code), 8)]; data = {0: nr, 4: arch, 16: arg0}; pc = acc = 0
    while True:
        c, t, f, k = ins[pc]; pc += 1
        if c == 0x20: acc = data[k]
        elif c == 0x06: return k
        else: pc += t if {0x15: acc == k, 0x35: acc >= k, 0x45: bool(acc & k)}[c] else f
def test_seccomp_program():
    c = sandbox._filter(); eperm, allow = 0x50001, 0x7FFF0000
    for n, nr in sandbox.DENY.items(): assert run_bpf(c, nr) == eperm, n
    for nr in (0, 1, 2, 9, 59, 202, 257, 230): assert run_bpf(c, nr) == allow
    assert run_bpf(c, 41, arch=0x40000003) == 0x80000000 and run_bpf(c, 0x40000001) == eperm and run_bpf(c, 435) == 0x50026
    assert run_bpf(c, 56, arg0=0x003D0F00) == allow and run_bpf(c, 56, arg0=0x01200011) == allow and run_bpf(c, 56, arg0=0x10000011) == eperm

def cli(tmp, *a, **env):
    return subprocess.run([sys.executable, "-m", "app.cli", *a], cwd=ROOT / "backend", env={**os.environ, "SENTINEL_STORAGE_DIR": str(tmp), "PYTHONIOENCODING": "utf-8", **env}, capture_output=True, text=True, encoding="utf-8")
def test_backup_restore_and_bootstrap(tmp_path):
    h = hash_password(PW); b = {"SENTINEL_BOOTSTRAP_ADMINS": json.dumps({"admin": h, "phu": h})}
    assert cli(tmp_path, "init-db").returncode == 0 and "admin" in cli(tmp_path, "bootstrap", **b).stdout and cli(tmp_path, "bootstrap", **b).stdout == ""
    (tmp_path / "reports/a.pdf").write_bytes(b"goc"); assert cli(tmp_path, "backup").returncode == 0; f = next((tmp_path / "backups").glob("sentinel-*.tar.gz"))
    cli(tmp_path, "bootstrap", SENTINEL_BOOTSTRAP_ADMINS=json.dumps({"them": h, "phu": None})); (tmp_path / "reports/a.pdf").write_bytes(b"hong"); n = lambda: json.loads(cli(tmp_path, "status").stdout)["counts"]["users"]
    assert n() == 3 and cli(tmp_path, "restore", "--file", str(f)).returncode == 0 and n() == 3; assert "Đã khôi phục" in cli(tmp_path, "init-db").stdout and n() == 2 and (tmp_path / "reports/a.pdf").read_bytes() == b"goc"
    old = next((tmp_path / "backups").glob("before-restore-*")); assert (old / "sentinel.db").is_file() and (old / "reports/a.pdf").read_bytes() == b"hong"
    f.write_bytes(f.read_bytes()[:-200]); assert cli(tmp_path, "restore", "--file", str(f)).returncode == 1 and not (tmp_path / "restore").exists()
    assert cli(tmp_path, "bootstrap", SENTINEL_BOOTSTRAP_ADMINS='{"x": "mat-khau-tho"}').returncode != 0
def test_upgrade_from_1_1_keeps_users(tmp_path):
    env = {**os.environ, "SENTINEL_STORAGE_DIR": str(tmp_path), "PYTHONIOENCODING": "utf-8"}; al = lambda *a: subprocess.run([sys.executable, "-m", "alembic", *a], cwd=ROOT / "backend", env=env, capture_output=True, text=True, check=True)
    (tmp_path / "x").mkdir(); al("upgrade", "0001"); import sqlite3; d = sqlite3.connect(tmp_path / "sentinel.db"); d.execute("INSERT INTO roles(id,name,description) VALUES(1,'ADMIN','')"); d.execute("INSERT INTO users(id,username,full_name,email,password_hash,role_id,is_active,must_change_password,created_at,updated_at) VALUES(7,'cu','Cũ','A@b.vn','h',1,1,0,'2026-01-01','2026-01-01')"); d.commit(); old = d.execute("SELECT * FROM users").fetchall(); d.close()
    r = cli(tmp_path, "init-db"); assert r.returncode == 0 and "sao lưu database" in r.stdout, r.stdout + r.stderr; d = sqlite3.connect(tmp_path / "sentinel.db"); new = d.execute("SELECT * FROM users").fetchall(); d.close()
    assert [x[:-1] for x in new] == old and new[0][-1] == 1 and list((tmp_path / "backups").glob("*.tar.gz"))

def test_daily_backup(server, monkeypatch):
    from app import worker as W; from app.services import backup
    n = lambda: len(list(backup.folder().glob("sentinel-*.tar.gz"))); a = n(); W.worker.backup(); assert n() == a      # mặc định không tự sao lưu
    monkeypatch.setattr(get_settings(), "backup_hours", 24); W.worker.backup(); assert n() == a + 1; W.worker.backup(); assert n() == a + 1
