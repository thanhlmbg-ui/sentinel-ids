"""Mỗi lần chạy pytest dùng kho lưu trữ tạm riêng; không đụng tới storage/ chính thức."""
import atexit, os, shutil, sys, tempfile, time
from pathlib import Path
from urllib.parse import quote
TMP = tempfile.mkdtemp(prefix="sentinel_test_"); os.environ["SENTINEL_STORAGE_DIR"] = TMP; os.environ.pop("SENTINEL_DATABASE_URL", None)
ROOT = Path(__file__).resolve().parents[2]; sys.path[:0] = [str(ROOT / "backend"), str(ROOT / "poc"), str(ROOT / "poc/tests")]
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from app.cli import init_db
from app.db import SessionLocal, engine
from app.main import app
from app.models import Role, User
from app.security import hash_password, login_ip_limit, login_user_limit, report_limit, upload_limit
import logging; logging.getLogger("httpx").setLevel(logging.WARNING)
PW = "Kiem-thu-2026!"
@atexit.register
def _clean(): engine.dispose(); shutil.rmtree(TMP, ignore_errors=True)

class Client(TestClient):
    csrf = ""
    def request(self, method, url, **k): k["headers"] = {"X-CSRF-Token": self.csrf, **(k.get("headers") or {})}; return super().request(method, url, **k)
    def login(self, u, p=PW): r = self.post("/api/auth/login", json={"username": u, "password": p}); self.csrf = r.json().get("csrf_token", ""); return r
    def upload(self, path, name=None):
        with open(path, "rb") as f: return self.post("/api/analyses/uploads", content=f.read(), headers={"X-Filename": quote(name or Path(path).name)})
    def start(self, path, name=None, **k):
        r = self.upload(path, name); assert r.status_code == 201, r.text; r = self.post("/api/analyses", json={"file_id": r.json()["id"], **k}); assert r.status_code == 202, r.text; return r.json()
    def wait(self, aid, timeout=120, until=("COMPLETED", "FAILED", "CANCELLED")):
        end = time.monotonic() + timeout; seen = []
        while time.monotonic() < end:
            a = self.get(f"/api/analyses/{aid}").json(); seen.append((a["status"], a["job"]["done_units"], a["job"]["total_units"]))
            if a["status"] in until: a["_seen"] = seen; return a
            time.sleep(.1)
        raise AssertionError(f"timeout: {seen[-1]}")
    def analyze(self, path, **k): return self.wait(self.start(path, **k)["id"])

def add_user(name, role="ANALYST", **k):
    with SessionLocal() as db: db.add(User(username=name, role=db.scalar(select(Role).where(Role.name == role)), password_hash=hash_password(PW), **k)); db.commit()
@pytest.fixture(scope="session")
def server():
    init_db()
    for n, r in (("root", "ADMIN"), ("an", "ANALYST"), ("binh", "ANALYST")): add_user(n, r)
    with TestClient(app, base_url="http://localhost") as c: yield c
@pytest.fixture(autouse=True)
def _limits():
    for l in (login_ip_limit, login_user_limit, report_limit, upload_limit): l.hits.clear()
def client(server, user=None):
    c = Client(app, base_url="http://localhost", raise_server_exceptions=False)
    if user: assert c.login(user).status_code == 200
    return c
@pytest.fixture(scope="session")
def root(server): return client(server, "root")
@pytest.fixture(scope="session")
def an(server): return client(server, "an")
@pytest.fixture(scope="session")
def binh(server): return client(server, "binh")
@pytest.fixture
def anon(server): return client(server)
SAMPLES = ROOT / "poc/samples"
def scan(path, n=120, pad=True):
    """PCAP tổng hợp kiểu quét cổng, chỉ ghi file."""
    import capture_factory as cf; p = []
    for i in range(n): t = cf.T0 + i * 1000; p += [(t, cf.tcp(cf.C, cf.S, 40000 + i, 1000 + i, "SYN", 29200, hdr=40, pad=pad)), (t + 47, cf.tcp(cf.S, cf.C, 1000 + i, 40000 + i, "RST+ACK", 0, pad=pad))]
    return cf.pcap(path, p)
