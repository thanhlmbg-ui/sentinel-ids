"""python -m app.cli init-db | create-admin [--username U] [--generate] | reset-admin --username U | bootstrap | backup [--db-only] | restore --file F | status"""
import argparse, getpass, json, sqlite3, sys, tarfile
from pathlib import Path
from alembic import command
from alembic.config import Config
from alembic.script import ScriptDirectory
from sqlalchemy import delete, select
from .config import ROOT, get_settings
from .db import SessionLocal
from .errors import ApiError
from .models import Role, User, UserSession
from .security import check_password_policy, hash_password, temp_password
from .services import backup
from .services.settings import seed

def revision() -> str | None:
    c = sqlite3.connect(backup.db_file())
    try: return c.execute("SELECT version_num FROM alembic_version").fetchone()[0]
    except (sqlite3.OperationalError, TypeError): return None
    finally: c.close()
def bootstrap(db):
    """Tạo quản trị viên đầu tiên từ bản băm trong biến môi trường. Không bao giờ ghi đè tài khoản đã có; giá trị null khóa tài khoản."""
    for name, h in get_settings().bootstrap_admins.items():
        name = name.strip().lower(); u = db.scalar(select(User).where(User.username == name))
        if h is None:
            if u and u.is_active: u.is_active = False; db.execute(delete(UserSession).where(UserSession.user_id == u.id)); print(f"Đã khóa tài khoản {name}.")
        elif u is None:
            if not h.startswith("$argon2id$"): raise SystemExit("SENTINEL_BOOTSTRAP_ADMINS phải chứa bản băm Argon2id, không phải mật khẩu.")
            db.add(User(username=name, full_name="Quản trị viên", role=db.scalar(select(Role).where(Role.name == "ADMIN")), password_hash=h, must_change_password=True)); print(f"Đã tạo quản trị viên {name}; phải đổi mật khẩu khi đăng nhập.")
    db.commit()
def init_db():
    get_settings(); cfg = Config(str(ROOT / "backend/alembic.ini"))
    if get_settings().db_url.startswith("sqlite"):
        if keep := backup.apply_pending(): print(f"Đã khôi phục. Dữ liệu trước đó nằm trong {keep.name}.")
        if backup.db_file().is_file() and (v := revision()) and v != ScriptDirectory.from_config(cfg).get_current_head(): p = backup.create(db_only=True); print(f"Đã sao lưu database trước khi nâng cấp lược đồ: {p.name}")
    command.upgrade(cfg, "head")
    with SessionLocal() as db: seed(db)
def main():
    sys.stdout.reconfigure(encoding="utf-8"); p = argparse.ArgumentParser(); p.add_argument("cmd", choices=["init-db", "has-admin", "create-admin", "reset-admin", "bootstrap", "backup", "restore", "status"]); p.add_argument("--username", default="admin"); p.add_argument("--generate", action="store_true"); p.add_argument("--db-only", action="store_true"); p.add_argument("--file"); a = p.parse_args()
    if a.cmd == "init-db": init_db(); print("Database sẵn sàng."); return 0
    try:
        if a.cmd == "backup": f = backup.create(a.db_only); print(f"Đã sao lưu: {f} ({f.stat().st_size / 2**20:.1f} MB)"); return 0
        if a.cmd == "restore":
            if not a.file: print("Thiếu --file."); return 1
            i = backup.stage_restore(Path(a.file)); print(f"Bản sao lưu hợp lệ: {json.dumps(i['counts'])}. Khởi động lại website để áp dụng."); return 0
    except (ValueError, OSError, KeyError, tarfile.TarError, sqlite3.DatabaseError) as e: print(f"Không thực hiện được: {e}"); return 1
    if a.cmd == "status": print(json.dumps({"revision": revision(), "counts": backup.check(backup.db_file())})); return 0
    with SessionLocal() as db:
        if a.cmd == "bootstrap": bootstrap(db); return 0
        if a.cmd == "has-admin": return 0 if db.scalar(select(User.id).join(Role).where(Role.name == "ADMIN", User.is_active).limit(1)) else 1
        name = a.username.strip().lower(); u = db.scalar(select(User).where(User.username == name))
        if (u is None) == (a.cmd == "reset-admin"): print("Tài khoản không tồn tại." if u is None else "Tài khoản đã tồn tại. Dùng reset-admin để đặt lại mật khẩu."); return 1
        if a.generate: pw = temp_password()
        else:
            pw = getpass.getpass("Mật khẩu (ít nhất 10 ký tự): ")
            if pw != getpass.getpass("Nhập lại: "): print("Hai lần nhập không khớp."); return 1
            try: check_password_policy(pw, name)
            except ApiError as e: print(e.message); return 1
        u = u or User(username=name, full_name="Quản trị viên", role=db.scalar(select(Role).where(Role.name == "ADMIN"))); u.password_hash = hash_password(pw); u.must_change_password = a.generate; u.is_active = True; db.add(u); db.flush(); db.execute(delete(UserSession).where(UserSession.user_id == u.id)); db.commit()
        print(f"Tài khoản: {name}"); 
        if a.generate: print(f"Mật khẩu tạm (hệ thống yêu cầu đổi khi đăng nhập): {pw}")
    return 0
if __name__ == "__main__": sys.exit(main())
