from fastapi import APIRouter, Depends, Request, Response
from sqlalchemy import delete, select
from sqlalchemy.exc import IntegrityError
from ..config import get_settings
from ..db import now
from ..errors import ApiError
from ..models import Role, User, UserSession
from ..schemas import LoginIn, PasswordIn, ProfileIn, RegisterIn, RegisterOut, RegistrationInfo, SessionOut, StorageOut, UserOut
from ..security import COOKIE, audit, check_password_policy, client_ip, create_session, current_session, hash_password, login_ip_limit, login_user_limit, register_all_limit, register_ip_limit, verify_password
from ..services.analyses import storage_used
from .common import DB, Me, check_email, user_out
router = APIRouter(prefix="/auth", tags=["auth"])
out = lambda s, u: SessionOut(user=user_out(u), csrf_token=s.csrf_token, expires_at=s.expires_at)
def set_cookie(r: Response, t: str): c = get_settings(); r.set_cookie(COOKIE, t, max_age=c.session_hours * 3600, httponly=True, samesite="strict", secure=c.cookie_secure, path="/api")

@router.post("/login")
def login(b: LoginIn, request: Request, response: Response, db: DB) -> SessionOut:
    ip = client_ip(request) or "?"; key = b.username.strip().lower(); acc = f"{key}|{ip}"; login_ip_limit.check(ip); login_user_limit.check(acc)
    u = db.scalar(select(User).where(User.username == key))
    if not verify_password(u.password_hash if u else None, b.password) or not u.is_active:
        login_ip_limit.hit(ip); login_user_limit.hit(acc); audit(db, request, None, "LOGIN_FAILED", username=key); db.commit(); raise ApiError(401, "BAD_CREDENTIALS", "Tên đăng nhập hoặc mật khẩu không đúng.")
    login_user_limit.reset(acc); db.execute(delete(UserSession).where(UserSession.expires_at < now())); t, s = create_session(db, u); u.last_login_at = now(); audit(db, request, u, "LOGIN"); db.commit(); set_cookie(response, t); return out(s, u)

@router.get("/registration")
def registration() -> RegistrationInfo: c = get_settings(); return RegistrationInfo(enabled=c.registration_enabled, approval_required=c.registration_approval)

@router.post("/register", status_code=201)
def register(b: RegisterIn, request: Request, db: DB) -> RegisterOut:
    """Tài khoản tự đăng ký luôn là Analyst. Không tạo phiên: người dùng đăng nhập sau khi đăng ký."""
    c = get_settings(); ip = client_ip(request) or "?"
    if not c.registration_enabled: raise ApiError(403, "REGISTRATION_CLOSED", "Hệ thống đang tắt đăng ký. Hãy liên hệ quản trị viên.")
    register_ip_limit.check(ip); register_all_limit.check("all"); register_ip_limit.hit(ip); name = b.username.lower(); check_password_policy(b.password, name)
    taken = ApiError(409, "USERNAME_TAKEN", "Tên đăng nhập đã tồn tại.", {"field": "username"})
    if db.scalar(select(User.id).where(User.username == name)): raise taken
    email = check_email(db, b.email); u = User(username=name, full_name=b.full_name, email=email, role=db.scalar(select(Role).where(Role.name == "ANALYST")), password_hash=hash_password(b.password), is_approved=not c.registration_approval); db.add(u)
    try: db.flush()
    except IntegrityError:          # hai yêu cầu cùng lúc
        db.rollback(); check_email(db, email); raise taken
    register_all_limit.hit("all"); audit(db, request, u, "REGISTERED", ("user", u.id)); db.commit(); return RegisterOut(username=u.username, is_approved=u.is_approved)

@router.get("/storage")
def storage(db: DB, me: Me) -> StorageOut: q = get_settings().user_quota_mb; return StorageOut(used_bytes=storage_used(db, me.id), quota_bytes=q << 20 if q else None)

@router.get("/me")
def me(s: UserSession = Depends(current_session)) -> SessionOut: return out(s, s.user)

@router.post("/logout", status_code=204)
def logout(request: Request, response: Response, db: DB, s: UserSession = Depends(current_session)):
    audit(db, request, s.user, "LOGOUT"); db.delete(db.merge(s)); db.commit(); response.delete_cookie(COOKIE, path="/api")

@router.post("/password")
def change_password(b: PasswordIn, request: Request, response: Response, db: DB, s: UserSession = Depends(current_session)) -> SessionOut:
    u = db.get(User, s.user_id); k = f"pw:{u.id}"; login_user_limit.check(k)
    if not verify_password(u.password_hash, b.current_password): login_user_limit.hit(k); raise ApiError(400, "BAD_CREDENTIALS", "Mật khẩu hiện tại không đúng.")
    if b.new_password == b.current_password: raise ApiError(422, "WEAK_PASSWORD", "Mật khẩu mới phải khác mật khẩu hiện tại.")
    check_password_policy(b.new_password, u.username); u.password_hash = hash_password(b.new_password); u.must_change_password = False
    db.execute(delete(UserSession).where(UserSession.user_id == u.id)); t, n = create_session(db, u); audit(db, request, u, "PASSWORD_CHANGED"); db.commit(); set_cookie(response, t); return out(n, u)

@router.patch("/profile")
def profile(b: ProfileIn, db: DB, me: Me) -> UserOut: me.full_name, me.email = b.full_name, check_email(db, b.email, me.id); db.commit(); return user_out(me)
