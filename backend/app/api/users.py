from fastapi import APIRouter, Request
from sqlalchemy import delete, func, or_, select
from sqlalchemy.exc import IntegrityError
from ..errors import ApiError, not_found
from ..models import Role, User, UserSession
from ..schemas import Page, TempPassword, UserCreate, UserOut, UserUpdate
from ..security import audit, hash_password, temp_password
from .common import DB, P, Admin, check_email, contains, page, paginate, user_out
router = APIRouter(prefix="/users", tags=["users"])
def get(db, uid):
    if not (u := db.get(User, uid)): raise not_found("Tài khoản")
    return u
role = lambda db, n: db.scalar(select(Role).where(Role.name == n))

@router.get("")
def list_users(db: DB, _: Admin, p: P, q: str | None = None, pending: bool = False) -> Page[UserOut]:
    s = select(User)
    if pending: s = s.where(User.is_approved.is_(False), User.is_active)
    if q: s = s.where(or_(contains(User.username, q), contains(User.full_name, q)))
    r, n = paginate(db, s, p, (User.is_approved, User.username)); return page([user_out(u) for u in r], n, p)

@router.post("", status_code=201)
def create(b: UserCreate, request: Request, db: DB, me: Admin) -> TempPassword:
    name = b.username.lower()
    if db.scalar(select(User.id).where(User.username == name)): raise ApiError(409, "USERNAME_TAKEN", "Tên đăng nhập đã tồn tại.")
    pw = temp_password(); u = User(username=name, full_name=b.full_name, email=check_email(db, b.email), role=role(db, b.role), password_hash=hash_password(pw), must_change_password=True); db.add(u)
    try: db.flush()
    except IntegrityError: db.rollback(); raise ApiError(409, "USERNAME_TAKEN", "Tên đăng nhập đã tồn tại.")      # hai yêu cầu cùng lúc
    audit(db, request, me, "USER_CREATED", ("user", u.id), role=b.role); db.commit(); return TempPassword(user=user_out(u), temporary_password=pw)

@router.patch("/{uid}")
def update(uid: int, b: UserUpdate, request: Request, db: DB, me: Admin) -> UserOut:
    u = get(db, uid)
    if u.role.name == "ADMIN" and u.is_active and (b.role != "ADMIN" or not b.is_active):
        if u.id == me.id: raise ApiError(409, "SELF_LOCKOUT", "Không thể tự hạ quyền hoặc khóa tài khoản của chính mình.")
        if db.scalar(select(func.count()).select_from(User).join(Role).where(Role.name == "ADMIN", User.is_active)) <= 1: raise ApiError(409, "LAST_ADMIN", "Cần ít nhất một quản trị viên hoạt động.")
    ok = b.role == "ADMIN" or (u.is_approved if b.is_approved is None else b.is_approved); newly = ok and not u.is_approved
    u.full_name, u.email, u.is_active, u.role, u.is_approved = b.full_name, check_email(db, b.email, u.id), b.is_active, role(db, b.role), ok
    if not b.is_active: db.execute(delete(UserSession).where(UserSession.user_id == u.id))
    audit(db, request, me, "USER_UPDATED", ("user", u.id), role=b.role, is_active=b.is_active, is_approved=ok)
    if newly: audit(db, request, me, "USER_APPROVED", ("user", u.id))
    db.commit(); return user_out(u)

@router.post("/{uid}/reset-password")
def reset(uid: int, request: Request, db: DB, me: Admin) -> TempPassword:
    u = get(db, uid)
    if u.id == me.id: raise ApiError(409, "USE_CHANGE_PASSWORD", "Hãy dùng chức năng đổi mật khẩu cho tài khoản của bạn.")
    pw = temp_password(); u.password_hash = hash_password(pw); u.must_change_password = True; db.execute(delete(UserSession).where(UserSession.user_id == u.id)); audit(db, request, me, "PASSWORD_RESET", ("user", u.id)); db.commit(); return TempPassword(user=user_out(u), temporary_password=pw)
