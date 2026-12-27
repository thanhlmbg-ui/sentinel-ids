import hashlib, hmac, secrets, threading, time
from datetime import timedelta
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from fastapi import Depends, Request
from sqlalchemy import select
from sqlalchemy.orm import Session
from .config import get_settings
from .db import get_db, now
from .errors import ApiError
from .models import AuditLog, User, UserSession

COOKIE = "sentinel_session"
_ph = PasswordHasher()          # Argon2id
_dummy = _ph.hash(secrets.token_hex(16))
_slots = threading.BoundedSemaphore(2)      # mỗi phép băm dùng 64 MB; không để nhiều request cùng lúc làm hết RAM
def hash_password(pw: str) -> str:
    with _slots: return _ph.hash(pw)
sha = lambda t: hashlib.sha256(t.encode()).hexdigest()

def verify_password(h: str | None, pw: str) -> bool:
    """Luôn chạy một phép băm để thời gian phản hồi không lộ tài khoản có tồn tại hay không."""
    try:
        with _slots: return _ph.verify(h or _dummy, pw) and h is not None
    except (VerificationError, InvalidHashError): return False

def check_password_policy(pw: str, username: str):
    if len(pw) < 10 or username.lower() in pw.lower() or len(set(pw)) < 5:
        raise ApiError(422, "WEAK_PASSWORD", "Mật khẩu cần ít nhất 10 ký tự, không chứa tên đăng nhập và không lặp ký tự đơn giản.")

def temp_password() -> str: return secrets.token_urlsafe(12)

def create_session(db: Session, user: User) -> tuple[str, UserSession]:
    t = secrets.token_urlsafe(32); s = UserSession(token_hash=sha(t), csrf_token=secrets.token_urlsafe(24), user_id=user.id, expires_at=now() + timedelta(hours=get_settings().session_hours)); db.add(s); return t, s

def current_session(request: Request, db: Session = Depends(get_db)) -> UserSession:
    t = request.cookies.get(COOKIE)
    s = db.scalar(select(UserSession).where(UserSession.token_hash == sha(t))) if t else None
    if not s or s.expires_at < now() or not s.user.is_active: raise ApiError(401, "UNAUTHENTICATED", "Phiên đăng nhập không hợp lệ hoặc đã hết hạn.")
    if request.method not in ("GET", "HEAD", "OPTIONS") and not hmac.compare_digest(request.headers.get("x-csrf-token", "").encode(), s.csrf_token.encode()):
        raise ApiError(403, "CSRF", "Thiếu hoặc sai CSRF token.")
    return s

def current_user(s: UserSession = Depends(current_session)) -> User:
    if s.user.must_change_password: raise ApiError(403, "PASSWORD_CHANGE_REQUIRED", "Bạn cần đổi mật khẩu trước khi tiếp tục.")
    return s.user

def approved_user(u: User = Depends(current_user)) -> User:
    if not u.is_approved: raise ApiError(403, "ACCOUNT_PENDING", "Tài khoản đang chờ quản trị viên phê duyệt nên chưa tải file và chạy phân tích được.")
    return u

def admin_user(u: User = Depends(current_user)) -> User:
    if u.role.name != "ADMIN": raise ApiError(403, "FORBIDDEN", "Chức năng chỉ dành cho quản trị viên.")
    return u
is_admin = lambda u: u.role.name == "ADMIN"

class RateLimiter:
    """Cửa sổ trượt trong bộ nhớ; hệ thống chạy một tiến trình API."""
    def __init__(self, limit: int, window_s: int): self.limit, self.window, self.hits, self.lock = limit, window_s, {}, threading.Lock()
    def _live(self, k): return [t for t in self.hits.get(k, []) if t > time.monotonic() - self.window]
    def check(self, k):
        with self.lock:
            h = self._live(k)
            if len(h) >= self.limit:
                w = int(self.window - (time.monotonic() - h[0])) + 1
                raise ApiError(429, "RATE_LIMITED", f"Quá nhiều yêu cầu. Thử lại sau {w} giây.", headers={"Retry-After": str(w)})
    def hit(self, k):
        with self.lock:
            if len(self.hits) > 10000: self.hits = {a: b for a, b in self.hits.items() if self._live(a)}
            self.hits[k] = self._live(k) + [time.monotonic()]
    def reset(self, k):
        with self.lock: self.hits.pop(k, None)
login_user_limit, login_ip_limit, upload_limit, report_limit = RateLimiter(5, 300), RateLimiter(30, 300), RateLimiter(30, 600), RateLimiter(30, 600)

register_ip_limit, register_all_limit = RateLimiter(5, 3600), RateLimiter(60, 3600)

def client_ip(request: Request | None) -> str | None:
    """IP người dùng. Sau proxy thì lấy header mà proxy luôn ghi đè; không tin X-Forwarded-For vì người gửi tự đặt được."""
    if not request: return None
    h = get_settings().client_ip_header
    return ((request.headers.get(h, "").strip()[:45] if h else "") or (request.client.host if request.client else None))

def audit(db: Session, request: Request | None, user: User | None, action: str, obj: tuple[str, object] | None = None, username: str = "", **details):
    db.add(AuditLog(user_id=user.id if user else None, username=(user.username if user else username)[:50], action=action, object_type=obj[0] if obj else None, object_id=str(obj[1])[:40] if obj else None,
        client_ip=client_ip(request), details=details))
