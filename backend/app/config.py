from functools import lru_cache
from typing import Literal
from pathlib import Path
from pydantic_settings import BaseSettings, SettingsConfigDict

ROOT = Path(__file__).resolve().parents[2]

class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="SENTINEL_", env_file=ROOT / ".env", extra="ignore")
    host: str = "127.0.0.1"
    port: int = 8000
    storage_dir: Path = Path("storage")
    database_url: str = ""
    session_hours: int = 12
    cookie_secure: bool = False
    allowed_hosts: list[str] = ["127.0.0.1", "localhost"]
    cors_origins: list[str] = []
    run_worker: bool = True
    # --- Triển khai Cloud (deploy/). Mặc định giữ nguyên cách chạy trên máy cá nhân. ---
    registration_enabled: bool = True
    registration_approval: bool = False        # True: tài khoản tự đăng ký phải được Admin duyệt mới tải file và phân tích
    client_ip_header: str = ""                 # ví dụ X-Real-IP. Chỉ đặt khi proxy phía trước luôn ghi đè header này
    docs_public: bool = True                   # False: tài liệu API cần đăng nhập
    sandbox: Literal["off", "required"] = "off"   # required: chỉ nhận file tùy ý khi cơ chế cách ly tự kiểm tra đạt
    config_defaults: dict[str, int | bool | str] = {}   # giá trị ban đầu của SystemConfig
    config_caps: dict[str, int] = {}           # mức trần mà quản trị viên không vượt được trên giao diện
    user_quota_mb: int = 0                     # 0 = không giới hạn
    user_active_jobs: int = 0                  # 0 = không giới hạn
    min_free_mb: int = 1024                    # luôn chừa lại trên đĩa khi nhận file
    backup_hours: int = 0                      # 0 = không tự sao lưu database
    unused_upload_hours: int = 0               # 0 = không tự xóa file chưa phân tích
    job_memory_mb: int = 3072
    bootstrap_admins: dict[str, str | None] = {}   # {tên: băm Argon2id} tạo nếu chưa có; {tên: null} khóa tài khoản

    @property
    def storage(self) -> Path:
        return self.storage_dir if self.storage_dir.is_absolute() else ROOT / self.storage_dir
    @property
    def db_dir(self) -> Path:
        """Thư mục chứa file SQLite (kèm -wal, -shm)."""
        return Path(self.db_url.removeprefix("sqlite:///")).parent
    @property
    def db_url(self) -> str:
        return self.database_url or f"sqlite:///{(self.storage / 'sentinel.db').as_posix()}"

@lru_cache
def get_settings() -> Settings:
    s = Settings()
    for d in ("uploads", "analyses", "reports"): (s.storage / d).mkdir(parents=True, exist_ok=True)
    if s.db_url.startswith("sqlite"): s.db_dir.mkdir(parents=True, exist_ok=True)
    return s
