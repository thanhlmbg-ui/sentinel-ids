from collections.abc import Iterator
from datetime import datetime, timezone
from sqlalchemy import DateTime, MetaData, create_engine, event
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker
from sqlalchemy.types import TypeDecorator
from .config import get_settings

class UTCDateTime(TypeDecorator):
    """SQLite không lưu múi giờ: ghi UTC, đọc ra datetime có tzinfo=UTC."""
    impl = DateTime
    cache_ok = True
    def process_bind_param(self, v, dialect):
        return v.astimezone(timezone.utc).replace(tzinfo=None) if v is not None else None
    def process_result_value(self, v, dialect):
        return v.replace(tzinfo=timezone.utc) if v is not None else None

class Base(DeclarativeBase):
    metadata = MetaData(naming_convention={"ix": "ix_%(table_name)s_%(column_0_N_name)s", "uq": "uq_%(table_name)s_%(column_0_N_name)s",
        "ck": "ck_%(table_name)s_%(constraint_name)s", "fk": "fk_%(table_name)s_%(column_0_name)s", "pk": "pk_%(table_name)s"})
    type_annotation_map = {datetime: UTCDateTime}

def make_engine(url: str):
    e = create_engine(url, connect_args={"timeout": 30, "check_same_thread": False} if url.startswith("sqlite") else {})
    if url.startswith("sqlite"):
        @event.listens_for(e, "connect")
        def _pragma(c, _):
            for p in ("journal_mode=WAL", "synchronous=NORMAL", "foreign_keys=ON", "busy_timeout=30000", "cache_size=-65536", "temp_store=MEMORY"): c.execute(f"PRAGMA {p}")
    return e

engine = make_engine(get_settings().db_url)
SessionLocal = sessionmaker(engine, expire_on_commit=False)
now = lambda: datetime.now(timezone.utc)

def get_db() -> Iterator[Session]:
    with SessionLocal() as s: yield s
