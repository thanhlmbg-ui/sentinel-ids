"""Cấu hình hệ thống (bảng system_settings) và dữ liệu khởi tạo."""
import json
from pydantic import BaseModel, ConfigDict, Field
from typing import Literal
from sqlalchemy import select
from sqlalchemy.orm import Session
from ..config import ROOT, get_settings
from ..errors import ApiError
from ..models import ModelEntry, Role, SeverityRule, SystemSetting

class SystemConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")
    normalize_padding_default: bool = False
    upload_max_mb: int = Field(500, ge=1, le=4096)
    processing_timeout_s: int = Field(1800, ge=30, le=21600)
    max_flows: int = Field(1_000_000, ge=1000, le=3_000_000)
    retention_days: int = Field(0, ge=0, le=3650)            # 0 = không tự xóa
    notify_min_severity: Literal["Critical", "High", "Medium", "Low"] = "High"

def get_config(db: Session) -> SystemConfig:
    known = SystemConfig.model_fields
    v = {**get_settings().config_defaults, **{s.key: s.value for s in db.scalars(select(SystemSetting)) if s.key in known}}
    for k, cap in get_settings().config_caps.items(): v[k] = min(v.get(k, cap), cap)
    return SystemConfig(**v)
def save_config(db: Session, c: SystemConfig):
    for k, cap in get_settings().config_caps.items():
        if getattr(c, k) > cap: raise ApiError(422, "ABOVE_LIMIT", f"Máy chủ này chỉ cho phép {k} tối đa {cap}.", {"field": k, "limit": cap})
    for k, v in c.model_dump().items(): db.merge(SystemSetting(key=k, value=v))

def severity_rules(db: Session) -> dict[str, str]:
    """14 nhãn tấn công. Dòng ANOMALY của bản cũ (nếu có) vẫn nằm trong bảng nhưng không còn được dùng."""
    return {r.label: r.severity for r in db.scalars(select(SeverityRule).where(SeverityRule.label != "ANOMALY").order_by(SeverityRule.label))}

def seed(db: Session):
    """Chạy được nhiều lần; không ghi đè giá trị quản trị viên đã đổi."""
    for n, d in (("ADMIN", "Quản trị hệ thống, người dùng và cấu hình"), ("ANALYST", "Phân tích dữ liệu và xử lý cảnh báo của mình")):
        if not db.scalar(select(Role).where(Role.name == n)): db.add(Role(name=n, description=d))
    cfg = ROOT / "poc/config"; r = json.loads((cfg / "severity_rules.json").read_text("utf-8")); have = severity_rules(db)
    for l, s in r["by_label"].items():
        if l not in have: db.add(SeverityRule(label=l, severity=s))
    reg = json.loads((cfg / "model_registry.json").read_text("utf-8"))
    for n, m in reg["models"].items():
        e = db.scalar(select(ModelEntry).where(ModelEntry.name == n)) or ModelEntry(name=n); e.kind, e.path, e.sha256, e.sklearn_version = m["type"], m["path"], m["sha256"], reg["sklearn_version"]; db.add(e)
    db.commit()
