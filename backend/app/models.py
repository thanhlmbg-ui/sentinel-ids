"""Lược đồ dữ liệu. Xem docs/ERD.md."""
from datetime import datetime
from sqlalchemy import JSON, BigInteger, CheckConstraint, ForeignKey, Index, Integer, String, Text, UniqueConstraint, func, text
from sqlalchemy.orm import Mapped, mapped_column, relationship
from .db import Base, now

BigId = BigInteger().with_variant(Integer, "sqlite")
STAGES = ["QUEUED", "VALIDATING", "CONVERTING", "EXTRACTING", "MAPPING", "PREPROCESSING", "PREDICTING", "GENERATING_ALERTS", "COMPLETED"]
TERMINAL = ("COMPLETED", "FAILED", "CANCELLED")
SEVERITIES = ["Critical", "High", "Medium", "Low"]
ALERT_STATUSES = ["NEW", "INVESTIGATING", "RESOLVED", "FALSE_POSITIVE"]
DEPLOYED_MODEL = "Random Forest"      # mô hình duy nhất dùng cho phân tích mới
# Chế độ của phân tích. Từ bản 1.1 chỉ tạo mới "RF"; các giá trị khác giữ lại để đọc dữ liệu lịch sử.
MODES = {"RF": ["Random Forest"], "DT": ["Decision Tree"], "RF_IF": ["Random Forest", "Isolation Forest"], "COMPARE": ["Random Forest", "Decision Tree", "Logistic Regression", "Isolation Forest"]}
_in = lambda col, vals: f"{col} IN ({', '.join(repr(v) for v in vals)})"
NO_REUSE = {"sqlite_autoincrement": True}      # ID đã xóa không cấp lại: worker, nhật ký và báo cáo tham chiếu theo ID
cascade = lambda t: ForeignKey(t, ondelete="CASCADE")

class Stamped:
    created_at: Mapped[datetime] = mapped_column(default=now)
    updated_at: Mapped[datetime] = mapped_column(default=now, onupdate=now)

class Role(Base):
    __tablename__ = "roles"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(20), unique=True)
    description: Mapped[str] = mapped_column(String(200), default="")

class User(Stamped, Base):
    __tablename__ = "users"
    __table_args__ = (Index("uq_users_email_lower", func.lower(text("email")), unique=True), NO_REUSE)
    id: Mapped[int] = mapped_column(primary_key=True)
    username: Mapped[str] = mapped_column(String(50), unique=True)
    full_name: Mapped[str] = mapped_column(String(120), default="")
    email: Mapped[str | None] = mapped_column(String(200))
    password_hash: Mapped[str] = mapped_column(String(200))
    role_id: Mapped[int] = mapped_column(ForeignKey("roles.id", ondelete="RESTRICT"))
    is_active: Mapped[bool] = mapped_column(default=True)
    must_change_password: Mapped[bool] = mapped_column(default=False)
    is_approved: Mapped[bool] = mapped_column(default=True, server_default="1")      # False: tự đăng ký, chờ Admin duyệt
    last_login_at: Mapped[datetime | None]
    notifications_seen_at: Mapped[datetime | None]
    role: Mapped[Role] = relationship(lazy="joined")

class UserSession(Base):
    __tablename__ = "sessions"
    id: Mapped[int] = mapped_column(primary_key=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    csrf_token: Mapped[str] = mapped_column(String(64))
    user_id: Mapped[int] = mapped_column(cascade("users.id"), index=True)
    created_at: Mapped[datetime] = mapped_column(default=now)
    expires_at: Mapped[datetime] = mapped_column(index=True)
    user: Mapped[User] = relationship(lazy="joined")

class UploadedFile(Base):
    __tablename__ = "uploaded_files"
    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    owner_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="RESTRICT"), index=True)
    original_name: Mapped[str] = mapped_column(String(255))
    stored_path: Mapped[str] = mapped_column(String(200))
    format: Mapped[str] = mapped_column(String(10))
    size_bytes: Mapped[int] = mapped_column(BigInteger)
    sha256: Mapped[str] = mapped_column(String(64), index=True)
    inspection: Mapped[dict] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(default=now)

class Analysis(Stamped, Base):
    __tablename__ = "analyses"
    __table_args__ = (CheckConstraint(_in("mode", MODES), name="mode"), CheckConstraint(_in("status", STAGES + ["FAILED", "CANCELLED"]), name="status"), Index(None, "owner_id", "created_at"), Index(None, "status", "finished_at"))
    id: Mapped[str] = mapped_column(String(30), primary_key=True)
    owner_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="RESTRICT"))
    file_id: Mapped[str] = mapped_column(ForeignKey("uploaded_files.id", ondelete="RESTRICT"), index=True)
    mode: Mapped[str] = mapped_column(String(10), default="RF")
    primary_model: Mapped[str] = mapped_column(String(40), default=DEPLOYED_MODEL)
    normalize_padding: Mapped[bool] = mapped_column(default=False)
    anomaly_alerts: Mapped[bool] = mapped_column(default=False)      # chỉ còn ý nghĩa với dữ liệu lịch sử
    severity_snapshot: Mapped[dict] = mapped_column(JSON, default=dict)
    status: Mapped[str] = mapped_column(String(20), default="QUEUED")
    semantic_status: Mapped[str] = mapped_column(String(20), default="UNVERIFIED")
    extractor_version: Mapped[str | None] = mapped_column(String(60))
    started_at: Mapped[datetime | None]
    finished_at: Mapped[datetime | None]
    elapsed_s: Mapped[float | None]
    packet_count: Mapped[int | None]
    packets_skipped: Mapped[int | None]
    packets_not_in_flows: Mapped[int | None]
    flow_count: Mapped[int | None]
    benign_count: Mapped[int | None]
    attack_count: Mapped[int | None]
    anomaly_count: Mapped[int | None]
    alert_count: Mapped[int | None]
    summary: Mapped[dict] = mapped_column(JSON, default=dict)
    warnings: Mapped[list] = mapped_column(JSON, default=list)
    file: Mapped[UploadedFile] = relationship(lazy="joined")
    owner: Mapped[User] = relationship(lazy="joined")
    jobs: Mapped[list["ProcessingJob"]] = relationship(order_by="ProcessingJob.attempt", passive_deletes=True)
    def use_deployed_model(self) -> bool:
        """Đưa phân tích chưa có kết quả (đang chờ, hoặc chạy lại) về mô hình đang triển khai. Trả True nếu trước đó dùng chế độ cũ."""
        old = self.mode != "RF"; self.mode, self.primary_model, self.anomaly_alerts = "RF", DEPLOYED_MODEL, False; return old

class ProcessingJob(Base):
    __tablename__ = "processing_jobs"
    __table_args__ = (UniqueConstraint("analysis_id", "attempt"), Index(None, "status", "created_at"), NO_REUSE)
    id: Mapped[int] = mapped_column(primary_key=True)
    analysis_id: Mapped[str] = mapped_column(cascade("analyses.id"))
    attempt: Mapped[int] = mapped_column(default=1)
    status: Mapped[str] = mapped_column(String(20), default="QUEUED")
    failed_stage: Mapped[str | None] = mapped_column(String(20))
    message: Mapped[str] = mapped_column(String(300), default="")
    done_units: Mapped[int | None] = mapped_column(BigInteger)
    total_units: Mapped[int | None] = mapped_column(BigInteger)
    cancel_requested: Mapped[bool] = mapped_column(default=False)
    worker_pid: Mapped[int | None]
    error_code: Mapped[str | None] = mapped_column(String(60))
    error_message: Mapped[str | None] = mapped_column(String(500))
    error_details: Mapped[dict | None] = mapped_column(JSON)
    created_at: Mapped[datetime] = mapped_column(default=now)
    started_at: Mapped[datetime | None]
    finished_at: Mapped[datetime | None]

class JobEvent(Base):
    __tablename__ = "job_events"
    id: Mapped[int] = mapped_column(primary_key=True)
    job_id: Mapped[int] = mapped_column(cascade("processing_jobs.id"), index=True)
    at: Mapped[datetime] = mapped_column(default=now)
    stage: Mapped[str] = mapped_column(String(20))
    level: Mapped[str] = mapped_column(String(10), default="INFO")
    message: Mapped[str] = mapped_column(String(500))

class ModelEntry(Base):
    __tablename__ = "model_registry"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(40), unique=True)
    kind: Mapped[str] = mapped_column(String(20))
    path: Mapped[str] = mapped_column(String(200))
    sha256: Mapped[str] = mapped_column(String(64))
    sklearn_version: Mapped[str] = mapped_column(String(20))
    created_at: Mapped[datetime] = mapped_column(default=now)

class ModelRun(Base):
    __tablename__ = "analysis_model_runs"
    __table_args__ = (UniqueConstraint("analysis_id", "model_id"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    analysis_id: Mapped[str] = mapped_column(cascade("analyses.id"))
    model_id: Mapped[int] = mapped_column(ForeignKey("model_registry.id", ondelete="RESTRICT"))
    role: Mapped[str] = mapped_column(String(15))            # PRIMARY | SUPPLEMENTARY | COMPARISON
    rows: Mapped[int]
    load_s: Mapped[float]
    predict_s: Mapped[float]
    label_counts: Mapped[dict] = mapped_column(JSON)
    created_at: Mapped[datetime] = mapped_column(default=now)
    model: Mapped[ModelEntry] = relationship(lazy="joined")

class NetworkFlow(Base):
    """ID nội bộ do hệ thống cấp, không tái sử dụng. ext_flow_id (5-tuple) có thể trùng vì một kết nối tách thành nhiều flow."""
    __tablename__ = "network_flows"
    __table_args__ = (UniqueConstraint("analysis_id", "seq"), Index(None, "analysis_id", "primary_label"), Index(None, "src_ip"), Index(None, "dst_ip"))
    id: Mapped[int] = mapped_column(BigId, primary_key=True, autoincrement=False)
    analysis_id: Mapped[str] = mapped_column(cascade("analyses.id"))
    seq: Mapped[int]
    ext_flow_id: Mapped[str | None] = mapped_column(String(120))
    src_ip: Mapped[str | None] = mapped_column(String(45))
    dst_ip: Mapped[str | None] = mapped_column(String(45))
    src_port: Mapped[int | None]
    dst_port: Mapped[int]
    protocol: Mapped[int | None]
    started_at: Mapped[datetime | None]
    timestamp_raw: Mapped[str | None] = mapped_column(String(40))
    duration_us: Mapped[int] = mapped_column(BigInteger)
    fwd_packets: Mapped[int]
    bwd_packets: Mapped[int]
    bytes_per_s: Mapped[float]
    packets_per_s: Mapped[float]
    primary_label: Mapped[str | None] = mapped_column(String(40))
    is_anomaly: Mapped[bool | None]

class Prediction(Base):
    __tablename__ = "predictions"
    __table_args__ = (UniqueConstraint("flow_id", "run_id"), Index(None, "run_id", "label"))
    id: Mapped[int] = mapped_column(BigId, primary_key=True)
    flow_id: Mapped[int] = mapped_column(cascade("network_flows.id"))
    run_id: Mapped[int] = mapped_column(cascade("analysis_model_runs.id"))
    label: Mapped[str] = mapped_column(String(40))
    confidence: Mapped[float | None]
    anomaly_score: Mapped[float | None]

class Alert(Stamped, Base):
    __tablename__ = "alerts"
    __table_args__ = (CheckConstraint(_in("severity", SEVERITIES), name="severity"), CheckConstraint(_in("status", ALERT_STATUSES), name="status"), Index(None, "analysis_id", "severity"), Index(None, "status", "severity"), Index(None, "detected_at"), NO_REUSE)
    id: Mapped[int] = mapped_column(primary_key=True)
    analysis_id: Mapped[str] = mapped_column(cascade("analyses.id"))
    flow_id: Mapped[int] = mapped_column(cascade("network_flows.id"), unique=True)   # tối đa 1 cảnh báo cho 1 flow
    model_id: Mapped[int] = mapped_column(ForeignKey("model_registry.id", ondelete="RESTRICT"))
    type: Mapped[str] = mapped_column(String(20))            # SUSPECTED_ATTACK | ANOMALY_SIGNAL
    label: Mapped[str] = mapped_column(String(40), index=True)
    severity: Mapped[str] = mapped_column(String(10))
    confidence: Mapped[float | None]
    anomaly_score: Mapped[float | None]
    status: Mapped[str] = mapped_column(String(20), default="NEW")
    acknowledged_by: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    acknowledged_at: Mapped[datetime | None]
    detected_at: Mapped[datetime]
    flow: Mapped[NetworkFlow] = relationship()
    model: Mapped[ModelEntry] = relationship(lazy="joined")

class AlertNote(Base):
    __tablename__ = "alert_notes"
    id: Mapped[int] = mapped_column(primary_key=True)
    alert_id: Mapped[int] = mapped_column(cascade("alerts.id"), index=True)
    user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    body: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(default=now)
    user: Mapped[User | None] = relationship()

class AlertStatusHistory(Base):
    __tablename__ = "alert_status_history"
    id: Mapped[int] = mapped_column(primary_key=True)
    alert_id: Mapped[int] = mapped_column(cascade("alerts.id"), index=True)
    user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    old_status: Mapped[str] = mapped_column(String(20))
    new_status: Mapped[str] = mapped_column(String(20))
    created_at: Mapped[datetime] = mapped_column(default=now)
    user: Mapped[User | None] = relationship()

class SeverityRule(Base):
    __tablename__ = "severity_rules"
    __table_args__ = (CheckConstraint(_in("severity", SEVERITIES), name="severity"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    label: Mapped[str] = mapped_column(String(40), unique=True)
    severity: Mapped[str] = mapped_column(String(10))
    updated_by: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    updated_at: Mapped[datetime] = mapped_column(default=now, onupdate=now)

class SystemSetting(Base):
    __tablename__ = "system_settings"
    key: Mapped[str] = mapped_column(String(60), primary_key=True)
    value: Mapped[object] = mapped_column(JSON)
    updated_at: Mapped[datetime] = mapped_column(default=now, onupdate=now)

class AuditLog(Base):
    __tablename__ = "audit_logs"
    id: Mapped[int] = mapped_column(primary_key=True)
    at: Mapped[datetime] = mapped_column(default=now, index=True)
    user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    username: Mapped[str] = mapped_column(String(50), default="")
    action: Mapped[str] = mapped_column(String(50), index=True)
    object_type: Mapped[str | None] = mapped_column(String(30))
    object_id: Mapped[str | None] = mapped_column(String(40))
    client_ip: Mapped[str | None] = mapped_column(String(45))
    details: Mapped[dict] = mapped_column(JSON, default=dict)

class Report(Base):
    __tablename__ = "reports"
    __table_args__ = NO_REUSE
    id: Mapped[int] = mapped_column(primary_key=True)
    owner_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="RESTRICT"), index=True)
    type: Mapped[str] = mapped_column(String(20))
    format: Mapped[str] = mapped_column(String(5))
    title: Mapped[str] = mapped_column(String(200))
    filters: Mapped[dict] = mapped_column(JSON, default=dict)
    stored_path: Mapped[str] = mapped_column(String(200))
    size_bytes: Mapped[int]
    created_at: Mapped[datetime] = mapped_column(default=now)
    owner: Mapped[User] = relationship(lazy="joined")
