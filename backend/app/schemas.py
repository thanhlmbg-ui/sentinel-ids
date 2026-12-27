"""Hợp đồng dữ liệu của API. frontend/src/lib/types.ts phản chiếu file này."""
from datetime import datetime
from typing import Any, Generic, Literal, TypeVar
from pydantic import BaseModel, ConfigDict, Field, model_validator
T = TypeVar("T")
Severity = Literal["Critical", "High", "Medium", "Low"]; AlertStatus = Literal["NEW", "INVESTIGATING", "RESOLVED", "FALSE_POSITIVE"]
ReportType = Literal["ANALYSIS", "ALERTS", "ATTACKS", "MODELS"]; RoleName = Literal["ADMIN", "ANALYST"]
class O(BaseModel): model_config = ConfigDict(from_attributes=True)
class In(BaseModel): model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
class Page(BaseModel, Generic[T]): items: list[T]; total: int; page: int; page_size: int
class ErrorBody(BaseModel): code: str; message: str; details: dict[str, Any] = {}

class LoginIn(BaseModel): username: str = Field(min_length=1, max_length=50); password: str = Field(min_length=1, max_length=200)
class UserOut(O):
    id: int; username: str; full_name: str; email: str | None; role: str; is_active: bool; is_approved: bool; must_change_password: bool; last_login_at: datetime | None; created_at: datetime
class SessionOut(BaseModel): user: UserOut; csrf_token: str; expires_at: datetime
class PasswordIn(BaseModel): current_password: str = Field(max_length=200); new_password: str = Field(max_length=200)
class ProfileIn(In): full_name: str = Field("", max_length=120); email: str | None = Field(None, max_length=200, pattern=r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
USERNAME = Field(min_length=3, max_length=50, pattern=r"^[A-Za-z0-9._-]+$")
class RegisterIn(In):
    """Không có trường vai trò: extra="forbid" từ chối mọi cố gắng tự đặt quyền."""
    username: str = USERNAME; full_name: str = Field(min_length=1, max_length=120); email: str = Field(max_length=200, pattern=r"^[^@\s]+@[^@\s]+\.[^@\s]+$"); password: str = Field(max_length=200)
class RegisterOut(BaseModel): username: str; is_approved: bool
class RegistrationInfo(BaseModel): enabled: bool; approval_required: bool
class StorageOut(BaseModel): used_bytes: int; quota_bytes: int | None
class UserCreate(ProfileIn): username: str = Field(min_length=3, max_length=50, pattern=r"^[A-Za-z0-9._-]+$"); role: RoleName = "ANALYST"
class UserUpdate(ProfileIn): role: RoleName; is_active: bool; is_approved: bool | None = None
class TempPassword(BaseModel): user: UserOut; temporary_password: str

class FileOut(O): id: str; original_name: str; format: str; size_bytes: int; sha256: str; inspection: dict; created_at: datetime
class AnalysisIn(In): file_id: str = Field(max_length=32); normalize_padding: bool = False
class JobOut(O):
    id: int; analysis_id: str; attempt: int; status: str; failed_stage: str | None; message: str; done_units: int | None; total_units: int | None; cancel_requested: bool; error_code: str | None; error_message: str | None; error_details: dict | None; created_at: datetime; started_at: datetime | None; finished_at: datetime | None
class EventOut(O): at: datetime; stage: str; level: str; message: str
class AnalysisOut(O):
    id: str; owner: str; file: FileOut; mode: str; primary_model: str; normalize_padding: bool; anomaly_alerts: bool; status: str; semantic_status: str; extractor_version: str | None; created_at: datetime; started_at: datetime | None; finished_at: datetime | None; elapsed_s: float | None
    packet_count: int | None; packets_skipped: int | None; packets_not_in_flows: int | None; flow_count: int | None; benign_count: int | None; attack_count: int | None; anomaly_count: int | None; alert_count: int | None; warnings: list; job: JobOut | None = None
class RunOut(BaseModel): model: str; role: str; rows: int; load_s: float; predict_s: float; label_counts: dict[str, int]
class AnalysisDetail(AnalysisOut): summary: dict; severity_snapshot: dict[str, str]; runs: list[RunOut]

class FlowOut(O):
    id: int; analysis_id: str; seq: int; ext_flow_id: str | None; src_ip: str | None; dst_ip: str | None; src_port: int | None; dst_port: int; protocol: int | None; started_at: datetime | None; timestamp_raw: str | None; duration_us: int; fwd_packets: int; bwd_packets: int; bytes_per_s: float; packets_per_s: float; primary_label: str | None; is_anomaly: bool | None
class PredictionOut(BaseModel): model: str; role: str; label: str; confidence: float | None; anomaly_score: float | None
class FeatureValue(BaseModel): index: int; name: str; unit: str; raw: float | str | None; processed: float; imputed: bool; true_meaning: str | None
class FlowDetail(FlowOut): predictions: list[PredictionOut]; features: list[FeatureValue]; alert_id: int | None; primary_model: str; detected_at: datetime | None
class PredictionRow(BaseModel): flow: FlowOut; predictions: list[PredictionOut]; detected_at: datetime | None; primary_model: str

class AlertOut(BaseModel):
    id: int; analysis_id: str; type: str; model: str; label: str; severity: str; confidence: float | None; anomaly_score: float | None; status: str; detected_at: datetime; acknowledged_at: datetime | None; updated_at: datetime; flow: FlowOut
class NoteOut(BaseModel): id: int; user: str; body: str; created_at: datetime
class HistoryOut(BaseModel): id: int; user: str; old_status: str; new_status: str; created_at: datetime
class AlertDetail(AlertOut): acknowledged_by: str | None; notes: list[NoteOut]; history: list[HistoryOut]; flow_detail: FlowDetail; guidance: list[str]; severity_source: str = "Quy tắc nghiệp vụ (severity_rules), không phải đầu ra mô hình"
class AlertUpdate(In): status: AlertStatus | None = None; note: str | None = Field(None, min_length=1, max_length=2000)
class AlertBulk(In): ids: list[int] = Field(min_length=1, max_length=500); status: AlertStatus
class SeverityIn(In): rules: dict[str, Severity]
class ReportIn(In):
    type: ReportType; format: Literal["pdf", "csv"] = "pdf"; analysis_id: str | None = None; date_from: datetime | None = None; date_to: datetime | None = None; severity: Severity | None = None; model: str | None = Field(None, max_length=40); label: str | None = Field(None, max_length=40)
    @model_validator(mode="after")
    def _model_only_for_analytics(self):
        if self.model and self.type != "MODELS": raise ValueError("Bộ lọc mô hình chỉ dùng cho báo cáo hiệu suất mô hình.")
        return self
class ReportOut(O): id: int; type: str; format: str; title: str; filters: dict; size_bytes: int; created_at: datetime; owner: str
class AuditOut(O): id: int; at: datetime; username: str; action: str; object_type: str | None; object_id: str | None; client_ip: str | None; details: dict
