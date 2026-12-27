/** Phản chiếu backend/app/schemas.py. */
export type Role = "ADMIN" | "ANALYST"
/** Phân tích mới luôn là "RF"; các giá trị khác chỉ có ở dữ liệu lịch sử. */
export type Mode = "RF" | "DT" | "RF_IF" | "COMPARE"
export type Severity = "Critical" | "High" | "Medium" | "Low"
export type AlertStatus = "NEW" | "INVESTIGATING" | "RESOLVED" | "FALSE_POSITIVE"
export type JobStatus = "QUEUED" | "VALIDATING" | "CONVERTING" | "EXTRACTING" | "MAPPING" | "PREPROCESSING" | "PREDICTING" | "GENERATING_ALERTS" | "COMPLETED" | "FAILED" | "CANCELLED"
export type ReportType = "ANALYSIS" | "ALERTS" | "ATTACKS" | "MODELS"
export interface Page<T> { items: T[]; total: number; page: number; page_size: number }
export interface User { id: number; username: string; full_name: string; email: string | null; role: Role; is_active: boolean; is_approved: boolean; must_change_password: boolean; last_login_at: string | null; created_at: string }
export interface RegistrationInfo { enabled: boolean; approval_required: boolean }
export interface StorageInfo { used_bytes: number; quota_bytes: number | null }
export interface SessionInfo { user: User; csrf_token: string; expires_at: string }
export interface TempPassword { user: User; temporary_password: string }
export interface Inspection {
  sample?: string
  kind: "csv" | "capture"; profile?: string; columns?: number; features_mapped?: number; has_ip?: boolean; metadata_available?: string[]; extension_mismatch?: boolean
  packets?: number; first_ts_us?: number; last_ts_us?: number; linktypes?: number[]; truncated_packets?: number; truncated_tail?: boolean; timestamp_backwards?: number; zero_timestamps?: number
}
export interface FileInfo { id: string; original_name: string; format: string; size_bytes: number; sha256: string; inspection: Inspection; created_at: string }
export interface Job {
  id: number; analysis_id: string; attempt: number; status: JobStatus; failed_stage: JobStatus | null; message: string; done_units: number | null; total_units: number | null; cancel_requested: boolean
  error_code: string | null; error_message: string | null; error_details: Record<string, unknown> | null; created_at: string; started_at: string | null; finished_at: string | null
}
export interface JobEvent { at: string; stage: string; level: string; message: string }
export interface Warning { code: string; message: string }
export interface Analysis {
  id: string; owner: string; file: FileInfo; mode: Mode; primary_model: string; normalize_padding: boolean; anomaly_alerts: boolean; status: JobStatus; semantic_status: string; extractor_version: string | null
  created_at: string; started_at: string | null; finished_at: string | null; elapsed_s: number | null; packet_count: number | null; packets_skipped: number | null; packets_not_in_flows: number | null
  flow_count: number | null; benign_count: number | null; attack_count: number | null; anomaly_count: number | null; alert_count: number | null; warnings: Warning[]; job: Job | null
}
export interface ModelRun { model: string; role: string; rows: number; load_s: number; predict_s: number; label_counts: Record<string, number> }
export interface AnalysisDetail extends Analysis { summary: { extraction?: Record<string, number | string | boolean>; stage_seconds?: Record<string, number> }; severity_snapshot: Record<string, Severity>; runs: ModelRun[] }
export interface Flow {
  id: number; analysis_id: string; seq: number; ext_flow_id: string | null; src_ip: string | null; dst_ip: string | null; src_port: number | null; dst_port: number; protocol: number | null; started_at: string | null; timestamp_raw: string | null
  duration_us: number; fwd_packets: number; bwd_packets: number; bytes_per_s: number; packets_per_s: number; primary_label: string | null; is_anomaly: boolean | null
}
export interface Prediction { model: string; role: string; label: string; confidence: number | null; anomaly_score: number | null }
export interface FeatureValue { index: number; name: string; unit: string; raw: number | string | null; processed: number; imputed: boolean; true_meaning: string | null }
export interface FlowDetail extends Flow { predictions: Prediction[]; features: FeatureValue[]; alert_id: number | null; primary_model: string; detected_at: string | null }
export interface PredictionRow { flow: Flow; predictions: Prediction[]; detected_at: string | null; primary_model: string }
export interface Alert {
  id: number; analysis_id: string; type: string; model: string; label: string; severity: Severity; confidence: number | null; anomaly_score: number | null; status: AlertStatus; detected_at: string; acknowledged_at: string | null; updated_at: string; flow: Flow
}
export interface AlertDetail extends Alert {
  acknowledged_by: string | null; notes: { id: number; user: string; body: string; created_at: string }[]; history: { id: number; user: string; old_status: AlertStatus; new_status: AlertStatus; created_at: string }[]
  flow_detail: FlowDetail; guidance: string[]; severity_source: string
}
export interface Count { key: string; count: number }
export interface IpRow { ip: string; flows: number; attack_flows: number }
export interface Dashboard {
  totals: { analyses: number; files: number; packets: number; packets_skipped: number; packets_not_in_flows: number; flows: number; benign: number; attacks: number; alerts: number; unpredicted_flows: number; attack_ratio: number | null; open_alerts: number }
  attack_types: Count[]; severity: Count[]; alert_status: Count[]; protocols: Count[]; top_sources: IpRow[]; top_destinations: IpRow[]
  by_analysis: { id: string; finished_at: string; primary_model: string; benign: number; attacks: number; alerts: number }[]; timeline: { date: string; benign: number; attacks: number; alerts: number }[]
}
export interface IpDetail { ip: string; flows: number; as_source: number; as_destination: number; packets: number; first_seen: string | null; last_seen: string | null; ports: Count[]; protocols: Count[]; labels: Count[]; alerts: Count[]; peers: IpRow[] }
export interface IpGraph { nodes: { ip: string; flows: number }[]; links: { source: string; target: string; flows: number; attack_flows: number }[]; truncated: boolean }
export interface CompatFeature { index: number; source_feature: string; model_feature: string; dtype: string; unit: string; rule: string; schema_status: string; semantic_status: string; true_meaning: string | null; note: string | null; nan: number; infinity: number; negative: number; imputed: number; median: number }
export interface Compat { analysis_id: string; profile: string; profile_description: string; rows: number; features_mapped: number; features_missing: string[]; order_correct: boolean; semantic_status: string; rows_with_imputation: number; features: CompatFeature[] }
export interface FeatureScore { feature: string; value: number }
export interface MlModel {
  name: string; deployed: boolean; task: "MULTICLASS" | "BINARY_ANOMALY"; averaging: string; test_samples: number; evaluated_on: string; metrics: Record<string, number | null>; derived: { false_alarm_rate: number; missed_attack_rate: number }
  confusion_matrix: { labels: string[]; values: number[][] }; report: { source: string; rows: { label: string; precision: number; recall: number; f1: number; support: number }[] } | null
  feature_importance: FeatureScore[] | null; coefficient_importance: FeatureScore[] | null; detection_by_label: { label: string; samples: number; detected: number; recall: number }[] | null
  score_distribution: { edges: number[]; benign: number[]; attack: number[]; threshold: number } | null; artifact: { path: string; sha256: string; sklearn_version: string; size_bytes: number | null }
}
export interface SystemConfig { normalize_padding_default: boolean; upload_max_mb: number; processing_timeout_s: number; max_flows: number; retention_days: number; notify_min_severity: Severity }
export interface SettingsInfo { config: SystemConfig; caps: Partial<Record<string, number>>; uploads_open: boolean; severity_rules: Record<string, Severity> }
export interface Health { status: string; components: Record<string, string>; active_job: number | null; queued_jobs: number; disk_free_bytes: number; versions: Record<string, string>; model: { name: string; path: string; sha256: string; sklearn_version: string } }
export interface ReportInput { type: ReportType; format: "pdf" | "csv"; analysis_id?: string | null; date_from?: string | null; date_to?: string | null; severity?: Severity | null; model?: string | null; label?: string | null }
export type ReportSection = { heading: string } & ({ kind: "kv"; rows: [string, string][] } | { kind: "table"; columns: string[]; rows: string[][]; note: string | null } | { kind: "bars"; items: Count[] } | { kind: "text"; text: string })
export interface ReportPreview { type: ReportType; title: string; subtitle: string; generated_at: string; sections: ReportSection[]; note: string }
export interface ReportInfo { id: number; type: ReportType; format: string; title: string; filters: Record<string, string>; size_bytes: number; created_at: string; owner: string }
export interface Notifications { items: { kind: string; at: string; severity: Severity | null; title: string; analysis_id: string; label: string | null; unread: boolean }[]; unread: number }
export interface AuditEntry { id: number; at: string; username: string; action: string; object_type: string | null; object_id: string | null; client_ip: string | null; details: Record<string, unknown> }
export interface DatasetInfo {
  name: string; raw_columns: number; features: number; rows_before: number; rows_after: number; files: { name: string; rows: number; size_bytes: number }[]; labels: { label: string; before: number; after: number }[]
  features_schema: { index: number; model_feature: string; source_feature: string; unit: string; dataset_dtype: string; schema_status: string; semantic_status: string; semantic_reason: string | null; true_meaning: string | null; note: string | null; median: number; median_used_in_training: boolean }[]
  preprocessing: { verification: { reproduces_ids_csv: boolean; feature_columns_equal: number; tolerance: string }; steps_order: string[]; dropped_features: string[]; medians_note: string; model_dtype: Record<string, string>; scaling: string }
}
