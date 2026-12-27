# Data Contract và API Contract đề xuất

## Quy ước
- Tiền tố `/api/v1`, JSON UTF-8, khóa `snake_case`. Thời gian ISO 8601 UTC; thời lượng là số nguyên micro giây (`*_us`).
- Trường không có dữ liệu trả `null`, không trả 0 hoặc giá trị giả. CSV không có IP thì `src_ip = null`.
- `confidence` (0–1, chưa hiệu chỉnh) và `severity` (từ bảng quy tắc) là hai trường độc lập.

## Đối tượng
```ts
type Stage = "UPLOADING"|"VALIDATING"|"CONVERTING"|"EXTRACTING_FLOWS"|"MAPPING_FEATURES"|"PREPROCESSING"|"PREDICTING"|"GENERATING_ALERTS";
type JobStatus = "QUEUED"|"RUNNING"|"COMPLETED"|"FAILED";
type ModelName = "Random Forest"|"Decision Tree"|"Logistic Regression"|"Isolation Forest";
type Severity = "Critical"|"High"|"Medium"|"Low";
interface Analysis { job_id: string; status: JobStatus; analysis_type: "OFFLINE_FILE"; source_filename: string; file_format: "pcap"|"pcapng"|"csv"|null;
  size_bytes: number; sha256: string; models: ModelName[]; started_at: string; elapsed_s: number|null; flows: number|null;
  stages: { stage: Stage; status: "PENDING"|"RUNNING"|"COMPLETED"|"FAILED"; seconds: number|null }[];
  warnings: { code: string; message: string }[]; error: ApiError|null; semantic_status: "UNVERIFIED"|"SEMANTIC_VERIFIED"; disclaimer: string }
interface Extraction { packets_total: number; packets_in_flows: number; ipv6_skipped: number; arp_skipped: number; other_l2_skipped: number; malformed_skipped: number;
  flows_written: number; features_mapped: 70; features_missing: string[]; profile: string; imputed_cells: Record<string,{cells:number;ratio:number;median:number}> }
interface Flow { flow_id: string /* F00000001 */; src_ip: string|null; dst_ip: string|null; src_port: number|null; dst_port: number; protocol: number|null;
  started_at: string|null; duration_us: number; predictions: Prediction[] }
interface Prediction { model: ModelName; label: string; confidence: number|null; anomaly_score: number|null; detected_at: string }
interface Alert { alert_id: string; job_id: string; flow: Flow; type: "SUSPECTED_ATTACK"|"ANOMALY_SIGNAL"; model: ModelName; label: string; severity: Severity;
  confidence: number|null; anomaly_score: number|null; status: "NEW"|"ACKNOWLEDGED"|"CLOSED"; note: string|null; updated_at: string }
interface ApiError { code: string; message: string; details: Record<string, unknown> }
interface Page<T> { items: T[]; total: number; page: number; page_size: number }
```
`anomaly_score = -score_samples`: càng cao càng bất thường; không giới hạn trong 0–1 như xác suất.

## Endpoint
| Method | Đường dẫn | Nội dung |
|---|---|---|
| POST | `/analyses` | multipart: `file`, `models[]`, `normalize_padding`. Trả `202 {job_id}` |
| GET | `/analyses` | Lịch sử, `Page<Analysis>` |
| GET | `/analyses/{id}` | `Analysis` |
| GET | `/analyses/{id}/events` | Server-Sent Events theo từng `stage` |
| GET | `/analyses/{id}/extraction` | `Extraction` |
| GET | `/analyses/{id}/flows` | `Page<Flow>`; lọc `ip, label, protocol, model, sort` |
| GET | `/analyses/{id}/flows/{flow_id}` | Flow + 70 feature `{name, raw, processed, imputed, unit, true_meaning}` |
| GET | `/analyses/{id}/files/{name}` | `extracted_flows.csv`, `processed_features.csv`, `predictions.csv`, `alerts.csv` |
| GET | `/alerts` | `Page<Alert>`; lọc `ip, label, protocol, severity, status, job_id` |
| PATCH | `/alerts/{id}` | `{status?, note?}` |
| GET | `/dashboard/summary` | Tổng flow, benign, nghi tấn công, cảnh báo, theo nhãn, protocol, IP nguồn (`null` nếu không có) |
| GET | `/models` | Chỉ số đọc từ `Model/`, ghi `evaluated_on: "CIC-IDS2017 test split"` |
| GET/PUT | `/settings` | Model mặc định, giới hạn file, bảng severity. Timeout flow chỉ đọc |

## Mã lỗi
| HTTP | `code` |
|---|---|
| 400 | `EMPTY_FILE`, `UNSUPPORTED_FORMAT`, `CORRUPT_FILE`, `INVALID_CSV`, `NO_ROWS` |
| 413 | `FILE_TOO_LARGE` |
| Job `FAILED` | `NO_PACKETS`, `UNSUPPORTED_LINKTYPE`, `UNSUPPORTED_PCAPNG_BLOCK`, `CONVERSION_*`, `EXTRACTOR_*`, `NO_SUPPORTED_FLOWS`, `MISSING_FEATURES`, `INCOMPATIBLE_PROFILE`, `EMPTY_FEATURE`, `TOO_MANY_PACKETS`, `TOO_MANY_ROWS`, `MODEL_*`, `INTERNAL_ERROR` |

Cảnh báo không chặn: `SUSPICIOUS_TIMESTAMPS`, `TIMESTAMPS_OUT_OF_ORDER`, `PACKETS_SKIPPED`, `PACKETS_NOT_IN_FLOWS`, `UNPADDED_FRAMES`, `PADDING_NORMALIZED`, `TRUNCATED_PACKETS`, `TRUNCATED_FILE`, `EXTENSION_MISMATCH`.
