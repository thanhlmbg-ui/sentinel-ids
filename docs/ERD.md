# Database

SQLite, 18 bảng nghiệp vụ. Lược đồ tạo bằng Alembic: `backend/migrations/versions/0001_initial_schema.py`; định nghĩa: `backend/app/models.py`.

```mermaid
erDiagram
  roles ||--o{ users : "có"
  users ||--o{ sessions : "đăng nhập"
  users ||--o{ uploaded_files : "tải lên"
  users ||--o{ analyses : "sở hữu"
  users ||--o{ reports : "tạo"
  uploaded_files ||--o{ analyses : "được phân tích"
  analyses ||--|{ processing_jobs : "mỗi lần chạy"
  processing_jobs ||--o{ job_events : "nhật ký"
  analyses ||--o{ analysis_model_runs : "chạy mô hình"
  model_registry ||--o{ analysis_model_runs : ""
  analyses ||--o{ network_flows : "gồm"
  network_flows ||--o{ predictions : "có"
  analysis_model_runs ||--o{ predictions : "sinh ra"
  network_flows ||--o| alerts : "tối đa một"
  model_registry ||--o{ alerts : "tạo bởi"
  alerts ||--o{ alert_notes : ""
  alerts ||--o{ alert_status_history : ""
  users ||--o{ audit_logs : ""
  users {
    int id PK
    string username UK
    string password_hash "Argon2id"
    bool must_change_password
  }
  analyses {
    string id PK "AN-YYYYMMDD-XXXXXX"
    string mode "RF; bản cũ: DT RF_IF COMPARE"
    string status
    string semantic_status "UNVERIFIED"
    json severity_snapshot
    json summary
  }
  network_flows {
    bigint id PK "không tái sử dụng"
    int seq
    string src_ip "null nếu không có"
    datetime started_at "null nếu không có"
    string primary_label
    bool is_anomaly
  }
  predictions {
    bigint flow_id FK
    int run_id FK
    string label
    float confidence "null với Isolation Forest bản cũ"
    float anomaly_score "chỉ có ở phân tích bản cũ"
  }
  alerts {
    int id PK
    string type "SUSPECTED_ATTACK; bản cũ: ANOMALY_SIGNAL"
    string severity
    string status "NEW INVESTIGATING RESOLVED FALSE_POSITIVE"
  }
```

Hai bảng không có quan hệ cha con với phân tích: `severity_rules` (nhãn → mức độ) và `system_settings` (cấu hình dạng khóa, giá trị).

## Chỉ dùng một mô hình từ phiên bản 1.1
Lược đồ không đổi, không có migration mới, không xóa bảng hay cột nào. Phân tích mới có một dòng trong `analysis_model_runs` và một dự đoán cho mỗi flow. Các cột `is_anomaly`, `anomaly_score`, dòng `ANOMALY` trong `severity_rules` và khóa `default_mode`, `anomaly_alerts` trong `system_settings` chỉ còn để giữ dữ liệu cũ.

## Đăng ký tài khoản từ phiên bản 1.2
Migration `0002` thêm cột `users.is_approved` (tài khoản cũ được coi là đã phê duyệt) và chỉ mục duy nhất trên email viết thường. Database được tự sao lưu trước khi nâng cấp.

## Quy tắc
- Xóa phân tích thì flow, dự đoán, cảnh báo, ghi chú và nhật ký job bị xóa theo. File gốc bị xóa khi không còn phân tích nào dùng nó.
- Không xóa người dùng; chỉ khóa tài khoản, để giữ lịch sử.
- ID của người dùng, job, cảnh báo, báo cáo và flow không được cấp lại sau khi xóa.
- 70 feature không nằm trong database mà ở file nhị phân `storage/analyses/<id>/raw_features.f64` (trước xử lý) và `processed_features.f64` (sau xử lý): mỗi dòng 70 số float64, theo thứ tự flow.
- Thời gian lưu theo UTC, giao diện hiển thị theo múi giờ của trình duyệt.
- Database chưa được mã hóa.
