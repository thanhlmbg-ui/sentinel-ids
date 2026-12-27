# API

Địa chỉ gốc: `http://127.0.0.1:8000/api`. Tài liệu tương tác: http://127.0.0.1:8000/api/docs; lược đồ: `/api/openapi.json`. Tài liệu này thay cho bản đề xuất trong `poc/docs/CONTRACTS.md`.

## Quy ước
- Đăng nhập nhận cookie `sentinel_session` (HttpOnly) và `csrf_token`. Mọi request không phải GET phải gửi header `X-CSRF-Token`.
- Danh sách trả `{items, total, page, page_size}`; `page_size` tối đa 200. `sort=-cot` là giảm dần.
- Lỗi trả `{code, message, details}`.
- Trường không có dữ liệu trả `null`, không trả giá trị giả.
- Analyst chỉ thấy dữ liệu của mình; dữ liệu của người khác trả 404. Admin thấy tất cả.

## Danh sách
| Method | Đường dẫn | Chức năng |
|---|---|---|
| POST | `/auth/login`, `/auth/logout` | Đăng nhập, đăng xuất |
| GET, POST | `/auth/registration`, `/auth/register` | Trạng thái đăng ký; tạo tài khoản Analyst `{username, full_name, email, password}` |
| GET | `/auth/storage` | Dung lượng đã dùng và hạn mức |
| GET | `/auth/me` | Người dùng và CSRF token hiện tại |
| POST | `/auth/password` | Đổi mật khẩu |
| PATCH | `/auth/profile` | Sửa họ tên, email |
| GET, POST | `/users` | Danh sách, tạo tài khoản (Admin) |
| PATCH | `/users/{uid}` | Sửa vai trò, khóa hoặc mở, phê duyệt `is_approved` (Admin) |
| POST | `/users/{uid}/reset-password` | Cấp mật khẩu tạm (Admin) |
| GET | `/dashboard/summary` | Số liệu tổng hợp; lọc `analysis_id, date_from, date_to` |
| GET, POST | `/dashboard/notifications`, `/dashboard/notifications/seen` | Thông báo cảnh báo mới, đánh dấu đã xem |
| POST, GET | `/analyses/uploads` | Tải file lên (thân request thô, tên ở `X-Filename`), danh sách file |
| GET, POST | `/analyses/samples`, `/analyses/samples/{key}` | File mẫu có sẵn; dùng một file mẫu |
| DELETE | `/analyses/uploads/{fid}` | Xóa file chưa dùng |
| POST, GET | `/analyses` | Tạo phân tích `{file_id, normalize_padding}`, lịch sử. Luôn chạy Random Forest |
| GET, DELETE | `/analyses/{aid}` | Chi tiết, xóa |
| POST | `/analyses/{aid}/retry` | Chạy lại phân tích lỗi hoặc đã hủy |
| GET | `/analyses/{aid}/features` | Báo cáo khớp 70 feature và số ô phải thay |
| GET | `/analyses/{aid}/preview`, `/analyses/{aid}/files/{name}` | Xem trước, tải file kết quả |
| GET | `/jobs`, `/jobs/{jid}`, `/jobs/{jid}/events` | Trạng thái, tiến độ, nhật ký |
| POST | `/jobs/{jid}/cancel` | Hủy job |
| GET | `/flows`, `/flows/{fid}`, `/flows/export` | Danh sách, chi tiết kèm 70 feature, xuất CSV |
| GET | `/flows/ips`, `/flows/ips/{ip}`, `/flows/ips/graph` | Thống kê theo IP, đồ thị kết nối |
| GET | `/predictions` | Nhãn và Confidence của từng flow; `result` nhận `ATTACK` hoặc `BENIGN` |
| GET | `/alerts`, `/alerts/{aid}`, `/alerts/summary` | Danh sách, chi tiết, đếm theo mức độ và trạng thái |
| PATCH | `/alerts/{aid}` | Đổi trạng thái, thêm ghi chú |
| POST | `/alerts/bulk-status` | Đổi trạng thái tối đa 500 cảnh báo |
| GET | `/models`, `/models/dataset` | Chỉ số 4 mô hình trên tập test gốc (`deployed` đánh dấu mô hình đang dùng), mô tả dataset |
| GET, POST | `/reports` | Danh sách, tạo báo cáo PDF hoặc CSV |
| POST | `/reports/preview` | Xem trước số liệu báo cáo |
| GET, DELETE | `/reports/{rid}/download`, `/reports/{rid}` | Tải, xóa báo cáo |
| GET, PUT | `/settings` | Cấu hình; sửa cần Admin |
| PUT | `/settings/severity` | Sửa bảng mức độ (Admin) |
| GET | `/settings/audit` | Nhật ký thao tác (Admin) |
| GET | `/health`, `/health/details` | Kiểm tra hoạt động |

## Thay đổi ở phiên bản 1.2
Chỉ thêm, không bỏ gì. Người dùng có thêm `is_approved`; `/users` có bộ lọc `pending`; `/settings` có `caps` và `uploads_open`. Trên Cloud, gốc API là địa chỉ website kèm `/api`, và `/api/docs` cần đăng nhập.

## Thay đổi ở phiên bản 1.1
| Trước | Nay |
|---|---|
| `POST /analyses` nhận `mode`, `anomaly_alerts` | Gửi hai trường này bị từ chối với 422 |
| `/predictions` lọc theo `model`, `disagree`, `result=ANOMALY` | Đã bỏ |
| `/alerts` lọc theo `model`, sắp theo `anomaly_score`; `/analyses` lọc theo `mode` | Đã bỏ |
| `/settings` có `default_mode`, `anomaly_alerts` và mức độ của `ANOMALY` | Đã bỏ khỏi API, giá trị cũ vẫn nằm trong database |
| `/health/details` liệt kê 4 mô hình | Chỉ còn mô hình đang triển khai, kèm SHA-256 và phiên bản scikit-learn |

Phân tích của phiên bản cũ vẫn trả đủ dự đoán của từng mô hình và `anomaly_score`. File `predictions.csv` của chúng có thêm cột Role và Anomaly Score.

## Mã lỗi thường gặp
| Mã | Ý nghĩa |
|---|---|
| 401 `UNAUTHENTICATED` | Chưa đăng nhập hoặc phiên hết hạn |
| 403 `CSRF`, `FORBIDDEN`, `PASSWORD_CHANGE_REQUIRED` | Thiếu token, thiếu quyền, phải đổi mật khẩu tạm |
| 409 `USERNAME_TAKEN`, `EMAIL_TAKEN` | Tên đăng nhập hoặc email đã có người dùng |
| 503 `UPLOADS_CLOSED` | Máy chủ không cách ly được tiến trình đọc file nên chỉ nhận file mẫu |
| 413 `QUOTA_EXCEEDED` | Người dùng đã hết dung lượng được cấp |
| 507 `INSUFFICIENT_STORAGE` | Ổ đĩa máy chủ không đủ chỗ |
| 413 `FILE_TOO_LARGE`, 415 `UNSUPPORTED_FORMAT`, 400 `EMPTY_FILE` | File không nhận được |
| 422 `VALIDATION_ERROR` | Tham số sai; `details.fields` nêu từng trường |
| 429 `RATE_LIMITED` | Quá nhiều request; xem header `Retry-After` |

Lỗi của job nằm trong `job.error_code`:

| Mã | Ý nghĩa |
|---|---|
| `NO_SUPPORTED_FLOWS` | Không có flow IPv4 nào từ 2 gói trở lên |
| `MISSING_FEATURES`, `INCOMPATIBLE_PROFILE` | CSV thiếu feature hoặc do phiên bản CICFlowMeter khác tạo ra |
| `TOO_MANY_FLOWS`, `EXTRACTOR_MEMORY`, `JOB_MEMORY_LIMIT` | File quá lớn so với giới hạn |
| `JOB_TIMEOUT`, `CANCELLED`, `INTERRUPTED` | Quá giờ, bị hủy, hệ thống dừng giữa chừng |
