# Kiến trúc

```mermaid
flowchart LR
  B[Trình duyệt<br>React SPA] -- "HTTP 127.0.0.1:8000" --> A[FastAPI<br>API + file frontend đã build]
  A --> D[(SQLite<br>storage/sentinel.db)]
  A --> S[storage/<br>file tải lên, kết quả]
  A -. thread giám sát .-> W[Tiến trình con<br>app.job_runner]
  W --> J[Java 8: CICFlowMeter<br>đọc PCAP, xuất flow]
  W --> M[scikit-learn<br>Random Forest]
  W --> D
  W --> S
```

Một cổng phục vụ cả API và giao diện, nên không cần CORS và cookie chỉ gửi trong cùng site. Chế độ `-Dev` chạy thêm Vite ở cổng 5173 và chuyển tiếp `/api`.

## Các giai đoạn xử lý
| Giai đoạn | Việc làm |
|---|---|
| VALIDATING | Kiểm tra định dạng theo nội dung, dung lượng; đối chiếu SHA-256 với lúc tải lên |
| CONVERTING | PCAPNG chuyển thành PCAP và so nội dung trước, sau. PCAP và CSV không cần chuyển |
| EXTRACTING | CICFlowMeter gom gói thành flow hai chiều (120 giây timeout, 5 giây activity) |
| MAPPING | Khớp tên cột với 70 feature. Thiếu một feature là dừng, không điền 0 |
| PREPROCESSING | Inf và giá trị lỗi thành thiếu, rồi thay bằng trung vị đã lưu từ tập huấn luyện |
| PREDICTING | Chạy Random Forest theo khối, ra nhãn và Confidence |
| GENERATING_ALERTS | Lưu flow, dự đoán; sinh cảnh báo theo bảng mức độ |

Tiến độ hiển thị là số giai đoạn đã xong và số flow đã xử lý thật, không ước lượng theo thời gian.

## Quyết định chính
| Quyết định | Lý do |
|---|---|
| Phân tích chạy ở tiến trình con, ưu tiên CPU thấp hơn | Hủy hoặc lỗi không làm sập website; giới hạn được RAM và thời gian |
| Mỗi lúc một job | Một job lớn có thể dùng vài GB RAM |
| Dữ liệu xử lý theo khối 50.000 flow | RAM không tăng theo kích thước file ở phần Python |
| Bộ nhớ Java cấp theo số gói và RAM trống | CICFlowMeter giữ mọi flow đang mở trong RAM, khoảng 4 KB mỗi flow |
| Random Forest nạp một lần cho mỗi job, ngay trong lúc trích xuất flow | Mọi khối dùng chung một bản trong RAM và không phải chờ nạp mô hình. Tiến trình website không nạp mô hình |
| Kết quả ánh xạ giữ lại cho bước tiền xử lý | Không đọc và phân tích CSV lần thứ hai |
| SQLite chế độ WAL | Không phải cài dịch vụ; vẫn đọc được khi job đang ghi |
| Dùng lại service của `poc/` | Giữ phần đã được 45 test kiểm chứng, không viết lại |
| Mỗi flow có ID nội bộ riêng | Hai flow có thể trùng 5-tuple hoặc trùng cả 70 feature; không gộp, không xóa |

## Mô hình
Website chỉ triển khai Random Forest (`DEPLOYED_MODEL` trong `backend/app/models.py`). Người dùng không chọn mô hình; API từ chối trường `mode`.

- Mỗi flow có một dự đoán. Nhãn khác BENIGN sinh một cảnh báo `SUSPECTED_ATTACK`.
- Mức độ lấy từ bảng quy tắc do quản trị viên sửa được, không suy từ Confidence. Mỗi phân tích lưu lại bảng quy tắc lúc nó chạy.
- Ba mô hình còn lại không được nạp khi phân tích. Trang Hiệu suất mô hình đọc chỉ số của cả bốn từ các file kết quả trong `Model/`, không chạy lại mô hình.

### Lý do chọn Random Forest
Cùng tập test CIC-IDS2017, 504.473 mẫu:

| Tiêu chí | Random Forest | Decision Tree | Logistic Regression |
|---|---|---|---|
| Accuracy | 99,86% | 99,83% | 48,50% |
| Macro F1 | 90,39% | 89,96% | 24,08% |
| Macro Recall | 90,47% | 89,75% | 81,99% |
| Báo nhầm lưu lượng bình thường | 0,110% | 0,086% | 60,117% |
| Bỏ sót tấn công | 0,099% | 0,385% | 0,019% |
| Dự đoán toàn tập test | 2,52 giây | 0,57 giây | 0,48 giây |

Lý do chính là Random Forest bỏ sót tấn công ít hơn Decision Tree 3,9 lần. Đổi lại, nó báo nhầm nhiều hơn một chút và dự đoán chậm hơn. Isolation Forest chỉ phân biệt bình thường và bất thường: Precision 90,26%, Recall 45,57%, F1 60,57%, bỏ sót 54,4%, dự đoán 72,37 giây. Các chỉ số nhị phân này không so trực tiếp với bảng trên. Tất cả là số đo trên tập test, không phải trên mạng thật.

### Dữ liệu của phiên bản cũ
Phiên bản 1.0 cho chạy nhiều mô hình. Các phân tích đó vẫn nằm nguyên trong database: cột `mode` giữ giá trị cũ (`DT`, `RF_IF`, `COMPARE`), dự đoán của từng mô hình và cảnh báo `ANOMALY_SIGNAL` vẫn xem được, và giao diện ghi rõ là bản cũ. Bấm **Thử lại** trên một phân tích cũ bị lỗi thì lần chạy mới dùng Random Forest. Không có migration nào.

## Trên Cloud
Một container trên Railway chạy cả giao diện, API và worker; dữ liệu nằm ở volume `/data`. Image được build nhiều chặng: giao diện, bộ trích xuất, môi trường chạy, rồi bộ test. Test không đạt thì không có image.

Tiến trình phân tích tự bỏ quyền bằng `backend/app/sandbox.py` trước khi đọc file. Cùng một file cho cùng 70 feature (trùng từng byte) và cùng nhãn trên Windows và Linux: `backend/tests/test_platform.py`.

## Mã nguồn
| Phần | Vị trí |
|---|---|
| Pipeline | `backend/app/pipeline.py` |
| Cách ly tiến trình | `backend/app/sandbox.py` |
| Triển khai | `deploy/`, `scripts/make_bundle.py`, `scripts/deploy_cloud.ps1` |
| Hàng đợi, hủy, khôi phục | `backend/app/worker.py`, `backend/app/job_runner.py` |
| API | `backend/app/api/` |
| Nghiệp vụ | `backend/app/services/` |
| Cầu nối sang PoC | `backend/app/poc.py` |
| Màn hình | `frontend/src/pages/` |
| Kiểu dữ liệu dùng chung | `backend/app/schemas.py`, `frontend/src/lib/types.ts` |

## Khôi phục
Khi khởi động lại, job đang chạy dở được đánh dấu `INTERRUPTED`, kết quả dở dang bị xóa và người dùng có thể bấm **Thử lại**. Job đang chờ sẽ được chạy tiếp.
