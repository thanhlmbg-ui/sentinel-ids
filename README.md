# Sentinel IDS – Intelligent Network Security

Website phát hiện truy cập bất thường và cảnh báo tấn công mạng từ **file bắt gói đã lưu** (PCAP, PCAPNG) hoặc CSV đã có đủ 70 feature.

PCAP → kiểm tra file → trích xuất network flow → 70 feature → tiền xử lý → Random Forest → cảnh báo → dashboard và báo cáo.

Website chỉ chạy **Random Forest**. Decision Tree, Logistic Regression và Isolation Forest được giữ trong `Model/` làm kết quả nghiên cứu; trang **Hiệu suất mô hình** so sánh cả bốn và nêu lý do chọn.

> Kết quả là **dự đoán**, cần người có chuyên môn xác minh. Hệ thống không giám sát realtime và không chặn IP. Việc 70 feature trích từ PCAP có đúng ý nghĩa như dữ liệu huấn luyện hay không **chưa được kiểm chứng** (Test 05). Đọc [giới hạn](docs/KNOWN_LIMITATIONS.md) trước khi dùng kết quả.

## Dùng trên mạng
https://sentinel-web-production-ec5e0913.up.railway.app – đăng ký tài khoản rồi chờ quản trị viên phê duyệt để được tải file. Cập nhật, sao lưu, chi phí: [hướng dẫn triển khai](docs/CLOUD_DEPLOYMENT.md).

## Chạy trên máy
Bấm đúp `start.bat`, hoặc:
```powershell
powershell -ExecutionPolicy Bypass -File scripts\start.ps1
```
Mở http://127.0.0.1:8000. Lần đầu, chương trình tạo database và hỏi mật khẩu cho tài khoản `admin`. Không chạy bằng quyền Administrator.

Máy chưa cài đặt gì: xem [hướng dẫn cài đặt](docs/INSTALLATION.md).

## Thử nhanh
Ở mục **Phân tích lưu lượng**, bấm **Dùng file mẫu** hoặc tải `demo/synthetic_portscan.pcap` lên. Đây là file tạo bằng chương trình, không phải lưu lượng thật. Các bước chi tiết: [hướng dẫn sử dụng](docs/USER_GUIDE.md).

## Thư mục
| Thư mục | Nội dung |
|---|---|
| `frontend/` | React, TypeScript, Vite, Tailwind, ECharts |
| `backend/` | FastAPI, SQLAlchemy, Alembic, worker xử lý |
| `poc/` | Bộ trích xuất flow và các service ML đã kiểm chứng ở giai đoạn PoC |
| `Model/`, `CIC_IDS_2017 Dataset/`, `IDS/`, `*.ipynb` | Mô hình, dữ liệu và notebook gốc, chỉ đọc |
| `scripts/` | Cài đặt, khởi chạy, kiểm thử, đo hiệu năng, đóng gói và deploy |
| `deploy/` | Dockerfile và cấu hình cho Railway |
| `storage/` | Database, file tải lên, kết quả. Không đưa lên Git |
| `docs/`, `demo/` | Tài liệu, ảnh chụp màn hình, file demo |

## Tài liệu
[Kiến trúc](docs/ARCHITECTURE.md) · [Database](docs/ERD.md) · [API](docs/API.md) · [Cài đặt](docs/INSTALLATION.md) · [Triển khai Cloud](docs/CLOUD_DEPLOYMENT.md) · [Sử dụng](docs/USER_GUIDE.md) · [Kiểm thử](docs/TEST_REPORT.md) · [Bảo mật](docs/SECURITY.md) · [Giới hạn](docs/KNOWN_LIMITATIONS.md) · [Tiến độ](docs/IMPLEMENTATION_PROGRESS.md)
