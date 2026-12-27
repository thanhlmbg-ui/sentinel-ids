# Tiến độ triển khai Sentinel IDS
`[x]` = xong và có bằng chứng, `[!]` = bị chặn. Số liệu đầy đủ ở [TEST_REPORT.md](TEST_REPORT.md).

- [x] P1 Kiểm tra PoC và file gốc: 45/45 test, 63 file gốc không đổi
- [x] P1 Kiến trúc: một cổng, job ở tiến trình con, SQLite WAL, phiên cookie và CSRF
- [x] P2 Design system và 15 màn hình, giao diện tối và sáng, 390 đến 1920 px. Bằng chứng: `docs/screenshots/`
- [x] P3 Database 18 bảng, migration `0001`; `alembic check` không có khác biệt
- [x] P3 Backend 52 API, xác thực, phân quyền, worker
- [x] P4 Tích hợp PCAP, mô hình, cảnh báo. Kết quả với `x01.pcap` trùng PoC
- [x] P5 Nối toàn bộ giao diện với API thật
- [x] P6 Kiểm thử, bảo mật, hiệu năng, hồi quy
- [x] P7 Tài liệu, file demo, script cài đặt và khởi chạy
- [x] Phiên bản 1.1: chỉ triển khai Random Forest, giữ nguyên dữ liệu cũ, không migration. Kết quả Random Forest trùng bản trước
- [x] Phiên bản 1.2: đăng ký tài khoản, phê duyệt, hạn mức, cách ly tiến trình trên Linux, triển khai trên Railway. Migration `0002` chỉ thêm cột và chỉ mục
- [!] Test 05: đối chiếu với PCAP gốc CIC-IDS2017. Thiếu dữ liệu, người dùng phải tự tải

## Thay đổi trong `poc/`
| File | Thay đổi | Hồi quy |
|---|---|---|
| `services/cicflowmeter_service.py` | Thêm cờ JVM để dừng sớm khi hết RAM. Không đổi cách trích xuất | 45/45 test đạt sau khi sửa |
| `tests/test_errors.py` | Test file bị cắt cụt chỉ chạy Random Forest, vì image Cloud không chứa ba mô hình kia | 45/45 test đạt |
| `scripts/hash_originals.py` | Chỉ quét thư mục và notebook gốc, vì mã website mới nằm cùng thư mục | 63/63 file khớp mã băm ban đầu |
