# Bảo mật

Có hai cách chạy. Trên máy cá nhân, website chỉ nghe ở `127.0.0.1` và không có lớp cách ly tiến trình. Trên Railway, website mở ra Internet qua HTTPS với các biện pháp bổ sung ở mục [Trên Cloud](#trên-cloud). Chưa có bên độc lập kiểm thử xâm nhập, nên không đưa dữ liệu mạng nhạy cảm lên Cloud.

## Đã làm
| Nhóm | Biện pháp |
|---|---|
| Mật khẩu | Băm Argon2id; tối thiểu 10 ký tự; mật khẩu tạm bắt buộc đổi |
| Phiên | Token ngẫu nhiên, database chỉ lưu bản băm; cookie HttpOnly, SameSite=Strict; hết hạn sau 12 giờ; CSRF token cho mọi thao tác ghi |
| Đăng ký | Luôn là Analyst; gửi kèm vai trò thì bị từ chối; tên và email không trùng, không phân biệt hoa thường; tối đa 5 lần mỗi giờ từ một IP |
| Dò mật khẩu | Khóa tạm sau 5 lần sai cho mỗi cặp tài khoản và IP, hoặc 30 lần mỗi IP, trong 5 phút; thời gian phản hồi không lộ tài khoản có tồn tại |
| Phân quyền | Kiểm tra ở máy chủ cho từng request; dữ liệu của người khác trả 404 |
| File tải lên | Nhận diện theo nội dung; giới hạn dung lượng khi đang nhận; lưu bằng tên ngẫu nhiên; tên gốc chỉ để hiển thị |
| Tiến trình | Gọi bằng danh sách tham số, không qua shell; giới hạn RAM, thời gian, số flow; script khởi chạy từ chối quyền Administrator |
| Mô hình | Không có chức năng tải mô hình lên; chỉ nạp file Random Forest, sau khi SHA-256 khớp danh sách |
| Trình duyệt | CSP chỉ cho nội dung cùng nguồn, chống nhúng khung, kiểm tra Host header |
| CSV xuất ra | Ô có thể bị Excel hiểu là công thức được vô hiệu hóa |
| Riêng tư | Không gửi dữ liệu ra ngoài; font và Swagger phục vụ tại chỗ; log không chứa payload |
| Truy vết | Nhật ký đăng nhập, tạo, xóa, đổi cấu hình, đổi trạng thái cảnh báo |

## Trên Cloud
| Nhóm | Biện pháp |
|---|---|
| Đường truyền | HTTPS bắt buộc, HSTS, cookie Secure. IP người dùng lấy từ header do Railway đặt; gửi header giả không né được giới hạn |
| Quyền tải file | Chỉ tài khoản đã được quản trị viên phê duyệt |
| Container | Entrypoint chỉ dùng root để chuẩn bị volume, rồi chạy bằng người dùng thường, bỏ mọi capability. Không privileged, không Docker socket |
| Cách ly tiến trình phân tích | Landlock, seccomp và giới hạn tài nguyên, áp dụng trước khi đọc file. Không mở được mạng, không nhận biến môi trường của website, không chạy được chương trình ngoài danh sách. Bộ trích xuất Java chỉ đọc file đầu vào và ghi thư mục kết quả, không thấy database |
| Kiểm tra lúc khởi động | Website thử vượt lớp cách ly 6 kiểu. Chỉ cần một kiểu không bị chặn thì đóng chức năng tải file, chỉ còn file mẫu |
| Tài nguyên | Giới hạn dung lượng, số flow, RAM, thời gian, số việc và dung lượng mỗi người |
| Tài liệu API | Phải đăng nhập |
| Gói triển khai | Danh sách file cho phép; dừng nếu thấy secret, database hoặc PCAP thật |

Phần cách ly còn lại chưa làm: tiến trình Python tổng hợp kết quả ghi trực tiếp vào database, nên không tách khỏi database như phần Java. Tất cả vẫn dùng chung nhân hệ điều hành của container, không phải máy ảo riêng.

## Lỗ hổng thư viện
| Công cụ | Kết quả ngày 2026-12-27 |
|---|---|
| `npm audit` | 0 |
| `pip-audit` | 1: Pillow 13.0.0, CVE-2026-137940, chưa có bản vá |

Lỗi của Pillow nằm ở ImageMath và gây dừng chương trình. Pillow đi kèm ReportLab; ứng dụng không xử lý ảnh và không gọi ImageMath, nên người dùng không kích hoạt được lỗi này. Image trên Cloud xóa hẳn module ImageMath; bản chạy trên máy vẫn còn. Cần nâng cấp khi có bản vá.

## Chưa làm
- **Trên Windows chưa có lớp cách ly.** Bộ trích xuất chạy ở tiến trình riêng có giới hạn tài nguyên, nhưng vẫn có quyền đọc file và dùng mạng của người dùng đang chạy.
- Chưa mã hóa database và file PCAP trên đĩa. PCAP có thể chứa thông tin nhạy cảm; nên bật BitLocker và đặt thời hạn lưu trữ.
- Chưa có xác thực hai bước, chưa xác minh email khi đăng ký.
- Bộ đếm chống dò mật khẩu nằm trong RAM, mất khi khởi động lại.

## Nếu tự đặt trên máy chủ khác
Đặt sau reverse proxy có HTTPS, bật `SENTINEL_COOKIE_SECURE`, khai báo `SENTINEL_ALLOWED_HOSTS`, giới hạn bằng tường lửa và đánh giá lại các mục chưa làm. File `.joblib` có thể chạy mã khi nạp, nên quyền ghi vào `Model/` và `poc/config/` phải được giới hạn.
