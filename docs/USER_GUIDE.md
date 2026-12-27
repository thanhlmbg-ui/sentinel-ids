# Hướng dẫn sử dụng

## Demo từ file PCAP đến cảnh báo
1. Đăng nhập. Tài khoản có mật khẩu tạm phải đổi mật khẩu ngay.
2. Vào **Phân tích lưu lượng**, kéo thả `demo/synthetic_portscan.pcap`. File có 560 gói, tạo bằng chương trình để mô phỏng quét cổng; không phải lưu lượng thật.
3. Xem thông tin file. Mô hình luôn là **Random Forest**, không cần chọn. Để tắt **Padding Normalization** rồi bấm **Bắt đầu phân tích**.
4. Theo dõi từng giai đoạn, thường dưới 15 giây. Có thể rời trang, việc xử lý vẫn tiếp tục.
5. Kết quả có 240 flow, trong đó 200 flow bị dự đoán là PortScan. Bấm nút **Xem … cảnh báo**.
6. Mở một cảnh báo: xem nhãn, Confidence, IP, cổng, 70 feature và gợi ý xác minh. Bấm **Tiếp nhận cảnh báo**, viết ghi chú, đổi trạng thái.
7. Quay lại **Dashboard** xem số liệu tổng hợp; vào **Báo cáo thống kê** để xuất PDF hoặc CSV.

## Tài khoản
- **Đăng ký:** ở trang đăng nhập, bấm **Đăng ký ngay**. Tài khoản mới luôn là chuyên viên phân tích.
- **Phê duyệt (trên Cloud):** tài khoản mới xem được website nhưng chưa tải file được. Quản trị viên vào **Người dùng**, bấm **Phê duyệt**.
- **Quên mật khẩu:** website không gửi email. Quản trị viên bấm **Mật khẩu** ở dòng của người đó để cấp mật khẩu tạm.
- **Hồ sơ, đổi mật khẩu, dung lượng đã dùng, đăng xuất:** bấm ảnh đại diện ở góc trên bên phải.

## Các màn hình
| Màn hình | Dùng để |
|---|---|
| Dashboard | Tổng số flow, dự đoán, cảnh báo; tỷ lệ phát hiện, 14 loại tấn công, mức độ, giao thức, IP, mô hình đang dùng |
| Phân tích lưu lượng | Tải file, xem kết quả kiểm tra, theo dõi xử lý |
| Network Flows | Tra cứu từng flow và 70 feature |
| Phát hiện tấn công | Xem nhãn và Confidence của từng flow, lọc theo loại tấn công, giao thức, IP |
| Cảnh báo IDS | Lọc, tiếp nhận, ghi chú, đổi trạng thái một hoặc nhiều cảnh báo |
| Phân tích IP | IP có nhiều flow nghi tấn công và đồ thị kết nối |
| Lịch sử phân tích | Xem lại, thử lại, xóa, tải file kết quả |
| Hiệu suất mô hình | So sánh 4 mô hình trên tập test CIC-IDS2017, lý do chọn Random Forest, ma trận nhầm lẫn |
| Quản lý dữ liệu | Mô tả dataset và 70 feature |
| Báo cáo thống kê | Xuất báo cáo theo phân tích, cảnh báo, loại tấn công, mô hình |
| Người dùng (Admin) | Tạo, phê duyệt, khóa tài khoản, đổi vai trò, đặt lại mật khẩu |
| Cấu hình | Thông tin mô hình, Padding Normalization mặc định, giới hạn, bảng mức độ. Chỉ Admin sửa được |

## Đọc kết quả cho đúng
- **Dự đoán tấn công** nghĩa là mô hình thấy flow giống mẫu tấn công trong dữ liệu huấn luyện. Cần đối chiếu log trước khi kết luận.
- **Confidence** là đầu ra của mô hình, chưa hiệu chỉnh. 95% không có nghĩa là đúng 95 trên 100 lần.
- **Mức độ** đến từ bảng quy tắc theo loại tấn công, không liên quan đến Confidence.
- **Tỷ lệ phát hiện** là phần trăm flow bị dự đoán là tấn công, không phải tỷ lệ phát hiện đúng.
- **Không có Accuracy** cho file bạn tải lên, vì file không có nhãn đúng để so. Accuracy ở mục Hiệu suất mô hình là của tập test CIC-IDS2017.
- **Ngữ nghĩa chưa kiểm chứng** xuất hiện ở mọi phân tích, xem [giới hạn](KNOWN_LIMITATIONS.md).
- Luôn đọc phần cảnh báo màu vàng: số gói bị bỏ qua và lý do.

## Khi nào bật Padding Normalization
Khi bắt gói ngay trên máy gửi, khung ngắn thường chưa có padding, khác với dữ liệu huấn luyện và có thể làm mô hình bỏ sót. Nếu kết quả báo có nhiều khung dưới 60 byte, hãy phân tích lại với tùy chọn này và so hai kết quả. Tùy chọn làm thay đổi feature nên mặc định tắt.

## Mức độ mặc định
| Mức độ | Nhãn |
|---|---|
| Nghiêm trọng (Critical) | Heartbleed, Infiltration, Web SQL Injection |
| Cao (High) | DDoS, DoS Hulk, GoldenEye, Slowloris, SlowHTTPTest, Bot |
| Trung bình (Medium) | FTP-Patator, SSH-Patator, Web Brute Force, Web XSS |
| Thấp (Low) | PortScan |

## Phân tích từ phiên bản cũ
Phân tích chạy trước phiên bản 1.1 có thể dùng nhiều mô hình. Kết quả vẫn còn nguyên trong **Lịch sử phân tích**, có ghi chú **Phân tích từ phiên bản cũ**. Mở một flow để xem dự đoán của từng mô hình và Anomaly Score. Cảnh báo bất thường cũ của Isolation Forest vẫn nằm trong danh sách cảnh báo. Muốn có kết quả chỉ của Random Forest, hãy tải file lên và phân tích lại.
