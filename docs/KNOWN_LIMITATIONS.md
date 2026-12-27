# Giới hạn đã biết

## Quan trọng nhất: Test 05 chưa chạy được
Mô hình học từ CSV của CIC-IDS2017. Website tự trích 70 feature từ PCAP bằng mã CICFlowMeter gần thời điểm dataset được tạo. Tên, thứ tự và công thức đã kiểm tra, nhưng **chưa đối chiếu được với PCAP gốc** vì trang tải yêu cầu điền thông tin cá nhân.

Hệ quả: độ chính xác công bố trong mục Hiệu suất mô hình **không áp dụng được** cho PCAP mới. Mọi phân tích mang nhãn `UNVERIFIED`. Cách chạy Test 05 khi có dữ liệu: xem `poc/README.md`.

## Dữ liệu đầu vào
- Chỉ phân tích IPv4 trên Ethernet. IPv6, ARP và loại khác bị bỏ qua và được đếm.
- Flow chỉ có một gói không có dự đoán. Quét cổng không có phản hồi có thể bị bỏ sót vì lý do này.
- File bắt trên máy gửi thường thiếu padding, làm mô hình bỏ sót nếu không bật Padding Normalization.
- CSV phải có đủ 70 feature theo định dạng CIC-IDS2017. CSV của CICFlowMeter V4 bị từ chối.
- Payload mã hóa không được giải mã; hệ thống chỉ dùng thống kê của flow.

## Mô hình
- Chỉ nhận ra 14 loại tấn công có trong CIC-IDS2017. Dataset thu năm 2017 trong phòng lab, có thể khác mạng thật.
- Các lớp rất ít mẫu (Heartbleed, Infiltration, SQL Injection) có chỉ số kém tin cậy.
- Website chỉ dùng Random Forest nên không còn tín hiệu bất thường. Kiểu tấn công lạ có thể bị gắn nhãn bình thường mà không có cảnh báo nào.
- Random Forest báo nhầm nhiều hơn Decision Tree một chút trên tập test (0,110% so với 0,086%).
- Hệ thống không giải thích được feature nào khiến flow bị gắn nhãn.

## Hệ thống
- Phân tích file đã lưu, không giám sát realtime. Không chặn IP.
- Mỗi lúc chạy một phân tích, các phân tích khác xếp hàng.
- Mặc định tối đa 500 MB và 1.000.000 flow. File có rất nhiều kết nối mở cùng lúc có thể vượt RAM; hệ thống báo `EXTRACTOR_MEMORY` và cần chia nhỏ file.
- Số liệu hiệu năng đo với dữ liệu tổng hợp trên một máy, xem [báo cáo kiểm thử](TEST_REPORT.md). Chưa thử tải nhiều người dùng.
- Chỉ kiểm thử bằng Microsoft Edge; màn hình điện thoại được giả lập trong Edge.
- Mức cách ly khi đọc file khác nhau giữa Windows và Cloud, xem [bảo mật](SECURITY.md).
- Bản trên Cloud giới hạn chặt hơn (50 MB, 50.000 flow, 100 MB mỗi người) và phụ thuộc thời hạn gói Railway, xem [triển khai Cloud](CLOUD_DEPLOYMENT.md).

## File demo
`demo/synthetic_portscan.pcap` do chương trình tạo ra. Việc mô hình phát hiện được file này chỉ chứng minh luồng xử lý hoạt động, không chứng minh khả năng phát hiện tấn công thật.

Website chạy được không có nghĩa là đủ điều kiện vận hành trên mạng thực tế.
