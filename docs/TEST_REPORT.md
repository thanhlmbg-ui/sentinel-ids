# Báo cáo kiểm thử

Phiên bản 1.2 (đăng ký tài khoản, triển khai Cloud), ngày 2026-12-27. Windows 11, 12 CPU logic, 16 GB RAM, Python 3.14.6, Node 24.13, Microsoft Edge.

## Kết quả
| Bộ kiểm thử | Kết quả | Lệnh |
|---|---|---|
| Backend: đơn vị và tích hợp | 97/97 đạt | `bash scripts/test_backend.sh` |
| PoC (hồi quy) | 45/45 đạt | trong `poc`: `.venv\Scripts\python -m pytest -q tests` |
| Frontend | 18/18 đạt | trong `frontend`: `npm test` |
| E2E trên trình duyệt | 17/17 đạt | `npm run e2e` |
| TypeScript, ESLint, build | Không lỗi, không cảnh báo ESLint | `npm run lint`, `npm run build` |
| Linux, trong lúc build image | 49 backend đạt; PoC 23 đạt, 9 bỏ qua vì cần `x01.pcap` là dữ liệu mạng thật | tự chạy khi deploy |
| Website thật trên Railway | API 53/53, trình duyệt 2/2 | `scripts/online_check.py`, `playwright.online.config.ts` |
| Migration | Khớp mô hình dữ liệu | trong `backend`: `.venv\Scripts\python -m alembic check` |
| 63 file gốc (dataset, notebook, model) | SHA-256 không đổi | `poc\.venv\Scripts\python poc\scripts\hash_originals.py check` |
| **Test 05: đối chiếu PCAP gốc CIC-IDS2017** | **BLOCKED, UNVERIFIED** | Thiếu PCAP gốc, xem [giới hạn](KNOWN_LIMITATIONS.md) |

Kiểm thử dùng kho lưu trữ tạm, không đụng tới `storage/`.

## Đã kiểm những gì
- **Đúng với PoC:** `x01.pcap` qua website cho cùng feature, cùng dự đoán, cùng 281 flow như PoC, kể cả khi chia khối 17 dòng.
- **Đầu vào:** PCAP, PCAPNG, CSV, NaN và Infinity; từ chối file rỗng, sai định dạng, hỏng, CSV thiếu feature; file không có flow báo lỗi rõ.
- **Chỉ chạy Random Forest:** tiến trình phân tích chỉ mở file `random_forest.joblib`; mỗi flow có một dự đoán; API từ chối trường chọn mô hình.
- **Nghiệp vụ:** cảnh báo khi và chỉ khi nhãn khác BENIGN, tối đa một cảnh báo mỗi flow; mức độ theo quy tắc.
- **Dữ liệu cũ:** phân tích nhiều mô hình vẫn xem, xuất, báo cáo và xóa được. Database chính thức đối chiếu với bản sao lưu trước khi đổi: 19 bảng, không dòng nào mất hoặc khác. Hai phân tích thật đã có mở được trên trình duyệt.
- **Job:** tiến độ, hủy giữa chừng, thử lại, khởi động lại, quá giờ, hết RAM, quá nhiều flow, xóa.
- **Bảo mật:** mọi API cần đăng nhập, phân quyền, CSRF, giới hạn đăng nhập, đường dẫn độc hại, công thức CSV, nhật ký không chứa mật khẩu.
- **Giao diện:** mọi test E2E thất bại nếu có lỗi JavaScript, vi phạm CSP, lỗi 5xx hoặc kết nối ra ngoài. Không tràn ngang ở 390, 768 và 1920 px.

## Kiểm thử trên Railway
Chỉ dùng dữ liệu tổng hợp.
- **Đúng với bản Windows:** PCAP, PCAPNG và CSV cho cùng số flow và cảnh báo; test khi build so từng byte của 70 feature và mọi nhãn.
- **Cách ly:** website tự thử và bị chặn khi mở mạng, đọc database, ghi ra ngoài, đọc môi trường của tiến trình cha, chạy chương trình khác, gửi tín hiệu cho tiến trình cha.
- **Bảo mật:** chuyển HTTP sang HTTPS, HSTS, cookie Secure, CORS, CSRF, tự gán quyền, xem dữ liệu người khác, đọc file ngoài thư mục, file quá lớn, IP giả, phiên sau đăng xuất.
- **Giao diện:** 11 trang ở 1440 và 390 px không tràn ngang, không lỗi JavaScript, không request nào ra ngoài địa chỉ website.
- **Giữ dữ liệu:** tài khoản, phân tích, 600 cảnh báo cùng trạng thái, báo cáo và mã băm của file dự đoán giống hệt sau restart và sau redeploy.
- **Gần mức trần:** 48.000 flow xong trong 10,4 giây; trong lúc đó website phản hồi chậm nhất 0,33 giây. RAM cao nhất Railway ghi nhận là 204 MB trên 1 GB; số này lấy mẫu thưa nên đỉnh thật có thể cao hơn.

## Random Forest trước và sau khi đổi
So mã cũ với mã mới trên 8 đầu vào: `x01.pcap` và file demo (có và không có Padding Normalization), PCAPNG, hai CSV, và một PCAP tổng hợp 20.000 flow.

| So sánh | Kết quả |
|---|---|
| File 70 feature | Giống từng byte |
| Nhãn, thứ tự flow, mức độ | Không khác dòng nào |
| Confidence | Lệch tối đa 1,1 × 10⁻¹⁶, do thứ tự cộng số khi chạy song song. Hai lần chạy cùng mã cũ cũng lệch đến 2,2 × 10⁻¹⁶ |

Số cảnh báo giảm vì không còn tín hiệu của Isolation Forest:

| File | Trước | Sau |
|---|---|---|
| `x01.pcap` | 16 | 0 |
| CSV mẫu DDoS | 895 | 866 |
| CSV có NaN | 3 | 1 |
| Demo quét cổng | 200 | 200 |

## Lỗi tìm thấy và đã sửa
| Lỗi | Ảnh hưởng |
|---|---|
| Bất thường của Isolation Forest bị đếm là tấn công | Sai số liệu tấn công |
| Tìm theo IP luôn trả 0 kết quả | Bộ lọc không dùng được |
| ID job được cấp lại sau khi xóa | Job mới bị đánh dấu lỗi nhầm |
| File 200.000 flow làm Java hết RAM, chạy khoảng 8 phút rồi lỗi | File lớn không phân tích được |
| Sửa mức độ ngay sau khi lưu bị dữ liệu tải lại ghi đè | Mất chỉnh sửa |
| Cảnh báo “phần mở rộng không khớp” hiện với mọi file, kể cả file đúng | Cảnh báo sai, gây mất tin cậy |
| Hai yêu cầu tạo cùng tên tài khoản cùng lúc trả lỗi 500 | Nay trả 409 |
| Danh sách không có bộ lọc luôn báo tổng số là 1 | Quản trị viên không sang được trang sau khi có hơn 25 người dùng hoặc dòng nhật ký. Phát hiện khi xem ảnh chụp website thật |

## Hiệu năng trước và sau
PCAP tổng hợp 100.000 flow (47,8 MB, 200.000 gói), một người dùng, cùng máy. Mỗi bản đo hai lần, xen kẽ: cũ, mới, mới, cũ. Bản cũ chạy chế độ mặc định của nó, Random Forest + Isolation Forest. Bảng ghi trung bình hai lần.

| | Trước | Sau |
|---|---|---|
| Phân tích | 24,1 giây | 16,0 giây (giảm 33%) |
| Trích xuất flow | 3,8 giây | 3,7 giây |
| Ánh xạ và tiền xử lý | 6,7 giây | 5,4 giây |
| Dự đoán | 4,9 giây | 0,4 giây |
| Lưu và sinh cảnh báo | 6,4 giây | 4,7 giây |
| Thời gian CPU của Python | 24,0 giây | 16,3 giây |
| RAM cao nhất của Python | 463 MB | 508 MB (tăng 10%) |
| RAM cao nhất của Java | 803 MB | 802 MB |
| Database | 39 MB | 33 MB |
| Xuất dự đoán ra CSV | 30,4 MB, 6,4 giây | 13,9 MB, 3,5 giây |
| Dashboard | 0,26 giây | 0,24 giây |
| Danh sách flow, trang đầu và trang 4.000 | 0,15 và 0,28 giây | 0,14 và 0,25 giây |
| Xóa phân tích | 1,4 giây | 1,2 giây |

File nhỏ: `x01.pcap` từ 2,2 xuống 1,5 giây; file demo từ 1,9 xuống 1,3 giây.

Thời gian phụ thuộc nhiều vào tải của máy: cùng mã cũ, cùng file, các lần đo khác trong ngày cho 51 và 93 giây. Vì vậy chỉ nên so hai cột đo xen kẽ ở trên, không xem các số này là cam kết.

Chạy lại: `python scripts/benchmark.py`. Một lần đo đầy đủ của mỗi bản: `performance_before_1.1.json` và `performance.json`.

## Chưa kiểm
- Độ chính xác trên PCAP thật có nhãn (Test 05).
- Nhiều người dùng đồng thời, file gần giới hạn 500 MB hoặc 1.000.000 flow, trình duyệt ngoài Edge.
- Cài đặt từ đầu trên một máy khác.
- Kiểm thử xâm nhập độc lập.
