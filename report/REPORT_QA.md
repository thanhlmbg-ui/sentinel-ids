# Nghiệm thu báo cáo

Ngày 27/12/2026. File Word và PDF gồm 79 trang: bìa, 11 trang đầu (i–xi), 65 trang nội dung, 2 trang tài liệu tham khảo. Có 38 hình, 28 bảng, 23 công thức, 15 tài liệu.

Danh mục được rút từ 41 xuống 15 tài liệu, dựa trên file Word nhóm lưu lúc 17:23. Bản cũ được giữ ở `BAO_CAO_HOC_MAY_SENTINEL_IDS_ban_41_tai_lieu.docx`. Nếu file Word được sửa tiếp, cần xuất lại PDF.

## Đã kiểm tra
| Hạng mục | Kết quả |
|---|---|
| Số liệu trong file Word so với evidence, mô hình, notebook, docs | 224/224 phép đối chiếu khớp (`check_report.py`) |
| Các số không nằm trong phép đối chiếu tự động | Đã liệt kê bằng tùy chọn `--left` và đọc lại. Phần lớn là số mục, năm, số trang tài liệu và hằng số toán học |
| Số liệu trích từ tài liệu | Khớp với nguồn. [6], [7], [9], [10]: đối chiếu với toàn văn. [2], [3], [11]: chỉ đọc được tóm tắt. [8]: trang chính thức của bộ dữ liệu |
| Mục lục, danh mục hình, danh mục bảng | 161 dòng, số trang đều đúng với PDF |
| Tham chiếu hình, bảng, công thức, tài liệu | Không có lỗi tham chiếu; mọi hình và bảng đều được nhắc trong bài; mọi tài liệu đều được trích |
| Bố cục | Đã xem ảnh của cả 79 trang. Không có bảng tràn lề hoặc chú thích rời khỏi hình, bảng. Cột Chữ ký ở bảng phân công theo thành viên còn quá hẹp |
| Cấu trúc file Word | Phần nội dung hợp lệ. Bộ kiểm tra báo một mục không có lược đồ (`word/customizations.xml`, tùy biến thanh công cụ của Word); Word vẫn mở và xuất PDF bình thường |
| Thông tin nhạy cảm | Đã quét file Word, PDF, script và evidence. Không có mật khẩu, token, email cá nhân hay đường dẫn máy |
| 63 file gốc (dataset, notebook, mô hình) | SHA-256 không đổi |
| Bốn mô hình dùng cùng tập train và test | Đúng, cùng dòng và cùng thứ tự |

## Cần nhóm hoàn tất
- Bảng phân công theo thành viên: phần trăm hoàn thành và chữ ký; nới rộng cột Chữ ký.
- Ngày ký ở Lời cảm ơn.

## Chưa kiểm chứng được
- Không tìm thấy file mẫu đúng tên “NHÓM 1_NGUYỄN ĐỨC THẮNG_CN CNTT K22A .docx” và văn bản Master Prompt báo cáo. Báo cáo dùng một file cùng tác giả làm mẫu, và yêu cầu cuối khóa của học phần làm tiêu chí nội dung.
- Test 05 chưa thực hiện vì thiếu PCAP gốc. Kết quả trên CSV không áp dụng cho PCAP mới.
- Website chưa được kiểm thử xâm nhập độc lập.
- Một số nhãn gốc nhiều khả năng bị thiếu hoặc sai. Kết luận này dựa trên đặc trưng của flow, chưa đối chiếu được với địa chỉ IP và thời gian. Nhãn và chỉ số được giữ nguyên.

## Nếu sửa file Word
Bấm Ctrl+A rồi F9 để cập nhật mục lục và các tham chiếu, lưu file, sau đó chọn File, Save As, PDF để xuất lại.
