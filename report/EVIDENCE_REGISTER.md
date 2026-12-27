# Sổ đăng ký bằng chứng

Mỗi hình, bảng và nhóm số liệu trong báo cáo được nối với file nguồn. File không ghi thư mục nằm trong `report/evidence/`. Mọi script chỉ đọc mô hình và dữ liệu đã có, không huấn luyện lại.

Đối chiếu tự động: `backend/.venv/Scripts/python.exe report/scripts/check_report.py`

## Hình
| Hình | Nội dung | Nguồn số liệu | Tạo bởi |
|---|---|---|---|
| Hình 1.1 | Vị trí của bốn mô hình được nghiên cứu trong học máy | Sơ đồ mô tả, không có số liệu đo mới | make_diagrams.py |
| Hình 1.2 | Vị trí của IDS mạng và phạm vi của đề tài | Sơ đồ mô tả, không có số liệu đo mới | make_diagrams.py |
| Hình 1.3 | Từ các gói tin đến một dòng dữ liệu (số liệu minh họa) | Sơ đồ mô tả, không có số liệu đo mới | make_diagrams.py |
| Hình 1.4 | Lịch các cuộc tấn công trong CIC-IDS2017, tổng hợp từ UNB | Trang CIC-IDS2017 của UNB | make_diagrams.py |
| Hình 2.1 | Quy trình nghiên cứu của đề tài | Sơ đồ mô tả, không có số liệu đo mới | make_diagrams.py |
| Hình 2.2 | Ba tầng đầu của Decision Tree đã huấn luyện (tỷ lệ nhãn theo trọng số) | dt_depth.json | make_diagrams.py |
| Hình 2.3 | Cơ chế hoạt động của Random Forest trong đề tài | Sơ đồ mô tả, không có số liệu đo mới | make_diagrams.py |
| Hình 2.4 | Các bước tính của Logistic Regression | Sơ đồ mô tả, không có số liệu đo mới | make_diagrams.py |
| Hình 2.5 | Số lần chia cần để cô lập hai loại điểm (dữ liệu mô phỏng) | if_illustration.json (dữ liệu mô phỏng) | make_diagrams.py |
| Hình 2.6 | Cách chia dữ liệu và phần dữ liệu dùng cho từng mô hình | Sơ đồ mô tả, không có số liệu đo mới | make_diagrams.py |
| Hình 3.1 | Số mẫu của từng nhãn sau khi làm sạch, thang logarit | Data IDS.ipynb | make_charts.py |
| Hình 3.2 | Phân bố của sáu đặc trưng ở hai nhóm lưu lượng (thang logarit) | eda.json | make_charts.py |
| Hình 3.3 | Tương quan giữa 22 đặc trưng tiêu biểu (500.000 mẫu ngẫu nhiên) | correlation.csv | make_charts.py |
| Hình 3.4 | Macro F1 của Decision Tree theo độ sâu được giữ lại | dt_depth.json | make_charts.py |
| Hình 3.5 | Kết quả của Random Forest trên tập test theo số cây | rf_model_analysis.json | make_charts.py |
| Hình 3.6 | So sánh ba mô hình phân loại trên tập test | error_analysis.json, cm_*.csv | make_charts.py |
| Hình 3.7 | F1 của từng nhãn với ba mô hình phân loại | cm_*.csv | make_charts.py |
| Hình 3.8 | Ma trận nhầm lẫn của Random Forest (màu theo tỷ lệ trong từng hàng) | cm_RF.csv | make_charts.py |
| Hình 3.9 | Đường Precision–Recall và tỷ lệ phát hiện của Isolation Forest | if_scores.npz, Model/Isolation Forest | make_charts.py |
| Hình 3.10 | Phân bố điểm bất thường của hai nhóm lưu lượng | if_scores.npz | make_charts.py |
| Hình 3.11 | Mười bốn đặc trưng quan trọng nhất của Random Forest | rf_model_analysis.json | make_charts.py |
| Hình 3.12 | Ba loại lỗi của Random Forest và Decision Tree | error_analysis.json | make_charts.py |
| Hình 3.13 | Các cặp nhãn hay nhầm nhất của Random Forest | rf_confusion_pairs.csv | make_charts.py |
| Hình 3.14 | Hai dấu hiệu cho thấy nhãn gốc có thể bị thiếu | label_audit.json | make_charts.py |
| Hình 3.15 | Phân bố Confidence của dự đoán đúng và dự đoán sai | rf_confidence.npz | make_charts.py |
| Hình 3.16 | Số báo nhầm và bỏ sót của Random Forest theo ngưỡng cảnh báo | thresholds.json | make_charts.py |
| Hình 3.17 | Tỷ lệ cảnh báo đúng theo tỷ lệ flow tấn công trong mạng | error_analysis.json và công thức PPV | make_charts.py |
| Hình 3.18 | Kiến trúc của Sentinel IDS | Sơ đồ mô tả, không có số liệu đo mới | make_diagrams.py |
| Hình 3.19 | Quy trình từ file tải lên đến cảnh báo | Sơ đồ mô tả, không có số liệu đo mới | make_diagrams.py |
| Hình 3.20 | Kiểm tra file trước khi phân tích | Website 1.2, dữ liệu tổng hợp | capture_screenshots.mjs |
| Hình 3.21 | Kết quả phân tích file minh họa | Website 1.2, dữ liệu tổng hợp | capture_screenshots.mjs |
| Hình 3.22 | Trang Dashboard | Website 1.2, dữ liệu tổng hợp | capture_screenshots.mjs |
| Hình 3.23 | Danh sách cảnh báo | Website 1.2, dữ liệu tổng hợp | capture_screenshots.mjs |
| Hình 3.24 | Chi tiết một cảnh báo | Website 1.2, dữ liệu tổng hợp | capture_screenshots.mjs |
| Hình 3.25 | Cơ sở lựa chọn mô hình hiển thị trên website | Website 1.2, dữ liệu tổng hợp | capture_screenshots.mjs |
| Hình 3.26 | Quy trình triển khai và các lớp kiểm soát một file tải lên | Sơ đồ mô tả, không có số liệu đo mới | make_diagrams.py |
| Hình 3.27 | Trang đăng nhập (trái) và đăng ký (phải) trên Cloud | Website 1.2, dữ liệu tổng hợp | capture_screenshots.mjs |
| Hình 3.28 | Quản trị viên phê duyệt tài khoản mới (tài khoản minh họa) | Website 1.2, dữ liệu tổng hợp | capture_screenshots.mjs |

## Bảng
| Bảng | Nội dung | Nguồn |
|---|---|---|
| Bảng 1.1 | So sánh phân loại có giám sát và phát hiện bất thường | Nhóm tổng hợp từ nội dung mục 1.1.2, không có số liệu đo |
| Bảng 1.2 | Các loại tấn công trong CIC-IDS2017 | [6], [8]; cổng đích: eda.json |
| Bảng 1.3 | So sánh một số bộ dữ liệu phát hiện xâm nhập | Khảo sát [7]; CIC-IDS2017: [6], [8] |
| Bảng 1.4 | Một số nghiên cứu tiêu biểu trên thế giới | Các bài được trích trong bảng |
| Bảng 1.5 | Một số nghiên cứu tại Việt Nam | Các bài được trích trong bảng |
| Bảng 2.1 | So sánh đặc điểm của bốn mô hình | Tổng hợp từ mục 2.2 đến 2.5 |
| Bảng 2.2 | Thiết lập dò siêu tham số | Decision Tree.ipynb, Random Forest.ipynb, Logistic Regression.ipynb, Isolation Forest.ipynb |
| Bảng 3.1 | Môi trường thực nghiệm | Notebook; docs/TEST_REPORT.md; backend/requirements.txt |
| Bảng 3.2 | Tám file dữ liệu gốc của CIC-IDS2017 | files_labels.json |
| Bảng 3.3 | Vấn đề của dữ liệu và cách xử lý | Data IDS.ipynb; eda.json (trung vị) |
| Bảng 3.4 | Các nhóm đặc trưng dùng cho mô hình | Model/Random Forest/model_metadata.json |
| Bảng 3.5 | Số mẫu của từng nhãn qua các bước xử lý | files_labels.json; Data IDS.ipynb; cm_RF.csv |
| Bảng 3.6 | Cấu hình tốt nhất và thời gian huấn luyện | Notebook; các file kết quả trong Model/ |
| Bảng 3.7 | Kết quả tổng thể trên tập test (đơn vị: %) | error_analysis.json; baseline.json; cm_*.csv |
| Bảng 3.8 | Ba loại lỗi và thời gian dự đoán trên tập test | error_analysis.json; baseline.json; thời gian: Model/ |
| Bảng 3.9 | Kết quả theo từng nhãn trên tập test (đơn vị: %) | cm_RF.csv, cm_DT.csv, cm_LR.csv |
| Bảng 3.10 | Kết quả hai lớp của Isolation Forest trên tập test (đơn vị: %) | Model/Isolation Forest/evaluation_results.csv |
| Bảng 3.11 | Số flow theo kết quả của hai mô hình | error_analysis.json |
| Bảng 3.12 | Mẫu dự đoán sai điển hình của Random Forest | rf_error_examples.csv |
| Bảng 3.13 | Nguồn gốc của ba cặp báo nhầm lớn nhất | rf_false_alarm_origin.json; bot_origin.json |
| Bảng 3.14 | Số flow tấn công bị bỏ sót theo nhãn và loại nút lá | dt_missed.json; cm_*.csv |
| Bảng 3.15 | Tỷ lệ dự đoán đúng theo khoảng Confidence | error_analysis.json |
| Bảng 3.16 | Các tiêu chí lựa chọn mô hình | error_analysis.json; if_model_analysis.json; Model/ |
| Bảng 3.17 | Mức độ cảnh báo theo loại tấn công | poc/config/severity_rules.json |
| Bảng 3.18 | Cấu hình triển khai trên Railway | docs/CLOUD_DEPLOYMENT.md; docs/SECURITY.md; deploy/production.env |
| Bảng 3.19 | Kết quả kiểm thử của phiên bản 1.2 | docs/TEST_REPORT.md |
| Bảng 3.20 | Hạn chế của nghiên cứu và hướng khắc phục | docs/KNOWN_LIMITATIONS.md; phân tích ở mục 3.2 đến 3.5 |
| Bảng 3.21 | Tài nguyên phục vụ tái lập kết quả | Cấu trúc thư mục dự án |

## Script và file bằng chứng
| Script trong `report/scripts/` | Sinh ra | Dùng cho |
|---|---|---|
| analyze_data.py | eda.json, correlation.csv | Phân bố, tương quan, cổng đích (3.2.4, 3.4.5) |
| analyze_files.py | files_labels.json | Số dòng và nhãn của tám file gốc |
| analyze_errors.py | error_analysis.json, cm_*.csv, rf_confusion_pairs.csv, rf_error_examples.csv, rf_confidence.npz, bot_vs_benign_median.csv | Chỉ số, khoảng tin cậy, McNemar, cặp nhầm, Confidence |
| analyze_models.py | rf_model_analysis.json, if_model_analysis.json, if_scores.npz | Số cây, độ quan trọng hoán vị, Isolation Forest |
| analyze_extra.py | dt_depth.json, thresholds.json, twins.json, rf_attack_score.npz | Độ sâu cây, ngưỡng cảnh báo, dòng trùng giữa train và test |
| baseline.py | baseline.json | Hai mốc đơn giản |
| trace_errors.py, bot_origin.py | rf_false_alarm_origin.json, bot_origin.json | Nguồn gốc 444 lần báo nhầm |
| label_audit.py | label_audit.json | 565 flow BENIGN giống PortScan; kiểu flow cổng 8080 |
| high_conf_errors.py | rf_high_conf_errors.json | 179 lỗi có Confidence từ 98% |
| dt_missed.py | dt_missed.json | Lý do Decision Tree bỏ sót nhiều hơn |
| same_test.py | same_split.json | Bốn mô hình dùng cùng tập train và test |
| make_diagrams.py | if_illustration.json | Dữ liệu mô phỏng cho Hình 2.5 |
| check_report.py | Không sinh file | Đối chiếu số liệu trong file Word với các nguồn ở trên |

## Số liệu chính
| Số liệu | Giá trị | Nguồn |
|---|---|---|
| Random Forest: Accuracy, Macro F1 | 99,86%; 90,39% (khoảng tin cậy 87,07 – 92,72) | error_analysis.json |
| Random Forest: báo nhầm, bỏ sót, sai loại | 460; 84; 179 | error_analysis.json |
| Decision Tree: Accuracy, Macro F1, bỏ sót | 99,83%; 89,96%; 328 | error_analysis.json |
| Logistic Regression: Accuracy, Macro F1 | 48,50%; 24,08% | error_analysis.json |
| Isolation Forest: Recall, F1 hai lớp | 45,57%; 60,57% | Model/Isolation Forest/evaluation_results.csv |
| McNemar giữa hai mô hình cây | χ² = 33,63; p ≈ 6,7 × 10⁻⁹ | error_analysis.json |
| Kiểm thử local | 97 + 18 + 17 + 45 = 177 | docs/TEST_REPORT.md |
| Kiểm thử Cloud, báo cáo riêng | Linux 49 đạt; 23 đạt, 9 bỏ qua; API 53/53; trình duyệt 2/2 | docs/TEST_REPORT.md |
| Tải gần mức trần | 48.000 flow trong 10,4 giây | docs/TEST_REPORT.md |
