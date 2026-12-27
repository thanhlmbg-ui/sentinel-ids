# PoC: PCAP → flow → 70 feature → IDS model → cảnh báo

Phân tích **file offline**. Kết quả là dự đoán, không phải xác nhận tấn công. Tương thích ngữ nghĩa 70 feature đang ở trạng thái **UNVERIFIED** cho tới khi chạy Test 05 với PCAP gốc CIC-IDS2017.

## Chạy
Mở PowerShell trong thư mục `poc`:
```powershell
.venv\Scripts\python run_analysis.py samples\x01.pcap
.venv\Scripts\python run_analysis.py samples\x01.pcap --models "Random Forest" "Decision Tree" "Logistic Regression" "Isolation Forest"
```
Kết quả nằm trong `outputs\<job_id>\`. Mã thoát 0 là thành công, 1 là thất bại (xem `error` trong `analysis_summary.json`).

| Tùy chọn | Ý nghĩa |
|---|---|
| `--models` | Mặc định Random Forest + Isolation Forest |
| `--max-mb` | Giới hạn dung lượng, mặc định 500 |
| `--normalize-padding` | Tính khung < 60 byte như đã có padding Ethernet (dữ liệu huấn luyện luôn có). Mặc định tắt |
| `--allow-incompatible-profile` | Cho phép CSV từ CICFlowMeter V4. Dự đoán không đáng tin |

## Kiểm thử
```powershell
.venv\Scripts\python -m pytest -q tests
.venv\Scripts\python scripts\baseline_models.py "Random Forest"     # hoặc 3 model còn lại; Isolation Forest mất khoảng 1 phút
.venv\Scripts\python scripts\hash_originals.py check                 # dataset, notebook, model không đổi
```

## Test 05 với PCAP gốc CIC (chưa chạy được)
1. Tải một PCAP theo ngày và `GeneratedLabelledFlows.zip` từ trang CIC-IDS2017 của UNB (trang yêu cầu điền form).
2. `run_analysis.py <file.pcap> --max-mb 20000`
3. `python scripts\compare_reference.py outputs\<job>\extracted_flows.csv <CSV cùng ngày> --predict`

Mỗi feature đạt khi ≥ 99% flow đã ghép nằm trong dung sai: đếm, cờ, cổng, window khớp tuyệt đối; thời gian, tốc độ, byte lệch tối đa 1% (dataset gốc bị làm tròn).

## Dựng lại từ đầu
Cần `tools/jdk8/` (Temurin 8 bản zip), `tools/commons-math3-3.5.jar`, Python 3.14 và `requirements.txt`. Sau đó chạy `bash extractor/build.sh`.
`scripts/dataset_facts.py`, `build_preprocessing_metadata.py`, `build_config.py` sinh lại `config/` theo thứ tự đó.

## Bộ trích xuất
- `extractor/upstream_a26aae2/`: 7 file Java **giữ nguyên** từ CICFlowMeter commit `a26aae2` (03/04/2018), kèm giấy phép.
- `extractor/src/`: phần viết mới. `PcapSource` thay jNetPcap native và tái tạo hành vi jNetPcap 1.3.0; các shim thay SLF4J, commons-lang3 và `FormatUtils`. Không có Log4j, Tika, Weka, Npcap.
- Không dùng `1d4e34e` hoặc V4: từ `21790da` (31/05/2018) gói đầu tiên bị tính vào chiều Backward; V4 còn khác về cờ, subflow, init window và ranh giới flow.

`outputs/` và `samples/` chứa dữ liệu mạng (địa chỉ IP, payload trong `input/`). Không chia sẻ hoặc đưa lên Git.
