# Cài đặt (Windows 10/11)

Mọi thứ nằm trong thư mục dự án. Không cần Administrator hay Docker, không đổi PATH hoặc Anaconda.

## Cần có
| Thành phần | Phiên bản đã kiểm thử | Ghi chú |
|---|---|---|
| Python | 3.14.6 (tối thiểu 3.12) | Để tạo môi trường riêng `backend/.venv` |
| Node.js | 24.13 | Chỉ cần khi build giao diện |
| JDK 8 bản zip (Temurin) | Giải nén vào `poc/tools/jdk8/` | Không cài vào hệ thống |
| `commons-math3-3.5.jar` | Đặt ở `poc/tools/` | Thư viện của bộ trích xuất |
| `Model/` | File `.joblib` của Random Forest và các file kết quả đánh giá của 4 mô hình | Website chỉ nạp Random Forest. Mã băm phải khớp `poc/config/model_registry.json` |

Nên có 16 GB RAM và 5 GB đĩa trống. Hai mục trong `poc/tools/` không đưa lên Git, máy mới phải chép hoặc tải lại.

## Các bước
```powershell
powershell -ExecutionPolicy Bypass -File scripts\setup.ps1
powershell -ExecutionPolicy Bypass -File scripts\start.ps1
```
`setup.ps1` tạo môi trường Python, cài đúng phiên bản trong `backend/requirements.txt`, cài thư viện giao diện theo `package-lock.json`, build, rồi kiểm tra môi trường. Nếu có nhiều bản Python, chỉ rõ bản muốn dùng: `-Python "C:\...\python.exe"`.

`start.ps1` kiểm tra môi trường, tạo hoặc nâng cấp database, tạo tài khoản quản trị nếu chưa có, rồi chạy website.

| Tùy chọn của `start.ps1` | Tác dụng |
|---|---|
| `-NoBrowser` | Không tự mở trình duyệt |
| `-Dev` | Chạy thêm Vite tại http://127.0.0.1:5173 để sửa giao diện |

## Lệnh riêng lẻ
Chạy trong thư mục `backend`:
```powershell
.venv\Scripts\python ..\scripts\check_env.py            # kiểm tra môi trường
.venv\Scripts\python -m app.cli init-db                 # tạo hoặc nâng cấp database
.venv\Scripts\python -m app.cli create-admin            # tạo quản trị viên, nhập mật khẩu
.venv\Scripts\python -m app.cli reset-admin --username admin   # quên mật khẩu quản trị
.venv\Scripts\python -m app.cli backup                  # sao lưu database và kết quả vào storage/backups
.venv\Scripts\python -m app.cli restore --file <file>  # khôi phục ở lần khởi động sau
.venv\Scripts\python -m app                             # chỉ chạy backend
```
Chỉ chạy frontend khi phát triển: `npm run dev` trong thư mục `frontend`.

## Cấu hình
Mặc định chạy được ngay. Muốn đổi cổng hoặc nơi lưu dữ liệu, chép `.env.example` thành `.env`. Giới hạn dung lượng, thời gian xử lý và thời hạn lưu trữ sửa trong mục **Cấu hình** của website.

## Sao lưu và gỡ bỏ
Dùng lệnh `backup` ở trên, website không cần dừng; hoặc dừng website rồi chép thư mục `storage/`. Để gỡ, xóa thư mục dự án; hệ thống không ghi gì ra ngoài.

## Lỗi thường gặp
| Hiện tượng | Cách xử lý |
|---|---|
| Cổng 8000 đang được dùng | Đặt `SENTINEL_PORT` khác trong `.env` |
| Không thấy Java | Kiểm tra có `poc/tools/jdk8/.../bin/java.exe` |
| Trang báo `FRONTEND_NOT_BUILT` | Chạy lại `setup.ps1` |
| `start.ps1` từ chối quyền Administrator | Mở PowerShell bình thường |
