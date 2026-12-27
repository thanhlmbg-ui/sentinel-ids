# Website trên Railway

| | |
|---|---|
| Website | https://sentinel-web-production-ec5e0913.up.railway.app |
| API | https://sentinel-web-production-ec5e0913.up.railway.app/api |
| Tài liệu API | https://sentinel-web-production-ec5e0913.up.railway.app/api/docs, phải đăng nhập trước |
| Project, service, môi trường | `sentinel-ids`, `sentinel-web`, `production` |
| Quản lý | https://railway.com/project/aef50086-677c-48a3-a7c4-fcae805791d4 |

## Dùng lần đầu
1. Mở website, đăng nhập bằng `admin` và mật khẩu tạm trong file `storage/CLOUD_INITIAL_CREDENTIALS.txt` trên máy đã triển khai.
2. Hệ thống bắt đổi mật khẩu ngay. Đổi xong thì xóa file đó.
3. Người khác tự đăng ký ở **Đăng ký ngay**. Họ đăng nhập được liền nhưng chưa tải file hay phân tích được, cho tới khi quản trị viên bấm **Phê duyệt** ở mục **Người dùng**.

Website không gửi email. Ai quên mật khẩu thì quản trị viên cấp mật khẩu tạm. Nếu chính quản trị viên quên, xem [lệnh quản trị](#lệnh-quản-trị).

## Chi phí và thời hạn
Giá theo tài liệu Railway ngày 2026-12-27. Kiểm tra lại ở https://railway.com/pricing trước khi trả tiền.

| Gói | Giá | Ghi chú |
|---|---|---|
| **Trial (đang dùng)** | 0 đồng | 5 USD dùng thử trong 30 ngày, tới khoảng 2027-01-26. Không cần thẻ. Tối đa 1 GB RAM, 2 vCPU, volume 0,5 GB |
| Free | 0 đồng | Tối đa 0,5 GB RAM, ngủ khi không có người dùng. Chưa thử; giới hạn bộ nhớ hiện tại (600 MB mỗi phân tích) không vừa mức này |
| Hobby | 5 USD/tháng, đã gồm 5 USD tài nguyên | Volume tới 5 GB. Dùng quá 5 USD thì trả thêm phần vượt |

Ước tính mức dùng khi ít người truy cập: khoảng 2 đến 3 USD/tháng, chủ yếu là RAM. Website dùng khoảng 130 đến 200 MB khi chờ.

**Hết thời gian dùng thử mà không nâng cấp thì service dừng, và Railway xóa volume sau 30 ngày.** Muốn giữ dữ liệu, hãy nâng cấp hoặc [chép bản sao lưu về máy](#sao-lưu) trước đó.

Khi đã nâng cấp, nên đặt mức chặn chi phí ở **Workspace → Usage**. Mức chặn cứng thấp nhất là 10 USD.

## Giới hạn đang đặt
| Giới hạn | Mức |
|---|---|
| Dung lượng một file | 50 MB |
| Số flow một phân tích | 50.000 |
| Thời gian xử lý | 600 giây, tối đa chỉnh được 900 |
| Phân tích chạy cùng lúc | 1, các phân tích khác xếp hàng; mỗi người tối đa 2 việc đang chờ hoặc chạy |
| Dung lượng mỗi người | 100 MB, tính cả kết quả |
| Lưu kết quả | 90 ngày; file tải lên mà không phân tích bị xóa sau 24 giờ |

Một phân tích gần 50.000 flow chiếm khoảng 95 MB, tức gần hết phần của một người. Xóa phân tích cũ để lấy lại chỗ.

Giá trị nằm trong `deploy/production.env` và trong tab **Variables** của service. Sửa file không tự đổi giá trị trên Railway.

## Cập nhật phiên bản
```powershell
npx @railway/cli login      # chỉ lần đầu, đăng nhập bằng trình duyệt
powershell -ExecutionPolicy Bypass -File scripts\deploy_cloud.ps1
```
Script chỉ đóng gói các file trong danh sách cho phép của `scripts/make_bundle.py`, và dừng nếu thấy secret, database hoặc mô hình Random Forest bị thay đổi. Dataset, notebook, ba mô hình còn lại, PCAP thật và thư mục `storage/` không bao giờ được tải lên. Thêm `-BundleOnly` để xem gói mà không deploy.

Railway chạy bộ test trên Linux khi build; test không đạt thì bản đang chạy được giữ nguyên. Website gián đoạn vài giây lúc chuyển bản. Phân tích đang chạy dở bị đánh dấu gián đoạn và có thể bấm **Thử lại**. Trước khi nâng cấp lược đồ, database được tự sao lưu.

Kiểm tra sau khi cập nhật, bằng một tài khoản quản trị dành riêng cho kiểm thử:
```bash
ONLINE_ADMIN=ten ONLINE_ADMIN_PW=matkhau backend/.venv/Scripts/python scripts/online_check.py run https://DIA-CHI thu-muc-tam
```
Script tạo tài khoản, phân tích và báo cáo thử; xóa hoặc khóa chúng sau khi xong.

## Sao lưu
Database tự sao lưu mỗi 24 giờ vào `/data/storage/backups`, giữ 3 bản mới nhất. Bản này **chỉ có database** (tài khoản, flow, dự đoán, cảnh báo), không có file tải lên và file kết quả. Nó nằm cùng volume với dữ liệu gốc nên không cứu được khi mất cả volume. Có hai cách giữ bản sao ở nơi khác:

- **Trên Railway:** mở service → **Backups** → tạo thủ công hoặc đặt lịch. Bản sao gồm cả volume. Chưa kiểm tra tính năng này có mở cho gói Trial hay không.
- **Về máy:** cần SSH key đăng ký với tài khoản Railway. Lệnh `railway ssh` đầu tiên sẽ hướng dẫn.
```powershell
npx @railway/cli link       # chọn sentinel-ids, production, sentinel-web
npx @railway/cli ssh -- sentinel backup
npx @railway/cli volume files --volume sentinel-web-volume download /storage/backups ./cloud-backups
```
File sao lưu chứa dữ liệu người dùng và mật khẩu đã băm. Cất ở nơi riêng tư, không đưa lên Git.

## Lệnh quản trị
```powershell
npx @railway/cli ssh -- sentinel status
npx @railway/cli ssh -- sentinel reset-admin --username admin
npx @railway/cli ssh -- sentinel restore --file /data/storage/backups/TEN-FILE.tar.gz
npx @railway/cli restart --service sentinel-web --yes
```
`restore` chỉ kiểm tra và chuẩn bị; dữ liệu được thay ở lần khởi động sau. Dữ liệu trước đó được chuyển vào `backups/before-restore-…`, không bị xóa. Volume chỉ có 0,5 GB nên hãy xem dung lượng trống trước.

Các lệnh qua SSH ở mục này và mục Sao lưu chưa chạy thử trên bản đang hoạt động vì máy triển khai chưa có SSH key. Bản thân `backup` và `restore` đã được kiểm thử tự động trên Linux khi build.

## Tạm dừng
```powershell
npx @railway/cli down --service sentinel-web     # dừng website, giữ volume và cấu hình
powershell -ExecutionPolicy Bypass -File scripts\deploy_cloud.ps1     # chạy lại
```
Khi dừng chỉ còn tính tiền volume, khoảng 0,08 USD/tháng cho 0,5 GB. **Không xóa volume, service hoặc project**: dữ liệu sẽ mất.

## Triển khai lại từ đầu
Dùng khi chuyển sang tài khoản Railway khác. Chạy các lệnh `railway` trong thư mục gói tạo bằng `-BundleOnly`.
1. `railway init --name sentinel-ids`, `railway add --service sentinel-web`.
2. `railway volume add --mount-path /data`. Bắt buộc: thiếu volume thì website từ chối khởi động trên Railway.
3. Đặt các biến trong `deploy/production.env`.
4. Tạo bản băm mật khẩu quản trị trên máy, rồi đặt `SENTINEL_BOOTSTRAP_ADMINS={"admin":"$argon2id$..."}`. Biến chỉ nhận bản băm, không nhận mật khẩu. Xóa biến sau lần chạy đầu.
5. Đặt healthcheck `/api/health` ở **Settings → Deploy**, tạo domain bằng `railway domain`.
6. Chạy `scripts\deploy_cloud.ps1 -Project ID-MOI`.

Không dùng `railway.json`: Railway ngừng đọc file này từ 2027-01-01. Healthcheck và chính sách khởi động lại được lưu trên service.

## Bảo vệ máy chủ
Xem [bảo mật](SECURITY.md). Nếu máy chủ không áp dụng được lớp cách ly, website tự đóng chức năng tải file và chỉ cho dùng file mẫu. Trạng thái nằm ở `/api/health/details`, mục `sandbox`.
