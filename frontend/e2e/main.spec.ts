import { analyze, done, expect, fits, login, makeUser, PW, readFileSync, repo, SCREENS, settle, shots, test } from "./base"
test.describe.configure({ mode: "serial" })
const U = "e2e.main"

test("đăng nhập, mật khẩu tạm, đăng xuất", async ({ page }) => {
  const temp = await makeUser(U)
  await page.goto("/alerts"); await expect(page).toHaveURL(/login/)
  await page.getByRole("button", { name: "Đăng nhập" }).click(); await expect(page.getByText("Nhập tên đăng nhập")).toBeVisible()
  const pw = page.getByLabel("Mật khẩu", { exact: true })
  await page.getByLabel("Tên đăng nhập").fill(U); await pw.fill("sai"); await page.getByRole("button", { name: "Hiện mật khẩu" }).click(); await expect(pw).toHaveAttribute("type", "text")
  await page.getByRole("button", { name: "Đăng nhập" }).click(); await expect(page.getByRole("alert")).toContainText("không đúng")
  await pw.fill(temp); await page.getByRole("button", { name: "Đăng nhập" }).click(); await expect(page).toHaveURL(/change-password/)
  await page.getByLabel("Mật khẩu hiện tại").fill(temp); await page.getByLabel("Mật khẩu mới", { exact: true }).fill(PW); await page.getByLabel("Nhập lại mật khẩu mới").fill("khác"); await page.getByRole("button", { name: "Đổi mật khẩu" }).click(); await expect(page.getByText("Hai lần nhập không khớp")).toBeVisible()
  await page.getByLabel("Nhập lại mật khẩu mới").fill(PW); await page.getByRole("button", { name: "Đổi mật khẩu" }).click()
  await expect(page.getByText("Chưa có phân tích nào hoàn thành")).toBeVisible()          // không có số giả khi trống
  await page.getByRole("button", { name: "Tài khoản" }).click(); await page.getByRole("menuitem", { name: "Đăng xuất" }).click(); await expect(page).toHaveURL(/login/)
})
test("PCAP tới cảnh báo, dashboard, báo cáo", async ({ page }) => {
  await login(page, U); await page.goto("/analyze"); await page.locator("input[type=file]").setInputFiles(repo("demo/synthetic_portscan.pcap"))
  await expect(page.getByRole("switch", { name: "Padding Normalization" })).not.toBeChecked()       // mặc định tắt
  await page.getByRole("switch", { name: "Padding Normalization" }).click(); await expect(page.getByText("làm thay đổi feature đầu vào")).toBeVisible(); await page.getByRole("switch", { name: "Padding Normalization" }).click()
  await expect(page.getByRole("radio")).toHaveCount(0); await expect(page.getByText("Random Forest", { exact: true })).toBeVisible(); await page.screenshot({ path: `${shots}/02-upload-config.png` })
  await expect(page.getByText("chưa kiểm chứng").first()).toBeVisible(); await page.getByRole("button", { name: "Bắt đầu phân tích" }).click()
  await expect(page.getByRole("progressbar", { name: "Tiến độ xử lý" })).toBeVisible(); await done(page); await page.screenshot({ path: `${shots}/03-upload-result.png` })
  const id = page.url().split("/").pop()!
  const a = (await (await page.request.get(`/api/analyses/${id}`)).json()) as { attack_count: number; alert_count: number; flow_count: number }
  expect(a.flow_count).toBe(240); expect(a.attack_count).toBeGreaterThan(150)
  await page.getByRole("link", { name: /Xem .* cảnh báo/ }).click(); await expect(page.getByText(new RegExp(`trong ${a.alert_count}$`))).toBeVisible(); await page.screenshot({ path: `${shots}/05-alerts.png` })
  await page.getByLabel("Nhãn", { exact: true }).selectOption("PORTSCAN"); await expect(page).toHaveURL(/label=PORTSCAN/); await expect(page.getByText(new RegExp(`trong ${a.attack_count}$`))).toBeVisible()
  await page.getByRole("row", { name: /cảnh báo AL-/ }).first().getByRole("cell").nth(1).click(); await expect(page.getByRole("heading", { name: /AL-\d+: PORTSCAN/ })).toBeVisible()
  await page.getByRole("button", { name: "Tiếp nhận cảnh báo" }).click(); await expect(page.getByRole("button", { name: "Tiếp nhận cảnh báo" })).toHaveCount(0)
  await page.getByLabel("Ghi chú điều tra").fill("<img src=x onerror=alert(1)> đã đối chiếu log"); await page.getByLabel("Trạng thái").selectOption("RESOLVED"); await page.getByRole("button", { name: "Lưu cập nhật" }).click()
  await expect(page.getByText("<img src=x onerror=alert(1)> đã đối chiếu log")).toBeVisible(); await page.screenshot({ path: `${shots}/06-alert-detail.png` })
  await page.getByRole("link", { name: "Dashboard" }).click(); await expect(page.getByRole("link", { name: /^Dự đoán tấn công/ })).toContainText(String(a.attack_count)); await expect(page.getByRole("link", { name: /^Chưa xử lý/ })).toContainText(String(a.alert_count - 1))
  await page.goto(`/reports?type=ANALYSIS&analysis_id=${id}`); await expect(page.getByRole("article")).toContainText("synthetic_portscan.pcap"); await page.screenshot({ path: `${shots}/12-report.png` })
  for (const [b, sig] of [["PDF", "%PDF"], ["CSV", "\ufeff"]] as const) { const d = page.waitForEvent("download"); await page.getByRole("button", { name: b, exact: true }).click(); expect(readFileSync(await (await d).path(), "utf8").startsWith(sig)).toBe(true) }
  await page.getByRole("tab", { name: "Đã lưu" }).click(); await expect(page.getByRole("row")).toHaveCount(3)
})
test("x01.pcap chỉ chạy Random Forest", async ({ page }) => {
  await login(page, U); const id = await analyze(page, repo("poc/samples/x01.pcap")); await done(page)
  await expect(page.getByText(/gói không được phân tích: IPv6/)).toBeVisible(); await expect(page.getByText("Isolation Forest")).toHaveCount(0)
  await page.goto(`/detections?analysis_id=${id}`); await expect(page.getByText(/trong 281$/)).toBeVisible(); await expect(page.getByRole("button", { name: "So sánh mô hình" })).toHaveCount(0); await expect(page.getByLabel("Mô hình", { exact: true })).toHaveCount(0); await expect(page.getByRole("columnheader", { name: "Anomaly Score" })).toHaveCount(0)
  await page.getByRole("row", { name: /^flow/ }).first().getByRole("cell").first().click(); const dr = page.getByRole("dialog"); await expect(dr.getByText("70 feature của flow")).toBeVisible(); await expect(dr.getByRole("row")).toHaveCount(1 + 70); await expect(dr.getByText("Random Forest", { exact: true })).toBeVisible(); await page.keyboard.press("Escape"); await expect(dr).toHaveCount(0)
  await page.goto(`/history/${id}`)
  for (const [t, x] of [["Network Flows", /trong 281$/], ["Tương thích feature", /Schema khớp 70\/70/], ["Dự đoán", /trong 281$/], ["Nhật ký xử lý", /Khớp schema/], ["Xuất dữ liệu", /processed_features.csv/]] as const) { await page.getByRole("tab", { name: t }).click(); await expect(page.getByText(x).first()).toBeVisible() }
  const d = page.waitForEvent("download"); await page.getByRole("listitem").filter({ hasText: "predictions.csv" }).getByRole("link").click(); expect(readFileSync(await (await d).path(), "utf8").trim().split("\n").length).toBe(281 + 1)
})
test("bộ lọc, sắp xếp, cột, thông báo", async ({ page }) => {
  await login(page, U); await page.goto("/flows"); await expect(page.getByText(/trong 521$/)).toBeVisible()
  await page.getByPlaceholder("Tìm địa chỉ IP").fill("10.0.0.53"); await expect(page.getByText(/trong 40$/)).toBeVisible(); await page.reload(); await expect(page.getByText(/trong 40$/)).toBeVisible()
  await page.getByRole("button", { name: "Cổng nguồn" }).click(); await expect(page.getByRole("columnheader", { name: "Cổng nguồn" })).toHaveAttribute("aria-sort", "descending"); await expect(page.getByRole("row", { name: /^flow/ }).first()).toContainText("50039")
  await page.getByRole("button", { name: "Sau" }).click(); await expect(page.getByText("Trang 2/2")).toBeVisible()
  await page.getByRole("button", { name: "Cột" }).click(); await page.getByRole("menuitemcheckbox", { name: "Byte/giây" }).click(); await page.keyboard.press("Escape"); await expect(page.getByRole("columnheader", { name: "Byte/giây" })).toHaveCount(0)
  await page.getByRole("button", { name: "Xóa bộ lọc" }).click(); await expect(page.getByText(/trong 521$/)).toBeVisible()
  await page.getByRole("button", { name: /Thông báo/ }).click(); await page.getByRole("button", { name: /Hoàn thành: x01.pcap/ }).click(); await expect(page).toHaveURL(/history\/AN-/)
  await page.goto("/alerts"); await page.getByRole("checkbox", { name: "Chọn cả trang" }).click(); await page.getByRole("button", { name: "Đổi trạng thái" }).click(); await page.getByRole("menuitem", { name: "Báo nhầm" }).click(); await expect(page.getByText("Đã cập nhật 25 cảnh báo")).toBeVisible()
})
test("mọi màn hình: chụp ảnh, giao diện sáng", async ({ page }) => {
  test.setTimeout(180_000); await login(page, U)
  for (const [u, n] of SCREENS) { await page.goto(u); await expect(page.getByRole("heading", { level: 1 })).toBeVisible(); await settle(page); await fits(page, `${n} 1440`); await page.screenshot({ path: `${shots}/${n}.png`, fullPage: true }) }
  await page.setViewportSize({ width: 1440, height: 900 }); await page.goto("/"); await page.getByRole("button", { name: "Chuyển sang giao diện sáng" }).click(); await expect(page.locator("html")).not.toHaveClass(/dark/); await settle(page); await page.screenshot({ path: `${shots}/01-dashboard-light.png`, fullPage: true })
  await page.reload(); await expect(page.locator("html")).not.toHaveClass(/dark/); await page.getByRole("button", { name: "Thu gọn menu" }).click(); await expect(page.getByRole("link", { name: "Cảnh báo IDS" })).toBeVisible()
})
