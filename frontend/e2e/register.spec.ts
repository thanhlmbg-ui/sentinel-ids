import { ensureAdmin, expect, fits, login, PW, shots, test } from "./base"
test("đăng ký, đăng nhập, phê duyệt, dùng file mẫu", async ({ page, browser }) => {
  await ensureAdmin(); await page.goto("/login")
  await expect(page.getByRole("tab")).toHaveCount(0); const link = page.getByRole("link", { name: "Đăng ký ngay" }); const a = (await page.getByRole("button", { name: "Đăng nhập" }).boundingBox())!, b = (await link.boundingBox())!; expect(b.y).toBeGreaterThan(a.y + a.height)
  await page.screenshot({ path: `${shots}/00-login.png` }); await link.click(); await expect(page).toHaveURL(/\/register$/)
  await page.getByRole("button", { name: "Đăng ký" }).click(); for (const m of ["Nhập họ và tên", "Cần ít nhất 3 ký tự", "Email không hợp lệ", "Cần ít nhất 10 ký tự"]) await expect(page.getByText(m)).toBeVisible()
  const fill = async (u: string, e: string, again = PW) => { await page.getByLabel("Họ và tên").fill("Người Đăng Ký"); await page.getByLabel("Tên đăng nhập").fill(u); await page.getByLabel("Email").fill(e); await page.getByLabel("Mật khẩu", { exact: true }).fill(PW); await page.getByLabel("Xác nhận mật khẩu").fill(again); await page.getByRole("button", { name: "Đăng ký" }).click() }
  await fill("admin", "a@example.com", "khac"); await expect(page.getByText("Hai lần nhập không khớp")).toBeVisible()
  await fill("admin", "a@example.com"); await expect(page.getByText("Tên đăng nhập đã tồn tại.")).toBeVisible()
  await page.getByRole("button", { name: "Hiện mật khẩu", exact: true }).click(); await expect(page.getByLabel("Mật khẩu", { exact: true })).toHaveAttribute("type", "text"); await page.getByRole("button", { name: "Ẩn mật khẩu", exact: true }).click()
  await page.getByLabel("Mật khẩu", { exact: true }).fill(""); await page.getByLabel("Xác nhận mật khẩu").fill(""); await page.screenshot({ path: `${shots}/00-register.png`, fullPage: true })
  await page.setViewportSize({ width: 390, height: 844 }); await fits(page, "đăng ký 390"); await page.setViewportSize({ width: 1440, height: 900 })
  await fill("tu.dang.ky", "tu@example.com"); await expect(page).toHaveURL(/\/login$/); await expect(page.getByText("Đăng ký thành công")).toBeVisible(); await expect(page.getByLabel("Tên đăng nhập")).toHaveValue("tu.dang.ky")
  // Quản trị viên rút rồi cấp lại quyền phân tích
  const c = await browser.newContext(); const ad = await c.newPage(); await login(ad, "admin"); await ad.goto("/users?q=tu.dang.ky"); await ad.getByRole("button", { name: "Sửa" }).click(); await ad.getByLabel("Cho phép tải file và chạy phân tích").click(); await ad.getByRole("button", { name: "Lưu thay đổi" }).click(); await expect(ad.getByText("Chờ phê duyệt", { exact: true }).last()).toBeVisible()
  await login(page, "tu.dang.ky"); await expect(page.getByText("Tài khoản đang chờ phê duyệt")).toBeVisible(); await page.goto("/analyze"); await expect(page.locator("input[type=file]")).toHaveCount(0); await page.goto("/users"); await expect(page.getByText("Bạn không có quyền")).toBeVisible()
  await ad.goto("/users"); await expect(ad.getByText("1 tài khoản chờ phê duyệt")).toBeVisible(); await ad.getByRole("button", { name: "Xem", exact: true }).click(); await ad.screenshot({ path: `${shots}/14-users-pending.png` }); await ad.getByRole("button", { name: "Phê duyệt" }).last().click(); await expect(ad.getByText("Đã phê duyệt tu.dang.ky")).toBeVisible(); await c.close()
  await page.goto("/analyze"); await expect(page.getByText("Tài khoản đang chờ phê duyệt")).toHaveCount(0); await page.getByRole("button", { name: "Dùng file mẫu" }).click(); await page.getByRole("button", { name: "Bắt đầu phân tích" }).click(); await expect(page.getByRole("link", { name: "Xem 200 cảnh báo" })).toBeVisible({ timeout: 60_000 })
  await page.goto("/account"); await expect(page.getByText("Dung lượng đã dùng")).toBeVisible()
  await page.getByRole("button", { name: "Tài khoản", exact: true }).click(); await page.getByRole("menuitem", { name: "Đăng xuất" }).click(); await expect(page).toHaveURL(/login/)
})
