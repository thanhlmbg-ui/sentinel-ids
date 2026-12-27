import { expect, test, type Page } from "@playwright/test"
import { mkdirSync } from "node:fs"
import { resolve } from "node:path"
const need = (k: string) => { const v = process.env[k]; if (!v) throw new Error(`Thiếu biến môi trường ${k}`); return v }
const E = { ONLINE_URL: need("ONLINE_URL"), ONLINE_USER: need("ONLINE_USER"), ONLINE_USER_PW: need("ONLINE_USER_PW"), ONLINE_ADMIN: need("ONLINE_ADMIN"), ONLINE_ADMIN_PW: need("ONLINE_ADMIN_PW") }
const root = resolve(import.meta.dirname, "../.."), shots = resolve(root, "docs/screenshots/cloud")
mkdirSync(shots, { recursive: true })
const fits = async (p: Page, n: string) => expect(await p.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth), `${n} tràn ngang`).toBeLessThanOrEqual(0)
const login = async (p: Page, u: string, w: string) => { await p.goto("/login"); await p.getByLabel("Tên đăng nhập").fill(u); await p.getByLabel("Mật khẩu", { exact: true }).fill(w); await p.getByRole("button", { name: "Đăng nhập" }).click(); await expect(p).not.toHaveURL(/login/) }
const watch = (p: Page) => {
  const bad: string[] = []
  p.on("pageerror", (e) => bad.push(e.message)); p.on("response", (r) => { if (r.status() >= 500) bad.push(`${r.status()} ${r.url()}`) })
  p.on("console", (m) => { if (m.type() === "error" && !/status of 4\d\d/.test(m.text())) bad.push(m.text()) })
  p.on("request", (r) => { if (!r.url().startsWith(E.ONLINE_URL) && !/^(data|blob):/.test(r.url())) bad.push(`ra ngoài: ${r.url()}`) })
  return bad
}
test("người dùng: đăng ký, phân tích, mọi trang, xuất file, điện thoại, đăng xuất", async ({ page, browser }) => {
  const bad = watch(page); await page.goto("/login"); await page.screenshot({ path: `${shots}/login.png` }); await page.getByRole("link", { name: "Đăng ký ngay" }).click(); await expect(page).toHaveURL(/\/register$/); await page.screenshot({ path: `${shots}/register.png` })
  await page.getByRole("button", { name: "Đăng ký" }).click(); await expect(page.getByText("Cần ít nhất 10 ký tự")).toBeVisible()
  await login(page, E.ONLINE_USER, E.ONLINE_USER_PW)
  await page.goto("/analyze"); await page.locator("input[type=file]").setInputFiles(resolve(root, "demo/synthetic_portscan.pcap")); await page.getByRole("button", { name: "Bắt đầu phân tích" }).click(); await expect(page.getByText("Tóm tắt kết quả")).toBeVisible({ timeout: 120_000 }); await page.screenshot({ path: `${shots}/analysis.png` })
  const pages = ["/", "/analyze", "/flows", "/detections", "/alerts", "/ips", "/history", "/models", "/dataset", "/reports", "/account"]
  const settle = async (p: Page) => { await expect(p.getByRole("heading", { level: 1 })).toBeVisible(); await expect(p.locator(".animate-pulse")).toHaveCount(0); await p.waitForTimeout(350) }
  for (const u of pages) { await page.goto(u); await settle(page); await fits(page, u); if (u === "/" || u === "/models") await page.screenshot({ path: `${shots}/${u === "/" ? "dashboard" : "models"}.png` }) }
  const m = await browser.newContext({ storageState: await page.context().storageState(), viewport: { width: 390, height: 844 }, isMobile: true, hasTouch: true, locale: "vi-VN", colorScheme: "dark" }); const q = await m.newPage(); const bad2 = watch(q)
  for (const u of pages) { await q.goto(u); await settle(q); await fits(q, `điện thoại ${u}`); if (u === "/") await q.screenshot({ path: `${shots}/dashboard-phone.png` }) }
  await m.close()
  await page.goto("/"); await page.getByRole("button", { name: "Tài khoản", exact: true }).click(); await page.getByRole("menuitem", { name: "Đăng xuất" }).click(); await expect(page).toHaveURL(/login/); await page.goto("/alerts"); await expect(page).toHaveURL(/login/)
  expect([...bad, ...bad2]).toEqual([])
})
test("quản trị viên: người dùng, cài đặt", async ({ page }) => {
  const bad = watch(page); await login(page, E.ONLINE_ADMIN, E.ONLINE_ADMIN_PW); await page.goto("/users"); await expect(page.getByText(E.ONLINE_USER).first()).toBeVisible(); await page.screenshot({ path: `${shots}/users.png` })
  await page.goto("/settings"); await expect(page.getByRole("heading", { level: 1 })).toBeVisible(); await page.waitForTimeout(500); await page.screenshot({ path: `${shots}/settings.png` }); expect(bad).toEqual([])
})
