import { expect, request, test as base, type Page } from "@playwright/test"
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import { join, resolve } from "node:path"

export const PW = "E2e-Mat-khau-2026"
export const file = (n: string) => join(process.env.E2E_FILES!, n)
export const repo = (n: string) => resolve(import.meta.dirname, "../..", n)
export const shots = repo("docs/screenshots")
mkdirSync(shots, { recursive: true })
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms))
/** Admin đổi mật khẩu tạm đúng một lần cho cả bộ test (các worker chạy song song). */
async function admin() {
  const lock = file("admin.lock"), ok = file("admin.ok")
  if (!existsSync(ok)) {
    let mine = false
    try { writeFileSync(lock, "", { flag: "wx" }); mine = true } catch { /* worker khác đang làm */ }
    if (mine) {
      const c = await request.newContext({ baseURL: "http://127.0.0.1:8010" })
      const s = (await (await c.post("/api/auth/login", { data: { username: "admin", password: process.env.E2E_ADMIN_TEMP } })).json()) as { csrf_token: string }
      const r = await c.post("/api/auth/password", { headers: { "X-CSRF-Token": s.csrf_token }, data: { current_password: process.env.E2E_ADMIN_TEMP, new_password: PW } })
      expect(r.status()).toBe(200); await c.dispose(); writeFileSync(ok, "")
    } else while (!existsSync(ok)) await sleep(100)
  }
  const c = await request.newContext({ baseURL: "http://127.0.0.1:8010" })
  const s = (await (await c.post("/api/auth/login", { data: { username: "admin", password: PW } })).json()) as { csrf_token: string }
  return { c, h: { "X-CSRF-Token": s.csrf_token } }
}
export async function makeUser(name: string) {
  const a = await admin()
  const t = (await (await a.c.post("/api/users", { headers: a.h, data: { username: name, full_name: "Người Kiểm Thử", role: "ANALYST" } })).json()) as { temporary_password: string }
  await a.c.dispose(); return t.temporary_password
}
export async function readyUser(name: string) {
  const temp = await makeUser(name)
  const c = await request.newContext({ baseURL: "http://127.0.0.1:8010" })
  const s = (await (await c.post("/api/auth/login", { data: { username: name, password: temp } })).json()) as { csrf_token: string }
  expect((await c.post("/api/auth/password", { headers: { "X-CSRF-Token": s.csrf_token }, data: { current_password: temp, new_password: PW } })).status()).toBe(200); await c.dispose()
}
export const ensureAdmin = async () => { const a = await admin(); await a.c.dispose() }
export async function login(page: Page, name: string, pw = PW) {
  await page.goto("/login"); await page.getByLabel("Tên đăng nhập").fill(name); await page.getByLabel("Mật khẩu", { exact: true }).fill(pw); await page.getByRole("button", { name: "Đăng nhập" }).click(); await expect(page).not.toHaveURL(/login/)
}
export const pick = (page: Page, path: string) => page.locator("input[type=file]").setInputFiles(path)
export async function analyze(page: Page, path: string) {
  await page.goto("/analyze"); await pick(page, path)
  await page.getByRole("button", { name: "Bắt đầu phân tích" }).click(); await page.waitForURL(/analyze\/AN-/)
  return page.url().split("/").pop()!
}
export const done = (page: Page) => expect(page.getByText("Tóm tắt kết quả")).toBeVisible({ timeout: 60_000 })
export const SCREENS: [string, string, string?][] = [["/", "01-dashboard"], ["/analyze", "02-upload"], ["/flows", "07-flows"], ["/detections?result=ATTACK", "04-predictions"], ["/alerts", "05-alerts"], ["/ips", "08-ip-graph"], ["/ips?ip=10.0.0.66", "08-ip-detail"], ["/history", "09-history"], ["/models", "10-models"], ["/models?m=Decision+Tree", "10-model-dt"], ["/models?m=Random+Forest", "10-model-rf"], ["/models?m=Isolation+Forest", "10-model-if"], ["/dataset", "11-dataset"], ["/dataset?tab=schema", "11-schema"], ["/reports?type=ALERTS", "12-report-alerts"], ["/settings", "13-settings"], ["/account", "15-account"]]
export const settle = async (page: Page) => { await expect(page.getByRole("status", { name: "Đang tải" })).toHaveCount(0); await expect(page.locator(".animate-pulse")).toHaveCount(0); await page.waitForTimeout(350) }
export const fits = async (page: Page, w: string) => expect(await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth), `${w} tràn ngang`).toBeLessThanOrEqual(0)
/** Mọi test đều thất bại nếu có lỗi JavaScript, vi phạm CSP, lỗi 5xx hoặc yêu cầu ra ngoài máy. */
export const test = base.extend<{ watch: void }>({
  watch: [async ({ page }, use) => {
    const bad: string[] = []
    page.on("pageerror", (e) => bad.push(`pageerror ${e.message}`))
    page.on("console", (m) => { if ((m.type() === "error" && !/status of 4\d\d/.test(m.text())) || (m.type() === "warning" && /echarts|React/i.test(m.text()))) bad.push(`console ${m.text()}`) })
    page.on("response", (r) => { if (r.status() >= 500) bad.push(`${r.status()} ${r.url()}`) })
    page.on("request", (r) => { if (!/^(http:\/\/127\.0\.0\.1:8010|data:|blob:)/.test(r.url())) bad.push(`ra ngoài: ${r.url()}`) })
    await use(); expect(bad).toEqual([])
  }, { auto: true }],
})
export { expect, readFileSync, rmSync }
