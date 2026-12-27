// Chụp giao diện Sentinel IDS 1.2 cho báo cáo: server tạm (cổng 8010, kho lưu trữ tạm), chỉ dùng PCAP tổng hợp demo/synthetic_portscan.pcap.
// Chạy: node report/scripts/capture_screenshots.mjs
import { execFileSync, spawn } from "node:child_process"
import { mkdirSync, mkdtempSync, rmSync } from "node:fs"
import { createRequire } from "node:module"
import { randomBytes } from "node:crypto"
import { tmpdir } from "node:os"
import { join, resolve } from "node:path"
const root = resolve(import.meta.dirname, "../.."), backend = join(root, "backend"), py = join(backend, ".venv/Scripts/python.exe")
const { chromium } = createRequire(join(root, "frontend/package.json"))("@playwright/test")
const out = join(root, "report/assets/screenshots"); mkdirSync(out, { recursive: true })
const dir = mkdtempSync(join(tmpdir(), "sentinel_report_")), base = "http://127.0.0.1:8010", PW = randomBytes(12).toString("base64url") + "a1"
const env = { ...process.env, SENTINEL_STORAGE_DIR: dir, SENTINEL_PORT: "8010", SENTINEL_REGISTRATION_APPROVAL: "true", PYTHONIOENCODING: "utf-8" }
const run = (...a) => execFileSync(py, a, { cwd: backend, env, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] })
run("-m", "app.cli", "init-db")
const temp = /: (\S+)\s*$/.exec(run("-m", "app.cli", "create-admin", "--generate"))[1]
const srv = spawn(py, ["-m", "app"], { cwd: backend, env, stdio: "ignore" })
let br
try {
  for (let i = 0; ; i++) { try { if ((await fetch(base + "/api/health")).ok) break } catch { } if (i > 100) throw new Error("server không khởi động"); await new Promise((r) => setTimeout(r, 200)) }
  br = await chromium.launch({ channel: "msedge" })
  const opt = { baseURL: base, viewport: { width: 1140, height: 780 }, deviceScaleFactor: 2, locale: "vi-VN", colorScheme: "light" }
  const session = async (name, old) => {
    const ctx = await br.newContext(opt), post = async (u, data, h) => { const r = await ctx.request.post(u, { data, headers: h }); if (r.status() >= 300) throw new Error(u + " " + r.status() + " " + await r.text()); return r.json() }
    let s = await post("/api/auth/login", { username: name, password: old })
    if (old !== PW) { await post("/api/auth/password", { current_password: old, new_password: PW }, { "X-CSRF-Token": s.csrf_token }); s = await post("/api/auth/login", { username: name, password: PW }) }
    await ctx.addInitScript(() => { localStorage.setItem("sentinel-theme", '"light"') })
    return { ctx, post: (u, d) => post(u, d, { "X-CSRF-Token": s.csrf_token }), page: await ctx.newPage() }
  }
  const settle = async (p) => { await p.waitForLoadState("networkidle"); await p.waitForTimeout(900) }
  // main = true: chỉ lấy vùng nội dung, bỏ thanh điều hướng, để chữ đủ lớn khi in
  const shot = async (p, url, name, main = true, h = 780, w = 1140) => {
    if (url) await p.goto(url)
    await p.setViewportSize({ width: w, height: h }); await settle(p)
    if (await p.evaluate(() => document.documentElement.classList.contains("dark"))) throw new Error(name + ": đang ở giao diện tối")
    const x = main ? await p.evaluate(() => document.querySelector("main").getBoundingClientRect().left) : 0
    await p.screenshot({ path: join(out, name + ".png"), clip: { x, y: main ? 56 : 0, width: w - x, height: h - (main ? 56 : 0) } }); console.log(name, x)
  }
  const ad = await session("admin", temp)
  const u = await ad.post("/api/users", { username: "analyst.demo", full_name: "Tài khoản minh họa", role: "ANALYST" })
  const an = await session("analyst.demo", u.temporary_password), p = an.page
  await p.goto("/analyze"); await p.locator("input[type=file]").setInputFiles(join(root, "demo/synthetic_portscan.pcap")); await shot(p, null, "upload", true, 720)
  await p.getByRole("button", { name: "Bắt đầu phân tích" }).click(); await p.waitForURL(/analyze\/AN-/); await p.getByText("Tóm tắt kết quả").waitFor({ timeout: 60000 }); await shot(p, null, "result", true, 700)
  await shot(p, "/", "dashboard", false, 860); await shot(p, "/alerts", "alerts", true, 520, 1240)
  await p.goto("/alerts/200"); await p.getByText("70 feature của flow").waitFor(); await shot(p, null, "alert-detail", true, 860)
  await p.goto("/models"); await p.setViewportSize({ width: 1140, height: 2000 }); await settle(p)
  { const t = await p.getByText("Cơ sở chọn Random Forest").boundingBox(), e = await p.getByText("Dự đoán toàn tập test").first().boundingBox(); const x = await p.evaluate(() => document.querySelector("main").getBoundingClientRect().left); await p.screenshot({ path: join(out, "models.png"), clip: { x, y: t.y - 28, width: 1140 - x, height: e.y + e.height + 13 - t.y + 28 } }); console.log("models") }
  const g = await br.newContext(opt); await g.addInitScript(() => localStorage.setItem("sentinel-theme", '"light"')); const q = await g.newPage(); await q.goto("/register")
  for (const [k, v] of [["Họ và tên", "Người dùng minh họa"], ["Tên đăng nhập", "nguoidung.demo"], ["Email", "demo@example.com"]]) await q.getByLabel(k).fill(v)
  await q.getByLabel("Mật khẩu", { exact: true }).fill(PW); await q.getByLabel("Xác nhận mật khẩu", { exact: true }).fill(PW); await q.getByRole("button", { name: "Đăng ký" }).click(); await q.waitForTimeout(1500)
  await shot(ad.page, "/users", "users", true, 440, 1300)
  // Trang công khai của bản đang chạy trên Railway, không đăng nhập
  for (const n of ["login", "register"]) { await q.goto("https://sentinel-web-production-ec5e0913.up.railway.app/" + n); await q.setViewportSize({ width: 520, height: 760 }); await settle(q); await q.screenshot({ path: join(out, "cloud-" + n + ".png") }); console.log("cloud", q.url()) }
} finally { await br?.close(); srv.kill(); await new Promise((r) => setTimeout(r, 1500)); rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 500 }) }
