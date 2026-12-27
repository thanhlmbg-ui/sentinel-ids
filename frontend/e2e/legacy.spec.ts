import { execFileSync } from "node:child_process"
import { analyze, done, expect, login, readyUser, repo, shots, test } from "./base"
const U = "e2e.legacy"
test("phân tích nhiều mô hình của bản cũ vẫn xem được; trang mô hình đánh dấu Random Forest", async ({ page }) => {
  await readyUser(U); await login(page, U); const id = await analyze(page, repo("poc/samples/x01.pcap")); await done(page)
  execFileSync(repo("backend/.venv/Scripts/python.exe"), ["tests/legacy.py", id], { cwd: repo("backend"), env: { ...process.env, SENTINEL_STORAGE_DIR: process.env.E2E_STORAGE }, stdio: "ignore" })
  await page.goto("/history"); await expect(page.getByRole("cell", { name: "4 mô hình" })).toBeVisible(); await page.goto(`/history/${id}`); await expect(page.getByText("Phân tích từ phiên bản cũ")).toBeVisible(); await expect(page.getByText("Mô hình đã chạy")).toBeVisible(); await page.screenshot({ path: `${shots}/09-history-legacy.png`, fullPage: true })
  await page.getByRole("tab", { name: "Dự đoán" }).click(); await page.getByRole("row", { name: /^flow/ }).first().getByRole("cell").first().click(); const dr = page.getByRole("dialog"); await expect(dr.getByRole("cell", { name: "Logistic Regression" })).toBeVisible(); await expect(dr.getByRole("cell", { name: "Isolation Forest" })).toBeVisible(); await page.keyboard.press("Escape")
  await page.goto(`/alerts?analysis_id=${id}`); await expect(page.getByText("Isolation Forest (bản cũ)")).toHaveCount(5); await page.getByRole("row", { name: /cảnh báo AL-/ }).first().getByRole("cell").nth(1).click(); await expect(page.getByText("Anomaly Score").first()).toBeVisible()
  await page.goto("/models"); await expect(page.getByText("Đang triển khai")).toHaveCount(1); await expect(page.getByText("Cơ sở chọn Random Forest")).toBeVisible()
  for (const m of ["Random Forest", "Decision Tree", "Logistic Regression", "Isolation Forest"]) await expect(page.getByRole("tab", { name: m })).toBeVisible()
  await page.goto("/settings"); await expect(page.getByText("Mô hình triển khai")).toBeVisible(); await expect(page.getByLabel("Chế độ mặc định")).toHaveCount(0); await expect(page.getByText("Isolation Forest")).toHaveCount(0)
})
