import { analyze, done, expect, file, login, pick, readyUser, test } from "./base"
test.describe.configure({ mode: "serial" })
const U = "e2e.inputs"
test("PCAPNG, CSV, NaN và Infinity", async ({ page }) => {
  await readyUser(U); await login(page, U)
  await analyze(page, file("small.pcapng")); await done(page)
  await page.goto("/analyze"); await pick(page, file("good.csv")); await expect(page.getByRole("switch", { name: "Padding Normalization" })).toBeDisabled(); await expect(page.getByText("70/70")).toBeVisible(); await expect(page.getByText(/không có địa chỉ IP/)).toBeVisible()
  const id = await analyze(page, file("nan_inf.csv")); await done(page); await page.goto(`/history/${id}?tab=features`); await page.getByLabel("Hiển thị").selectOption("problem"); await expect(page.getByRole("row", { name: /^15 Flow Bytes/ })).toBeVisible()
})
for (const [f, code] of [["empty.pcap", "EMPTY_FILE"], ["wrong.pcap", "UNSUPPORTED_FORMAT"], ["corrupt.pcap", "CORRUPT_FILE"], ["missing.csv", "MISSING_FEATURES"]] as const)
  test(`từ chối ${f}`, async ({ page }) => { await login(page, U); await page.goto("/analyze"); await pick(page, file(f)); await expect(page.getByRole("alert")).toContainText(code); if (f === "missing.csv") await expect(page.getByRole("alert")).toContainText("Flow Duration") })
test("file không có flow: thất bại rõ ràng", async ({ page }) => { await login(page, U); await analyze(page, file("noflow.pcap")); await expect(page.getByRole("alert")).toContainText("NO_SUPPORTED_FLOWS"); await expect(page.getByRole("button", { name: "Thử lại" })).toBeVisible() })
test("hủy, thử lại, xóa", async ({ page }) => {
  await login(page, U); await analyze(page, file("big.pcap")); await expect(page.getByText(/Trích xuất flow từ|Ánh xạ|Tiền xử lý|flow$/).first()).toBeVisible({ timeout: 60_000 })
  await page.getByRole("button", { name: "Hủy xử lý" }).click(); await expect(page.getByText("Đã hủy theo yêu cầu.").first()).toBeVisible(); await page.getByRole("button", { name: "Thử lại" }).click(); await done(page)
  await page.getByRole("link", { name: "Chi tiết" }).click(); await page.getByRole("button", { name: "Xóa", exact: true }).click(); await page.getByRole("button", { name: "Xóa vĩnh viễn" }).click(); await expect(page).toHaveURL(/history$/); await expect(page.getByText("big.pcap")).toHaveCount(0)
})
