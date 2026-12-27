import { defineConfig } from "@playwright/test"
/** E2E chạy trên backend riêng (cổng 8010, kho lưu trữ tạm), không đụng tới dữ liệu chính thức. Dùng Edge có sẵn của Windows. */
export default defineConfig({
  testDir: "./e2e", workers: 4, fullyParallel: false, timeout: 90_000, expect: { timeout: 20_000 }, reporter: [["list"]], globalSetup: "./e2e/setup.ts", outputDir: "./test-results",
  use: { baseURL: "http://127.0.0.1:8010", channel: "msedge", viewport: { width: 1440, height: 900 }, locale: "vi-VN", colorScheme: "dark", screenshot: "only-on-failure", acceptDownloads: true },
})
