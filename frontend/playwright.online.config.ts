import { defineConfig } from "@playwright/test"
// Kiểm thử website đã triển khai: ONLINE_URL và tài khoản kiểm thử lấy từ biến môi trường. Xem docs/CLOUD_DEPLOYMENT.md.
export default defineConfig({
  testDir: "online", workers: 1, timeout: 240_000, reporter: "list", outputDir: process.env.ONLINE_OUT ?? "test-results",
  use: { baseURL: process.env.ONLINE_URL, channel: "msedge", viewport: { width: 1440, height: 900 }, locale: "vi-VN", colorScheme: "dark", acceptDownloads: true, screenshot: "only-on-failure" },
})
