import { QueryClientProvider } from "@tanstack/react-query"
import { render, screen, waitFor } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { createMemoryRouter, RouterProvider } from "react-router"
import { beforeEach, expect, it, vi } from "vitest"
import { queryClient, routes } from "@/app"
import { TipProvider } from "@/components/ui"
import * as upload from "@/lib/api"
import { AuthProvider } from "@/lib/auth"
import { ThemeProvider } from "@/lib/theme"

const user = (role: string, must = false) => ({ user: { id: 1, username: "t", full_name: "Test", email: null, role, is_active: true, is_approved: true, must_change_password: must, last_login_at: null, created_at: "2026-01-01T00:00:00Z" }, csrf_token: "c", expires_at: "2027-01-01T00:00:00Z" })
type Reply = [number, unknown]
let api: Record<string, Reply | (() => Reply | Promise<Reply>)>
beforeEach(() => {
  queryClient.clear(); queryClient.setDefaultOptions({ queries: { retry: false } })
  api = { "GET /auth/me": [401, { code: "UNAUTHENTICATED", message: "" }], "GET /dashboard/notifications": [200, { items: [], unread: 0 }] }
  vi.stubGlobal("fetch", vi.fn(async (u: string, i: RequestInit) => { const k = `${i.method} ${u.replace("/api", "").split("?")[0]}`, r = api[k], [s, b] = (typeof r === "function" ? await r() : r) ?? [404, { code: "NOT_FOUND", message: `thiếu ${k}` }]; return new Response(JSON.stringify(b), { status: s }) }))
})
function open(path: string) {
  const router = createMemoryRouter(routes, { initialEntries: [path] })
  render(<ThemeProvider><QueryClientProvider client={queryClient}><AuthProvider><TipProvider><RouterProvider router={router} /></TipProvider></AuthProvider></QueryClientProvider></ThemeProvider>)
  return router
}
const page = (items: unknown[], total = items.length) => [200, { items, total, page: 1, page_size: 25 }] as Reply
const empty = { totals: { analyses: 0, flows: 0 }, attack_types: [], severity: [], alert_status: [], protocols: [], top_sources: [], top_destinations: [], by_analysis: [], timeline: [] }

it("chưa đăng nhập thì về trang đăng nhập, xong quay lại trang cũ", async () => {
  const r = open("/users"); await userEvent.type(await screen.findByLabelText("Tên đăng nhập"), "t"); await userEvent.type(screen.getByLabelText("Mật khẩu"), "sai")
  api["POST /auth/login"] = [401, { code: "BAD_CREDENTIALS", message: "Sai thông tin" }]; await userEvent.click(screen.getByRole("button", { name: "Đăng nhập" })); expect(await screen.findByRole("alert")).toHaveTextContent("Sai thông tin")
  api["POST /auth/login"] = [200, user("ADMIN")]; api["GET /users"] = page([]); await userEvent.click(screen.getByRole("button", { name: "Đăng nhập" })); await waitFor(() => expect(r.state.location.pathname).toBe("/users"))
})
it("Analyst không thấy và không mở được trang quản trị", async () => { api["GET /auth/me"] = [200, user("ANALYST")]; open("/users"); expect(await screen.findByText("Bạn không có quyền mở trang này")).toBeInTheDocument(); expect(screen.queryByRole("link", { name: "Người dùng" })).toBeNull() })
it("mật khẩu tạm bắt buộc đổi", async () => { api["GET /auth/me"] = [200, user("ANALYST", true)]; const r = open("/alerts"); expect(await screen.findByText("Đặt mật khẩu mới")).toBeInTheDocument(); expect(r.state.location.pathname).toBe("/change-password") })
it("máy chủ không trả lời: báo lỗi và cho thử lại", async () => { api["GET /auth/me"] = [500, {}]; open("/"); expect(await screen.findByText("Không kết nối được máy chủ")).toBeInTheDocument() })
it("dashboard trống không hiện số giả", async () => { api["GET /auth/me"] = [200, user("ANALYST")]; api["GET /dashboard/summary"] = [200, empty]; open("/"); expect(await screen.findByText("Chưa có phân tích nào hoàn thành")).toBeInTheDocument(); expect(screen.queryByText("Tỷ lệ tấn công")).toBeNull() })
it("bảng: lỗi, thử lại, trống", async () => {
  api["GET /auth/me"] = [200, user("ANALYST")]; api["GET /analyses"] = [500, { code: "INTERNAL_ERROR", message: "Lỗi máy chủ." }]; open("/history"); expect(await screen.findByText("Lỗi máy chủ.")).toBeInTheDocument()
  api["GET /analyses"] = page([]); await userEvent.click(screen.getByRole("button", { name: "Thử lại" })); expect(await screen.findByText("Không có kết quả")).toBeInTheDocument()
})
it("wizard kiểm tra file trước khi gửi", async () => {
  api["GET /auth/me"] = [200, user("ANALYST")]; api["GET /settings"] = [200, { config: { normalize_padding_default: false, upload_max_mb: 1, processing_timeout_s: 60, max_flows: 1000, retention_days: 0, notify_min_severity: "High" }, severity_rules: {}, caps: {}, uploads_open: true }]
  open("/analyze"); const i = await screen.findByLabelText("Chọn file để phân tích"); const u = userEvent.setup({ applyAccept: false })
  for (const [f, c] of [[new File(["x"], "a.exe"), "UNSUPPORTED_FORMAT"], [new File([], "a.pcap"), "EMPTY_FILE"], [new File([new Uint8Array(1_100_000)], "a.pcap"), "FILE_TOO_LARGE"]] as const) { await u.upload(i, f); expect(await screen.findByRole("alert")).toHaveTextContent(c) }
})
it("đổi giao diện và ghi nhớ", async () => { open("/login"); await userEvent.click(await screen.findByRole("button", { name: "Chuyển sang giao diện sáng" })); expect(document.documentElement).not.toHaveClass("dark"); expect(localStorage.getItem("sentinel-theme")).toBe('"light"') })
it("sửa quy tắc ngay sau khi lưu không bị dữ liệu tải lại ghi đè", async () => {
  const info = (bot: string): Reply => [200, { config: {}, severity_rules: { BOT: bot, DDOS: "High" } }]
  api["GET /auth/me"] = [200, user("ADMIN")]; api["GET /settings"] = info("High"); api["PUT /settings/severity"] = [200, {}]; open("/settings?tab=severity")
  await userEvent.selectOptions(await screen.findByLabelText("Mức độ của BOT"), "Critical")
  let release = () => {}; const slow = new Promise<void>((ok) => { release = ok }); let sent = false
  api["GET /settings"] = async () => { sent = true; await slow; return info("Critical") }
  const save = () => screen.getByRole("button", { name: "Lưu quy tắc" })
  await userEvent.click(save()); await waitFor(() => expect(sent).toBe(true)); await waitFor(() => expect(save()).toBeDisabled())
  await userEvent.selectOptions(screen.getByLabelText("Mức độ của BOT"), "Low"); release(); await waitFor(() => expect(queryClient.isFetching()).toBe(0))
  expect(screen.getByLabelText("Mức độ của BOT")).toHaveValue("Low"); expect(save()).toBeEnabled()
})
it("sau khi tải file: không có lựa chọn mô hình, chỉ gửi file và padding", async () => {
  api["GET /auth/me"] = [200, user("ANALYST")]; api["GET /settings"] = [200, { config: { normalize_padding_default: false, upload_max_mb: 1 }, severity_rules: {}, caps: {}, uploads_open: true }]; api["POST /analyses"] = [422, { code: "X", message: "dừng" }]
  const send = vi.spyOn(upload, "uploadFile").mockReturnValue({ promise: Promise.resolve({ id: "f1", original_name: "a.pcap", format: "pcap", size_bytes: 9, sha256: "s", inspection: { kind: "capture", packets: 3 }, created_at: "" }), abort: () => {} })
  open("/analyze"); await userEvent.upload(await screen.findByLabelText("Chọn file để phân tích"), new File(["x"], "a.pcap")); expect(await screen.findByText("Random Forest")).toBeInTheDocument(); expect(screen.queryByRole("radio")).toBeNull(); expect(screen.queryByText(/Isolation|Decision|Logistic/)).toBeNull()
  await userEvent.click(screen.getByRole("switch", { name: "Padding Normalization" })); await userEvent.click(screen.getByRole("button", { name: "Bắt đầu phân tích" })); expect(await screen.findByText("dừng")).toBeInTheDocument()
  const c = vi.mocked(fetch).mock.calls.find(([u]) => u === "/api/analyses")!; expect(JSON.parse(c[1]!.body as string)).toEqual({ file_id: "f1", normalize_padding: true }); send.mockRestore()
})
