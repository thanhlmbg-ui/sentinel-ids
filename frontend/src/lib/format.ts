import type { AlertStatus, Job, JobStatus, Mode, ReportType, Severity } from "./types"

const n0 = new Intl.NumberFormat("vi-VN")
const n2 = new Intl.NumberFormat("vi-VN", { maximumFractionDigits: 2 })
export const DASH = "–"
export const num = (v: number | null | undefined) => (v == null ? DASH : n0.format(v))
export const dec = (v: number | null | undefined) => (v == null ? DASH : n2.format(v))
export const pct = (v: number | null | undefined, digits = 2) => (v == null ? DASH : new Intl.NumberFormat("vi-VN", { style: "percent", minimumFractionDigits: digits, maximumFractionDigits: digits }).format(v))
export const score = (v: number | null | undefined) => (v == null ? DASH : v.toFixed(4).replace(".", ","))
export const dateTime = (s: string | null | undefined) => (s ? new Date(s).toLocaleString("vi-VN", { day: "2-digit", month: "2-digit", year: "numeric", hour: "2-digit", minute: "2-digit", second: "2-digit" }) : DASH)
export const shortDate = (s: string) => new Date(s).toLocaleString("vi-VN", { day: "2-digit", month: "2-digit", hour: "2-digit", minute: "2-digit" })
export function bytes(v: number | null | undefined) {
  if (v == null) return DASH
  const u = ["B", "KB", "MB", "GB", "TB"]
  let i = 0
  while (v >= 1024 && i < u.length - 1) { v /= 1024; i++ }
  return `${n2.format(v)} ${u[i]}`
}
export function duration(us: number | null | undefined) {
  if (us == null) return DASH
  if (us < 1000) return `${us} µs`
  if (us < 1e6) return `${n2.format(us / 1000)} ms`
  return `${n2.format(us / 1e6)} giây`
}
export const seconds = (s: number | null | undefined) => (s == null ? DASH : s < 90 ? `${n2.format(s)} giây` : `${Math.floor(s / 60)} phút ${Math.round(s % 60)} giây`)
const PROTO: Record<number, string> = { 0: "Khác (0)", 1: "ICMP", 2: "IGMP", 6: "TCP", 17: "UDP" }
export const proto = (p: number | null) => (p == null ? DASH : (PROTO[p] ?? String(p)))
/** Mô hình duy nhất dùng cho phân tích mới. */
export const DEPLOYED = "Random Forest"
export const MODE: Record<Mode, string> = { RF: DEPLOYED, DT: "Decision Tree", RF_IF: "Random Forest + Isolation Forest", COMPARE: "4 mô hình" }
/** Phân tích tạo trước khi hệ thống chuyển sang chỉ dùng Random Forest. */
export const isLegacy = (a: { mode: Mode }) => a.mode !== "RF"
export const STAGES: { key: JobStatus; name: string }[] = [
  { key: "VALIDATING", name: "Kiểm tra file" }, { key: "CONVERTING", name: "Chuyển đổi PCAP" }, { key: "EXTRACTING", name: "Trích xuất flow" }, { key: "MAPPING", name: "Ánh xạ 70 feature" },
  { key: "PREPROCESSING", name: "Tiền xử lý" }, { key: "PREDICTING", name: "Dự đoán" }, { key: "GENERATING_ALERTS", name: "Sinh cảnh báo và lưu" },
]
export const JOB_STATUS: Record<JobStatus, string> = { QUEUED: "Đang chờ", COMPLETED: "Hoàn thành", FAILED: "Thất bại", CANCELLED: "Đã hủy", ...Object.fromEntries(STAGES.map((s) => [s.key, s.name])) } as Record<JobStatus, string>
export const isDone = (s: JobStatus) => s === "COMPLETED" || s === "FAILED" || s === "CANCELLED"
/** Phần trăm = số giai đoạn đã xong + phần đã xử lý thật của giai đoạn hiện tại. Không nội suy theo thời gian. */
export function progress(j: Pick<Job, "status" | "done_units" | "total_units" | "failed_stage">) {
  if (j.status === "COMPLETED") return 100
  const i = STAGES.findIndex((s) => s.key === (j.failed_stage ?? j.status))
  if (i < 0) return 0
  const part = j.done_units != null && j.total_units ? Math.min(1, j.done_units / j.total_units) : 0
  return Math.floor(((i + part) / STAGES.length) * 100)
}
export const ALERT_STATUS: Record<AlertStatus, string> = { NEW: "Mới", INVESTIGATING: "Đang điều tra", RESOLVED: "Đã xử lý", FALSE_POSITIVE: "Báo nhầm" }
export const SEVERITIES: Severity[] = ["Critical", "High", "Medium", "Low"]
export const SEVERITY: Record<Severity, string> = { Critical: "Nghiêm trọng", High: "Cao", Medium: "Trung bình", Low: "Thấp" }
export const REPORT: Record<ReportType, string> = { ANALYSIS: "Theo lần phân tích", ALERTS: "Cảnh báo", ATTACKS: "Theo loại tấn công", MODELS: "Hiệu suất mô hình" }
export const LABELS = ["BENIGN", "BOT", "DDOS", "DOS GOLDENEYE", "DOS HULK", "DOS SLOWHTTPTEST", "DOS SLOWLORIS", "FTP-PATATOR", "HEARTBLEED", "INFILTRATION", "PORTSCAN", "SSH-PATATOR", "WEB ATTACK - BRUTE FORCE", "WEB ATTACK - SQL INJECTION", "WEB ATTACK - XSS"]
export const MODELS = ["Random Forest", "Decision Tree", "Logistic Regression", "Isolation Forest"]
export const labelName = (l: string | null) => (l === "BENIGN" ? "Bình thường" : l === "ANOMALY" ? "Bất thường" : l === "NORMAL" ? "Không bất thường" : (l ?? "Chưa dự đoán"))
