import { type QueryClient, useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { useState } from "react"
import { toast } from "sonner"
import { DataTable, Table } from "@/components/DataTable"
import { Filter, LabelBadge, PageHead, SeverityBadge } from "@/components/shared"
import { Button, Card, Field, Input, KV, Load, Note, Select, Tabs, Toggle } from "@/components/ui"
import { api } from "@/lib/api"
import { useUser } from "@/lib/auth"
import { bytes, dateTime, num, SEVERITIES, SEVERITY } from "@/lib/format"
import { useFilters } from "@/lib/hooks"
import { useTheme, type Theme } from "@/lib/theme"
import type { AuditEntry, Health, Page, SettingsInfo, Severity, SystemConfig } from "@/lib/types"
import { SystemStatus } from "./Dashboard"

type NumKey = "upload_max_mb" | "processing_timeout_s" | "max_flows" | "retention_days"
const NUMS: [NumKey, string, string, number, number][] = [["upload_max_mb", "Dung lượng tải lên tối đa (MB)", "1 đến 4.096", 1, 4096], ["processing_timeout_s", "Thời gian xử lý tối đa (giây)", "30 đến 21.600. Quá thời gian này job bị dừng.", 30, 21600], ["max_flows", "Số flow tối đa mỗi file", "1.000 đến 3.000.000", 1000, 3000000], ["retention_days", "Giữ kết quả trong (ngày)", "0 là không tự xóa. Giá trị khác 0 sẽ xóa vĩnh viễn phân tích cũ hơn số ngày này.", 0, 3650]]
/** Ghi giá trị vừa lưu vào cache ngay, để lần tải lại sau đó không dựng lại form và làm mất chỉnh sửa tiếp theo. */
const saved = (qc: QueryClient, p: Partial<SettingsInfo>) => qc.setQueryData<SettingsInfo>(["settings"], (o) => o && { ...o, ...p })
function ModelInfo() {
  const q = useQuery({ queryKey: ["health"], queryFn: () => api.get<Health>("/health/details") })
  return <Load q={q} rows={2}>{(h) => <KV cols={1} items={[["Mô hình triển khai", `${h.model.name} (scikit-learn ${h.model.sklearn_version})`], ["SHA-256", <code key="s" className="text-xs break-all">{h.model.sha256}</code>]]} />}</Load>
}
function General({ s, admin }: { s: SettingsInfo; admin: boolean }) {
  const qc = useQueryClient()
  const [c, setC] = useState<SystemConfig>(s.config)
  const [bad, setBad] = useState(false)
  const { theme, setTheme } = useTheme()
  const save = useMutation({ mutationFn: (v: SystemConfig) => api.put("/settings", v), onSuccess: (_, v) => { toast.success("Đã lưu cấu hình"); saved(qc, { config: v }); void qc.invalidateQueries({ queryKey: ["settings"] }) } })
  const up = (p: Partial<SystemConfig>) => setC({ ...c, ...p })
  return (
    <div className="space-y-4">
      <Card title="Giao diện" desc="Chỉ áp dụng cho trình duyệt này."><Field label="Chế độ màu" className="max-w-xs">{(p) => <Select {...p} value={theme} onChange={(e) => setTheme(e.target.value as Theme)}><option value="dark">Tối</option><option value="light">Sáng</option></Select>}</Field></Card>
      {!admin && <Note>Chỉ quản trị viên sửa được các mục bên dưới.</Note>}
      <form className="space-y-4" onChange={(e) => setBad(!e.currentTarget.checkValidity())} onSubmit={(e) => { e.preventDefault(); save.mutate(c) }}>
        <fieldset disabled={!admin || save.isPending} className="grid gap-4 xl:grid-cols-2">
          <Card title="Mô hình và tiền xử lý"><div className="space-y-4">
            <ModelInfo />
            <Toggle label="Bật Padding Normalization theo mặc định" hint="Nên để tắt. Người dùng vẫn chọn được cho từng lần phân tích." checked={c.normalize_padding_default} onCheckedChange={(v) => up({ normalize_padding_default: v })} />
            {c.normalize_padding_default && <Note tone="warning">Mọi phân tích PCAP mới sẽ bật sẵn tùy chọn làm thay đổi feature đầu vào.</Note>}
          </div></Card>
          <Card title="Giới hạn và lưu trữ"><div className="grid gap-4 sm:grid-cols-2">{NUMS.map(([k, l, h, min, top]) => ({ k, l, min, max: Math.min(top, s.caps[k] ?? top), h: s.caps[k] === undefined ? h : `Máy chủ này cho phép tối đa ${num(s.caps[k])}.` })).map(({ k, l, h, min, max }) => <Field key={k} label={l} hint={h}>{(p) => <Input {...p} type="number" required min={min} max={max} step={1} value={Number.isNaN(c[k]) ? "" : c[k]} onChange={(e) => up({ [k]: e.target.valueAsNumber })} />}</Field>)}</div>{c.retention_days > 0 && c.retention_days !== s.config.retention_days && <div className="mt-4"><Note tone="warning">Sau khi lưu, các phân tích cũ hơn {c.retention_days} ngày sẽ bị xóa vĩnh viễn trong vòng một giờ.</Note></div>}</Card>
          <Card title="Thông báo"><Field label="Báo từ mức độ" hint="Chuông thông báo chỉ hiện cảnh báo mới từ mức này trở lên." className="max-w-xs">{(p) => <Select {...p} value={c.notify_min_severity} onChange={(e) => up({ notify_min_severity: e.target.value as Severity })}>{SEVERITIES.map((x) => <option key={x} value={x}>{SEVERITY[x]}</option>)}</Select>}</Field></Card>
        </fieldset>
        {admin && <Button type="submit" disabled={bad || JSON.stringify(c) === JSON.stringify(s.config)} busy={save.isPending}>Lưu cấu hình</Button>}
      </form>
    </div>
  )
}
function Rules({ s, admin }: { s: SettingsInfo; admin: boolean }) {
  const qc = useQueryClient()
  const [r, setR] = useState(s.severity_rules)
  const save = useMutation({ mutationFn: (rules: SettingsInfo["severity_rules"]) => api.put("/settings/severity", { rules }), onSuccess: (_, v) => { toast.success("Đã lưu quy tắc mức độ"); saved(qc, { severity_rules: v }); void qc.invalidateQueries({ queryKey: ["settings"] }) } })
  return (
    <Card title="Mức độ theo loại cảnh báo" desc="Áp dụng cho phân tích mới. Cảnh báo cũ giữ mức độ tại thời điểm tạo." actions={admin && <Button size="sm" busy={save.isPending} disabled={JSON.stringify(r) === JSON.stringify(s.severity_rules)} onClick={() => save.mutate(r)}>Lưu quy tắc</Button>}>
      <Table head={["Nhãn", "Mức độ"]} rows={Object.entries(r).sort((a, b) => SEVERITIES.indexOf(a[1]) - SEVERITIES.indexOf(b[1]) || a[0].localeCompare(b[0])).map(([l, v]) => [<LabelBadge key={l} l={l} />, admin ? <Select key={l} aria-label={`Mức độ của ${l}`} className="w-44" disabled={save.isPending} value={v} onChange={(e) => setR({ ...r, [l]: e.target.value as Severity })}>{SEVERITIES.map((x) => <option key={x} value={x}>{SEVERITY[x]}</option>)}</Select> : <SeverityBadge key={l} s={v} />])} />
    </Card>
  )
}
function System() {
  const q = useQuery({ queryKey: ["health"], queryFn: () => api.get<Health>("/health/details") })
  return <div className="grid gap-4 xl:grid-cols-2"><Card title="Tình trạng"><SystemStatus /></Card><Card title="Phiên bản"><Load q={q}>{(h) => <KV cols={1} items={[["Sentinel IDS", h.versions.app], ["Bộ trích xuất flow", h.versions.extractor], ["Python", h.versions.python], ["scikit-learn", h.versions.sklearn], ["editcap", h.versions.editcap], ["Dung lượng trống", bytes(h.disk_free_bytes)]]} />}</Load></Card><Card title="Mô hình triển khai" desc="File mô hình được kiểm tra SHA-256 trước mỗi lần nạp. Không có chức năng tải mô hình lên." className="xl:col-span-2"><ModelInfo /></Card></div>
}
const ACTIONS: Record<string, string> = { LOGIN: "Đăng nhập", LOGIN_FAILED: "Đăng nhập thất bại", LOGOUT: "Đăng xuất", PASSWORD_CHANGED: "Đổi mật khẩu", PASSWORD_RESET: "Đặt lại mật khẩu", USER_CREATED: "Thêm người dùng", USER_UPDATED: "Sửa người dùng", USER_APPROVED: "Phê duyệt người dùng", REGISTERED: "Đăng ký tài khoản", SAMPLE_USED: "Dùng file mẫu", FILE_UPLOADED: "Tải file lên", UPLOAD_REJECTED: "File bị từ chối", FILE_DELETED: "Xóa file", ANALYSIS_CREATED: "Tạo phân tích", ANALYSIS_RETRIED: "Chạy lại phân tích", ANALYSIS_DELETED: "Xóa phân tích", JOB_CANCEL_REQUESTED: "Yêu cầu hủy", ALERT_UPDATED: "Cập nhật cảnh báo", ALERTS_BULK_UPDATED: "Cập nhật nhiều cảnh báo", EXPORT: "Xuất dữ liệu", REPORT_CREATED: "Tạo báo cáo", REPORT_DOWNLOADED: "Tải báo cáo", REPORT_DELETED: "Xóa báo cáo", SETTINGS_UPDATED: "Sửa cấu hình", SEVERITY_UPDATED: "Sửa mức độ" }
function Audit() {
  const f = useFilters(["action"] as const)
  const q = useQuery({ queryKey: ["audit", f.values.action, f.page], queryFn: () => api.get<Page<AuditEntry>>("/settings/audit", { action: f.values.action, page: f.page }) })
  return <DataTable id="audit" q={q} rowKey={(r) => r.id} page={f.page} onPage={(n) => f.set({ page: String(n) })} toolbar={<Filter label="Hành động" value={f.values.action} onChange={(action) => f.set({ action })} options={Object.entries(ACTIONS)} />} columns={[{ key: "at", title: "Thời gian", fixed: true, cell: (r) => dateTime(r.at) }, { key: "user", title: "Người dùng", cell: (r) => r.username || "–" }, { key: "action", title: "Hành động", cell: (r) => ACTIONS[r.action] ?? r.action }, { key: "obj", title: "Đối tượng", cell: (r) => (r.object_id ? `${r.object_type} ${r.object_id}` : "–") }, { key: "ip", title: "Địa chỉ", cell: (r) => r.client_ip ?? "–" }, { key: "details", title: "Chi tiết", cell: (r) => <code className="block max-w-96 truncate text-xs" title={JSON.stringify(r.details)}>{Object.keys(r.details).length ? JSON.stringify(r.details) : "–"}</code> }]} />
}
export default function Settings() {
  const admin = useUser().role === "ADMIN"
  const f = useFilters(["tab"] as const)
  const tab = f.values.tab || "general"
  const q = useQuery({ queryKey: ["settings"], queryFn: () => api.get<SettingsInfo>("/settings") })
  return <><PageHead title="Cấu hình" /><Tabs label="Cấu hình" value={tab} onChange={(t) => f.set({ tab: t })} items={[{ value: "general", label: "Chung" }, { value: "severity", label: "Mức độ cảnh báo" }, { value: "system", label: "Hệ thống" }, ...(admin ? [{ value: "audit", label: "Nhật ký hoạt động" }] : [])]}>{tab === "system" ? <System /> : tab === "audit" && admin ? <Audit /> : <Load q={q}>{(s) => (tab === "severity" ? <Rules key={JSON.stringify(s.severity_rules)} s={s} admin={admin} /> : <General key={JSON.stringify(s.config)} s={s} admin={admin} />)}</Load>}</Tabs></>
}
