import { useQuery } from "@tanstack/react-query"
import { Upload } from "lucide-react"
import { useMemo, type ReactNode } from "react"
import { Link, useNavigate } from "react-router"
import { benignAttack, ChartCard, CountCard, type Colors } from "@/components/Chart"
import { Table } from "@/components/DataTable"
import { AlertStatusBadge, AnalysisFilter, ClearFilters, Filter, Ip, JobBadge, OldModel, PageHead, SeverityBadge } from "@/components/shared"
import { Button, Card, cn, Empty, KV, Load } from "@/components/ui"
import { api } from "@/lib/api"
import { useUser } from "@/lib/auth"
import { bytes, labelName, LABELS, num, pct, SEVERITIES, SEVERITY, shortDate } from "@/lib/format"
import { useFilters } from "@/lib/hooks"
import type { Alert, Analysis, Dashboard as D, Health, IpRow, MlModel, Page, Severity } from "@/lib/types"

const KEYS = ["analysis_id", "days"] as const
export const severityColor = (k: string, c: Colors) => c.severity[(Object.entries(SEVERITY).find(([, v]) => v === k)?.[0] ?? k) as Severity]
function Stat({ label, value, sub, to, tone }: { label: string; value: string; sub?: ReactNode; to?: string; tone?: "danger" | "warning" }) {
  const body = <><p className="text-[13px] text-muted">{label}</p><p className={cn("mt-1 text-2xl font-semibold tabular-nums", tone === "danger" && "text-danger", tone === "warning" && "text-warning")}>{value}</p><p className="mt-0.5 min-h-5 text-[13px] text-muted">{sub}</p></>
  return to ? <Link to={to} className="block rounded-lg border bg-surface px-4 py-3 hover:border-primary/60">{body}</Link> : <div className="rounded-lg border bg-surface px-4 py-3">{body}</div>
}
const IpTable = ({ title, rows }: { title: string; rows: IpRow[] }) => <Card title={title}>{rows.length ? <Table head={["Địa chỉ IP", "Flow", "Dự đoán tấn công"]} right={[1, 2]} rows={rows.slice(0, 8).map((r) => [<Ip key="i" v={r.ip} />, num(r.flows), num(r.attack_flows)])} /> : <Empty>File đã phân tích không chứa địa chỉ IP.</Empty>}</Card>
const COMP: Record<string, string> = { sandbox: "Cách ly tiến trình đọc file", database: "Cơ sở dữ liệu", worker: "Bộ xử lý job", java: "Java", extractor: "Bộ trích xuất flow", model: "Random Forest" }
export function SystemStatus() {
  const q = useQuery({ queryKey: ["health"], queryFn: () => api.get<Health>("/health/details"), refetchInterval: 15_000 })
  return <Load q={q}>{(h) => <ul className="space-y-2">{Object.entries(h.components).map(([k, v]) => <li key={k} className="flex items-center justify-between gap-2"><span>{COMP[k] ?? k}</span><span className={cn("text-[13px] font-medium", v === "ok" ? "text-success" : "text-danger")}>{v === "ok" ? "Hoạt động" : v}</span></li>)}<li className="flex justify-between border-t pt-2"><span>Job đang chờ và chạy</span><span className="tabular-nums">{h.queued_jobs}</span></li><li className="flex justify-between"><span>Dung lượng trống</span><span className="tabular-nums">{bytes(h.disk_free_bytes)}</span></li></ul>}</Load>
}
function ModelCard() {
  const q = useQuery({ queryKey: ["models"], queryFn: () => api.get<MlModel[]>("/models"), staleTime: Infinity })
  return <Card title="Mô hình đang dùng" actions={<Button asChild size="sm" variant="ghost"><Link to="/models">Chi tiết</Link></Button>}><Load q={q}>{(ms) => { const m = ms.find((x) => x.deployed); return m ? <><KV items={[["Mô hình", m.name], ["Đầu ra", `${m.confusion_matrix.labels.length} nhãn`], ["Accuracy", pct(m.metrics.accuracy)], ["F1 (macro)", pct(m.metrics.f1)], ["Báo nhầm", pct(m.derived.false_alarm_rate)], ["Bỏ sót tấn công", pct(m.derived.missed_attack_rate)]]} /><p className="mt-3 text-[13px] text-muted">Đo trên tập test CIC-IDS2017, không phải độ chính xác trên mạng thật hay trên file của bạn.</p></> : null }}</Load></Card>
}
export default function Dashboard() {
  const f = useFilters(KEYS)
  const nav = useNavigate()
  const admin = useUser().role === "ADMIN"
  const { analysis_id, days } = f.values
  const from = useMemo(() => { if (!days) return undefined; const d = new Date(); d.setHours(0, 0, 0, 0); d.setDate(d.getDate() - Number(days) + 1); return d.toISOString() }, [days])
  const q = useQuery({ queryKey: ["dashboard", analysis_id, from], queryFn: () => api.get<D>("/dashboard/summary", { analysis_id, date_from: from }), refetchInterval: 15_000 })
  const alerts = useQuery({ queryKey: ["alerts", "recent", analysis_id, from], queryFn: () => api.get<Page<Alert>>("/alerts", { analysis_id, date_from: from, status: "NEW", sort: "-severity", page_size: 6 }) })
  const recent = useQuery({ queryKey: ["analyses", "recent"], queryFn: () => api.get<Page<Analysis>>("/analyses", { page_size: 5 }), refetchInterval: 15_000 })
  const scope = analysis_id ? `&analysis_id=${analysis_id}` : ""
  return (
    <>
      <PageHead title="Dashboard" desc={admin ? "Kết quả phân tích file của tất cả người dùng. Đây là phân tích offline, không phải giám sát thời gian thực." : "Kết quả phân tích file của bạn. Đây là phân tích offline, không phải giám sát thời gian thực."}>
        <Filter label="Thời gian" value={days} onChange={(v) => f.set({ days: v })} options={[["1", "Hôm nay"], ["7", "7 ngày qua"], ["30", "30 ngày qua"]]} />
        <AnalysisFilter value={analysis_id} onChange={(v) => f.set({ analysis_id: v })} /><ClearFilters n={f.active} onClick={f.clear} />
      </PageHead>
      <Load q={q} rows={8}>{(d) => {
        const t = d.totals
        if (!t.analyses) return <div className="space-y-4"><Card><Empty title={f.active ? "Không có phân tích nào trong phạm vi này" : "Chưa có phân tích nào hoàn thành"} action={<Button asChild><Link to="/analyze"><Upload />Phân tích file đầu tiên</Link></Button>}>Tải lên file PCAP, PCAPNG hoặc CSV tương thích để có dữ liệu.</Empty></Card><Card title="Trạng thái hệ thống" className="max-w-md"><SystemStatus /></Card></div>
        const daily = d.timeline.length > 1
        const x = daily ? d.timeline.map((r) => ({ ...r, x: new Date(r.date).toLocaleDateString("vi-VN", { day: "2-digit", month: "2-digit" }) })) : [...d.by_analysis].reverse().map((r) => ({ ...r, x: `${shortDate(r.finished_at)}\n${r.id.slice(-6)}` }))
        return (
          <div className="space-y-4">
            <div className="grid grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-6">
              <Stat label="Network flow" value={num(t.flows)} sub={`${num(t.analyses)} lần phân tích, ${num(t.files)} file`} to={`/flows?${scope.slice(1)}`} />
              <Stat label="Bình thường" value={num(t.benign)} sub={pct(t.flows ? t.benign / t.flows : null, 1)} to={`/detections?result=BENIGN${scope}`} />
              <Stat label="Dự đoán tấn công" value={num(t.attacks)} tone={t.attacks ? "danger" : undefined} sub="Cần xác minh" to={`/detections?result=ATTACK${scope}`} />
              <Stat label="Tỷ lệ phát hiện" value={pct(t.attack_ratio, 1)} sub="Flow bị dự đoán tấn công" />
              <Stat label="Tổng cảnh báo" value={num(t.alerts)} sub="Tối đa một cho mỗi flow" to={`/alerts?${scope.slice(1)}`} />
              <Stat label="Chưa xử lý" value={num(t.open_alerts)} tone={t.open_alerts ? "warning" : undefined} sub="Mới và đang điều tra" to={`/alerts?status=NEW${scope}`} />
            </div>
            <div className="grid gap-4 xl:grid-cols-3">
              <ChartCard className="xl:col-span-2" title={daily ? "Bình thường và tấn công theo ngày phân tích" : "Bình thường và tấn công theo lần phân tích"} build={benignAttack(x.map((r) => r.x), x.map((r) => r.benign), x.map((r) => r.attacks))} height={280} table={{ head: [daily ? "Ngày" : "Phân tích", "Bình thường", "Tấn công", "Cảnh báo"], rows: x.map((r) => [r.x, r.benign, r.attacks, r.alerts]) }} />
              <CountCard title="Mức độ cảnh báo" desc="Theo quy tắc nghiệp vụ, không theo Confidence" items={SEVERITIES.map((s) => ({ key: SEVERITY[s], count: d.severity.find((i) => i.key === s)?.count ?? 0 }))} color={severityColor} onClick={(n) => { const s = SEVERITIES.find((k) => SEVERITY[k] === n); if (s) void nav(`/alerts?severity=${s}${scope}`) }} />
              <CountCard className="xl:col-span-2" title="Phân bố 14 loại tấn công" desc="Số flow theo nhãn dự đoán" items={LABELS.slice(1).map((key) => ({ key, count: d.attack_types.find((i) => i.key === key)?.count ?? 0 })).sort((a, b) => b.count - a.count)} onClick={(n) => void nav(`/detections?label=${encodeURIComponent(n)}${scope}`)} />
              <div className="space-y-4"><CountCard title="Giao thức" items={d.protocols} /><ModelCard /></div>
              <IpTable title="IP nguồn nhiều flow nhất" rows={d.top_sources} />
              <IpTable title="IP đích nhiều flow nhất" rows={d.top_destinations} />
              <Card title="Dữ liệu đã đọc"><ul className="space-y-2 tabular-nums">{([["Tổng số gói", t.packets], ["Gói không hỗ trợ, đã bỏ qua", t.packets_skipped], ["Gói thuộc flow 1 gói", t.packets_not_in_flows], ["Flow chưa dự đoán", t.unpredicted_flows]] as const).map(([k, v]) => <li key={k} className="flex justify-between gap-2"><span>{k}</span><span>{num(v)}</span></li>)}</ul><h3 className="mt-5 mb-2 border-t pt-4 font-semibold">Trạng thái hệ thống</h3><SystemStatus /></Card>
            </div>
            <div className="grid gap-4 xl:grid-cols-2">
              <Card title="Cảnh báo mới cần xem trước" actions={<Button asChild size="sm" variant="ghost"><Link to={`/alerts?status=NEW${scope}`}>Xem tất cả</Link></Button>}><Load q={alerts}>{(a) => a.items.length ? <Table head={["Mức độ", "Nhãn dự đoán", "Nguồn → Đích", "Trạng thái"]} rows={a.items.map((r) => [<SeverityBadge key="s" s={r.severity} />, <Link key="l" to={`/alerts/${r.id}`} className="font-medium text-primary hover:underline">{labelName(r.label)}<OldModel m={r.model} /></Link>, `${r.flow.src_ip ?? "Không có"} → ${r.flow.dst_ip ?? "Không có"}:${r.flow.dst_port}`, <AlertStatusBadge key="t" s={r.status} />])} /> : <Empty title="Không còn cảnh báo mới" />}</Load></Card>
              <Card title="Phân tích gần đây" actions={<Button asChild size="sm" variant="ghost"><Link to="/history">Xem tất cả</Link></Button>}><Load q={recent}>{(a) => <Table head={["File", "Thời gian", "Flow", "Cảnh báo", "Trạng thái"]} right={[2, 3]} rows={a.items.map((r) => [<Link key="f" to={`/history/${r.id}`} className="block max-w-52 truncate font-medium text-primary hover:underline">{r.file.original_name}</Link>, shortDate(r.created_at), num(r.flow_count), num(r.alert_count), <JobBadge key="j" s={r.status} />])} />}</Load></Card>
            </div>
          </div>
        )
      }}</Load>
    </>
  )
}
