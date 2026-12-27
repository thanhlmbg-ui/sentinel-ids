import { useQuery } from "@tanstack/react-query"
import { AlertOctagon, AlertTriangle, CircleAlert, CircleCheck, CircleDot, CircleX, Clock, Info, Loader2, Search, ShieldCheck, X } from "lucide-react"
import { useEffect, useState, type ReactNode } from "react"
import { Link } from "react-router"
import { api } from "@/lib/api"
import { ALERT_STATUS, dateTime, DEPLOYED, duration, isDone, JOB_STATUS, labelName, num, dec, pct, proto, score, SEVERITY } from "@/lib/format"
import { useDebounced } from "@/lib/hooks"
import type { AlertStatus, Analysis, FlowDetail, JobStatus, Page, Prediction, Severity } from "@/lib/types"
import { Table } from "./DataTable"
import { Badge, Button, cn, Drawer, Input, KV, Load, Select, Tip, type Tone } from "./ui"

const SEV: Record<Severity, [Tone, ReactNode]> = { Critical: ["danger", <AlertOctagon key="c" />], High: ["high", <AlertTriangle key="h" />], Medium: ["warning", <CircleAlert key="m" />], Low: ["primary", <Info key="l" />] }
export const SeverityBadge = ({ s }: { s: Severity }) => <Badge tone={SEV[s][0]} icon={SEV[s][1]}>{SEVERITY[s]}</Badge>
const AS: Record<AlertStatus, [Tone, ReactNode]> = { NEW: ["danger", <CircleDot key="n" />], INVESTIGATING: ["warning", <Search key="i" />], RESOLVED: ["success", <CircleCheck key="r" />], FALSE_POSITIVE: ["neutral", <CircleX key="f" />] }
export const AlertStatusBadge = ({ s }: { s: AlertStatus }) => <Badge tone={AS[s][0]} icon={AS[s][1]}>{ALERT_STATUS[s]}</Badge>
export function JobBadge({ s }: { s: JobStatus }) {
  const [t, i]: [Tone, ReactNode] = s === "COMPLETED" ? ["success", <CircleCheck key="1" />] : s === "FAILED" ? ["danger", <CircleX key="2" />] : s === "CANCELLED" ? ["neutral", <X key="3" />] : s === "QUEUED" ? ["neutral", <Clock key="4" />] : ["primary", <Loader2 key="5" className="animate-spin" />]
  return <Badge tone={t} icon={i}>{JOB_STATUS[s]}</Badge>
}
export function LabelBadge({ l }: { l: string | null }) {
  if (l === null) return <Badge>Chưa dự đoán</Badge>
  if (l === "BENIGN" || l === "NORMAL") return <Badge tone="success" icon={<ShieldCheck />}>{labelName(l)}</Badge>
  return <Badge tone={l === "ANOMALY" ? "warning" : "danger"} icon={<AlertTriangle />}>{labelName(l)}</Badge>
}
/** Chỉ hiện với kết quả lịch sử do mô hình khác Random Forest tạo ra. */
export const OldModel = ({ m }: { m: string | null | undefined }) => (m && m !== DEPLOYED ? <Tip text="Kết quả từ phiên bản cũ của hệ thống. Phân tích mới chỉ dùng Random Forest."><span tabIndex={0} className="ml-1.5 inline-block"><Badge>{m} (bản cũ)</Badge></span></Tip> : null)
export const SemanticBadge = () => <Tip text="Đủ 70 cột đúng tên và thứ tự không chứng minh ý nghĩa của các cột trùng với dữ liệu huấn luyện. Chưa có PCAP gốc CIC-IDS2017 để đối chiếu."><span tabIndex={0}><Badge tone="warning" icon={<AlertTriangle />}>Ngữ nghĩa: chưa kiểm chứng</Badge></span></Tip>
export const Ip = ({ v }: { v: string | null }) => (v ? <Link to={`/ips?ip=${encodeURIComponent(v)}`} className="font-medium text-primary hover:underline">{v}</Link> : <span className="text-muted">Không có</span>)
export const PageHead = ({ title, desc, children }: { title: string; desc?: ReactNode; children?: ReactNode }) => <div className="mb-5 flex flex-wrap items-end justify-between gap-3"><div className="min-w-0"><h1 className="text-xl font-semibold">{title}</h1>{desc && <p className="max-w-3xl text-muted">{desc}</p>}</div>{children && <div className="no-print flex flex-wrap items-center gap-2">{children}</div>}</div>

export function SearchBox({ value, onChange, placeholder, className }: { value: string; onChange: (v: string) => void; placeholder: string; className?: string }) {
  const [v, setV] = useState(value)
  const [outer, setOuter] = useState(value)
  if (outer !== value) { setOuter(value); setV(value) }
  const d = useDebounced(v.trim())
  useEffect(() => { if (d === v.trim() && d !== value) onChange(d) }, [d]) // eslint-disable-line react-hooks/exhaustive-deps
  return <span className={cn("relative inline-block w-full sm:w-56", className)}><Search className="pointer-events-none absolute top-2 left-2.5 size-4 text-muted" aria-hidden /><Input type="search" className="h-8 pl-8 text-[13px]" aria-label={placeholder} placeholder={placeholder} value={v} onChange={(e) => setV(e.target.value)} /></span>
}
export const Filter = ({ label, value, onChange, options, className }: { label: string; value: string; onChange: (v: string) => void; options: [string, string][]; className?: string }) => (
  <Select aria-label={label} value={value} onChange={(e) => onChange(e.target.value)} className={cn("w-auto max-w-56 [&_select]:h-8 [&_select]:text-[13px] [&_svg]:top-2", className)}><option value="">{label}: tất cả</option>{options.map(([v, t]) => <option key={v} value={v}>{t}</option>)}</Select>
)
export const PROTOCOLS: [string, string][] = [["6", "TCP"], ["17", "UDP"], ["0", "Khác (0)"]]
export const useAnalyses = () => useQuery({ queryKey: ["analyses", "picker"], queryFn: () => api.get<Page<Analysis>>("/analyses", { status: "COMPLETED", page_size: 100 }) })
export function AnalysisFilter({ value, onChange }: { value: string; onChange: (v: string) => void }) {
  const { data } = useAnalyses()
  const o = (data?.items ?? []).map((a): [string, string] => [a.id, `${a.file.original_name} · ${a.id.slice(-6)}`])
  if (value && data && !o.some(([v]) => v === value)) o.unshift([value, value])
  return <Filter label="Phân tích" value={value} onChange={onChange} options={o} />
}
export const ClearFilters = ({ n, onClick }: { n: number; onClick: () => void }) => (n ? <Button variant="ghost" size="sm" onClick={onClick}><X />Xóa bộ lọc</Button> : null)

const ROLE: Record<string, string> = { PRIMARY: "Mô hình chính", SUPPLEMENTARY: "Bổ sung", COMPARISON: "Chỉ so sánh" }
const multi = (p: Prediction[]) => p.length > 1 || p[0]?.model !== DEPLOYED
/** Phân tích mới có đúng một dự đoán của Random Forest; bảng nhiều mô hình chỉ dùng cho dữ liệu lịch sử. */
export const PredictionTable = ({ rows }: { rows: Prediction[] }) => multi(rows)
  ? <><p className="mb-2 text-[13px] text-muted">Phân tích lịch sử: dự đoán của từng mô hình đã chạy được giữ nguyên.</p><Table head={["Mô hình", "Vai trò", "Nhãn dự đoán", "Confidence", "Anomaly Score"]} right={[3, 4]} rows={rows.map((p) => [p.model, ROLE[p.role] ?? p.role, <LabelBadge key="l" l={p.label} />, pct(p.confidence, 1), score(p.anomaly_score)])} /></>
  : <KV cols={3} items={[["Nhãn dự đoán", <LabelBadge key="l" l={rows[0]!.label} />], ["Confidence", pct(rows[0]!.confidence, 1)], ["Mô hình", rows[0]!.model]]} />
const fmt = (v: number | string | null) => (typeof v === "number" ? (Number.isInteger(v) ? num(v) : Math.abs(v) < 0.01 ? v.toExponential(3) : dec(v)) : (v ?? "–"))
export function FeatureTable({ d }: { d: FlowDetail }) {
  const [s, setS] = useState("")
  const f = d.features.filter((x) => x.name.toLowerCase().includes(s.toLowerCase()))
  return (
    <div className="space-y-2">
      <div className="flex flex-wrap items-center justify-between gap-2"><SearchBox value={s} onChange={setS} placeholder="Tìm feature" /><span className="text-[13px] text-muted">{d.features.filter((x) => x.imputed).length} giá trị được thay bằng trung vị huấn luyện</span></div>
      <Table className="max-h-96 overflow-y-auto" head={["#", "Feature", "Đơn vị", "Giá trị gốc", "Đưa vào mô hình"]} right={[3, 4]} rows={f.map((x) => [x.index, <span key="n">{x.name}{x.true_meaning && <Tip text={x.true_meaning}><button type="button" className="ml-1 align-middle text-warning" aria-label={`Lưu ý về ${x.name}`}><Info className="size-3.5" /></button></Tip>}</span>, x.unit, fmt(x.raw), x.imputed ? <Badge key="i" tone="warning">{fmt(x.processed)}</Badge> : fmt(x.processed)])} />
    </div>
  )
}
export const FlowFacts = ({ d }: { d: FlowDetail }) => (
  <KV cols={3} items={[["IP nguồn", <Ip key="s" v={d.src_ip} />], ["IP đích", <Ip key="d" v={d.dst_ip} />], ["Cổng", `${d.src_port ?? "–"} → ${d.dst_port}`], ["Giao thức", proto(d.protocol)], ["Bắt đầu flow", d.started_at ? dateTime(d.started_at) : d.timestamp_raw ? `${d.timestamp_raw} (theo file)` : "Không có trong file"], ["Thời lượng", duration(d.duration_us)], ["Gói đi / về", `${num(d.fwd_packets)} / ${num(d.bwd_packets)}`], ["Byte/giây", dec(d.bytes_per_s)], ["Gói/giây", dec(d.packets_per_s)]]} />
)
export function FlowDrawer({ id, onClose }: { id: number | null; onClose: () => void }) {
  const q = useQuery({ queryKey: ["flow", id], queryFn: () => api.get<FlowDetail>(`/flows/${id}`), enabled: id !== null })
  return (
    <Drawer open={id !== null} onOpenChange={(o) => { if (!o) onClose() }} title={`Flow ${id ?? ""}`} desc={q.data?.ext_flow_id ?? "File đầu vào không có Flow ID"}>
      <Load q={q}>{(d) => (
        <div className="space-y-6">
          <FlowFacts d={d} />
          <section><div className="mb-2 flex items-center justify-between"><h3 className="font-semibold">Dự đoán</h3>{d.alert_id && <Button asChild size="sm" variant="outline"><Link to={`/alerts/${d.alert_id}`}>Mở cảnh báo</Link></Button>}</div><PredictionTable rows={d.predictions} /><p className="mt-2 text-[13px] text-muted">Confidence chưa được hiệu chỉnh và không phải mức độ nguy hiểm.</p></section>
          <section><h3 className="mb-2 font-semibold">70 feature của flow</h3><FeatureTable d={d} /></section>
        </div>
      )}</Load>
    </Drawer>
  )
}
export const poll = (a: Analysis | undefined) => (a && !isDone(a.status) ? 700 : false)
