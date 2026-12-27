import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { Download, FileSpreadsheet, FileText, Printer, Trash2 } from "lucide-react"
import { useMemo } from "react"
import { toast } from "sonner"
import { Chart, hbars } from "@/components/Chart"
import { DataTable, Table } from "@/components/DataTable"
import { AnalysisFilter, ClearFilters, Filter, PageHead } from "@/components/shared"
import { Badge, Button, Card, Empty, Failure, Input, KV, Loading, Tabs } from "@/components/ui"
import { api, ApiError } from "@/lib/api"
import { bytes, dateTime, labelName, LABELS, MODELS, REPORT, SEVERITIES, SEVERITY } from "@/lib/format"
import { useFilters } from "@/lib/hooks"
import type { Page, ReportInfo, ReportInput, ReportPreview, ReportSection, ReportType, Severity } from "@/lib/types"

const KEYS = ["type", "analysis_id", "from", "to", "severity", "model", "label"] as const
const Section = ({ s }: { s: ReportSection }) => (
  <section className="break-inside-avoid"><h3 className="mb-2 font-semibold">{s.heading}</h3>
    {s.kind === "kv" ? <KV cols={3} items={s.rows} /> : s.kind === "text" ? <p>{s.text}</p> : s.kind === "bars" ? (s.items.length ? <Chart build={hbars(s.items)} height={s.items.length * 30 + 12} label={`Biểu đồ ${s.heading}`} /> : <p className="text-muted">Không có dữ liệu.</p>)
      : <>{s.rows.length ? <Table head={s.columns} rows={s.rows} /> : <p className="text-muted">Không có dữ liệu.</p>}{s.note && <p className="mt-1.5 text-[13px] text-muted">{s.note}</p>}</>}
  </section>
)
function Create() {
  const f = useFilters(KEYS)
  const qc = useQueryClient()
  const v = f.values
  const type = (v.type || "ANALYSIS") as ReportType
  const body = useMemo((): Omit<ReportInput, "format"> => {
    const day = (s: string, end: boolean) => (s ? new Date(`${s}T${end ? "23:59:59.999" : "00:00:00"}`).toISOString() : null)
    if (type === "MODELS") return { type, model: v.model || null }
    const range = type === "ANALYSIS" ? {} : { date_from: day(v.from, false), date_to: day(v.to, true) }
    return { type, analysis_id: v.analysis_id || null, ...range, severity: (v.severity || null) as Severity | null, label: v.label || null }
  }, [type, v.analysis_id, v.from, v.to, v.severity, v.model, v.label])
  const ready = type !== "ANALYSIS" || Boolean(v.analysis_id)
  const q = useQuery({ queryKey: ["report", body], queryFn: () => api.post<ReportPreview>("/reports/preview", body), enabled: ready })
  const make = useMutation({
    mutationFn: (format: "pdf" | "csv") => api.post<ReportInfo>("/reports", { ...body, format }),
    onSuccess: (r) => { toast.success("Đã tạo báo cáo"); void qc.invalidateQueries({ queryKey: ["reports"] }); const a = document.createElement("a"); a.href = `/api/reports/${r.id}/download`; a.download = ""; a.click() },
  })
  return (
    <div className="space-y-4">
      <div className="no-print flex flex-wrap items-center gap-2 rounded-lg border bg-surface p-3">
        <span className="flex flex-wrap gap-1" role="group" aria-label="Loại báo cáo">{(Object.keys(REPORT) as ReportType[]).map((t) => <Button key={t} size="sm" variant={t === type ? "primary" : "outline"} aria-pressed={t === type} onClick={() => f.set({ type: t })}>{REPORT[t]}</Button>)}</span>
        {type !== "MODELS" && <AnalysisFilter value={v.analysis_id} onChange={(x) => f.set({ analysis_id: x })} />}
        {(type === "ALERTS" || type === "ATTACKS") && <><label className="flex items-center gap-1.5 text-[13px]">Từ<Input type="date" className="h-8 w-36" value={v.from} max={v.to || undefined} onChange={(e) => f.set({ from: e.target.value })} /></label><label className="flex items-center gap-1.5 text-[13px]">Đến<Input type="date" className="h-8 w-36" value={v.to} min={v.from || undefined} onChange={(e) => f.set({ to: e.target.value })} /></label></>}
        {type !== "MODELS" && <><Filter label="Mức độ" value={v.severity} onChange={(x) => f.set({ severity: x })} options={SEVERITIES.map((s) => [s, SEVERITY[s]])} /><Filter label="Nhãn" value={v.label} onChange={(x) => f.set({ label: x })} options={[...LABELS.slice(1), "ANOMALY"].map((l) => [l, l === "ANOMALY" ? "Bất thường (bản cũ)" : labelName(l)])} /></>}
        {type === "MODELS" && <Filter label="Mô hình" value={v.model} onChange={(x) => f.set({ model: x })} options={MODELS.map((m) => [m, m])} />}<ClearFilters n={f.active - (v.type ? 1 : 0)} onClick={f.clear} />
        <div className="ml-auto flex gap-2"><Button size="sm" variant="outline" disabled={!q.data || !ready} onClick={() => window.print()}><Printer />In</Button><Button size="sm" variant="outline" disabled={!ready} busy={make.isPending && make.variables === "csv"} onClick={() => make.mutate("csv")}><FileSpreadsheet />CSV</Button><Button size="sm" disabled={!ready} busy={make.isPending && make.variables === "pdf"} onClick={() => make.mutate("pdf")}><FileText />PDF</Button></div>
      </div>
      {!ready ? <Card><Empty title="Chọn một lần phân tích">Báo cáo này trình bày kết quả của một file cụ thể.</Empty></Card> : q.error ? (q.error instanceof ApiError && q.error.status === 404 ? <Card><Empty title="Không tìm thấy phân tích" /></Card> : <Failure error={q.error} retry={() => void q.refetch()} />) : !q.data ? <Loading rows={8} /> : (
        <article className="print-plain rounded-lg border bg-surface p-6" aria-label="Xem trước báo cáo"><header className="mb-5 border-b pb-4"><p className="text-[13px] font-medium text-primary">Sentinel IDS</p><h2 className="text-lg font-semibold">{q.data.title}</h2><p className="text-[13px] text-muted">{q.data.subtitle} · {q.data.generated_at}</p></header><div className="space-y-6">{q.data.sections.map((s) => <Section key={s.heading} s={s} />)}</div><p className="mt-6 border-t pt-3 text-[13px] text-muted">{q.data.note}</p></article>
      )}
    </div>
  )
}
function Saved() {
  const f = useFilters([] as const)
  const qc = useQueryClient()
  const q = useQuery({ queryKey: ["reports", f.page], queryFn: () => api.get<Page<ReportInfo>>("/reports", { page: f.page }) })
  const rm = useMutation({ mutationFn: (id: number) => api.del(`/reports/${id}`), onSuccess: () => { toast.success("Đã xóa báo cáo"); void qc.invalidateQueries({ queryKey: ["reports"] }) } })
  return <DataTable id="reports" q={q} page={f.page} onPage={(n) => f.set({ page: String(n) })} rowKey={(r) => r.id} empty={<Empty title="Chưa có báo cáo nào được lưu" />} columns={[
    { key: "title", title: "Báo cáo", fixed: true, cell: (r) => r.title }, { key: "type", title: "Loại", cell: (r) => REPORT[r.type] }, { key: "format", title: "Định dạng", cell: (r) => <Badge>{r.format.toUpperCase()}</Badge> }, { key: "size", title: "Dung lượng", right: true, cell: (r) => bytes(r.size_bytes) }, { key: "at", title: "Tạo lúc", cell: (r) => dateTime(r.created_at) }, { key: "owner", title: "Người tạo", cell: (r) => r.owner },
    { key: "act", title: "", fixed: true, cell: (r) => <span className="flex"><Button asChild variant="ghost" size="icon" className="size-7"><a href={`/api/reports/${r.id}/download`} download aria-label={`Tải ${r.title}`}><Download /></a></Button><Button variant="ghost" size="icon" className="size-7 text-muted" aria-label={`Xóa ${r.title}`} busy={rm.isPending && rm.variables === r.id} onClick={() => rm.mutate(r.id)}><Trash2 /></Button></span> }]} />
}
export default function Reports() {
  const f = useFilters(["view"] as const)
  const tab = f.values.view || "create"
  return <><PageHead title="Báo cáo thống kê" /><Tabs label="Báo cáo" value={tab} onChange={(t) => f.set({ view: t })} items={[{ value: "create", label: "Xem trước và xuất" }, { value: "saved", label: "Đã lưu" }]}>{tab === "saved" ? <Saved /> : <Create />}</Tabs></>
}
