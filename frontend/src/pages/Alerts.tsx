import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { useState } from "react"
import { useNavigate } from "react-router"
import { toast } from "sonner"
import { DataTable, type Column } from "@/components/DataTable"
import { AlertStatusBadge, AnalysisFilter, ClearFilters, Filter, Ip, LabelBadge, OldModel, PageHead, PROTOCOLS, SearchBox, SeverityBadge } from "@/components/shared"
import { Button, cn, Empty, Menu, MenuContent, MenuItem, MenuTrigger } from "@/components/ui"
import { api } from "@/lib/api"
import { ALERT_STATUS, dateTime, labelName, num, pct, proto, SEVERITIES, SEVERITY } from "@/lib/format"
import { useFilters } from "@/lib/hooks"
import type { Alert, AlertStatus, Page, Severity } from "@/lib/types"

const KEYS = ["analysis_id", "ip", "severity", "status", "label", "protocol"] as const
const cols: Column<Alert>[] = [
  { key: "id", title: "Mã", sort: "id", fixed: true, cell: (r) => `AL-${r.id}` }, { key: "severity", title: "Mức độ", sort: "severity", fixed: true, cell: (r) => <SeverityBadge s={r.severity} /> }, { key: "label", title: "Nhãn dự đoán", sort: "label", cell: (r) => <><LabelBadge l={r.label} /><OldModel m={r.model} /></> },
  { key: "src", title: "IP nguồn", sort: "src_ip", cell: (r) => <Ip v={r.flow.src_ip} /> }, { key: "dst", title: "IP đích", sort: "dst_ip", cell: (r) => <Ip v={r.flow.dst_ip} /> }, { key: "port", title: "Cổng đích", sort: "dst_port", right: true, cell: (r) => r.flow.dst_port }, { key: "proto", title: "Giao thức", cell: (r) => proto(r.flow.protocol) },
  { key: "conf", title: "Confidence", sort: "confidence", right: true, cell: (r) => pct(r.confidence, 1) },
  { key: "status", title: "Trạng thái", sort: "status", cell: (r) => <AlertStatusBadge s={r.status} /> }, { key: "at", title: "Phát hiện lúc", sort: "detected_at", cell: (r) => dateTime(r.detected_at) }, { key: "flow", title: "Thời gian flow", hidden: true, cell: (r) => (r.flow.started_at ? dateTime(r.flow.started_at) : (r.flow.timestamp_raw ?? "Không có")) },
]
interface Sum { severity: Record<Severity, number>; status: Record<AlertStatus, number>; labels: Record<string, number> }
export function AlertList({ analysisId }: { analysisId?: string }) {
  const f = useFilters(KEYS)
  const nav = useNavigate()
  const qc = useQueryClient()
  const [sel, setSel] = useState<Set<string | number>>(new Set())
  const v = { ...f.values, analysis_id: analysisId ?? f.values.analysis_id }
  const sort = f.sort || "-severity"
  const q = useQuery({ queryKey: ["alerts", v, f.page, sort], queryFn: () => api.get<Page<Alert>>("/alerts", { ...v, page: f.page, sort }) })
  const sum = useQuery({ queryKey: ["alerts", "summary", v.analysis_id], queryFn: () => api.get<Sum>("/alerts/summary", { analysis_id: v.analysis_id }) })
  const bulk = useMutation({ mutationFn: (status: AlertStatus) => api.post<{ updated: number }>("/alerts/bulk-status", { ids: [...sel], status }), onSuccess: (r) => { toast.success(`Đã cập nhật ${num(r.updated)} cảnh báo`); setSel(new Set()); void qc.invalidateQueries({ queryKey: ["alerts"] }); void qc.invalidateQueries({ queryKey: ["dashboard"] }) } })
  return (
    <>
      <div className="mb-4 grid grid-cols-2 gap-3 lg:grid-cols-4">{SEVERITIES.map((s) => <button key={s} type="button" aria-pressed={v.severity === s} onClick={() => f.set({ severity: v.severity === s ? "" : s })} className={cn("flex items-center justify-between rounded-lg border bg-surface px-4 py-3 text-left hover:border-primary/60", v.severity === s && "border-primary bg-primary/8")}><SeverityBadge s={s} /><span className="text-xl font-semibold tabular-nums">{num(sum.data?.severity[s])}</span></button>)}</div>
      <DataTable id="alerts" q={q} columns={cols} rowKey={(r) => r.id} rowLabel={(r) => `cảnh báo AL-${r.id}`} onRow={(r) => void nav(`/alerts/${r.id}`)} page={f.page} onPage={(n) => { setSel(new Set()); f.set({ page: String(n) }) }} sort={sort} onSort={(s) => f.set({ sort: s })} selected={sel} onSelect={setSel}
        empty={f.active ? undefined : <Empty title="Không có cảnh báo">Chưa có flow nào bị nghi ngờ trong các file đã phân tích.</Empty>} toolbar={sel.size ? <><span className="font-medium">Đã chọn {sel.size}</span><Menu><MenuTrigger asChild><Button size="sm" busy={bulk.isPending}>Đổi trạng thái</Button></MenuTrigger><MenuContent align="start">{(Object.keys(ALERT_STATUS) as AlertStatus[]).map((s) => <MenuItem key={s} onSelect={() => bulk.mutate(s)}>{ALERT_STATUS[s]}</MenuItem>)}</MenuContent></Menu><Button size="sm" variant="ghost" onClick={() => setSel(new Set())}>Bỏ chọn</Button></> : <>
          <SearchBox value={f.values.ip} onChange={(ip) => f.set({ ip })} placeholder="Tìm địa chỉ IP" />
          <Filter label="Trạng thái" value={v.status} onChange={(status) => f.set({ status })} options={Object.entries(ALERT_STATUS).map(([k, t]) => [k, `${t} (${num(sum.data?.status[k as AlertStatus] ?? 0)})`])} />
          <Filter label="Nhãn" value={v.label} onChange={(label) => f.set({ label })} options={Object.entries(sum.data?.labels ?? {}).map(([l, n]) => [l, `${labelName(l)} (${num(n)})`])} />
          <Filter label="Giao thức" value={v.protocol} onChange={(protocol) => f.set({ protocol })} options={PROTOCOLS} />
          {!analysisId && <AnalysisFilter value={f.values.analysis_id} onChange={(analysis_id) => f.set({ analysis_id })} />}<ClearFilters n={f.active} onClick={f.clear} /></>} />
      <p className="mt-2 text-[13px] text-muted">Mức độ {SEVERITIES.map((s) => SEVERITY[s]).join(", ")} theo quy tắc nghiệp vụ của từng loại, không lấy từ Confidence.</p>
    </>
  )
}
export default function Alerts() { return <><PageHead title="Cảnh báo IDS" desc="Mỗi flow có tối đa một cảnh báo. Cảnh báo là dự đoán cần người phân tích xác minh." /><AlertList /></> }
