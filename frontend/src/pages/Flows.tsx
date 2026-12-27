import { useQuery } from "@tanstack/react-query"
import { Download } from "lucide-react"
import { useState } from "react"
import { DataTable, type Column } from "@/components/DataTable"
import { AnalysisFilter, ClearFilters, Filter, FlowDrawer, Ip, LabelBadge, PageHead, PROTOCOLS, SearchBox } from "@/components/shared"
import { Button } from "@/components/ui"
import { api, url } from "@/lib/api"
import { dateTime, dec, duration, LABELS, labelName, num, proto } from "@/lib/format"
import { useFilters } from "@/lib/hooks"
import type { Flow, Page } from "@/lib/types"

const KEYS = ["analysis_id", "ip", "port", "protocol", "label"] as const
export const flowColumns: Column<Flow>[] = [
  { key: "id", title: "Flow ID", sort: "seq", fixed: true, cell: (r) => r.id }, { key: "src_ip", title: "IP nguồn", sort: "src_ip", cell: (r) => <Ip v={r.src_ip} /> }, { key: "dst_ip", title: "IP đích", sort: "dst_ip", cell: (r) => <Ip v={r.dst_ip} /> },
  { key: "src_port", title: "Cổng nguồn", sort: "src_port", right: true, cell: (r) => r.src_port ?? "–" }, { key: "dst_port", title: "Cổng đích", sort: "dst_port", right: true, cell: (r) => r.dst_port }, { key: "protocol", title: "Giao thức", sort: "protocol", cell: (r) => proto(r.protocol) },
  { key: "started_at", title: "Thời gian flow", sort: "started_at", cell: (r) => (r.started_at ? dateTime(r.started_at) : (r.timestamp_raw ?? "Không có")) }, { key: "duration", title: "Thời lượng", sort: "duration", right: true, cell: (r) => duration(r.duration_us) },
  { key: "fwd", title: "Gói đi", sort: "fwd_packets", right: true, cell: (r) => num(r.fwd_packets) }, { key: "bwd", title: "Gói về", sort: "bwd_packets", right: true, cell: (r) => num(r.bwd_packets) }, { key: "bps", title: "Byte/giây", sort: "bytes_per_s", right: true, cell: (r) => dec(r.bytes_per_s) }, { key: "pps", title: "Gói/giây", sort: "packets_per_s", right: true, cell: (r) => dec(r.packets_per_s) },
  { key: "label", title: "Dự đoán", sort: "label", cell: (r) => <LabelBadge l={r.primary_label} /> }, { key: "analysis", title: "Phân tích", hidden: true, cell: (r) => r.analysis_id },
]
export function FlowTable({ analysisId }: { analysisId?: string }) {
  const f = useFilters(KEYS)
  const [open, setOpen] = useState<number | null>(null)
  const p = { ...f.values, analysis_id: analysisId ?? f.values.analysis_id }
  const sort = f.sort || "-seq"
  const q = useQuery({ queryKey: ["flows", p, f.page, sort], queryFn: () => api.get<Page<Flow>>("/flows", { ...p, page: f.page, sort }) })
  return (
    <>
      <DataTable id="flows" q={q} columns={flowColumns} rowKey={(r) => r.id} rowLabel={(r) => `flow ${r.id}`} onRow={(r) => setOpen(r.id)} page={f.page} onPage={(n) => f.set({ page: String(n) })} sort={sort} onSort={(s) => f.set({ sort: s })} toolbar={<>
        <SearchBox value={f.values.ip} onChange={(ip) => f.set({ ip })} placeholder="Tìm địa chỉ IP" />
        <SearchBox value={f.values.port} onChange={(v) => f.set({ port: /^\d+$/.test(v) && Number(v) < 65536 ? v : "" })} placeholder="Cổng" className="sm:w-28" />
        <Filter label="Giao thức" value={f.values.protocol} onChange={(protocol) => f.set({ protocol })} options={PROTOCOLS} />
        <Filter label="Nhãn" value={f.values.label} onChange={(label) => f.set({ label })} options={LABELS.map((l) => [l, labelName(l)])} />
        {!analysisId && <AnalysisFilter value={f.values.analysis_id} onChange={(analysis_id) => f.set({ analysis_id })} />}<ClearFilters n={f.active} onClick={f.clear} />
        <Button asChild variant="outline" size="sm"><a href={url("/flows/export", p)} download><Download />Xuất CSV</a></Button></>} />
      <FlowDrawer id={open} onClose={() => setOpen(null)} />
    </>
  )
}
export default function Flows() { return <><PageHead title="Network Flows" desc="Các flow trích xuất từ file đã phân tích. Chọn một dòng để xem 70 feature và dự đoán." /><FlowTable /></> }
