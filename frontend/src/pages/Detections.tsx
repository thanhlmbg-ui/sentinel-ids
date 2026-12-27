import { useQuery } from "@tanstack/react-query"
import { useState } from "react"
import { DataTable, type Column } from "@/components/DataTable"
import { AnalysisFilter, ClearFilters, Filter, FlowDrawer, Ip, LabelBadge, OldModel, PageHead, PROTOCOLS, SearchBox } from "@/components/shared"
import { api } from "@/lib/api"
import { dateTime, LABELS, labelName, pct, proto } from "@/lib/format"
import { useFilters } from "@/lib/hooks"
import type { Page, PredictionRow } from "@/lib/types"

const KEYS = ["analysis_id", "ip", "protocol", "label", "result"] as const
const shown = (r: PredictionRow) => r.predictions.find((p) => p.model === r.primary_model)
const cols: Column<PredictionRow>[] = [
  { key: "id", title: "Flow ID", sort: "seq", fixed: true, cell: (r) => r.flow.id }, { key: "label", title: "Nhãn dự đoán", sort: "label", fixed: true, cell: (r) => <><LabelBadge l={shown(r)?.label ?? null} /><OldModel m={r.primary_model} /></> }, { key: "conf", title: "Confidence", right: true, cell: (r) => pct(shown(r)?.confidence, 1) },
  { key: "src", title: "IP nguồn", sort: "src_ip", cell: (r) => <Ip v={r.flow.src_ip} /> }, { key: "dst", title: "IP đích", sort: "dst_ip", cell: (r) => <Ip v={r.flow.dst_ip} /> }, { key: "port", title: "Cổng đích", sort: "dst_port", right: true, cell: (r) => r.flow.dst_port }, { key: "proto", title: "Giao thức", sort: "protocol", cell: (r) => proto(r.flow.protocol) },
  { key: "detected", title: "Thời điểm phát hiện", cell: (r) => dateTime(r.detected_at) }, { key: "flow_ts", title: "Thời gian flow", sort: "started_at", hidden: true, cell: (r) => (r.flow.started_at ? dateTime(r.flow.started_at) : (r.flow.timestamp_raw ?? "Không có")) },
]
export function PredictionList({ analysisId }: { analysisId?: string }) {
  const f = useFilters(KEYS)
  const [open, setOpen] = useState<number | null>(null)
  const v = { ...f.values, analysis_id: analysisId ?? f.values.analysis_id }
  const sort = f.sort || "-seq"
  const q = useQuery({ queryKey: ["predictions", v, f.page, sort], queryFn: () => api.get<Page<PredictionRow>>("/predictions", { ...v, page: f.page, sort }) })
  return (
    <>
      <DataTable id="detections" q={q} columns={cols} rowKey={(r) => r.flow.id} rowLabel={(r) => `flow ${r.flow.id}`} onRow={(r) => setOpen(r.flow.id)} page={f.page} onPage={(n) => f.set({ page: String(n) })} sort={sort} onSort={(s) => f.set({ sort: s })} toolbar={<>
        <SearchBox value={f.values.ip} onChange={(ip) => f.set({ ip })} placeholder="Tìm địa chỉ IP" />
        <Filter label="Kết quả" value={f.values.result} onChange={(result) => f.set({ result })} options={[["ATTACK", "Dự đoán tấn công"], ["BENIGN", "Bình thường"]]} />
        <Filter label="Nhãn" value={f.values.label} onChange={(label) => f.set({ label })} options={LABELS.map((l) => [l, labelName(l)])} />
        <Filter label="Giao thức" value={f.values.protocol} onChange={(protocol) => f.set({ protocol })} options={PROTOCOLS} />
        {!analysisId && <AnalysisFilter value={f.values.analysis_id} onChange={(analysis_id) => f.set({ analysis_id })} />}<ClearFilters n={f.active} onClick={f.clear} /></>} />
      <FlowDrawer id={open} onClose={() => setOpen(null)} />
    </>
  )
}
export default function Detections() { return <><PageHead title="Phát hiện tấn công" desc="Nhãn do Random Forest dự đoán cho từng flow. Đây là nghi ngờ cần xác minh, không phải kết luận có tấn công." /><PredictionList /></> }
