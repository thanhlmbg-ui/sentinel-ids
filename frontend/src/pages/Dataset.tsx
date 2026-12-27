import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { Trash2 } from "lucide-react"
import { useState } from "react"
import { Link } from "react-router"
import { toast } from "sonner"
import { ChartCard, hbars } from "@/components/Chart"
import { Semantic } from "@/components/Compatibility"
import { DataTable, Table } from "@/components/DataTable"
import { PageHead, SearchBox } from "@/components/shared"
import { Badge, Button, Card, Confirm, KV, Load, Note, Tabs } from "@/components/ui"
import { api } from "@/lib/api"
import { bytes, dateTime, dec, num, pct } from "@/lib/format"
import { useFilters } from "@/lib/hooks"
import type { DatasetInfo, FileInfo, Health, Page } from "@/lib/types"

function Overview({ d }: { d: DatasetInfo }) {
  const attacks = d.labels.filter((l) => l.label !== "BENIGN").sort((a, b) => b.after - a.after)
  const benign = d.labels.find((l) => l.label === "BENIGN")
  return (
    <div className="space-y-4">
      <Card title={d.name} desc="Dữ liệu dùng để huấn luyện và đánh giá 4 mô hình. Website chỉ đọc, không sửa dữ liệu gốc."><KV cols={3} items={[["Dòng ban đầu", num(d.rows_before)], ["Dòng sau tiền xử lý", num(d.rows_after)], ["Dòng trùng đã loại", `${num(d.rows_before - d.rows_after)} (${pct(1 - d.rows_after / d.rows_before, 1)})`], ["Cột ban đầu", num(d.raw_columns)], ["Feature dùng cho mô hình", num(d.features)], ["Số nhãn", num(d.labels.length)]]} /></Card>
      <div className="grid gap-4 xl:grid-cols-2">
        <ChartCard title="14 loại tấn công sau tiền xử lý" desc={benign && `Chưa vẽ BENIGN: ${num(benign.after)} dòng, chiếm ${pct(benign.after / d.rows_after, 1)}`} build={hbars(attacks.map((l) => ({ key: l.label, count: l.after })))} height={attacks.length * 30 + 12} table={{ head: ["Nhãn", "Số dòng"], rows: attacks.map((l) => [l.label, l.after]) }} />
        <Card title="Trước và sau khi loại dòng trùng"><Table head={["Nhãn", "Trước", "Sau", "Giữ lại"]} right={[1, 2, 3]} rows={d.labels.map((l) => [l.label, num(l.before), num(l.after), pct(l.after / l.before, 1)])} /></Card>
      </div>
      <Card title="File gốc"><Table head={["File", "Số dòng", "Dung lượng"]} right={[1, 2]} rows={d.files.map((f) => [f.name, num(f.rows), bytes(f.size_bytes)])} /></Card>
    </div>
  )
}
function Schema({ d }: { d: DatasetInfo }) {
  const [s, setS] = useState("")
  return (
    <div className="space-y-4">
      <Note tone="warning" title="Schema 70/70. Ngữ nghĩa chưa được kiểm chứng.">Chưa có PCAP gốc của CIC-IDS2017 nên chưa đối chiếu được giá trị do hệ thống trích xuất với giá trị trong dataset.</Note>
      <Card title="70 feature" actions={<SearchBox value={s} onChange={setS} placeholder="Tìm feature" />}><Table className="max-h-[36rem] overflow-y-auto" head={["#", "Feature của mô hình", "Cột của bộ trích xuất", "Đơn vị", "Kiểu", "Ngữ nghĩa", "Trung vị huấn luyện"]} right={[6]} rows={d.features_schema.filter((f) => `${f.model_feature} ${f.source_feature}`.toLowerCase().includes(s.toLowerCase())).map((f) => [f.index, f.model_feature, f.source_feature, f.unit, f.dataset_dtype, <Semantic key="s" s={f.semantic_status} why={f.true_meaning ?? f.note} />, dec(f.median)])} /></Card>
    </div>
  )
}
function Preprocessing({ d }: { d: DatasetInfo }) {
  const p = d.preprocessing
  const h = useQuery({ queryKey: ["health"], queryFn: () => api.get<Health>("/health/details") })
  return (
    <div className="grid gap-4 xl:grid-cols-2">
      <Card title="Các bước đã dùng khi huấn luyện"><ol className="list-decimal space-y-1.5 pl-5">{p.steps_order.map((s) => <li key={s}>{s}</li>)}</ol></Card>
      <Card title="Khi phân tích file mới"><KV cols={1} items={[["Trung vị", p.medians_note], ["Chuẩn hóa", p.scaling], ["Cột đã bỏ", p.dropped_features.join(", ")], ["Kiểu số theo mô hình", Object.entries(p.model_dtype).map(([m, t]) => `${m}: ${t}`).join(", ")], ["Tái tạo đúng dữ liệu huấn luyện", p.verification.reproduces_ids_csv ? `Có, ${p.verification.feature_columns_equal}/70 cột khớp (${p.verification.tolerance})` : "Không"], ["Bộ trích xuất flow", h.data?.versions.extractor ?? "–"]]} /></Card>
    </div>
  )
}
function Uploaded() {
  const f = useFilters([] as const)
  const qc = useQueryClient()
  const [del, setDel] = useState<FileInfo | null>(null)
  const q = useQuery({ queryKey: ["uploads", f.page], queryFn: () => api.get<Page<FileInfo>>("/analyses/uploads", { page: f.page }) })
  const rm = useMutation({ mutationFn: () => api.del(`/analyses/uploads/${del?.id}`), onSuccess: () => { toast.success("Đã xóa file"); void qc.invalidateQueries({ queryKey: ["uploads"] }) }, onSettled: () => setDel(null) })
  return (
    <>
      <DataTable id="uploads" q={q} page={f.page} onPage={(n) => f.set({ page: String(n) })} rowKey={(r) => r.id} toolbar={<p className="text-[13px] text-muted">File đã tải lên. <Link className="text-primary hover:underline" to="/analyze">Tải file mới</Link></p>} columns={[
        { key: "name", title: "Tên file", fixed: true, cell: (r) => r.original_name }, { key: "format", title: "Định dạng", cell: (r) => <Badge>{r.format.toUpperCase()}</Badge> }, { key: "size", title: "Dung lượng", right: true, cell: (r) => bytes(r.size_bytes) }, { key: "packets", title: "Gói", right: true, cell: (r) => num(r.inspection.packets) }, { key: "at", title: "Tải lên lúc", cell: (r) => dateTime(r.created_at) }, { key: "sha", title: "SHA-256", cell: (r) => <code className="text-xs">{r.sha256.slice(0, 16)}…</code> },
        { key: "act", title: "", fixed: true, cell: (r) => <Button variant="ghost" size="icon" className="size-7 text-muted" aria-label={`Xóa ${r.original_name}`} onClick={() => setDel(r)}><Trash2 /></Button> }]} />
      <Confirm open={del !== null} onOpenChange={(o) => { if (!o) setDel(null) }} title="Xóa file này?" confirm="Xóa file" busy={rm.isPending} onConfirm={() => rm.mutate()}>File <b>{del?.original_name}</b> sẽ bị xóa khỏi kho lưu trữ. File đang được một lần phân tích dùng thì không xóa được.</Confirm>
    </>
  )
}
export default function Dataset() {
  const q = useQuery({ queryKey: ["dataset"], queryFn: () => api.get<DatasetInfo>("/models/dataset"), staleTime: Infinity })
  const f = useFilters(["tab"] as const)
  const tab = f.values.tab || "overview"
  return <><PageHead title="Quản lý dữ liệu" /><Tabs label="Dữ liệu" value={tab} onChange={(t) => f.set({ tab: t })} items={[{ value: "overview", label: "CIC-IDS2017" }, { value: "schema", label: "70 feature" }, { value: "prep", label: "Tiền xử lý" }, { value: "uploads", label: "File đã tải lên" }]}>{tab === "uploads" ? <Uploaded /> : <Load q={q} rows={8}>{(d) => (tab === "schema" ? <Schema d={d} /> : tab === "prep" ? <Preprocessing d={d} /> : <Overview d={d} />)}</Load>}</Tabs></>
}
