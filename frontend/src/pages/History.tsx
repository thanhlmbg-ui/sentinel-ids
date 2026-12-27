import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { Trash2 } from "lucide-react"
import { useState } from "react"
import { useNavigate } from "react-router"
import { toast } from "sonner"
import { DataTable, type Column } from "@/components/DataTable"
import { ClearFilters, Filter, JobBadge, PageHead, SearchBox } from "@/components/shared"
import { Button, Confirm } from "@/components/ui"
import { api } from "@/lib/api"
import { bytes, dateTime, isDone, MODE, num, seconds } from "@/lib/format"
import { useFilters } from "@/lib/hooks"
import type { Analysis, Page } from "@/lib/types"

const KEYS = ["q", "status"] as const
export function DeleteAnalysis({ a, onClose, onDone }: { a: Analysis | null; onClose: () => void; onDone?: () => void }) {
  const qc = useQueryClient()
  const del = useMutation({ mutationFn: () => api.del(`/analyses/${a?.id}`), onSuccess: () => { toast.success("Đã xóa phân tích"); onClose(); onDone?.(); for (const k of ["analyses", "dashboard", "alerts", "flows", "predictions", "notifications"]) void qc.invalidateQueries({ queryKey: [k] }) } })
  return <Confirm open={a !== null} onOpenChange={(o) => { if (!o) onClose() }} title="Xóa phân tích này?" confirm="Xóa vĩnh viễn" busy={del.isPending} onConfirm={() => del.mutate()}>{a && <p>Toàn bộ flow, dự đoán, cảnh báo và ghi chú của <b>{a.file.original_name}</b> ({a.id}) sẽ bị xóa, cùng file đã tải lên nếu không còn phân tích nào dùng. Không thể hoàn tác.</p>}</Confirm>
}
export default function History() {
  const f = useFilters(KEYS)
  const nav = useNavigate()
  const [del, setDel] = useState<Analysis | null>(null)
  const sort = f.sort || "-created_at"
  const q = useQuery({ queryKey: ["analyses", f.values, f.page, sort], queryFn: () => api.get<Page<Analysis>>("/analyses", { ...f.values, page: f.page, sort }), refetchInterval: (x) => (x.state.data?.items.some((a) => !isDone(a.status)) ? 1500 : false) })
  const cols: Column<Analysis>[] = [
    { key: "id", title: "Mã phân tích", fixed: true, cell: (r) => <span className="font-medium">{r.id}</span> }, { key: "file", title: "File", sort: "file", cell: (r) => <span className="block max-w-60 truncate" title={r.file.original_name}>{r.file.original_name}</span> }, { key: "type", title: "Loại", cell: (r) => r.file.format.toUpperCase() }, { key: "size", title: "Dung lượng", sort: "size", right: true, cell: (r) => bytes(r.file.size_bytes) },
    { key: "mode", title: "Mô hình", cell: (r) => MODE[r.mode] }, { key: "created", title: "Tạo lúc", sort: "created_at", cell: (r) => dateTime(r.created_at) }, { key: "packets", title: "Gói", sort: "packets", right: true, cell: (r) => num(r.packet_count) }, { key: "flows", title: "Flow", sort: "flows", right: true, cell: (r) => num(r.flow_count) },
    { key: "attacks", title: "Tấn công", sort: "attacks", right: true, cell: (r) => num(r.attack_count) }, { key: "alerts", title: "Cảnh báo", sort: "alerts", right: true, cell: (r) => num(r.alert_count) }, { key: "time", title: "Xử lý", sort: "elapsed", right: true, cell: (r) => seconds(r.elapsed_s) }, { key: "owner", title: "Người tạo", hidden: true, cell: (r) => r.owner },
    { key: "status", title: "Trạng thái", sort: "status", fixed: true, cell: (r) => <JobBadge s={r.status} /> }, { key: "act", title: "", fixed: true, cell: (r) => <Button variant="ghost" size="icon" className="size-7 text-muted" aria-label={`Xóa ${r.id}`} disabled={!isDone(r.status)} onClick={() => setDel(r)}><Trash2 /></Button> },
  ]
  return (
    <>
      <PageHead title="Lịch sử phân tích" />
      <DataTable id="history" q={q} columns={cols} rowKey={(r) => r.id} rowLabel={(r) => `phân tích ${r.id}`} onRow={(r) => void nav(isDone(r.status) ? `/history/${r.id}` : `/analyze/${r.id}`)} page={f.page} onPage={(n) => f.set({ page: String(n) })} sort={sort} onSort={(s) => f.set({ sort: s })} toolbar={<><SearchBox value={f.values.q} onChange={(v) => f.set({ q: v })} placeholder="Tìm mã hoặc tên file" /><Filter label="Trạng thái" value={f.values.status} onChange={(v) => f.set({ status: v })} options={[["COMPLETED", "Hoàn thành"], ["RUNNING", "Đang chạy hoặc chờ"], ["FAILED", "Thất bại"], ["CANCELLED", "Đã hủy"]]} /><ClearFilters n={f.active} onClick={f.clear} /></>} />
      <DeleteAnalysis a={del} onClose={() => setDel(null)} />
    </>
  )
}
