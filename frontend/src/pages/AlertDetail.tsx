import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { ArrowLeft } from "lucide-react"
import { useState } from "react"
import { Link, useParams } from "react-router"
import { toast } from "sonner"
import { AlertStatusBadge, FeatureTable, FlowFacts, LabelBadge, PageHead, PredictionTable, SemanticBadge, SeverityBadge } from "@/components/shared"
import { Button, Card, Field, KV, Load, Note, Select, Textarea } from "@/components/ui"
import { api } from "@/lib/api"
import { ALERT_STATUS, dateTime, labelName, pct, score } from "@/lib/format"
import type { AlertDetail as D, AlertStatus } from "@/lib/types"

function Handling({ a }: { a: D }) {
  const qc = useQueryClient()
  const [status, setStatus] = useState<AlertStatus>(a.status)
  const [note, setNote] = useState("")
  const save = useMutation({ mutationFn: (b: { status?: AlertStatus; note?: string }) => api.patch<D>(`/alerts/${a.id}`, b), onSuccess: (d) => { qc.setQueryData(["alert", String(a.id)], d); setStatus(d.status); setNote(""); toast.success("Đã cập nhật cảnh báo"); void qc.invalidateQueries({ queryKey: ["alerts"] }); void qc.invalidateQueries({ queryKey: ["dashboard"] }) } })
  const changed = status !== a.status
  return (
    <Card title="Xử lý">
      <form className="space-y-4" onSubmit={(e) => { e.preventDefault(); save.mutate({ ...(changed ? { status } : {}), ...(note.trim() ? { note: note.trim() } : {}) }) }}>
        {!a.acknowledged_at && <Button className="w-full" variant="outline" busy={save.isPending} onClick={() => save.mutate({ status: "INVESTIGATING" })}>Tiếp nhận cảnh báo</Button>}
        <Field label="Trạng thái">{(p) => <Select {...p} value={status} onChange={(e) => setStatus(e.target.value as AlertStatus)}>{Object.entries(ALERT_STATUS).map(([k, t]) => <option key={k} value={k}>{t}</option>)}</Select>}</Field>
        <Field label="Ghi chú điều tra">{(p) => <Textarea {...p} maxLength={2000} value={note} onChange={(e) => setNote(e.target.value)} placeholder="Kết quả đối chiếu log, người liên hệ..." />}</Field>
        <Button type="submit" className="w-full" disabled={!changed && !note.trim()} busy={save.isPending}>Lưu cập nhật</Button>
      </form>
    </Card>
  )
}
export default function AlertDetail() {
  const { id = "" } = useParams()
  const q = useQuery({ queryKey: ["alert", id], queryFn: () => api.get<D>(`/alerts/${id}`), placeholderData: undefined })
  return <Load q={q} rows={8}>{(a) => {
    const log = [...a.history.map((h) => ({ at: h.created_at, who: h.user, body: <span className="flex flex-wrap items-center gap-1.5"><AlertStatusBadge s={h.old_status} />→<AlertStatusBadge s={h.new_status} /></span> })), ...a.notes.map((n) => ({ at: n.created_at, who: n.user, body: <p className="break-words whitespace-pre-wrap">{n.body}</p> }))].sort((x, y) => x.at.localeCompare(y.at))
    return (
      <>
        <Button asChild variant="ghost" size="sm" className="-ml-2 mb-2"><Link to={`/alerts?analysis_id=${a.analysis_id}`}><ArrowLeft />Danh sách cảnh báo</Link></Button>
        <PageHead title={`AL-${a.id}: ${labelName(a.label)}`}><SeverityBadge s={a.severity} /><AlertStatusBadge s={a.status} /><SemanticBadge /></PageHead>
        <div className="grid items-start gap-4 xl:grid-cols-[minmax(0,1fr)_340px]">
          <div className="min-w-0 space-y-4">
            <Card title="Kết quả phân loại"><KV cols={3} items={[["Nhãn dự đoán", <LabelBadge key="l" l={a.label} />], ["Mô hình", a.model], ["Phát hiện lúc", dateTime(a.detected_at)], ["Confidence", pct(a.confidence, 1)], ...(a.anomaly_score != null ? [["Anomaly Score", score(a.anomaly_score)] as [string, string]] : []), ["Phân tích", <Link key="a" className="text-primary hover:underline" to={`/history/${a.analysis_id}`}>{a.analysis_id}</Link>]]} />{a.flow_detail.predictions.length > 1 && <div className="mt-4"><PredictionTable rows={a.flow_detail.predictions} /></div>}<p className="mt-3 text-[13px] text-muted">{a.type === "ANOMALY_SIGNAL" ? "Isolation Forest chỉ báo flow khác thường, không xác định loại tấn công. " : ""}Mức độ lấy từ quy tắc nghiệp vụ. Confidence là đầu ra của mô hình, chưa hiệu chỉnh.</p></Card>
            <Card title="Thông tin kết nối"><FlowFacts d={a.flow_detail} /></Card>
            <Card title="70 feature của flow" desc="Giá trị đầu vào của mô hình. Hệ thống không giải thích được feature nào khiến flow này bị gắn nhãn."><FeatureTable d={a.flow_detail} /></Card>
          </div>
          <div className="space-y-4">
            <Handling key={a.status} a={a} />
            <Card title="Gợi ý xác minh"><ul className="list-disc space-y-2 pl-4">{a.guidance.map((g) => <li key={g}>{g}</li>)}</ul><div className="mt-3"><Note>Hệ thống không tự động chặn IP.</Note></div></Card>
            <Card title="Dòng thời gian"><ol className="space-y-4 border-l pl-4"><li><p className="font-medium">Cảnh báo được tạo</p><p className="text-xs text-muted">{dateTime(a.detected_at)}</p></li>{log.map((l, i) => <li key={i}>{l.body}<p className="text-xs text-muted">{l.who} · {dateTime(l.at)}</p></li>)}</ol></Card>
          </div>
        </div>
      </>
    )
  }}</Load>
}
