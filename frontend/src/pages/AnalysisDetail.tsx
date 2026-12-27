import { useQuery } from "@tanstack/react-query"
import { Download, FileText, Trash2 } from "lucide-react"
import { useState } from "react"
import { Link, useNavigate, useParams, useSearchParams } from "react-router"
import { Compatibility } from "@/components/Compatibility"
import { Table } from "@/components/DataTable"
import { JobBadge, PageHead, poll } from "@/components/shared"
import { Badge, Button, Card, Empty, KV, Load, Note, Tabs, type Tone } from "@/components/ui"
import { api } from "@/lib/api"
import { dateTime, isDone, isLegacy, JOB_STATUS, labelName, MODE, num, seconds } from "@/lib/format"
import type { AnalysisDetail as D, JobEvent } from "@/lib/types"
import { AlertList } from "./Alerts"
import { FileFacts, JobActions, JobError, Pipeline, ResultSummary } from "./Analyze"
import { PredictionList } from "./Detections"
import { FlowTable } from "./Flows"
import { DeleteAnalysis } from "./History"

const FILES: [string, string][] = [["extracted_flows.csv", "Flow trích xuất, giá trị gốc"], ["processed_features.csv", "70 feature sau tiền xử lý"], ["predictions.csv", "Nhãn dự đoán và Confidence của từng flow"], ["alerts.csv", "Cảnh báo và trạng thái hiện tại"], ["preprocessing_report.json", "Báo cáo ánh xạ và tiền xử lý"], ["analysis_summary.json", "Tóm tắt toàn bộ phân tích"]]
const ROLE: Record<string, string> = { PRIMARY: "Mô hình chính", SUPPLEMENTARY: "Bổ sung", COMPARISON: "Chỉ so sánh" }
function Overview({ a }: { a: D }) {
  const t = a.summary.stage_seconds
  const run = a.runs.find((r) => r.role === "PRIMARY")
  return (
    <div className="space-y-4">
      {isLegacy(a) && a.status === "COMPLETED" && <Note title="Phân tích từ phiên bản cũ">Lần này chạy với {a.runs.map((r) => r.model).join(", ")}. Kết quả được giữ nguyên. Chọn một flow ở mục Dự đoán để xem kết quả của từng mô hình. Phân tích mới chỉ dùng Random Forest.</Note>}
      {a.job && a.status !== "COMPLETED" && <><JobError job={a.job} /><Card title="Tiến độ"><Pipeline job={a.job} /></Card></>}
      {a.status === "COMPLETED" && <ResultSummary a={a} />}
      <Card title="File và cấu hình"><FileFacts file={a.file} /><hr className="my-4" /><KV cols={3} items={[["Mô hình", MODE[a.mode]], ...(run ? [["Thời gian dự đoán", `${seconds(run.predict_s)} cho ${num(run.rows)} flow`] as [string, string]] : []), ["Padding Normalization", a.normalize_padding ? `Bật, ${num(a.summary.extraction?.frames_padding_normalized as number | undefined)} khung bị tác động` : "Tắt"], ["Bộ trích xuất", a.extractor_version ?? "Không dùng (đầu vào là CSV)"], ["Người tạo", a.owner], ["Hoàn thành", dateTime(a.finished_at)]]} /></Card>
      {isLegacy(a) && a.runs.length > 0 && <Card title="Mô hình đã chạy" desc="Số liệu của các mô hình không cộng dồn vì cùng dự đoán trên một tập flow."><Table head={["Mô hình", "Vai trò", "Flow", "Nạp", "Dự đoán", "Phân bố nhãn"]} right={[2, 3, 4]} rows={a.runs.map((r) => [r.model, ROLE[r.role] ?? r.role, num(r.rows), seconds(r.load_s), seconds(r.predict_s), Object.entries(r.label_counts).sort((x, y) => y[1] - x[1]).map(([l, n]) => `${labelName(l)}: ${num(n)}`).join(", ")])} /></Card>}
      {t && <Card title="Thời gian từng giai đoạn"><Table head={["Giai đoạn", "Thời gian"]} right={[1]} rows={Object.entries(t).map(([k, v]) => [JOB_STATUS[k as keyof typeof JOB_STATUS] ?? k, seconds(v)])} /></Card>}
    </div>
  )
}
const LEVEL: Record<string, Tone> = { INFO: "neutral", WARNING: "warning", ERROR: "danger" }
function Logs({ id }: { id: number }) {
  const q = useQuery({ queryKey: ["events", id], queryFn: () => api.get<JobEvent[]>(`/jobs/${id}/events`) })
  return <Card title="Nhật ký xử lý"><Load q={q}>{(e) => <Table head={["Thời gian", "Giai đoạn", "Mức", "Nội dung"]} rows={e.map((x) => [<span key="t" className="whitespace-nowrap">{dateTime(x.at)}</span>, JOB_STATUS[x.stage as keyof typeof JOB_STATUS] ?? x.stage, <Badge key="l" tone={LEVEL[x.level]}>{x.level}</Badge>, x.message])} />}</Load></Card>
}
const Export = ({ a }: { a: D }) => (
  <Card title="Tải kết quả" desc="Các ô có thể bị bảng tính hiểu là công thức được thêm dấu nháy đơn ở đầu."><ul className="divide-y">{FILES.map(([f, d]) => <li key={f} className="flex items-center justify-between gap-3 py-2.5"><div><p className="font-medium">{f}</p><p className="text-[13px] text-muted">{d}</p></div><Button asChild size="sm" variant="outline"><a href={`/api/analyses/${a.id}/files/${f}`} download><Download />Tải xuống</a></Button></li>)}</ul></Card>
)
export default function AnalysisDetail() {
  const { id = "" } = useParams()
  const nav = useNavigate()
  const [sp, setSp] = useSearchParams()
  const [del, setDel] = useState(false)
  const q = useQuery({ queryKey: ["analysis", id], queryFn: () => api.get<D>(`/analyses/${id}`), refetchInterval: (x) => poll(x.state.data), placeholderData: undefined })
  const tab = sp.get("tab") ?? "overview"
  return <Load q={q} rows={8}>{(a) => {
    const ok = a.status === "COMPLETED"
    const need = (x: React.ReactNode) => (ok ? x : <Empty title="Chưa có kết quả">Phân tích chưa hoàn thành nên không có dữ liệu ở mục này.</Empty>)
    return (
      <>
        <PageHead title={a.file.original_name} desc={`${a.id} · ${dateTime(a.created_at)}`}><JobBadge s={a.status} /><JobActions a={a} />{ok && <Button asChild size="sm" variant="outline"><Link to={`/reports?type=ANALYSIS&analysis_id=${a.id}`}><FileText />Tạo báo cáo</Link></Button>}<Button size="sm" variant="outline" disabled={!isDone(a.status)} onClick={() => setDel(true)}><Trash2 />Xóa</Button></PageHead>
        <Tabs label="Chi tiết phân tích" value={tab} onChange={(t) => setSp({ tab: t }, { replace: true })} items={[["overview", "Tổng quan"], ["flows", "Network Flows"], ["features", "Tương thích feature"], ["predictions", "Dự đoán"], ["alerts", `Cảnh báo${ok ? ` (${num(a.alert_count)})` : ""}`], ["logs", "Nhật ký xử lý"], ["export", "Xuất dữ liệu"]].map(([value, label]) => ({ value: value!, label }))}>
          {tab === "flows" ? need(<FlowTable analysisId={id} />) : tab === "features" ? need(<Compatibility id={id} />) : tab === "predictions" ? need(<PredictionList analysisId={id} />) : tab === "alerts" ? need(<AlertList analysisId={id} />) : tab === "logs" ? (a.job ? <Logs id={a.job.id} /> : <Note>Chưa có nhật ký.</Note>) : tab === "export" ? need(<Export a={a} />) : <Overview a={a} />}
        </Tabs>
        <DeleteAnalysis a={del ? a : null} onClose={() => setDel(false)} onDone={() => void nav("/history")} />
      </>
    )
  }}</Load>
}
