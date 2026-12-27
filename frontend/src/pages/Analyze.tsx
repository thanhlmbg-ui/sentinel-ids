import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { Ban, BrainCircuit, Check, CircleDashed, FileUp, Loader2, RotateCcw, Trash2, X } from "lucide-react"
import { useRef, useState } from "react"
import { Link, useNavigate, useParams } from "react-router"
import { toast } from "sonner"
import { Table } from "@/components/DataTable"
import { JobBadge, LabelBadge, PageHead, poll, SemanticBadge } from "@/components/shared"
import { Badge, Bar, Button, Card, cn, Failure, KV, Load, Note, Toggle } from "@/components/ui"
import { useUser } from "@/lib/auth"
import { api, ApiError, uploadFile } from "@/lib/api"
import { bytes, dateTime, DEPLOYED, isDone, JOB_STATUS, MODE, num, progress, seconds, STAGES } from "@/lib/format"
import type { AnalysisDetail, FileInfo, Job, SettingsInfo } from "@/lib/types"

const STEPS = ["Tải file", "Kiểm tra và cấu hình", "Xử lý", "Kết quả"]
const Stepper = ({ now }: { now: number }) => (
  <ol className="mb-5 flex gap-1 overflow-x-auto" aria-label="Các bước">{STEPS.map((s, i) => <li key={s} aria-current={i === now ? "step" : undefined} className={cn("flex min-w-28 flex-1 items-center gap-2 border-t-2 pt-2 text-[13px]", i <= now ? "border-primary font-medium" : "text-muted")}><span className={cn("grid size-5 shrink-0 place-items-center rounded-full text-xs", i < now ? "bg-solid text-white" : i === now ? "bg-primary/20 text-primary" : "bg-raised")}>{i < now ? <Check className="size-3" /> : i + 1}</span>{s}</li>)}</ol>
)
function UploadStep({ onDone, max }: { onDone: (f: FileInfo) => void; max: number }) {
  const input = useRef<HTMLInputElement>(null)
  const [over, setOver] = useState(false)
  const [up, setUp] = useState<{ file: File; sent: number; abort: () => void } | null>(null)
  const [err, setErr] = useState<ApiError | null>(null)
  async function send(file: File | undefined) {
    if (!file || up) return
    setErr(null)
    if (!/\.(pcap|cap|pcapng|csv)$/i.test(file.name)) return setErr(new ApiError(0, "UNSUPPORTED_FORMAT", "Chỉ nhận file .pcap, .cap, .pcapng hoặc .csv."))
    if (file.size === 0) return setErr(new ApiError(0, "EMPTY_FILE", "File rỗng."))
    if (file.size > max * 1048576) return setErr(new ApiError(0, "FILE_TOO_LARGE", `File ${bytes(file.size)} vượt giới hạn ${num(max)} MB.`))
    const { promise, abort } = uploadFile(file, (sent) => setUp((u) => u && { ...u, sent }))
    setUp({ file, sent: 0, abort })
    try { onDone(await promise) } catch (e) { if (e instanceof ApiError && e.code !== "ABORTED") setErr(e) } finally { setUp(null) }
  }
  const p = up ? Math.floor((up.sent / up.file.size) * 100) : 0
  return (
    <div className="space-y-4">
      {err && <Note tone="danger" title={err.message}><p className="text-muted">Mã lỗi: {err.code}</p>{Array.isArray(err.details.missing) && <p className="mt-1">Feature thiếu: {(err.details.missing as string[]).join(", ")}</p>}</Note>}
      <div onDragOver={(e) => { e.preventDefault(); setOver(true) }} onDragLeave={() => setOver(false)} onDrop={(e) => { e.preventDefault(); setOver(false); void send(e.dataTransfer.files[0]) }} className={cn("rounded-lg border-2 border-dashed bg-surface px-6 py-12 text-center transition-colors", over && "border-primary bg-primary/8")}>
        {up ? (
          <div className="mx-auto max-w-md space-y-3" aria-live="polite"><p className="truncate font-medium">{up.file.name}</p><Bar value={p} label="Tiến độ tải lên" /><p className="text-[13px] text-muted">{p < 100 ? `${bytes(up.sent)} / ${bytes(up.file.size)}` : "Đã gửi xong, máy chủ đang kiểm tra nội dung file"}</p><Button size="sm" variant="outline" onClick={up.abort}><X />Hủy tải lên</Button></div>
        ) : (
          <><FileUp className="mx-auto size-9 text-primary" aria-hidden /><p className="mt-3 text-base font-medium">Kéo thả file vào đây</p><p className="mb-4 text-muted">PCAP, PCAPNG hoặc CSV đủ 70 feature. Tối đa {num(max)} MB.</p><Button onClick={() => input.current?.click()}>Chọn file</Button></>
        )}
        <input ref={input} type="file" accept=".pcap,.cap,.pcapng,.csv" className="hidden" aria-label="Chọn file để phân tích" onChange={(e) => { void send(e.target.files?.[0]); e.target.value = "" }} />
      </div>
      <Note title="Phạm vi hỗ trợ">Chỉ phân tích lưu lượng IPv4 trên Ethernet. Gói IPv6, ARP và loại liên kết khác bị bỏ qua và được đếm trong kết quả. Flow chỉ có 1 gói không có dự đoán. Chỉ tải lên dữ liệu mạng bạn được phép sử dụng.</Note>
    </div>
  )
}
export function FileFacts({ file: f }: { file: FileInfo }) {
  const i = f.inspection
  return <KV cols={3} items={[["Tên file", f.original_name], ["Định dạng (theo nội dung)", f.format.toUpperCase()], ["Dung lượng", bytes(f.size_bytes)], ...(i.kind === "capture" ? [["Số gói", num(i.packets)], ["Loại liên kết", "Ethernet"], ["Khoảng thời gian", i.first_ts_us != null && i.last_ts_us != null ? `${dateTime(new Date(i.first_ts_us / 1000).toISOString())} đến ${dateTime(new Date(i.last_ts_us / 1000).toISOString())}` : "–"]] as [string, string][] : [["Feature khớp tên", `${i.features_mapped ?? 0}/70`], ["Số cột", num(i.columns)], ["Địa chỉ IP trong file", i.has_ip ? "Có" : "Không có"]] as [string, string][]), ["SHA-256", <code key="h" className="text-xs">{f.sha256}</code>]]} />
}
function ConfigStep({ file, pad, setPad }: { file: FileInfo; pad: boolean; setPad: (b: boolean) => void }) {
  const i = file.inspection
  const csv = file.format === "csv"
  const w = [i.extension_mismatch && "Phần mở rộng của file không khớp nội dung. Hệ thống dùng định dạng đọc được từ nội dung.", i.truncated_tail && "File bị cắt ở gói cuối. Chỉ phần đọc được sẽ được phân tích.", i.truncated_packets && `${num(i.truncated_packets)} gói bị cắt ngắn khi bắt. Độ dài payload sẽ nhỏ hơn thực tế.`, i.zero_timestamps && `${num(i.zero_timestamps)} gói có thời gian bằng 0. Feature thời gian của flow liên quan không đáng tin.`, i.timestamp_backwards && `${num(i.timestamp_backwards)} gói có thời gian lùi so với gói trước.`, i.kind === "csv" && !i.has_ip && "File không có địa chỉ IP nên không xem được phân tích theo IP."].filter((x): x is string => Boolean(x))
  return (
    <div className="space-y-4">
      <Card title="File đã qua kiểm tra" actions={<SemanticBadge />}><FileFacts file={file} /></Card>
      {w.map((x) => <Note key={x} tone="warning">{x}</Note>)}
      <Card title="Cấu hình phân tích">
        <div className="space-y-5">
          <KV items={[["Mô hình", <span key="m" className="inline-flex items-center gap-1.5"><BrainCircuit className="size-4 text-primary" aria-hidden />{DEPLOYED}</span>], ["Đầu ra", "Bình thường hoặc 1 trong 14 loại tấn công, kèm Confidence"]]} />
          <Toggle label="Padding Normalization" disabled={csv} checked={pad} onCheckedChange={setPad} hint={csv ? "Chỉ áp dụng cho PCAP và PCAPNG." : "Mặc định tắt. Tính các khung ngắn hơn 60 byte như thể đã có padding Ethernet, giống dữ liệu huấn luyện."} />
          {pad && !csv && <Note tone="warning" title="Tùy chọn này làm thay đổi feature đầu vào">Giá trị độ dài payload của các khung ngắn sẽ khác với số byte thật trong file. Chỉ nên bật khi file được bắt ngay trên máy gửi nên thiếu padding. Hệ thống ghi lại lựa chọn này và số khung bị tác động.</Note>}
        </div>
      </Card>
    </div>
  )
}
export function Pipeline({ job }: { job: Job }) {
  const cur = STAGES.findIndex((s) => s.key === (job.failed_stage ?? job.status))
  const p = progress(job)
  const bad = job.status === "FAILED" || job.status === "CANCELLED"
  return (
    <div className="space-y-4">
      <div className="space-y-1.5"><div className="flex justify-between gap-2 text-[13px]" aria-live="polite"><span>{job.message || JOB_STATUS[job.status]}</span><span className="tabular-nums">{p}%</span></div><Bar value={p} label="Tiến độ xử lý" tone={bad ? "danger" : job.status === "COMPLETED" ? "success" : "primary"} /></div>
      <ol className="space-y-1">{STAGES.map((s, i) => {
        const done = job.status === "COMPLETED" || i < cur
        const on = i === cur && !done
        return <li key={s.key} className={cn("flex items-center gap-3 rounded-md px-2 py-1.5", on && "bg-raised", !done && !on && "text-muted")}>{done ? <Check className="size-4 text-success" /> : on ? (bad ? <X className="size-4 text-danger" /> : <Loader2 className="size-4 animate-spin text-primary" />) : <CircleDashed className="size-4" />}<span className="flex-1">{s.name}</span>{on && job.done_units != null && <span className="text-[13px] text-muted tabular-nums">{num(job.done_units)}{job.total_units ? ` / ${num(job.total_units)}` : ""} flow</span>}</li>
      })}</ol>
    </div>
  )
}
export function JobActions({ a }: { a: AnalysisDetail }) {
  const qc = useQueryClient()
  const refresh = () => qc.invalidateQueries({ queryKey: ["analysis", a.id] })
  const cancel = useMutation({ mutationFn: () => api.post(`/jobs/${a.job?.id}/cancel`), onSuccess: refresh })
  const retry = useMutation({ mutationFn: () => api.post(`/analyses/${a.id}/retry`), onSuccess: refresh })
  if (!isDone(a.status)) return <Button variant="outline" size="sm" busy={cancel.isPending || a.job?.cancel_requested} onClick={() => cancel.mutate()}><Ban />{a.job?.cancel_requested ? "Đang hủy" : "Hủy xử lý"}</Button>
  return a.status === "COMPLETED" ? null : <Button size="sm" busy={retry.isPending} onClick={() => retry.mutate()}><RotateCcw />Thử lại</Button>
}
export const JobError = ({ job }: { job: Job }) => (job.error_code ? <Note tone={job.status === "CANCELLED" ? "warning" : "danger"} title={job.error_message ?? "Xử lý thất bại"}><p className="text-muted">Mã lỗi: {job.error_code}{job.failed_stage && ` · Giai đoạn: ${JOB_STATUS[job.failed_stage]}`}</p>{job.error_details && Object.keys(job.error_details).length > 0 && <pre className="mt-1 overflow-x-auto text-xs whitespace-pre-wrap">{JSON.stringify(job.error_details, null, 1)}</pre>}</Note> : null)
export function ResultSummary({ a }: { a: AnalysisDetail }) {
  const prim = a.runs.find((r) => r.role === "PRIMARY")
  return (
    <div className="space-y-4">
      <Card title="Tóm tắt kết quả" actions={<SemanticBadge />}>
        <KV cols={3} items={[["Tổng số gói", num(a.packet_count)], ["Network flow", num(a.flow_count)], ["Thời gian xử lý", seconds(a.elapsed_s)], ["Dự đoán bình thường", num(a.benign_count)], ["Dự đoán tấn công", num(a.attack_count)], ["Cảnh báo", num(a.alert_count)], ["Gói bỏ qua (không hỗ trợ)", num(a.packets_skipped)], ["Gói thuộc flow 1 gói", num(a.packets_not_in_flows)], ...(a.anomaly_count != null ? [["Bất thường (Isolation Forest)", num(a.anomaly_count)] as [string, string]] : [])]} />
      </Card>
      {a.warnings.map((w) => <Note key={w.code} tone="warning">{w.message}</Note>)}
      {prim && <Card title={`Nhãn do ${prim.model} dự đoán`}><Table head={["Nhãn", "Số flow"]} right={[1]} rows={Object.entries(prim.label_counts).sort((x, y) => y[1] - x[1]).map(([l, n]) => [<LabelBadge key="l" l={l} />, num(n)])} /></Card>}
      <p className="text-[13px] text-muted">Đây là dự đoán của mô hình, cần được xác minh trước khi kết luận có tấn công. Không có Accuracy cho file này vì file không có nhãn đúng để so.</p>
    </div>
  )
}
function Running({ id }: { id: string }) {
  const nav = useNavigate()
  const q = useQuery({ queryKey: ["analysis", id], queryFn: () => api.get<AnalysisDetail>(`/analyses/${id}`), refetchInterval: (x) => poll(x.state.data), placeholderData: undefined })
  return <Load q={q}>{(a) => (
    <>
      <Stepper now={a.status === "COMPLETED" ? 3 : 2} />
      <div className="mb-4 flex flex-wrap items-center gap-3"><h2 className="truncate text-base font-semibold">{a.file.original_name}</h2><JobBadge s={a.status} /><Badge>{MODE[a.mode]}</Badge>{a.normalize_padding && <Badge tone="warning">Padding Normalization</Badge>}<div className="ml-auto flex flex-wrap gap-2"><JobActions a={a} />
        {a.status === "COMPLETED" && <><Button asChild size="sm" variant="outline"><Link to={`/history/${id}`}>Chi tiết</Link></Button><Button asChild size="sm"><Link to={`/alerts?analysis_id=${id}`}>Xem {num(a.alert_count)} cảnh báo</Link></Button></>}
        {isDone(a.status) && <Button size="sm" variant="outline" onClick={() => void nav("/analyze")}>Phân tích file khác</Button>}</div></div>
      {a.status === "COMPLETED" ? <ResultSummary a={a} /> : a.job && <div className="space-y-4"><JobError job={a.job} /><Card title="Tiến độ xử lý" desc={isDone(a.status) ? undefined : "Bạn có thể rời trang này, việc xử lý vẫn tiếp tục."}><Pipeline job={a.job} /></Card></div>}
    </>
  )}</Load>
}
function Wizard({ s }: { s: SettingsInfo }) {
  const u = useUser()
  const nav = useNavigate()
  const qc = useQueryClient()
  const [file, setFile] = useState<FileInfo | null>(null)
  const [pad, setPad] = useState(s.config.normalize_padding_default)
  const usePad = pad && file?.format !== "csv"
  const start = useMutation({ mutationFn: () => api.post<{ id: string }>("/analyses", { file_id: file?.id, normalize_padding: usePad }), onSuccess: (a) => { void qc.invalidateQueries({ queryKey: ["analyses"] }); void nav(`/analyze/${a.id}`) }, meta: { silent: true } })
  const drop = async () => { const f = file; setFile(null); if (f) { try { await api.del(`/analyses/uploads/${f.id}`); toast.success("Đã xóa file") } catch (e) { toast.error((e as Error).message) } } }
  const sample = useMutation({ mutationFn: () => api.post<FileInfo>("/analyses/samples/portscan"), onSuccess: setFile })
  if (!u.is_approved) return null
  if (!file) return (
    <><Stepper now={0} />
      {s.uploads_open ? <UploadStep max={s.config.upload_max_mb} onDone={setFile} /> : <Note tone="warning" title="Máy chủ này chỉ nhận file mẫu">Hệ thống chưa cách ly được tiến trình đọc file lạ nên tạm đóng việc tải file lên.</Note>}
      <div className="mt-4 flex flex-wrap items-center gap-3 text-[13px] text-muted"><span>Chưa có file? Thử với file mẫu quét cổng. File do chương trình tạo, không phải lưu lượng thật.</span><Button size="sm" variant="outline" busy={sample.isPending} onClick={() => sample.mutate()}>Dùng file mẫu</Button></div>
    </>
  )
  return (
    <><Stepper now={1} />
      <div className="mb-4 flex items-center gap-3 rounded-lg border bg-surface px-4 py-2.5"><FileUp className="size-4 text-primary" /><span className="min-w-0 truncate font-medium">{file.original_name}</span><span className="text-[13px] whitespace-nowrap text-muted">{bytes(file.size_bytes)}</span><Button variant="ghost" size="sm" className="ml-auto" onClick={() => void drop()}><Trash2 />Bỏ file</Button></div>
      <ConfigStep file={file} pad={usePad} setPad={setPad} />
      {start.error && <div className="mt-4"><Failure error={start.error} /></div>}
      <div className="mt-5 flex justify-end"><Button busy={start.isPending} onClick={() => start.mutate()}>Bắt đầu phân tích</Button></div>
    </>
  )
}
export default function Analyze() {
  const { id } = useParams()
  const q = useQuery({ queryKey: ["settings"], queryFn: () => api.get<SettingsInfo>("/settings") })
  return <div className="mx-auto max-w-5xl"><PageHead title="Phân tích lưu lượng" />{id ? <Running key={id} id={id} /> : <Load q={q}>{(s) => <Wizard s={s} />}</Load>}</div>
}
