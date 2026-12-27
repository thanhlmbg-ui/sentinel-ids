import { useQuery } from "@tanstack/react-query"
import { Info } from "lucide-react"
import { useState } from "react"
import { api } from "@/lib/api"
import { dec, num } from "@/lib/format"
import type { Compat, CompatFeature } from "@/lib/types"
import { Table } from "./DataTable"
import { Filter, SearchBox } from "./shared"
import { Badge, Card, KV, Load, Note, Select, Tip } from "./ui"

export const SEMANTIC: Record<string, { name: string; tone: "warning" | "danger" | "success" }> = { UNVERIFIED: { name: "Chưa kiểm chứng", tone: "warning" }, INCOMPATIBLE: { name: "Không tương thích", tone: "danger" }, SEMANTIC_VERIFIED: { name: "Đã kiểm chứng", tone: "success" } }
export const Semantic = ({ s, why }: { s: string; why?: string | null }) => { const b = <Badge tone={SEMANTIC[s]?.tone ?? "warning"} icon={why ? <Info /> : undefined}>{SEMANTIC[s]?.name ?? s}</Badge>; return why ? <Tip text={why}><button type="button">{b}</button></Tip> : b }
const has = (f: CompatFeature, w: string) => !w || (w === "problem" ? f.nan + f.infinity + f.negative + f.imputed > 0 : w === "note" ? Boolean(f.true_meaning ?? f.note) : f.semantic_status === w)
export function Compatibility({ id }: { id: string }) {
  const q = useQuery({ queryKey: ["compat", id], queryFn: () => api.get<Compat>(`/analyses/${id}/features`) })
  const [s, setS] = useState("")
  const [w, setW] = useState("")
  return <Load q={q}>{(d) => (
    <div className="space-y-4">
      <Note tone="warning" title={`Schema khớp ${d.features_mapped}/70. Ngữ nghĩa chưa được kiểm chứng.`}>Đủ 70 cột đúng tên và đúng thứ tự chỉ cho phép mô hình chạy được. Để chứng minh các giá trị được tính giống dữ liệu huấn luyện cần PCAP gốc CIC-IDS2017, hiện chưa có.</Note>
      <Card title="Tổng quan"><KV cols={3} items={[["Định dạng nguồn", d.profile_description], ["Số flow", num(d.rows)], ["Schema", `${d.features_mapped}/70, thứ tự ${d.order_correct ? "đúng" : "sai"}`], ["Feature thiếu", d.features_missing.length ? d.features_missing.join(", ") : "Không có"], ["Flow có giá trị thay thế", num(d.rows_with_imputation)], ["Cách thay thế", "Trung vị của tập huấn luyện, không tính lại theo file"]]} /></Card>
      <Card title="70 feature" actions={<><SearchBox value={s} onChange={setS} placeholder="Tìm feature" /><Filter label="Hiển thị" value={w} onChange={setW} options={[["problem", "Có giá trị bất thường"], ["note", "Có lưu ý về ý nghĩa cột"]]} /></>}>
        <Table className="max-h-[34rem] overflow-y-auto" head={["#", "Cột nguồn", "Feature của mô hình", "Kiểu", "Đơn vị", "Schema", "Ngữ nghĩa", "NaN", "Infinity", "Số âm", "Đã thay", "Trung vị"]} right={[7, 8, 9, 10, 11]} rows={d.features.filter((f) => has(f, w) && `${f.source_feature} ${f.model_feature}`.toLowerCase().includes(s.toLowerCase())).map((f) => [f.index, <span key="s">{f.source_feature}{f.rule !== "identity" && <span className="block text-xs text-muted">{f.rule}</span>}</span>, f.model_feature, f.dtype, f.unit, <Badge key="b" tone="success">Khớp</Badge>, <Semantic key="m" s={f.semantic_status} why={f.true_meaning ?? f.note} />, num(f.nan), num(f.infinity), num(f.negative), num(f.imputed), dec(f.median)])} />
      </Card>
      <Preview id={id} />
    </div>
  )}</Load>
}
function Preview({ id }: { id: string }) {
  const [file, setFile] = useState("extracted_flows.csv")
  const q = useQuery({ queryKey: ["preview", id, file], queryFn: () => api.get<{ columns: string[]; rows: string[][] }>(`/analyses/${id}/preview`, { file }) })
  return <Card title="Xem trước CSV" desc="20 dòng đầu" actions={<><Select aria-label="File xem trước" value={file} onChange={(e) => setFile(e.target.value)} className="w-56"><option value="extracted_flows.csv">extracted_flows.csv</option><option value="processed_features.csv">processed_features.csv</option></Select><a className="text-[13px] font-medium text-primary hover:underline" href={`/api/analyses/${id}/files/${file}`} download>Tải xuống</a></>}><Load q={q}>{(d) => <Table className="max-h-96 overflow-auto [&_td]:whitespace-nowrap" head={d.columns} rows={d.rows} />}</Load></Card>
}
