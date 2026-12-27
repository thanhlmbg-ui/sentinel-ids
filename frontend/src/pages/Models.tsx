import { useQuery } from "@tanstack/react-query"
import { CircleCheck } from "lucide-react"
import { useMemo } from "react"
import { Chart, ChartCard, hbars, tooltip, type Build } from "@/components/Chart"
import { Table } from "@/components/DataTable"
import { PageHead } from "@/components/shared"
import { Badge, Card, KV, Load, Note, Tabs } from "@/components/ui"
import { api } from "@/lib/api"
import { bytes, dec, num, pct, score, seconds } from "@/lib/format"
import { useFilters } from "@/lib/hooks"
import type { MlModel } from "@/lib/types"

const matrix = (m: MlModel["confusion_matrix"]): Build => (c) => {
  const sums = m.values.map((r) => r.reduce((a, b) => a + b, 0) || 1)
  const data = m.values.flatMap((r, i) => r.map((v, j) => [j, i, v / sums[i]!, v]))
  const small = m.labels.length > 4
  return { grid: { left: 8, right: 16, top: 8, bottom: 64, containLabel: true }, tooltip: { ...tooltip(c), formatter: (p: { data: number[] }) => `Thực tế: ${m.labels[p.data[1]!]}<br/>Dự đoán: ${m.labels[p.data[0]!]}<br/><b>${num(p.data[3])}</b> mẫu (${pct(p.data[2])} của lớp)` },
    xAxis: { type: "category", data: m.labels, name: "Nhãn dự đoán", nameLocation: "middle", nameGap: small ? 128 : 30, axisLabel: { color: c.muted, rotate: small ? 45 : 0, fontSize: 11, interval: 0 }, axisLine: { show: false }, axisTick: { show: false } }, yAxis: { type: "category", inverse: true, data: m.labels, axisLabel: { color: c.muted, fontSize: 11, interval: 0 }, axisLine: { show: false }, axisTick: { show: false } },
    visualMap: { min: 0, max: 1, dimension: 2, calculable: false, orient: "horizontal", left: "center", bottom: 0, itemHeight: 120, itemWidth: 10, text: ["100% lớp thực tế", "0%"], textStyle: { color: c.muted }, inRange: { color: [...c.ramp] } },
    series: [{ type: "heatmap", data, itemStyle: { borderColor: c.surface, borderWidth: 2 }, label: { show: !small, formatter: (p: { data: number[] }) => num(p.data[3]), color: c.text, textBorderColor: c.surface, textBorderWidth: 3 } }] }
}
const histogram = (d: NonNullable<MlModel["score_distribution"]>): Build => (c) => {
  const x = d.edges.slice(0, -1).map((e, i) => ((e + d.edges[i + 1]!) / 2).toFixed(3))
  const share = (v: number[]) => { const s = v.reduce((a, b) => a + b, 0) || 1; return v.map((n) => n / s) }
  const at = x.findIndex((v) => Number(v) >= d.threshold)
  return { grid: { left: 4, right: 12, top: 40, bottom: 24, containLabel: true }, legend: { top: 0, left: 0, itemWidth: 10, itemHeight: 10, textStyle: { color: c.muted } }, tooltip: { ...tooltip(c), trigger: "axis", valueFormatter: (v: number) => pct(v) },
    xAxis: { type: "category", data: x, name: "Anomaly Score", nameLocation: "middle", nameGap: 28, axisLabel: { color: c.muted, hideOverlap: true }, axisLine: { lineStyle: { color: c.border } }, axisTick: { show: false } }, yAxis: { type: "value", axisLabel: { color: c.muted, formatter: (v: number) => pct(v, 0) }, splitLine: { lineStyle: { color: c.border } } },
    series: [{ name: "Bình thường", type: "bar", barGap: "0%", barCategoryGap: "12%", data: share(d.benign), itemStyle: { color: c.benign }, markLine: { silent: true, symbol: "none", lineStyle: { color: c.text, type: "dashed" }, label: { formatter: "Ngưỡng", color: c.text }, data: [{ xAxis: at }] } }, { name: "Tấn công", type: "bar", data: share(d.attack), itemStyle: { color: c.attack } }] }
}
const M: [string, string][] = [["accuracy", "Accuracy"], ["precision", "Precision"], ["recall", "Recall"], ["f1", "F1"], ["balanced_accuracy", "Bal. Acc."], ["roc_auc", "ROC-AUC"], ["pr_auc", "PR-AUC"]]
const task = (m: MlModel) => (m.task === "MULTICLASS" ? "Phân loại 15 nhãn" : "Bất thường nhị phân")
const Deployed = () => <Badge tone="primary" icon={<CircleCheck />}>Đang triển khai</Badge>
const times = (a: number, b: number) => `${dec(a / b)} lần`
/** Mọi con số lấy từ kết quả đánh giá đã lưu trong Model/. */
function Selection({ ms }: { ms: MlModel[] }) {
  const by = (n: string) => ms.find((m) => m.name === n)
  const [rf, dt, lr, iso] = [by("Random Forest"), by("Decision Tree"), by("Logistic Regression"), by("Isolation Forest")]
  if (!rf || !dt || !lr || !iso) return null
  const three = [rf, dt, lr]
  const far = (m: MlModel) => m.derived.false_alarm_rate, miss = (m: MlModel) => m.derived.missed_attack_rate, sec = (m: MlModel) => m.metrics.prediction_time_s ?? 0
  const rows: [string, string, (m: MlModel) => string][] = [["Accuracy", "Cao hơn", (m) => pct(m.metrics.accuracy)], ["Macro F1", "Cao hơn", (m) => pct(m.metrics.f1)], ["Macro Recall", "Cao hơn", (m) => pct(m.metrics.recall)], ["Báo nhầm lưu lượng bình thường", "Thấp hơn", (m) => pct(far(m), 3)], ["Bỏ sót tấn công", "Thấp hơn", (m) => pct(miss(m), 3)], ["Dự đoán toàn tập test", "Thấp hơn", (m) => seconds(m.metrics.prediction_time_s)]]
  return (
    <Card title="Cơ sở chọn Random Forest" desc={`Tập test CIC-IDS2017, ${num(rf.test_samples)} mẫu`}>
      <div className="grid gap-6 xl:grid-cols-2">
        <div className="min-w-0"><h3 className="mb-2 font-semibold">Ba mô hình phân loại 15 nhãn</h3><Table head={["Tiêu chí", "Tốt hơn khi", ...three.map((m) => m.name)]} right={[2, 3, 4]} rows={rows.map(([k, w, f]) => [k, w, ...three.map((m) => (m === rf ? <b key="r">{f(m)}</b> : f(m)))])} />
          <h3 className="mt-5 mb-2 font-semibold">Isolation Forest: chỉ phân biệt bình thường và bất thường</h3><Table head={["Tiêu chí (lớp tấn công)", iso.name]} right={[1]} rows={[["Precision", pct(iso.metrics.precision)], ["Recall", pct(iso.metrics.recall)], ["F1", pct(iso.metrics.f1)], ["Báo nhầm lưu lượng bình thường", pct(far(iso), 3)], ["Bỏ sót tấn công", pct(miss(iso), 3)], ["Dự đoán toàn tập test", seconds(iso.metrics.prediction_time_s)]]} /><p className="mt-2 text-[13px] text-muted">Đây là chỉ số nhị phân, không so trực tiếp với Macro F1 và Macro Recall ở bảng trên.</p></div>
        <ul className="list-disc space-y-3 pl-4">
          <li><b>Bỏ sót ít tấn công.</b> Random Forest bỏ sót {pct(miss(rf), 3)}, thấp hơn Decision Tree {times(miss(dt), miss(rf))}. Đây là lý do chính, vì tấn công bị bỏ sót thì không có cảnh báo nào để xem lại.</li>
          <li><b>Accuracy, Macro F1 và Macro Recall cao nhất</b> trong ba mô hình phân loại. Chênh lệch Accuracy với Decision Tree rất nhỏ ({pct(rf.metrics.accuracy)} so với {pct(dt.metrics.accuracy)}).</li>
          <li><b>Điểm yếu hơn Decision Tree.</b> Random Forest báo nhầm nhiều hơn một chút ({pct(far(rf), 3)} so với {pct(far(dt), 3)}) và dự đoán chậm hơn {times(sec(rf), sec(dt))}. Mức chậm này vẫn nhỏ so với thời gian trích xuất flow.</li>
          <li><b>Logistic Regression không dùng được để cảnh báo.</b> Mô hình này bỏ sót ít nhất ({pct(miss(lr), 3)}) nhưng báo nhầm {pct(far(lr), 1)} lưu lượng bình thường.</li>
          <li><b>Isolation Forest không cho biết loại tấn công,</b> bỏ sót {pct(miss(iso), 1)} và cần {seconds(iso.metrics.prediction_time_s)} để dự đoán tập test.</li>
          <li><b>Giới hạn.</b> Kết luận này dựa trên một tập test cùng nguồn với dữ liệu huấn luyện. Chưa có bằng chứng thứ hạng giữ nguyên trên mạng thật, và một số lớp có rất ít mẫu.</li>
        </ul>
      </div>
    </Card>
  )
}
function Detail({ m }: { m: MlModel }) {
  const cm = useMemo(() => matrix(m.confusion_matrix), [m])
  const hist = useMemo(() => (m.score_distribution ? histogram(m.score_distribution) : null), [m])
  const imp = m.feature_importance ?? m.coefficient_importance
  const top = imp?.slice(0, 20).map((f) => ({ key: f.feature, count: f.value })) ?? []
  const T = m.metrics
  return (
    <div className="space-y-4">
      <Card title={m.name} desc={`${m.evaluated_on}, ${num(m.test_samples)} mẫu`} actions={<span className="flex gap-1.5">{m.deployed && <Deployed />}<Badge>{task(m)}</Badge></span>}><KV cols={3} items={[...M.filter(([k]) => T[k] != null).map(([k, t]): [string, string] => [k === "precision" || k === "recall" || k === "f1" ? `${t} (${m.averaging})` : t, pct(T[k])]), ["Tỷ lệ báo nhầm lưu lượng bình thường", pct(m.derived.false_alarm_rate)], ["Tỷ lệ bỏ sót tấn công", pct(m.derived.missed_attack_rate)], ["Thời gian huấn luyện", T.training_time_s == null ? "Không có trong kết quả đã lưu" : seconds(T.training_time_s)], ["Thời gian dự đoán tập test", T.prediction_time_s == null ? "Không có trong kết quả đã lưu" : seconds(T.prediction_time_s)]]} /></Card>
      <div className="grid gap-4 xl:grid-cols-2">
        <Card title="Confusion matrix" desc="Màu theo tỷ lệ trong từng lớp thực tế."><Chart build={cm} height={m.confusion_matrix.labels.length > 4 ? 560 : 300} label={`Confusion matrix của ${m.name}`} /></Card>
        {m.report && <Card title="Kết quả theo lớp" desc={`Nguồn: ${m.report.source}`}><Table head={["Nhãn", "Precision", "Recall", "F1", "Số mẫu"]} right={[1, 2, 3, 4]} rows={m.report.rows.map((r) => [r.label, pct(r.precision, 1), pct(r.recall, 1), pct(r.f1, 1), num(r.support)])} /></Card>}
        {m.detection_by_label && <Card title="Tỷ lệ phát hiện theo loại tấn công" desc="Mô hình không gán loại; bảng này nhóm theo nhãn thật."><Table head={["Nhãn thật", "Số mẫu", "Bị đánh dấu", "Tỷ lệ"]} right={[1, 2, 3]} rows={m.detection_by_label.map((r) => [r.label, num(r.samples), num(r.detected), pct(r.recall, 1)])} /></Card>}
        {hist && m.score_distribution && <Card title="Phân bố Anomaly Score" desc={`Tính trên tập test. Từ ngưỡng ${score(m.score_distribution.threshold)} trở lên được đánh dấu bất thường.`}><Chart build={hist} height={320} label="Phân bố Anomaly Score của lưu lượng bình thường và tấn công" /></Card>}
        {imp && <ChartCard title={m.feature_importance ? "Feature Importance" : "Độ lớn hệ số"} desc="20 feature đứng đầu, tính trên toàn mô hình. Không phải lý do của một dự đoán cụ thể." build={hbars(top, { format: score })} height={top.length * 26 + 12} table={{ head: ["Feature", "Giá trị"], rows: imp.map((f) => [f.feature, score(f.value)]) }} />}
        <Card title="File mô hình"><KV cols={1} items={[["Đường dẫn", m.artifact.path], ["Dung lượng", bytes(m.artifact.size_bytes)], ["Phiên bản scikit-learn", m.artifact.sklearn_version], ["SHA-256", <code key="s" className="text-xs">{m.artifact.sha256}</code>]]} /></Card>
      </div>
    </div>
  )
}
export default function Models() {
  const q = useQuery({ queryKey: ["models"], queryFn: () => api.get<MlModel[]>("/models"), staleTime: Infinity })
  const f = useFilters(["m"] as const)
  return (
    <><PageHead title="Hiệu suất mô hình" />
      <Load q={q} rows={8}>{(ms) => {
        const cur = ms.find((m) => m.name === f.values.m)
        return <div className="space-y-4"><Note>Chỉ số đo trên tập test của CIC-IDS2017. Đây không phải độ chính xác trên mạng thật hay trên file bạn tải lên.</Note>
          <Tabs label="Mô hình" value={cur?.name ?? "all"} onChange={(v) => f.set({ m: v === "all" ? "" : v })} items={[{ value: "all", label: "So sánh" }, ...ms.map((m) => ({ value: m.name, label: m.name }))]}>
            {cur ? <Detail key={cur.name} m={cur} /> : <div className="space-y-4"><Card title="So sánh 4 mô hình" desc="Precision, Recall và F1 của ba mô hình đầu là trung bình 15 lớp; của Isolation Forest là lớp tấn công. Không so trực tiếp hai loại này."><Table head={["Mô hình", "Loại", ...M.map(([, t]) => t), "Báo nhầm", "Bỏ sót", "Huấn luyện", "Dự đoán"]} right={[2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]} rows={ms.map((m) => [<span key="n" className="inline-flex items-center gap-1.5 whitespace-nowrap"><b>{m.name}</b>{m.deployed && <Deployed />}</span>, <span key="t" className="whitespace-nowrap">{m.task === "MULTICLASS" ? "15 nhãn" : "Nhị phân"}</span>, ...M.map(([k]) => pct(m.metrics[k])), pct(m.derived.false_alarm_rate), pct(m.derived.missed_attack_rate), seconds(m.metrics.training_time_s), seconds(m.metrics.prediction_time_s)])} /><p className="mt-3 text-[13px] text-muted">Bal. Acc. là Balanced Accuracy. Dấu – là chỉ số không có trong kết quả đã lưu. Cả 4 mô hình dùng cùng một tập test. Website chỉ chạy Random Forest; ba mô hình còn lại là kết quả nghiên cứu.</p></Card><Selection ms={ms} /></div>}
          </Tabs></div>
      }}</Load></>
  )
}
