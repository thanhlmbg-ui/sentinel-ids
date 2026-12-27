import { useQuery } from "@tanstack/react-query"
import { useMemo } from "react"
import { Link } from "react-router"
import { Chart, CountCard, tooltip, type Build } from "@/components/Chart"
import { Table } from "@/components/DataTable"
import { AnalysisFilter, ClearFilters, Ip, PageHead, SearchBox } from "@/components/shared"
import { Button, Card, Empty, Failure, KV, Load, Loading, Note } from "@/components/ui"
import { api, ApiError } from "@/lib/api"
import { dateTime, labelName, num, SEVERITY } from "@/lib/format"
import { useFilters } from "@/lib/hooks"
import type { IpDetail, IpGraph, IpRow, Severity } from "@/lib/types"
import { severityColor } from "./Dashboard"

const KEYS = ["analysis_id", "ip"] as const
const rowsOf = (r: IpRow[]) => r.map((x) => [<Ip key="i" v={x.ip} />, num(x.flows), num(x.attack_flows)])
/** Tự tính vị trí rồi để ECharts co vừa khung; layout "force" có sẵn không giữ nút trong khung. */
export function layout(g: IpGraph) {
  const n = g.nodes.map((_, i) => ({ x: Math.cos(i * 2.4) * Math.sqrt(i + 1) * 30, y: Math.sin(i * 2.4) * Math.sqrt(i + 1) * 18 }))
  const at = new Map(g.nodes.map((v, i) => [v.ip, i]))
  for (let step = 0, t = 40; step < 250; step++, t *= .985) {
    const f = n.map((p) => ({ x: -p.x * .025, y: -p.y * .06 }))
    for (let i = 0; i < n.length; i++) for (let j = 0; j < i; j++) {
      const dx = n[i]!.x - n[j]!.x, dy = n[i]!.y - n[j]!.y, k = 2600 / Math.max(dx * dx + dy * dy, 20)
      f[i]!.x += dx * k * .05; f[i]!.y += dy * k * .05; f[j]!.x -= dx * k * .05; f[j]!.y -= dy * k * .05
    }
    for (const l of g.links) {
      const a = at.get(l.source)!, b = at.get(l.target)!, dx = n[b]!.x - n[a]!.x, dy = n[b]!.y - n[a]!.y, d = Math.hypot(dx, dy) || 1, k = ((d - 70) / d) * .05
      f[a]!.x += dx * k; f[a]!.y += dy * k; f[b]!.x -= dx * k; f[b]!.y -= dy * k
    }
    n.forEach((p, i) => { const m = Math.hypot(f[i]!.x, f[i]!.y) || 1, s = Math.min(m, t) / m; p.x += f[i]!.x * s; p.y += f[i]!.y * s })
  }
  return n
}
const graph = (g: IpGraph): Build => {
  const pos = layout(g)
  return (c) => {
  const mx = Math.max(...g.nodes.map((n) => n.flows), 1)
  const top = new Set([...g.nodes].sort((a, b) => b.flows - a.flows).slice(0, 14).map((n) => n.ip))
  return { tooltip: { ...tooltip(c), formatter: (p: { dataType: string; name: string; value: number; data: { source: string; target: string; att: number } }) => (p.dataType === "edge" ? `${p.data.source} → ${p.data.target}<br/>${num(p.value)} flow, ${num(p.data.att)} dự đoán tấn công` : `${p.name}: ${num(p.value)} flow`) },
    series: [{ type: "graph", layout: "none", roam: true, left: 30, right: 110, top: 24, bottom: 24, itemStyle: { color: c.primary }, edgeSymbol: ["none", "arrow"], edgeSymbolSize: 6, data: g.nodes.map((n, i) => ({ name: n.ip, value: n.flows, ...pos[i], symbolSize: 9 + 24 * Math.sqrt(n.flows / mx), label: { show: top.has(n.ip), position: "right", color: c.text, fontSize: 11 } })), links: g.links.map((l) => ({ source: l.source, target: l.target, value: l.flows, att: l.attack_flows, lineStyle: { color: l.attack_flows ? c.attack : c.muted, width: 1 + 3 * Math.sqrt(l.flows / mx), type: l.attack_flows ? "dashed" : "solid", opacity: .7 } })) }] }
  }
}
function Detail({ ip, analysis_id }: { ip: string; analysis_id: string }) {
  const q = useQuery({ queryKey: ["ip", ip, analysis_id], queryFn: () => api.get<IpDetail>(`/flows/ips/${encodeURIComponent(ip)}`, { analysis_id }), placeholderData: undefined })
  if (q.error) return q.error instanceof ApiError && q.error.status === 404 ? <Card><Empty title={`Không có flow nào của ${ip}`}>Nhập đầy đủ địa chỉ IP, hoặc đổi phạm vi phân tích.</Empty></Card> : <Failure error={q.error} retry={() => void q.refetch()} />
  const d = q.data
  if (!d) return <Loading rows={8} />
  const s = analysis_id ? `&analysis_id=${analysis_id}` : ""
  return (
    <div className="space-y-4">
      <Card title={d.ip} actions={<><Button asChild size="sm" variant="outline"><Link to={`/flows?ip=${d.ip}${s}`}>Xem flow</Link></Button><Button asChild size="sm" variant="outline"><Link to={`/alerts?ip=${d.ip}${s}`}>Xem cảnh báo</Link></Button></>}><KV cols={3} items={[["Tổng số flow", num(d.flows)], ["Là IP nguồn", num(d.as_source)], ["Là IP đích", num(d.as_destination)], ["Tổng số gói", num(d.packets)], ["Flow đầu tiên", dateTime(d.first_seen)], ["Flow cuối cùng", dateTime(d.last_seen)]]} /></Card>
      <div className="grid gap-4 lg:grid-cols-2">
        <CountCard title="Nhãn dự đoán" unit="Flow" items={d.labels.map((l) => ({ ...l, key: labelName(l.key) }))} /><CountCard title="Cảnh báo theo mức độ" unit="Cảnh báo" items={d.alerts.map((a) => ({ ...a, key: SEVERITY[a.key as Severity] }))} color={severityColor} />
        <CountCard title="Cổng đích" unit="Flow" items={d.ports} /><CountCard title="Giao thức" unit="Flow" items={d.protocols} />
      </div>
      <Card title="Kết nối với"><Table head={["Địa chỉ IP", "Flow", "Dự đoán tấn công"]} right={[1, 2]} rows={rowsOf(d.peers)} /></Card>
    </div>
  )
}
function Overview({ analysis_id }: { analysis_id: string }) {
  const top = useQuery({ queryKey: ["ips", analysis_id], queryFn: () => api.get<{ sources: IpRow[]; destinations: IpRow[] }>("/flows/ips", { analysis_id }) })
  const g = useQuery({ queryKey: ["ips", "graph", analysis_id], queryFn: () => api.get<IpGraph>("/flows/ips/graph", { analysis_id }) })
  const f = useFilters(KEYS)
  const build = useMemo(() => (g.data ? graph(g.data) : null), [g.data])
  return (
    <div className="space-y-4">
      <Card title="Sơ đồ kết nối" desc="Kích thước nút theo số flow. Đường đỏ nét đứt có flow dự đoán là tấn công. Chọn một nút để xem chi tiết, cuộn để phóng to."><Load q={g}>{(d) => d.links.length && build ? <><Chart build={build} height={440} label="Sơ đồ kết nối giữa các địa chỉ IP" onClick={(n) => { if (d.nodes.some((x) => x.ip === n)) f.set({ ip: n }) }} />{d.truncated && <Note>Chỉ vẽ 60 cặp IP có nhiều flow nhất.</Note>}</> : <Empty>Các file trong phạm vi này không có địa chỉ IP.</Empty>}</Load></Card>
      <div className="grid gap-4 lg:grid-cols-2">{([["IP nguồn nhiều flow nhất", "sources"], ["IP đích nhiều flow nhất", "destinations"]] as const).map(([t, k]) => <Card key={k} title={t}><Load q={top}>{(d) => d[k].length ? <Table head={["Địa chỉ IP", "Flow", "Dự đoán tấn công"]} right={[1, 2]} rows={rowsOf(d[k])} /> : <Empty />}</Load></Card>)}</div>
    </div>
  )
}
export default function Ips() {
  const f = useFilters(KEYS)
  const { ip, analysis_id } = f.values
  return <><PageHead title="Phân tích IP" desc="Thống kê theo địa chỉ IP có trong file. Hệ thống không tra vị trí địa lý hay danh tính của IP."><SearchBox value={ip} onChange={(v) => f.set({ ip: v })} placeholder="Nhập địa chỉ IP" /><AnalysisFilter value={analysis_id} onChange={(v) => f.set({ analysis_id: v })} /><ClearFilters n={f.active} onClick={f.clear} /></PageHead>{ip ? <Detail ip={ip} analysis_id={analysis_id} /> : <Overview analysis_id={analysis_id} />}</>
}
