import { BarChart, GraphChart, HeatmapChart } from "echarts/charts"
import { GridComponent, LegendComponent, MarkLineComponent, TooltipComponent, VisualMapComponent } from "echarts/components"
import { init, use as register, type EChartsCoreOption, type EChartsType } from "echarts/core"
import { CanvasRenderer } from "echarts/renderers"
import { ChartColumn, Table2 } from "lucide-react"
import { useEffect, useRef, useState, type ReactNode } from "react"
import { num } from "@/lib/format"
import { PALETTE, useTheme } from "@/lib/theme"
import type { Count } from "@/lib/types"
import { Table } from "./DataTable"
import { Button, Card, Empty, Tip } from "./ui"

register([BarChart, HeatmapChart, GraphChart, GridComponent, LegendComponent, TooltipComponent, VisualMapComponent, MarkLineComponent, CanvasRenderer])
export type Colors = (typeof PALETTE)["dark"] | (typeof PALETTE)["light"]
export type Build = (c: Colors) => EChartsCoreOption

export function Chart({ build, height = 260, label, onClick }: { build: Build; height?: number; label: string; onClick?: (name: string) => void }) {
  const el = useRef<HTMLDivElement>(null)
  const chart = useRef<EChartsType>(null)
  const { theme } = useTheme()
  useEffect(() => {
    if (!el.current) return
    const c = init(el.current)
    chart.current = c
    const ro = new ResizeObserver(() => c.resize())
    ro.observe(el.current)
    return () => { ro.disconnect(); c.dispose(); chart.current = null }
  }, [])
  useEffect(() => {
    const c = PALETTE[theme]
    chart.current?.setOption({ animationDuration: 300, textStyle: { fontFamily: "Inter Variable, sans-serif", color: c.muted }, ...build(c) }, true)
  }, [build, theme])
  useEffect(() => {
    const c = chart.current
    if (!c || !onClick) return
    const h = (p: { name?: string }) => { if (p.name) onClick(p.name) }
    c.on("click", h)
    return () => { c.off("click", h) }
  }, [onClick])
  return <div ref={el} role="img" aria-label={label} style={{ height }} className="w-full" />
}
export const tooltip = (c: Colors) => ({ backgroundColor: c.raised, borderColor: c.border, textStyle: { color: c.text, fontSize: 12 }, confine: true })
const cut = (s: string, n = 26) => (s.length > n ? `${s.slice(0, n - 1)}…` : s)
/** Thanh ngang so độ lớn: một màu, nhãn giá trị ở cuối thanh. */
export const hbars = (items: Count[], opt: { color?: (key: string, c: Colors) => string; format?: (n: number) => string; left?: number } = {}): Build => (c) => {
  const f = opt.format ?? num
  return {
    grid: { left: 4, right: 56, top: 4, bottom: 4, containLabel: true }, tooltip: { ...tooltip(c), trigger: "item", formatter: (p: { name: string; value: number }) => `${p.name}: <b>${f(p.value)}</b>` },
    xAxis: { type: "value", show: false }, yAxis: { type: "category", inverse: true, data: items.map((i) => i.key), axisLine: { show: false }, axisTick: { show: false }, axisLabel: { color: c.text, fontSize: 12, formatter: (s: string) => cut(s) } },
    series: [{ type: "bar", barMaxWidth: 16, data: items.map((i) => ({ value: i.count, itemStyle: { color: opt.color?.(i.key, c) ?? c.primary, borderRadius: [0, 4, 4, 0] } })), label: { show: true, position: "right", color: c.muted, fontSize: 12, formatter: (p: { value: number }) => f(p.value) } }],
  }
}
/** Cột chồng Bình thường và Tấn công. */
export const benignAttack = (x: string[], benign: number[], attack: number[]): Build => (c) => ({
  grid: { left: 4, right: 8, top: 36, bottom: 4, containLabel: true }, legend: { top: 0, left: 0, itemWidth: 10, itemHeight: 10, textStyle: { color: c.muted } }, tooltip: { ...tooltip(c), trigger: "axis", axisPointer: { type: "shadow", shadowStyle: { color: c.border, opacity: .4 } }, valueFormatter: (v: number) => num(v) },
  xAxis: { type: "category", data: x, axisLine: { lineStyle: { color: c.border } }, axisTick: { show: false }, axisLabel: { color: c.muted, hideOverlap: true } }, yAxis: { type: "value", splitLine: { lineStyle: { color: c.border } }, axisLabel: { color: c.muted, formatter: (v: number) => num(v) }, minInterval: 1 },
  series: [{ name: "Bình thường", d: benign, color: c.benign }, { name: "Dự đoán tấn công", d: attack, color: c.attack }].map((s, i) => ({ name: s.name, type: "bar", stack: "a", barMaxWidth: 34, data: s.d, itemStyle: { color: s.color, borderColor: c.surface, borderWidth: 1, borderRadius: i ? [4, 4, 0, 0] : 0 } })),
})
/** Thẻ biểu đồ luôn kèm bảng số liệu để đọc không cần màu. */
export function ChartCard({ title, desc, build, table, height, empty, onClick, className, extra }: { title: string; desc?: ReactNode; build: Build; table: { head: string[]; rows: (string | number)[][] }; height?: number; empty?: boolean; onClick?: (n: string) => void; className?: string; extra?: ReactNode }) {
  const [asTable, setAsTable] = useState(false)
  const t = asTable ? "Xem biểu đồ" : "Xem bảng số liệu"
  return (
    <Card title={title} desc={desc} className={className} actions={<>{extra}{!empty && <Tip text={t}><Button variant="ghost" size="icon" className="size-8 text-muted" aria-label={`${t}: ${title}`} aria-pressed={asTable} onClick={() => setAsTable(!asTable)}>{asTable ? <ChartColumn /> : <Table2 />}</Button></Tip>}</>}>
      {empty ? <Empty /> : asTable ? <div style={{ maxHeight: height ?? 260 }} className="overflow-y-auto"><Table head={table.head} rows={table.rows.map((r) => r.map((c) => (typeof c === "number" ? num(c) : c)))} right={table.head.map((_, i) => i).slice(1)} /></div> : <Chart build={build} height={height} label={`Biểu đồ ${title}`} onClick={onClick} />}
    </Card>
  )
}
export const CountCard = ({ title, desc, items, unit = "Số lượng", ...p }: { title: string; desc?: ReactNode; items: Count[]; unit?: string; color?: (k: string, c: Colors) => string; onClick?: (n: string) => void; className?: string }) => (
  <ChartCard title={title} desc={desc} build={hbars(items, { color: p.color })} table={{ head: ["", unit], rows: items.map((i) => [i.key, i.count]) }} height={Math.max(120, items.length * 30 + 12)} empty={!items.some((i) => i.count)} onClick={p.onClick} className={p.className} />
)
