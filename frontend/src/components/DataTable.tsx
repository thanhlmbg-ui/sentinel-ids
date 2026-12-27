import type { UseQueryResult } from "@tanstack/react-query"
import { ArrowDown, ArrowUp, ArrowUpDown, ChevronLeft, ChevronRight, Columns3 } from "lucide-react"
import type { ReactNode } from "react"
import { num } from "@/lib/format"
import { useStored } from "@/lib/hooks"
import type { Page } from "@/lib/types"
import { Button, Checkbox, cn, Empty, Failure, Menu, MenuCheck, MenuContent, MenuTrigger, Skeleton } from "./ui"

export interface Column<T> { key: string; title: string; sort?: string; right?: boolean; hidden?: boolean; fixed?: boolean; cell: (r: T) => ReactNode }
interface Props<T> {
  id: string; q: UseQueryResult<Page<T>>; columns: Column<T>[]; rowKey: (r: T) => string | number; page: number; onPage: (p: number) => void; sort?: string; onSort?: (s: string) => void
  onRow?: (r: T) => void; rowLabel?: (r: T) => string; toolbar?: ReactNode; empty?: ReactNode; selected?: Set<string | number>; onSelect?: (s: Set<string | number>) => void
}
export function DataTable<T>({ id, q, columns, rowKey, page, onPage, sort = "", onSort, onRow, rowLabel, toolbar, empty, selected, onSelect }: Props<T>) {
  const [hidden, setHidden] = useStored<string[]>(`sentinel-cols-${id}`, columns.filter((c) => c.hidden).map((c) => c.key))
  const cols = columns.filter((c) => c.fixed || !hidden.includes(c.key))
  const d = q.data
  const pages = d ? Math.max(1, Math.ceil(d.total / d.page_size)) : 1
  const keys = d?.items.map(rowKey) ?? []
  const all = keys.length > 0 && keys.every((k) => selected?.has(k))
  const toggle = (ks: (string | number)[], on: boolean) => { const n = new Set(selected); for (const k of ks) if (on) n.add(k); else n.delete(k); onSelect?.(n) }
  return (
    <section className="min-w-0 rounded-lg border bg-surface">
      <div className="flex flex-wrap items-center gap-2 border-b p-3">
        {toolbar}
        <div className="ml-auto flex items-center gap-2">
          <Menu>
            <MenuTrigger asChild><Button variant="outline" size="sm"><Columns3 />Cột</Button></MenuTrigger>
            <MenuContent>{columns.filter((c) => !c.fixed).map((c) => <MenuCheck key={c.key} checked={!hidden.includes(c.key)} onCheckedChange={(on) => setHidden(on ? hidden.filter((h) => h !== c.key) : [...hidden, c.key])}>{c.title}</MenuCheck>)}</MenuContent>
          </Menu>
        </div>
      </div>
      {q.error && !d ? <div className="p-4"><Failure error={q.error} retry={() => void q.refetch()} /></div> : d?.total === 0 ? (empty ?? <Empty title="Không có kết quả">Thử đổi hoặc xóa bộ lọc.</Empty>) : (
        <div className={cn("overflow-x-auto transition-opacity", q.isPlaceholderData && "opacity-60")} aria-busy={q.isFetching}>
          <table className="w-full text-[13px] tabular-nums">
            <thead className="border-b text-left text-muted">
              <tr>
                {onSelect && <th className="w-8 py-2 pl-4"><Checkbox aria-label="Chọn cả trang" disabled={!keys.length} checked={all} onCheckedChange={(v) => toggle(keys, v === true)} /></th>}
                {cols.map((c) => {
                  const on = c.sort && sort.replace("-", "") === c.sort
                  const desc = sort.startsWith("-")
                  return (
                    <th key={c.key} scope="col" aria-sort={on ? (desc ? "descending" : "ascending") : undefined} className={cn("px-3 py-2 font-medium whitespace-nowrap first:pl-4 last:pr-4", c.right && "text-right")}>
                      {c.sort && onSort ? <button type="button" className={cn("inline-flex items-center gap-1 hover:text-text", on && "text-text")} onClick={() => onSort(on && desc ? c.sort! : `-${c.sort}`)}>{c.title}{on ? (desc ? <ArrowDown className="size-3" /> : <ArrowUp className="size-3" />) : <ArrowUpDown className="size-3 opacity-50" />}</button> : c.title}
                    </th>
                  )
                })}
              </tr>
            </thead>
            <tbody>
              {!d ? Array.from({ length: 8 }, (_, i) => <tr key={i} className="border-b last:border-0"><td colSpan={cols.length + 1} className="px-4 py-2"><Skeleton className="h-6" /></td></tr>) : d.items.map((r) => {
                const k = rowKey(r)
                return (
                  <tr key={k} className={cn("border-b last:border-0", onRow && "cursor-pointer hover:bg-raised/60 focus-visible:bg-raised", selected?.has(k) && "bg-primary/8")} tabIndex={onRow ? 0 : undefined} aria-label={onRow && rowLabel?.(r)}
                    onClick={onRow && ((e) => { if (!(e.target as HTMLElement).closest("a,button")) onRow(r) })} onKeyDown={onRow && ((e) => { if (e.key === "Enter" && e.target === e.currentTarget) onRow(r) })}>
                    {onSelect && <td className="py-2 pl-4"><Checkbox aria-label={`Chọn ${rowLabel?.(r) ?? k}`} checked={selected?.has(k) ?? false} onCheckedChange={(v) => toggle([k], v === true)} /></td>}
                    {cols.map((c) => <td key={c.key} className={cn("px-3 py-2 whitespace-nowrap first:pl-4 last:pr-4", c.right && "text-right")}>{c.cell(r)}</td>)}
                  </tr>
                )
              })}
            </tbody>
          </table>
        </div>
      )}
      {d && d.total > 0 && (
        <footer className="flex flex-wrap items-center justify-between gap-2 border-t px-4 py-2 text-[13px] text-muted">
          <span>{num((d.page - 1) * d.page_size + 1)}–{num(Math.min(d.page * d.page_size, d.total))} trong {num(d.total)}</span>
          <nav aria-label="Phân trang" className="flex items-center gap-1"><Button variant="ghost" size="sm" disabled={page <= 1} onClick={() => onPage(page - 1)}><ChevronLeft />Trước</Button><span className="px-1">Trang {num(d.page)}/{num(pages)}</span><Button variant="ghost" size="sm" disabled={page >= pages} onClick={() => onPage(page + 1)}>Sau<ChevronRight /></Button></nav>
        </footer>
      )}
    </section>
  )
}
/** Bảng tĩnh nhỏ. */
export function Table({ head, rows, right = [], className }: { head: ReactNode[]; rows: ReactNode[][]; right?: number[]; className?: string }) {
  return (
    <div className={cn("overflow-x-auto", className)}>
      <table className="w-full text-[13px] tabular-nums">
        <thead><tr className="border-b text-left text-muted">{head.map((h, i) => <th key={i} scope="col" className={cn("px-2 py-1.5 font-medium whitespace-nowrap first:pl-0 last:pr-0", right.includes(i) && "text-right")}>{h}</th>)}</tr></thead>
        <tbody>{rows.map((r, i) => <tr key={i} className="border-b last:border-0">{r.map((c, j) => <td key={j} className={cn("px-2 py-1.5 first:pl-0 last:pr-0", right.includes(j) && "text-right")}>{c}</td>)}</tr>)}</tbody>
      </table>
    </div>
  )
}
