import { useCallback, useEffect, useState } from "react"
import { useSearchParams } from "react-router"

/** Bộ lọc, sắp xếp và trang nằm trong URL nên tải lại hoặc chia sẻ đường dẫn vẫn giữ nguyên. */
export function useFilters<K extends string>(keys: readonly K[]) {
  const [sp, setSp] = useSearchParams()
  const values = Object.fromEntries(keys.map((k) => [k, sp.get(k) ?? ""])) as Record<K, string>
  const set = useCallback((patch: Partial<Record<K | "page" | "sort", string>>) => {
    setSp((old) => {
      const n = new URLSearchParams(old)
      for (const [k, v] of Object.entries(patch) as [string, string][]) if (v) n.set(k, v); else n.delete(k)
      if (!("page" in patch)) n.delete("page")
      return n
    }, { replace: true })
  }, [setSp])
  const clear = useCallback(() => setSp((old) => { const n = new URLSearchParams(old); for (const k of [...keys, "page"]) n.delete(k); return n }, { replace: true }), [setSp, keys])
  return { values, set, clear, page: Math.max(1, Number(sp.get("page")) || 1), sort: sp.get("sort") ?? "", active: keys.filter((k) => sp.get(k)).length }
}
export function useDebounced<T>(value: T, ms = 350) {
  const [v, setV] = useState(value)
  useEffect(() => { const t = setTimeout(() => setV(value), ms); return () => clearTimeout(t) }, [value, ms])
  return v
}
export function useStored<T>(key: string, initial: T) {
  const [v, setV] = useState<T>(() => { try { return JSON.parse(localStorage.getItem(key) ?? "") as T } catch { return initial } })
  const set = useCallback((n: T) => { setV(n); try { localStorage.setItem(key, JSON.stringify(n)) } catch { /* chế độ riêng tư */ } }, [key])
  return [v, set] as const
}
