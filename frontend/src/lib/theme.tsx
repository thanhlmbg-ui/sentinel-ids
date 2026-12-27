import { createContext, useContext, useEffect, useMemo, type ReactNode } from "react"
import { useStored } from "./hooks"

export type Theme = "dark" | "light"
/** Màu cho canvas của biểu đồ, khớp với biến trong index.css. */
export const PALETTE = {
  dark: { surface: "#151E30", raised: "#1C2740", border: "#263449", text: "#F1F5F9", muted: "#94A3B8", primary: "#3B82F6", benign: "#3B82F6", attack: "#EF4444", ramp: ["#1C2740", "#1D4ED8", "#60A5FA", "#BFDBFE"], severity: { Critical: "#EF4444", High: "#F97316", Medium: "#F59E0B", Low: "#3B82F6" } },
  light: { surface: "#FFFFFF", raised: "#F1F5F9", border: "#DBE3EC", text: "#0F172A", muted: "#475569", primary: "#2563EB", benign: "#2563EB", attack: "#DC2626", ramp: ["#EFF6FF", "#93C5FD", "#2563EB", "#1E3A8A"], severity: { Critical: "#DC2626", High: "#EA580C", Medium: "#D97706", Low: "#2563EB" } },
} as const
const Ctx = createContext<{ theme: Theme; setTheme: (t: Theme) => void }>({ theme: "dark", setTheme: () => {} })
export function ThemeProvider({ children }: { children: ReactNode }) {
  const [theme, setTheme] = useStored<Theme>("sentinel-theme", "dark")
  useEffect(() => { document.documentElement.classList.toggle("dark", theme === "dark") }, [theme])
  const v = useMemo(() => ({ theme, setTheme }), [theme, setTheme])
  return <Ctx value={v}>{children}</Ctx>
}
export const useTheme = () => useContext(Ctx)
