import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { Activity, Bell, BrainCircuit, ChevronRight, ChevronsLeft, ChevronsRight, CircleCheck, CircleX, Database, FileText, History, LayoutDashboard, LogOut, Menu as MenuIcon, Moon, Network, Radar, ScanSearch, Settings, ShieldAlert, Sun, Upload, User, Users, type LucideIcon } from "lucide-react"
import { Suspense, useState, type ReactNode } from "react"
import { Link, NavLink, Navigate, Outlet, useLocation, useNavigate } from "react-router"
import { api } from "@/lib/api"
import { useAuth, useUser } from "@/lib/auth"
import { dateTime } from "@/lib/format"
import { useStored } from "@/lib/hooks"
import { useTheme } from "@/lib/theme"
import type { Notifications, Role } from "@/lib/types"
import { SeverityBadge } from "./shared"
import { Button, cn, Drawer, Loading, Menu, MenuContent, MenuItem, MenuTrigger, Note, Pop, Tip } from "./ui"

interface Nav { to: string; name: string; icon: LucideIcon; role?: Role }
export const NAV: { group: string; items: Nav[] }[] = [
  { group: "Tổng quan", items: [{ to: "/", name: "Dashboard", icon: LayoutDashboard }] },
  { group: "Phân tích an ninh", items: [
    { to: "/analyze", name: "Phân tích lưu lượng", icon: Upload }, { to: "/flows", name: "Network Flows", icon: Activity }, { to: "/detections", name: "Phát hiện tấn công", icon: ScanSearch },
    { to: "/alerts", name: "Cảnh báo IDS", icon: ShieldAlert }, { to: "/ips", name: "Phân tích IP", icon: Network }, { to: "/history", name: "Lịch sử phân tích", icon: History },
  ] },
  { group: "Machine Learning", items: [{ to: "/models", name: "Hiệu suất mô hình", icon: BrainCircuit }, { to: "/dataset", name: "Quản lý dữ liệu", icon: Database }, { to: "/reports", name: "Báo cáo thống kê", icon: FileText }] },
  { group: "Hệ thống", items: [{ to: "/users", name: "Người dùng", icon: Users, role: "ADMIN" }, { to: "/settings", name: "Cấu hình", icon: Settings }] },
]
const Logo = ({ small }: { small?: boolean }) => <Link to="/" className="flex items-center gap-2.5" aria-label="Sentinel IDS"><img src="/favicon.svg" alt="" className="size-8" />{!small && <span className="leading-tight"><b className="block text-[15px]">Sentinel IDS</b><span className="text-xs text-muted">Intelligent Network Security</span></span>}</Link>
function Sidebar({ small, onGo }: { small?: boolean; onGo?: () => void }) {
  const u = useUser()
  return (
    <nav aria-label="Điều hướng chính" className="flex-1 space-y-4 overflow-y-auto px-3 py-4">
      {NAV.map((g) => {
        const items = g.items.filter((i) => !i.role || i.role === u.role)
        return (
          <div key={g.group}>
            {small ? <hr className="mx-2 mb-2 first:hidden" /> : <p className="mb-1 px-2 text-xs font-medium text-muted">{g.group}</p>}
            <ul className="space-y-0.5">{items.map((i) => {
              const a = <NavLink to={i.to} end={i.to === "/"} onClick={onGo} aria-label={small ? i.name : undefined} className={({ isActive }) => cn("flex h-9 items-center gap-2.5 rounded-md px-2.5 font-medium text-muted hover:bg-raised hover:text-text", small && "justify-center px-0", isActive && "bg-primary/12 text-primary hover:bg-primary/12 hover:text-primary")}><i.icon className="size-[18px] shrink-0" aria-hidden />{!small && i.name}</NavLink>
              return <li key={i.to}>{small ? <Tip text={i.name}>{a}</Tip> : a}</li>
            })}</ul>
          </div>
        )
      })}
    </nav>
  )
}
function Bellbox() {
  const qc = useQueryClient()
  const nav = useNavigate()
  const [open, setOpen] = useState(false)
  const q = useQuery({ queryKey: ["notifications"], queryFn: () => api.get<Notifications>("/dashboard/notifications"), refetchInterval: 20_000 })
  const seen = useMutation({ mutationFn: () => api.post("/dashboard/notifications/seen"), onSuccess: () => qc.invalidateQueries({ queryKey: ["notifications"] }) })
  const n = q.data?.unread ?? 0
  return (
    <Pop open={open} onOpenChange={(o) => { setOpen(o); if (!o && n) seen.mutate() }} className="w-[min(24rem,calc(100vw-1rem))]" trigger={<Button variant="ghost" size="icon" className="relative" aria-label={n ? `Thông báo, ${n} mới` : "Thông báo"}><Bell />{n > 0 && <span className="absolute top-0.5 right-0.5 grid h-4 min-w-4 place-items-center rounded-full bg-[#dc2626] px-1 text-[10px] font-semibold text-white">{n}</span>}</Button>}>
      <p className="border-b px-4 py-2.5 font-semibold">Thông báo</p>
      <ul className="max-h-96 overflow-y-auto p-1">
        {q.data?.items.length ? q.data.items.map((i, k) => (
          <li key={k}><button type="button" className="flex w-full items-start gap-3 rounded-md px-3 py-2 text-left hover:bg-raised" onClick={() => { setOpen(false); if (n) seen.mutate(); void nav(i.kind === "ALERT" ? `/alerts?analysis_id=${i.analysis_id}&label=${encodeURIComponent(i.label ?? "")}` : `/history/${i.analysis_id}`) }}>
            {i.kind === "ALERT" ? <ShieldAlert className="mt-0.5 size-4 shrink-0 text-danger" /> : i.kind === "COMPLETED" ? <CircleCheck className="mt-0.5 size-4 shrink-0 text-success" /> : <CircleX className="mt-0.5 size-4 shrink-0 text-danger" />}
            <span className="min-w-0 flex-1"><span className={cn("block truncate text-[13px]", i.unread && "font-semibold")}>{i.title}</span><span className="flex items-center gap-2 text-xs text-muted">{dateTime(i.at)}{i.severity && <SeverityBadge s={i.severity} />}</span></span>
          </button></li>
        )) : <li className="px-4 py-8 text-center text-[13px] text-muted">Chưa có thông báo</li>}
      </ul>
    </Pop>
  )
}
const EXTRA: Record<string, string> = { "/account": "Tài khoản" }
function Crumbs() {
  const { pathname } = useLocation()
  const [, a = "", b] = pathname.split("/")
  const g = NAV.find((x) => x.items.some((i) => i.to === `/${a}`))
  const name = g?.items.find((i) => i.to === `/${a}`)?.name ?? EXTRA[`/${a}`] ?? "Không tìm thấy"
  const parts: ReactNode[] = [...(g && a ? [g.group] : []), b ? <Link key="p" to={`/${a}`} className="hover:text-text">{name}</Link> : name, ...(b ? [decodeURIComponent(b)] : [])]
  return <nav aria-label="Vị trí" className="hidden min-w-0 md:block"><ol className="flex items-center gap-1.5 text-[13px] text-muted">{parts.map((p, i) => <li key={i} className="flex items-center gap-1.5 whitespace-nowrap last:text-text" aria-current={i === parts.length - 1 ? "page" : undefined}>{i > 0 && <ChevronRight className="size-3.5" aria-hidden />}{p}</li>)}</ol></nav>
}
export function ThemeButton() {
  const { theme, setTheme } = useTheme()
  const t = theme === "dark" ? "Chuyển sang giao diện sáng" : "Chuyển sang giao diện tối"
  return <Tip text={t}><Button variant="ghost" size="icon" aria-label={t} onClick={() => setTheme(theme === "dark" ? "light" : "dark")}>{theme === "dark" ? <Sun /> : <Moon />}</Button></Tip>
}
export function Layout() {
  const u = useUser()
  const { logout } = useAuth()
  const nav = useNavigate()
  const [small, setSmall] = useStored("sentinel-sidebar-small", false)
  const [open, setOpen] = useState(false)
  return (
    <div className="flex min-h-dvh">
      <a href="#main" className="sr-only z-50 rounded bg-solid px-3 py-2 text-white focus:not-sr-only focus:fixed focus:top-2 focus:left-2">Tới nội dung chính</a>
      <aside className={cn("no-print sticky top-0 hidden h-dvh shrink-0 flex-col border-r bg-sidebar transition-[width] lg:flex", small ? "w-16" : "w-60")}>
        <div className={cn("flex h-14 items-center border-b", small ? "justify-center" : "px-4")}><Logo small={small} /></div>
        <Sidebar small={small} />
        <button type="button" onClick={() => setSmall(!small)} aria-expanded={!small} className="flex h-11 items-center justify-center gap-2 border-t text-[13px] text-muted hover:text-text">{small ? <ChevronsRight className="size-4" /> : <ChevronsLeft className="size-4" />}<span className={small ? "sr-only" : ""}>{small ? "Mở rộng menu" : "Thu gọn menu"}</span></button>
      </aside>
      <Drawer open={open} onOpenChange={setOpen} title="Menu"><Sidebar onGo={() => setOpen(false)} /></Drawer>
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="no-print sticky top-0 z-30 flex h-14 items-center gap-2 border-b bg-sidebar px-4 lg:px-6">
          <Button variant="ghost" size="icon" className="lg:hidden" aria-label="Mở menu" onClick={() => setOpen(true)}><MenuIcon /></Button>
          <Crumbs />
          <div className="ml-auto flex items-center gap-1">
            <Button asChild size="sm" className="mr-1 hidden sm:inline-flex"><Link to="/analyze"><Radar />Phân tích mới</Link></Button>
            <Bellbox /><ThemeButton />
            <Menu>
              <MenuTrigger asChild><button type="button" aria-label="Tài khoản" className="ml-1 grid size-8 place-items-center rounded-full bg-primary/15 text-[13px] font-semibold text-primary uppercase">{(u.full_name || u.username).trim().split(/\s+/).slice(-2).map((x) => x[0]).join("")}</button></MenuTrigger>
              <MenuContent><div className="border-b px-2.5 py-2"><p className="font-medium">{u.full_name || u.username}</p><p className="text-xs text-muted">{u.username} · {u.role === "ADMIN" ? "Quản trị viên" : "Chuyên viên phân tích"}</p></div><MenuItem onSelect={() => void nav("/account")}><User />Tài khoản và mật khẩu</MenuItem><MenuItem onSelect={() => void logout()}><LogOut />Đăng xuất</MenuItem></MenuContent>
            </Menu>
          </div>
        </header>
        <main id="main" tabIndex={-1} className="mx-auto w-full max-w-[1720px] flex-1 px-4 py-5 focus:outline-none lg:px-6">{!u.is_approved && <div className="mb-4"><Note tone="warning" title="Tài khoản đang chờ phê duyệt">Bạn xem được trang Hiệu suất mô hình và Quản lý dữ liệu. Quản trị viên cần phê duyệt trước khi bạn tải file và chạy phân tích.</Note></div>}<Suspense fallback={<Loading rows={6} />}><Outlet /></Suspense></main>
      </div>
    </div>
  )
}
export function Protected() {
  const { user, state, reload } = useAuth()
  const loc = useLocation()
  if (state === "loading") return <div className="mx-auto max-w-lg p-10"><Loading /></div>
  if (state === "offline") return <div className="mx-auto max-w-lg p-10"><Note tone="danger" title="Không kết nối được máy chủ" action={<Button size="sm" variant="outline" onClick={reload}>Thử lại</Button>}>Kiểm tra backend có đang chạy không.</Note></div>
  if (!user) return <Navigate to="/login" replace state={{ from: loc.pathname + loc.search }} />
  if (user.must_change_password && loc.pathname !== "/change-password") return <Navigate to="/change-password" replace />
  return <Outlet />
}
export const AdminOnly = () => (useUser().role === "ADMIN" ? <Outlet /> : <Note tone="warning" title="Bạn không có quyền mở trang này">Trang này chỉ dành cho quản trị viên.</Note>)
