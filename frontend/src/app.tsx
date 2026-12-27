import { keepPreviousData, MutationCache, QueryClient } from "@tanstack/react-query"
import { type ComponentType } from "react"
import { Link, useRouteError, type RouteObject } from "react-router"
import { toast } from "sonner"
import { AdminOnly, Layout, Protected } from "./components/Layout"
import { Button, Empty, Note } from "./components/ui"
import { ApiError } from "./lib/api"

export const queryClient = new QueryClient({
  defaultOptions: { queries: { staleTime: 5_000, placeholderData: keepPreviousData, retry: (n, e) => n < 2 && !(e instanceof ApiError && e.status >= 400 && e.status < 500) } },
  // Lỗi của thao tác hiện bằng toast, trừ khi form tự hiển thị lỗi (meta.silent).
  mutationCache: new MutationCache({ onError: (e, _v, _c, m) => { if (!m.meta?.silent) toast.error(e.message) } }),
})
function Crash() {
  const e = useRouteError()
  return <div className="mx-auto max-w-lg p-10"><Note tone="danger" title="Trang gặp lỗi" action={<Button size="sm" variant="outline" onClick={() => location.reload()}>Tải lại</Button>}>{e instanceof Error ? e.message : "Lỗi không xác định."}</Note></div>
}
const NotFound = () => <Empty title="Không tìm thấy trang" action={<Button asChild variant="outline"><Link to="/">Về Dashboard</Link></Button>}>Đường dẫn không tồn tại.</Empty>
const page = (load: () => Promise<{ default: ComponentType }>) => async () => ({ Component: (await load()).default })
export const routes: RouteObject[] = [
  { errorElement: <Crash />, hydrateFallbackElement: <></>, children: [
    { path: "/login", lazy: page(() => import("./pages/Login")) }, { path: "/register", lazy: page(() => import("./pages/Register")) },
    { element: <Protected />, children: [
      { path: "/change-password", lazy: page(() => import("./pages/ChangePassword")) },
      { element: <Layout />, children: [
        { errorElement: <Crash />, children: [
          { index: true, lazy: page(() => import("./pages/Dashboard")) }, { path: "analyze/:id?", lazy: page(() => import("./pages/Analyze")) }, { path: "flows", lazy: page(() => import("./pages/Flows")) }, { path: "detections", lazy: page(() => import("./pages/Detections")) },
          { path: "alerts", lazy: page(() => import("./pages/Alerts")) }, { path: "alerts/:id", lazy: page(() => import("./pages/AlertDetail")) }, { path: "ips", lazy: page(() => import("./pages/Ips")) }, { path: "history", lazy: page(() => import("./pages/History")) }, { path: "history/:id", lazy: page(() => import("./pages/AnalysisDetail")) },
          { path: "models", lazy: page(() => import("./pages/Models")) }, { path: "dataset", lazy: page(() => import("./pages/Dataset")) }, { path: "reports", lazy: page(() => import("./pages/Reports")) }, { path: "settings", lazy: page(() => import("./pages/Settings")) }, { path: "account", lazy: page(() => import("./pages/Account")) },
          { element: <AdminOnly />, children: [{ path: "users", lazy: page(() => import("./pages/Users")) }] }, { path: "*", element: <NotFound /> },
        ] },
      ] },
    ] },
  ] },
]
