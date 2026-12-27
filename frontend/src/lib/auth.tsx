import { useQueryClient } from "@tanstack/react-query"
import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from "react"
import { api, ApiError, session, setCsrf } from "./api"
import type { SessionInfo, User } from "./types"

interface Auth { user: User | null; state: "loading" | "ready" | "offline"; accept: (s: SessionInfo) => void; setUser: (u: User) => void; logout: () => Promise<void>; reload: () => void }
const Ctx = createContext<Auth | null>(null)

export function AuthProvider({ children }: { children: ReactNode }) {
  const qc = useQueryClient()
  const [user, setUser] = useState<User | null>(null)
  const [state, setState] = useState<Auth["state"]>("loading")
  const [tick, setTick] = useState(0)
  const accept = useCallback((s: SessionInfo) => { setCsrf(s.csrf_token); setUser(s.user) }, [])
  useEffect(() => {
    session.onExpired = () => { setCsrf(""); setUser(null); qc.clear() }
    api.get<SessionInfo>("/auth/me").then((s) => { accept(s); setState("ready") }).catch((e: unknown) => setState(e instanceof ApiError && e.status === 401 ? "ready" : "offline"))
  }, [accept, qc, tick])
  const logout = useCallback(async () => { try { await api.post("/auth/logout") } finally { setCsrf(""); setUser(null); qc.clear() } }, [qc])
  const reload = useCallback(() => { setState("loading"); setTick((t) => t + 1) }, [])
  const value = useMemo(() => ({ user, state, accept, setUser, logout, reload }), [user, state, accept, logout, reload])
  return <Ctx value={value}>{children}</Ctx>
}
export function useAuth() { const c = useContext(Ctx); if (!c) throw new Error("useAuth cần AuthProvider"); return c }
/** Chỉ dùng trong khu vực đã đăng nhập. */
export function useUser() { const { user } = useAuth(); if (!user) throw new Error("Chưa đăng nhập"); return user }
