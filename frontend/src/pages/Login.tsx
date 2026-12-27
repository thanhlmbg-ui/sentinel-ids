import { zodResolver } from "@hookform/resolvers/zod"
import { useForm } from "react-hook-form"
import { Link, Navigate, useLocation } from "react-router"
import { z } from "zod"
import { AuthShell, PasswordInput } from "@/components/AuthShell"
import { Button, Field, Input, Note } from "@/components/ui"
import { api } from "@/lib/api"
import { useAuth } from "@/lib/auth"
import type { SessionInfo } from "@/lib/types"

const schema = z.object({ username: z.string().trim().min(1, "Nhập tên đăng nhập"), password: z.string().min(1, "Nhập mật khẩu") })
export default function Login() {
  const { user, accept } = useAuth()
  const { from = "/", registered } = (useLocation().state ?? {}) as { from?: string; registered?: { username: string; is_approved: boolean } }
  const f = useForm({ resolver: zodResolver(schema), defaultValues: { username: registered?.username ?? "", password: "" } })
  if (user) return <Navigate to={from} replace />
  const submit = f.handleSubmit(async (v) => {
    try { accept(await api.post<SessionInfo>("/auth/login", v)) } catch (e) { f.setError("root", { message: (e as Error).message }) }
  })
  const err = f.formState.errors
  return (
    <AuthShell>
      <form onSubmit={(e) => void submit(e)} noValidate className="space-y-4 rounded-lg border bg-surface p-6">
        {registered && !err.root && <Note>{registered.is_approved ? "Đăng ký thành công. Hãy đăng nhập." : "Đăng ký thành công. Bạn đăng nhập được ngay; quản trị viên cần phê duyệt trước khi bạn chạy phân tích."}</Note>}
        {err.root && <Note tone="danger">{err.root.message}</Note>}
        <Field label="Tên đăng nhập" error={err.username?.message}>{(p) => <Input {...p} autoFocus autoComplete="username" autoCapitalize="none" {...f.register("username")} />}</Field>
        <Field label="Mật khẩu" error={err.password?.message}>{(p) => <PasswordInput {...p} autoComplete="current-password" {...f.register("password")} />}</Field>
        <Button type="submit" className="w-full" busy={f.formState.isSubmitting}>Đăng nhập</Button>
        <p className="text-center text-[13px] text-muted">Chưa có tài khoản? <Link to="/register" className="rounded-sm text-primary hover:underline focus-visible:underline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary">Đăng ký ngay</Link></p>
      </form>
      <p className="mt-4 text-[13px] text-muted">Quên mật khẩu? Liên hệ quản trị viên để đặt lại.</p>
    </AuthShell>
  )
}
