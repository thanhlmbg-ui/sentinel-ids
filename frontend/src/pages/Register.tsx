import { zodResolver } from "@hookform/resolvers/zod"
import { useQuery } from "@tanstack/react-query"
import { useForm } from "react-hook-form"
import { Link, Navigate, useNavigate } from "react-router"
import { z } from "zod"
import { AuthShell, PasswordInput } from "@/components/AuthShell"
import { Button, Field, Input, Note } from "@/components/ui"
import { api, ApiError } from "@/lib/api"
import { useAuth } from "@/lib/auth"
import type { RegistrationInfo } from "@/lib/types"

const schema = z.object({
  full_name: z.string().trim().min(1, "Nhập họ và tên").max(120), username: z.string().trim().min(3, "Cần ít nhất 3 ký tự").max(50).regex(/^[A-Za-z0-9._-]+$/, "Chỉ dùng chữ không dấu, số và . _ -"),
  email: z.email("Email không hợp lệ").max(200), password: z.string().min(10, "Cần ít nhất 10 ký tự").max(200), again: z.string(),
}).refine((v) => v.password === v.again, { path: ["again"], message: "Hai lần nhập không khớp" }).refine((v) => !v.username || !v.password.toLowerCase().includes(v.username.toLowerCase()), { path: ["password"], message: "Mật khẩu không được chứa tên đăng nhập" })
type Form = z.infer<typeof schema>
export default function Register() {
  const { user } = useAuth()
  const nav = useNavigate()
  const q = useQuery({ queryKey: ["registration"], queryFn: () => api.get<RegistrationInfo>("/auth/registration") })
  const f = useForm<Form>({ resolver: zodResolver(schema), defaultValues: { full_name: "", username: "", email: "", password: "", again: "" } })
  if (user) return <Navigate to="/" replace />
  const err = f.formState.errors
  const submit = f.handleSubmit(async ({ full_name, username, email, password }) => {
    try {
      const r = await api.post<{ username: string; is_approved: boolean }>("/auth/register", { full_name, username, email, password })
      void nav("/login", { replace: true, state: { registered: r } })
    } catch (e) {
      const field = e instanceof ApiError ? e.details.field : undefined
      f.setError(field === "username" || field === "email" ? field : "root", { message: (e as Error).message }, { shouldFocus: true })
    }
  })
  return (
    <AuthShell>
      <form onSubmit={(e) => void submit(e)} noValidate aria-label="Đăng ký tài khoản" className="space-y-4 rounded-lg border bg-surface p-6">
        <h2 className="text-base font-semibold">Đăng ký tài khoản</h2>
        {err.root && <Note tone="danger">{err.root.message}</Note>}
        {q.data?.enabled === false ? <Note tone="warning">Hệ thống đang tắt đăng ký. Hãy liên hệ quản trị viên.</Note> : <>
          {q.data?.approval_required && <Note>Quản trị viên cần phê duyệt tài khoản trước khi bạn tải file và chạy phân tích.</Note>}
          <Field label="Họ và tên" error={err.full_name?.message}>{(p) => <Input {...p} autoFocus autoComplete="name" {...f.register("full_name")} />}</Field>
          <Field label="Tên đăng nhập" error={err.username?.message}>{(p) => <Input {...p} autoComplete="username" autoCapitalize="none" {...f.register("username")} />}</Field>
          <Field label="Email" error={err.email?.message}>{(p) => <Input {...p} type="email" autoComplete="email" {...f.register("email")} />}</Field>
          <Field label="Mật khẩu" error={err.password?.message} hint="Ít nhất 10 ký tự, không chứa tên đăng nhập.">{(p) => <PasswordInput {...p} autoComplete="new-password" {...f.register("password")} />}</Field>
          <Field label="Xác nhận mật khẩu" error={err.again?.message}>{(p) => <PasswordInput {...p} name2="mật khẩu xác nhận" autoComplete="new-password" {...f.register("again")} />}</Field>
          <Button type="submit" className="w-full" busy={f.formState.isSubmitting}>Đăng ký</Button>
        </>}
        <p className="text-center text-[13px] text-muted">Đã có tài khoản? <Link to="/login" className="rounded-sm text-primary hover:underline focus-visible:underline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary">Đăng nhập</Link></p>
      </form>
    </AuthShell>
  )
}
