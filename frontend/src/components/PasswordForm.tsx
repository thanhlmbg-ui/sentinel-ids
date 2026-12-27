import { zodResolver } from "@hookform/resolvers/zod"
import { useForm } from "react-hook-form"
import { toast } from "sonner"
import { z } from "zod"
import { api } from "@/lib/api"
import { useAuth } from "@/lib/auth"
import type { SessionInfo } from "@/lib/types"
import { Button, Field, Input, Note } from "./ui"

const schema = z.object({ current_password: z.string().min(1, "Nhập mật khẩu hiện tại"), new_password: z.string().min(10, "Cần ít nhất 10 ký tự"), again: z.string() }).refine((v) => v.new_password === v.again, { path: ["again"], message: "Hai lần nhập không khớp" })
export function PasswordForm() {
  const { accept } = useAuth()
  const f = useForm({ resolver: zodResolver(schema), defaultValues: { current_password: "", new_password: "", again: "" } })
  const e = f.formState.errors
  const submit = f.handleSubmit(async ({ current_password, new_password }) => {
    try { accept(await api.post<SessionInfo>("/auth/password", { current_password, new_password })); f.reset(); toast.success("Đã đổi mật khẩu. Các phiên khác đã bị đăng xuất.") } catch (x) { f.setError("root", { message: (x as Error).message }) }
  })
  return (
    <form onSubmit={(x) => void submit(x)} noValidate className="max-w-sm space-y-4">
      {e.root && <Note tone="danger">{e.root.message}</Note>}
      <Field label="Mật khẩu hiện tại" error={e.current_password?.message}>{(p) => <Input {...p} type="password" autoComplete="current-password" {...f.register("current_password")} />}</Field>
      <Field label="Mật khẩu mới" error={e.new_password?.message} hint="Ít nhất 10 ký tự, không chứa tên đăng nhập.">{(p) => <Input {...p} type="password" autoComplete="new-password" {...f.register("new_password")} />}</Field>
      <Field label="Nhập lại mật khẩu mới" error={e.again?.message}>{(p) => <Input {...p} type="password" autoComplete="new-password" {...f.register("again")} />}</Field>
      <Button type="submit" busy={f.formState.isSubmitting}>Đổi mật khẩu</Button>
    </form>
  )
}
