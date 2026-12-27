import { useMutation, useQuery } from "@tanstack/react-query"
import { useState } from "react"
import { toast } from "sonner"
import { PasswordForm } from "@/components/PasswordForm"
import { PageHead } from "@/components/shared"
import { Button, Card, Field, Input, KV } from "@/components/ui"
import { api } from "@/lib/api"
import { useAuth, useUser } from "@/lib/auth"
import { bytes, dateTime } from "@/lib/format"
import type { StorageInfo, User } from "@/lib/types"

export default function Account() {
  const u = useUser()
  const { setUser } = useAuth()
  const st = useQuery({ queryKey: ["storage"], queryFn: () => api.get<StorageInfo>("/auth/storage") })
  const [v, setV] = useState({ full_name: u.full_name, email: u.email ?? "" })
  const save = useMutation({ mutationFn: () => api.patch<User>("/auth/profile", { full_name: v.full_name, email: v.email || null }), onSuccess: (x) => { setUser(x); toast.success("Đã lưu thông tin") } })
  return (
    <>
      <PageHead title="Tài khoản" />
      <div className="grid gap-4 lg:grid-cols-2">
        <Card title="Thông tin">
          <KV items={[["Tên đăng nhập", u.username], ["Vai trò", u.role === "ADMIN" ? "Quản trị viên" : "Chuyên viên phân tích"], ["Đăng nhập gần nhất", dateTime(u.last_login_at)], ["Tạo lúc", dateTime(u.created_at)], ["Trạng thái", u.is_approved ? "Đã phê duyệt" : "Chờ phê duyệt"], ["Dung lượng đã dùng", st.data ? `${bytes(st.data.used_bytes)}${st.data.quota_bytes ? ` / ${bytes(st.data.quota_bytes)}` : ""}` : "–"]]} />
          <form className="mt-5 max-w-sm space-y-4" onSubmit={(e) => { e.preventDefault(); save.mutate() }}>
            <Field label="Họ tên">{(p) => <Input {...p} maxLength={120} value={v.full_name} onChange={(e) => setV({ ...v, full_name: e.target.value })} />}</Field>
            <Field label="Email">{(p) => <Input {...p} type="email" maxLength={200} value={v.email} onChange={(e) => setV({ ...v, email: e.target.value })} />}</Field>
            <Button type="submit" busy={save.isPending}>Lưu thông tin</Button>
          </form>
        </Card>
        <Card title="Đổi mật khẩu"><PasswordForm /></Card>
      </div>
    </>
  )
}
