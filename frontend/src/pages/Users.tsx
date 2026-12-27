import { zodResolver } from "@hookform/resolvers/zod"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { Check, Copy, KeyRound, Pencil, UserPlus } from "lucide-react"
import { useState } from "react"
import { Controller, useForm } from "react-hook-form"
import { toast } from "sonner"
import { z } from "zod"
import { DataTable } from "@/components/DataTable"
import { Filter, PageHead, SearchBox } from "@/components/shared"
import { Badge, Button, Confirm, Field, Input, Modal, Note, Select, Toggle } from "@/components/ui"
import { api } from "@/lib/api"
import { useUser } from "@/lib/auth"
import { dateTime } from "@/lib/format"
import { useFilters } from "@/lib/hooks"
import type { Page, TempPassword, User } from "@/lib/types"

const schema = z.object({ username: z.string().trim().min(3, "Cần ít nhất 3 ký tự").max(50).regex(/^[A-Za-z0-9._-]+$/, "Chỉ dùng chữ không dấu, số và . _ -"), full_name: z.string().trim().max(120), email: z.union([z.literal(""), z.email("Email không hợp lệ")]), role: z.enum(["ADMIN", "ANALYST"]), is_active: z.boolean(), is_approved: z.boolean() })
type Form = z.infer<typeof schema>
function UserForm({ user, onClose, onTemp }: { user: User | null; onClose: () => void; onTemp: (t: TempPassword) => void }) {
  const qc = useQueryClient()
  const self = useUser().id === user?.id
  const f = useForm<Form>({ resolver: zodResolver(schema), defaultValues: { username: user?.username ?? "", full_name: user?.full_name ?? "", email: user?.email ?? "", role: user?.role ?? "ANALYST", is_active: user?.is_active ?? true, is_approved: user?.is_approved ?? true } })
  const e = f.formState.errors
  const save = f.handleSubmit(async ({ username, is_active, is_approved, ...v }) => {
    const b = { ...v, email: v.email || null }
    try {
      if (user) { await api.patch(`/users/${user.id}`, { ...b, is_active, is_approved }); toast.success("Đã cập nhật người dùng") } else onTemp(await api.post<TempPassword>("/users", { ...b, username }))
      void qc.invalidateQueries({ queryKey: ["users"] }); onClose()
    } catch (x) { f.setError("root", { message: (x as Error).message }) }
  })
  return (
    <Modal open onOpenChange={(o) => { if (!o) onClose() }} title={user ? `Sửa ${user.username}` : "Thêm người dùng"} footer={<><Button variant="outline" onClick={onClose}>Hủy</Button><Button type="submit" form="user-form" busy={f.formState.isSubmitting}>{user ? "Lưu thay đổi" : "Thêm người dùng"}</Button></>}>
      <form id="user-form" noValidate className="space-y-4" onSubmit={(x) => void save(x)}>
        {e.root && <Note tone="danger">{e.root.message}</Note>}
        <Field label="Tên đăng nhập" error={e.username?.message}>{(p) => <Input {...p} disabled={Boolean(user)} autoComplete="off" {...f.register("username")} />}</Field>
        <Field label="Họ tên" error={e.full_name?.message}>{(p) => <Input {...p} {...f.register("full_name")} />}</Field>
        <Field label="Email (không bắt buộc)" error={e.email?.message}>{(p) => <Input {...p} type="email" {...f.register("email")} />}</Field>
        <Field label="Vai trò" hint="Chuyên viên phân tích chỉ thấy dữ liệu của mình. Quản trị viên thấy tất cả và quản lý hệ thống.">{(p) => <Select {...p} disabled={self} {...f.register("role")}><option value="ANALYST">Chuyên viên phân tích</option><option value="ADMIN">Quản trị viên</option></Select>}</Field>
        {user && <Controller control={f.control} name="is_active" render={({ field }) => <Toggle label="Cho phép đăng nhập" disabled={self} checked={field.value} onCheckedChange={field.onChange} />} />}
        {user && user.role !== "ADMIN" && <Controller control={f.control} name="is_approved" render={({ field }) => <Toggle label="Cho phép tải file và chạy phân tích" checked={field.value} onCheckedChange={field.onChange} />} />}
      </form>
    </Modal>
  )
}
export default function Users() {
  const f = useFilters(["q", "pending"] as const)
  const qc = useQueryClient()
  const me = useUser()
  const [edit, setEdit] = useState<User | "new" | null>(null)
  const [reset, setReset] = useState<User | null>(null)
  const [temp, setTemp] = useState<TempPassword | null>(null)
  const q = useQuery({ queryKey: ["users", f.values.q, f.values.pending, f.page], queryFn: () => api.get<Page<User>>("/users", { q: f.values.q, pending: f.values.pending, page: f.page }) })
  const wait = useQuery({ queryKey: ["users", "pending"], queryFn: () => api.get<Page<User>>("/users", { pending: true, page_size: 1 }) })
  const approve = useMutation({ mutationFn: (u: User) => api.patch(`/users/${u.id}`, { full_name: u.full_name, email: u.email, role: u.role, is_active: u.is_active, is_approved: true }), onSuccess: (_, u) => { toast.success(`Đã phê duyệt ${u.username}`); void qc.invalidateQueries({ queryKey: ["users"] }) } })
  const doReset = useMutation({ mutationFn: () => api.post<TempPassword>(`/users/${reset?.id}/reset-password`), onSuccess: setTemp, onSettled: () => setReset(null) })
  return (
    <>
      <PageHead title="Người dùng"><Button onClick={() => setEdit("new")}><UserPlus />Thêm người dùng</Button></PageHead>
      {(wait.data?.total ?? 0) > 0 && !f.values.pending && <div className="mb-4"><Note tone="warning" title={`${wait.data?.total} tài khoản chờ phê duyệt`} action={<Button size="sm" variant="outline" onClick={() => f.set({ pending: "true" })}>Xem</Button>}>Người dùng chưa tải file và chạy phân tích được cho đến khi được phê duyệt.</Note></div>}
      <DataTable id="users" q={q} rowKey={(r) => r.id} page={f.page} onPage={(n) => f.set({ page: String(n) })} toolbar={<><SearchBox value={f.values.q} onChange={(v) => f.set({ q: v })} placeholder="Tìm người dùng" /><Filter label="Phê duyệt" value={f.values.pending} onChange={(pending) => f.set({ pending })} options={[["true", "Chờ phê duyệt"]]} /></>} columns={[
        { key: "username", title: "Tên đăng nhập", fixed: true, cell: (r) => <b>{r.username}{r.id === me.id && <span className="font-normal text-muted"> (bạn)</span>}</b> }, { key: "name", title: "Họ tên", cell: (r) => r.full_name || "–" }, { key: "email", title: "Email", cell: (r) => r.email ?? "–" }, { key: "role", title: "Vai trò", cell: (r) => <Badge tone={r.role === "ADMIN" ? "primary" : "neutral"}>{r.role === "ADMIN" ? "Quản trị viên" : "Chuyên viên phân tích"}</Badge> },
        { key: "active", title: "Trạng thái", cell: (r) => <Badge tone={!r.is_active ? "danger" : r.is_approved ? "success" : "warning"}>{!r.is_active ? "Đã khóa" : r.is_approved ? "Hoạt động" : "Chờ phê duyệt"}</Badge> }, { key: "last", title: "Đăng nhập gần nhất", cell: (r) => dateTime(r.last_login_at) },
        { key: "act", title: "", fixed: true, cell: (r) => <span className="flex justify-end gap-1">{r.is_active && !r.is_approved && <Button size="sm" busy={approve.isPending && approve.variables.id === r.id} onClick={() => approve.mutate(r)}><Check />Phê duyệt</Button>}<Button size="sm" variant="ghost" onClick={() => setEdit(r)}><Pencil />Sửa</Button><Button size="sm" variant="ghost" disabled={r.id === me.id} onClick={() => setReset(r)} aria-label="Đặt lại mật khẩu" title="Đặt lại mật khẩu"><KeyRound />Mật khẩu</Button></span> }]} />
      {edit && <UserForm user={edit === "new" ? null : edit} onClose={() => setEdit(null)} onTemp={setTemp} />}
      <Confirm open={reset !== null} onOpenChange={(o) => { if (!o) setReset(null) }} title={`Đặt lại mật khẩu của ${reset?.username ?? ""}?`} confirm="Đặt lại mật khẩu" busy={doReset.isPending} onConfirm={() => doReset.mutate()}>Mật khẩu cũ hết hiệu lực và mọi phiên của người này bị đăng xuất. Hệ thống tạo một mật khẩu tạm.</Confirm>
      <Modal open={temp !== null} onOpenChange={(o) => { if (!o) setTemp(null) }} title="Mật khẩu tạm" footer={<Button onClick={() => setTemp(null)}>Tôi đã lưu mật khẩu</Button>}>
        <p>Gửi mật khẩu này cho <b>{temp?.user.username}</b> qua kênh an toàn. Mật khẩu chỉ hiện một lần và phải đổi khi đăng nhập.</p>
        <div className="mt-3 flex items-center gap-2 rounded-md border bg-bg px-3 py-2"><code className="flex-1 text-base break-all" data-testid="temp-password">{temp?.temporary_password}</code><Button size="sm" variant="outline" onClick={() => { void navigator.clipboard.writeText(temp?.temporary_password ?? "").then(() => toast.success("Đã sao chép")) }}><Copy />Sao chép</Button></div>
      </Modal>
    </>
  )
}
