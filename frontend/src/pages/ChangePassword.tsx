import { Navigate } from "react-router"
import { PasswordForm } from "@/components/PasswordForm"
import { Button, Card } from "@/components/ui"
import { useAuth, useUser } from "@/lib/auth"

export default function ChangePassword() {
  const { logout } = useAuth()
  if (!useUser().must_change_password) return <Navigate to="/" replace />
  return <main className="mx-auto max-w-md px-4 py-16"><Card title="Đặt mật khẩu mới" desc="Bạn đang dùng mật khẩu tạm. Hãy đổi mật khẩu trước khi tiếp tục." actions={<Button size="sm" variant="ghost" onClick={() => void logout()}>Đăng xuất</Button>}><PasswordForm /></Card></main>
}
