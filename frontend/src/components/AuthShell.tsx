import { Eye, EyeOff } from "lucide-react"
import { useState, type ComponentProps, type ReactNode } from "react"
import { ThemeButton } from "./Layout"
import { Input } from "./ui"

/** Khung chung của trang đăng nhập và đăng ký. */
export const AuthShell = ({ children }: { children: ReactNode }) => (
  <main className="relative grid min-h-dvh place-items-center px-4 py-10">
    <div className="absolute top-3 right-3"><ThemeButton /></div>
    <div className="w-full max-w-sm">
      <div className="mb-6 flex items-center gap-3"><img src="/favicon.svg" alt="" className="size-11" /><div><h1 className="text-xl font-semibold">Sentinel IDS</h1><p className="text-muted">Phát hiện truy cập bất thường và cảnh báo tấn công mạng</p></div></div>
      {children}
    </div>
  </main>
)
/** Ô mật khẩu có nút hiện hoặc ẩn. */
export function PasswordInput({ name2 = "mật khẩu", ...p }: ComponentProps<typeof Input> & { name2?: string }) {
  const [show, setShow] = useState(false)
  return <div className="relative"><Input {...p} type={show ? "text" : "password"} className="pr-10" /><button type="button" className="absolute top-0 right-0 grid size-9 place-items-center text-muted hover:text-text" aria-label={`${show ? "Ẩn" : "Hiện"} ${name2}`} onClick={() => setShow(!show)}>{show ? <EyeOff className="size-4" /> : <Eye className="size-4" />}</button></div>
}
