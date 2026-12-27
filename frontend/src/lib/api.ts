import type { FileInfo } from "./types"

export class ApiError extends Error {
  constructor(public status: number, public code: string, message: string, public details: Record<string, unknown> = {}) { super(message); this.name = "ApiError" }
}
export type Params = Record<string, string | number | boolean | null | undefined>
let csrf = ""
export const setCsrf = (t: string) => { csrf = t }
/** AuthProvider đăng ký để xử lý khi phiên hết hạn giữa chừng. */
export const session = { onExpired: () => {} }

export function url(path: string, params?: Params) {
  const q = new URLSearchParams()
  for (const [k, v] of Object.entries(params ?? {})) if (v !== null && v !== undefined && v !== "" && v !== false) q.set(k, String(v))
  const s = q.toString()
  return `/api${path}${s ? `?${s}` : ""}`
}
function toError(status: number, body: unknown) {
  const b = (body ?? {}) as { code?: string; message?: string; details?: Record<string, unknown> }
  if (status === 401 && b.code === "UNAUTHENTICATED") session.onExpired()
  return new ApiError(status, b.code ?? "HTTP_ERROR", b.message ?? `Máy chủ trả lỗi ${status}.`, b.details)
}
async function request<T>(method: string, path: string, opts: { params?: Params; body?: unknown; signal?: AbortSignal } = {}): Promise<T> {
  let r: Response
  try {
    r = await fetch(url(path, opts.params), {
      method, signal: opts.signal, credentials: "same-origin", body: opts.body === undefined ? undefined : JSON.stringify(opts.body),
      headers: { ...(opts.body === undefined ? {} : { "Content-Type": "application/json" }), ...(method === "GET" ? {} : { "X-CSRF-Token": csrf }) },
    })
  } catch (e) {
    if (e instanceof DOMException && e.name === "AbortError") throw e
    throw new ApiError(0, "NETWORK", "Không kết nối được máy chủ. Kiểm tra backend có đang chạy không.")
  }
  if (r.status === 204) return undefined as T
  const body: unknown = await r.json().catch(() => null)
  if (!r.ok) throw toError(r.status, body)
  return body as T
}
export const api = {
  get: <T,>(path: string, params?: Params, signal?: AbortSignal) => request<T>("GET", path, { params, signal }),
  post: <T,>(path: string, body?: unknown) => request<T>("POST", path, { body }),
  put: <T,>(path: string, body: unknown) => request<T>("PUT", path, { body }),
  patch: <T,>(path: string, body: unknown) => request<T>("PATCH", path, { body }),
  del: (path: string) => request<void>("DELETE", path),
}
/** XHR vì fetch chưa báo được tiến độ gửi. */
export function uploadFile(file: File, onProgress: (sent: number, total: number) => void) {
  const x = new XMLHttpRequest()
  const promise = new Promise<FileInfo>((resolve, reject) => {
    x.open("POST", url("/analyses/uploads"))
    x.setRequestHeader("Content-Type", "application/octet-stream")
    x.setRequestHeader("X-CSRF-Token", csrf)
    x.setRequestHeader("X-Filename", encodeURIComponent(file.name))
    x.upload.onprogress = (e) => onProgress(e.loaded, file.size)
    x.onload = () => {
      let body: unknown = null
      try { body = JSON.parse(x.responseText) } catch { /* phản hồi không phải JSON */ }
      if (x.status === 201) resolve(body as FileInfo); else reject(toError(x.status, body))
    }
    x.onerror = () => reject(new ApiError(0, "NETWORK", "Mất kết nối khi tải file lên."))
    x.onabort = () => reject(new ApiError(0, "ABORTED", "Đã hủy tải lên."))
    x.send(file)
  })
  return { promise, abort: () => x.abort() }
}
