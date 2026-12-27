import { describe, expect, it, vi } from "vitest"
import { api, ApiError, session, setCsrf, url } from "@/lib/api"
import { bytes, duration, num, pct, progress, proto, score, seconds } from "@/lib/format"
import { layout } from "@/pages/Ips"

describe("định dạng", () => {
  it("giá trị thiếu hiện gạch ngang, không thành 0", () => { for (const f of [num, pct, score, bytes, duration, seconds]) expect(f(null)).toBe("–"); expect(proto(null)).toBe("–") })
  it("đơn vị", () => { expect(num(8129)).toBe("8.129"); expect(bytes(5671696)).toBe("5,41 MB"); expect(duration(47)).toBe("47 µs"); expect(duration(120_000_000)).toBe("120 giây"); expect(pct(0.9986)).toMatch(/99,86\s?%/); expect(proto(6)).toBe("TCP") })
})
describe("tiến độ là số thật", () => {
  const j = (status: string, d: number | null = null, t: number | null = null, f: string | null = null) => progress({ status, done_units: d, total_units: t, failed_stage: f } as Parameters<typeof progress>[0])
  it("chỉ tăng theo giai đoạn và số flow đã xử lý", () => { expect(j("QUEUED")).toBe(0); expect(j("VALIDATING")).toBe(0); expect(j("PREDICTING")).toBe(71); expect(j("PREDICTING", 50, 100)).toBe(78); expect(j("PREDICTING", 50)).toBe(71); expect(j("COMPLETED")).toBe(100) })
  it("thất bại dừng ở giai đoạn lỗi", () => expect(j("FAILED", null, null, "EXTRACTING")).toBe(28))
})
describe("api", () => {
  it("bỏ tham số rỗng, giữ 0", () => expect(url("/x", { a: "", b: null, c: 0, d: "a b", e: false })).toBe("/api/x?c=0&d=a+b"))
  it("gửi CSRF khi ghi, không gửi khi đọc; báo hết phiên", async () => {
    const f = vi.fn(async () => new Response(JSON.stringify({ code: "UNAUTHENTICATED", message: "hết hạn" }), { status: 401 })); vi.stubGlobal("fetch", f); setCsrf("tok"); session.onExpired = vi.fn()
    await expect(api.post("/a", {})).rejects.toMatchObject({ code: "UNAUTHENTICATED", status: 401 }); await expect(api.get("/a")).rejects.toBeInstanceOf(ApiError); expect(session.onExpired).toHaveBeenCalledTimes(2)
    const h = (i: number) => (f.mock.calls as unknown as [string, RequestInit][])[i]![1].headers as Record<string, string>; expect(h(0)["X-CSRF-Token"]).toBe("tok"); expect(h(1)["X-CSRF-Token"]).toBeUndefined()
  })
  it("mất mạng có mã lỗi riêng", async () => { vi.stubGlobal("fetch", vi.fn(async () => { throw new TypeError("x") })); await expect(api.get("/a")).rejects.toMatchObject({ code: "NETWORK" }) })
})
it("sơ đồ IP có tọa độ hữu hạn, không chồng nút", () => {
  const nodes = Array.from({ length: 60 }, (_, i) => ({ ip: `10.0.0.${i}`, flows: 1 })), p = layout({ nodes, links: nodes.slice(1).map((n) => ({ source: "10.0.0.0", target: n.ip, flows: 1, attack_flows: 0 })), truncated: false })
  expect(p.every((q) => Number.isFinite(q.x + q.y))).toBe(true); for (let i = 0; i < 60; i++) for (let k = 0; k < i; k++) expect(Math.hypot(p[i]!.x - p[k]!.x, p[i]!.y - p[k]!.y)).toBeGreaterThan(3)
})
