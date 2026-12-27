import "@testing-library/jest-dom/vitest"
import { cleanup, configure } from "@testing-library/react"
import { afterEach } from "vitest"
configure({ asyncUtilTimeout: 10_000 }) // trang nạp theo yêu cầu, lần đầu phải biên dịch ECharts
afterEach(() => { cleanup(); localStorage.clear() })
class RO { observe() {} unobserve() {} disconnect() {} }
globalThis.ResizeObserver ??= RO as unknown as typeof ResizeObserver
Element.prototype.scrollIntoView ??= () => {}
Element.prototype.hasPointerCapture ??= () => false
