import { analyze, done, expect, fits, login, readyUser, repo, SCREENS, settle, shots, test } from "./base"
const U = "e2e.resp"
test("1920, 768 và 390 px không tràn ngang; menu di động", async ({ page, browser }) => {
  test.setTimeout(150_000); await readyUser(U); await login(page, U); await analyze(page, repo("demo/synthetic_portscan.pcap")); await done(page)
  const state = await page.context().storageState()
  await Promise.all(([[1920, 1080], [768, 1024], [390, 844]] as const).map(async ([width, height]) => {
    const c = await browser.newContext({ storageState: state, viewport: { width, height }, locale: "vi-VN" }); const p = await c.newPage(); const errs: string[] = []; p.on("pageerror", (e) => errs.push(e.message))
    for (const [u, n] of SCREENS) { await p.goto(u); await expect(p.getByRole("heading", { level: 1 })).toBeVisible(); await settle(p); await fits(p, `${n} ${width}`); if (n === "01-dashboard" || (width === 390 && n === "05-alerts")) await p.screenshot({ path: `${shots}/${n}-${width}.png` }) }
    if (width === 390) { await p.getByRole("button", { name: "Mở menu" }).click(); await p.getByRole("dialog").getByRole("link", { name: "Lịch sử phân tích" }).click(); await expect(p.getByRole("heading", { name: "Lịch sử phân tích" })).toBeVisible() }
    expect(errs).toEqual([]); await c.close()
  }))
})
