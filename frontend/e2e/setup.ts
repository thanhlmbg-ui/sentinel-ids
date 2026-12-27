import { execFileSync, spawn } from "node:child_process"
import { mkdtempSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { join, resolve } from "node:path"

export default async function setup() {
  const backend = resolve(import.meta.dirname, "../../backend")
  const py = join(backend, ".venv/Scripts/python.exe")
  const dir = mkdtempSync(join(tmpdir(), "sentinel_e2e_"))
  const env = { ...process.env, SENTINEL_STORAGE_DIR: dir, SENTINEL_PORT: "8010", PYTHONIOENCODING: "utf-8" }
  const run = (...a: string[]) => execFileSync(py, a, { cwd: backend, env, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] })
  run("-m", "app.cli", "init-db")
  process.env.E2E_ADMIN_TEMP = /: (\S+)\s*$/.exec(run("-m", "app.cli", "create-admin", "--generate"))![1]
  run("tests/make_e2e_files.py", dir)
  process.env.E2E_FILES = join(dir, "e2e"); process.env.E2E_STORAGE = dir
  const srv = spawn(py, ["-m", "app"], { cwd: backend, env, stdio: ["ignore", "ignore", "inherit"] })
  for (let i = 0; ; i++) {
    try { if ((await fetch("http://127.0.0.1:8010/api/health")).ok) break } catch { /* chưa sẵn sàng */ }
    if (i > 100) throw new Error("backend E2E không khởi động")
    await new Promise((r) => setTimeout(r, 200))
  }
  return async () => { srv.kill(); await new Promise((r) => setTimeout(r, 1500)); rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 500 }) }
}
