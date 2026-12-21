#!/usr/bin/env node
/**
 * Замер задержки `agent-guard hook dsh` (p50/p95) на готовом бинарнике:
 * запуск процесса, полный манифест (exe + policy), без exe, без проверки (none), verify.
 *
 * Запуск:
 *   bun scripts/bench-hook.mjs --bin dist/agent-guard-linux-x64 --runs 30
 *   bun scripts/bench-hook.mjs --bin "$env:LOCALAPPDATA\agent-guard\bin\agent-guard-core.exe" --policy policy.windows.example.json
 *
 * Временные policy/state/manifest создаются в AGENT_GUARD_BENCH_TMP (или os.tmpdir());
 * установленные файлы не изменяются. payload — `git status` (allow в примерных политиках).
 */
import { spawn } from "node:child_process"
import { createHash } from "node:crypto"
import fs from "node:fs"
import os from "node:os"
import path from "node:path"
import { fileURLToPath } from "node:url"

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..")
const isWin = process.platform === "win32"

function arg(name) {
  const i = process.argv.indexOf(name)
  return i >= 0 && process.argv[i + 1] ? process.argv[i + 1] : ""
}
function num(name, def) {
  const n = Number(arg(name))
  return Number.isFinite(n) && n > 0 ? Math.floor(n) : def
}

const defaultBin = isWin
  ? [path.join(process.env.LOCALAPPDATA || "", "agent-guard", "bin", "agent-guard-core.exe")]
  : [
      "/opt/agent-guard/bin/agent-guard",
      path.join(ROOT, "dist", "agent-guard-linux-x64"),
      path.join(ROOT, "dist", "agent-guard-linux-arm64"),
      path.join(ROOT, "dist", "agent-guard-darwin-arm64"),
      path.join(ROOT, "dist", "agent-guard-darwin-x64"),
    ]
const bin = path.resolve(arg("--bin") || process.env.AGENT_GUARD_BENCH_BIN || defaultBin.find((f) => fs.existsSync(f)) || "")
if (!bin || !fs.existsSync(bin)) {
  console.error("bench: не найден бинарник; укажи --bin PATH или AGENT_GUARD_BENCH_BIN")
  process.exit(2)
}
const policySrc = path.resolve(
  arg("--policy") || path.join(ROOT, isWin ? "policy.windows.example.json" : "policy.example.json"),
)
if (!fs.existsSync(policySrc)) {
  console.error(`bench: нет политики ${policySrc}`)
  process.exit(2)
}
const runs = num("--runs", 30)
const warm = Math.min(num("--warm", 3), runs)
const tmpBase = process.env.AGENT_GUARD_BENCH_TMP || process.env.AGENT_GUARD_TEST_TMP || os.tmpdir()
const TMP = fs.mkdtempSync(path.join(tmpBase, "agent-guard-bench-"))
const POLICY = path.join(TMP, "policy.json")
const STATE = path.join(TMP, "state")
const MANIFEST_FULL = path.join(TMP, "manifest-full.sha256")
const MANIFEST_NOEXE = path.join(TMP, "manifest-noexe.sha256")
const sha = (file) => createHash("sha256").update(fs.readFileSync(file)).digest("hex")

function pct(sorted, p) {
  const k = (sorted.length - 1) * p
  const f = Math.floor(k)
  const c = Math.min(f + 1, sorted.length - 1)
  return sorted[f] + (sorted[c] - sorted[f]) * (k - f)
}

function once(args, stdin, env) {
  return new Promise((resolve) => {
    const t0 = process.hrtime.bigint()
    let child
    try {
      child = spawn(bin, args, { stdio: ["pipe", "pipe", "pipe"], windowsHide: true, env })
    } catch (e) {
      resolve({ ms: 0, out: "", err: String(e?.message ?? e), code: -1 })
      return
    }
    let out = ""
    let err = ""
    child.stdout.on("data", (c) => { out += c.toString("utf8") })
    child.stderr.on("data", (c) => { err += c.toString("utf8") })
    child.on("error", (e) => resolve({ ms: Number(process.hrtime.bigint() - t0) / 1e6, out, err: err + e.message, code: -1 }))
    child.on("close", (code) => resolve({ ms: Number(process.hrtime.bigint() - t0) / 1e6, out: out.trim(), err: err.trim(), code }))
    if (stdin) child.stdin.end(stdin)
    else child.stdin.end()
  })
}

const payload = Buffer.from(JSON.stringify({
  hook_event_name: "PreToolUse",
  tool_name: isWin ? "pwsh" : "Bash",
  tool_input: { command: "git status" },
  session_id: "bench",
}))

async function bench(label, args, manifest, stdin, n = runs, w = warm, expectAllow = true) {
  const env = { ...process.env, AGENT_GUARD_CONFIG: POLICY, AGENT_GUARD_STATE: STATE }
  if (manifest === undefined) delete env.AGENT_GUARD_MANIFEST
  else env.AGENT_GUARD_MANIFEST = manifest
  for (let i = 0; i < w; i++) await once(args, stdin, env)
  const times = []
  let last = null
  for (let i = 0; i < n; i++) {
    last = await once(args, stdin, env)
    times.push(last.ms)
  }
  times.sort((a, b) => a - b)
  let ok = last.code === 0
  if (expectAllow) {
    try { ok = ok && JSON.parse(last.out)?.agentGuard?.decision === "allow" } catch { ok = false }
  }
  const out = (last.out || "").replace(/\s+/g, " ").slice(0, 90)
  console.log(
    `${label.padEnd(26)} n=${String(n).padEnd(2)} min=${times[0].toFixed(1)} p50=${pct(times, 0.5).toFixed(1)} ` +
    `p95=${pct(times, 0.95).toFixed(1)} max=${times[times.length - 1].toFixed(1)} ms` + (ok ? "" : `  !FAIL out=${out} err=${last.err}`),
  )
  return ok
}

let failed = 0
try {
  fs.copyFileSync(policySrc, POLICY)
  fs.mkdirSync(STATE, { recursive: true })
  fs.writeFileSync(MANIFEST_FULL, `${sha(bin)}  ${bin}\n${sha(POLICY)}  ${POLICY}\n`, "ascii")
  fs.writeFileSync(MANIFEST_NOEXE, `${sha(POLICY)}  ${POLICY}\n`, "ascii")

  console.log(`bench: bin=${bin} policy=${policySrc} tmp=${TMP}`)
  if (!(await bench("startup (version)", ["version"], undefined, null, runs, warm, false))) failed++
  if (!(await bench("hook full manifest", ["hook", "dsh"], MANIFEST_FULL, payload))) failed++
  if (!(await bench("hook no-exe manifest", ["hook", "dsh"], MANIFEST_NOEXE, payload))) failed++
  if (!(await bench("hook manifest=none", ["hook", "dsh"], "none", payload))) failed++
  if (!(await bench("verify full manifest", ["verify"], MANIFEST_FULL, null, Math.min(5, runs), 1, false))) failed++
} finally {
  try { fs.rmSync(TMP, { recursive: true, force: true }) } catch { /* ignore */ }
}
process.exit(failed ? 1 : 0)
