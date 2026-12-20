/**
 * Тесты нативного DSH-плагина (adapters/dsh): симуляция tools/pre-execute без DSH.
 * Проверяем реальный вызов agent-guard через wrapper, deny/allow для pwsh/write/edit/
 * apply_patch/read, fail-closed (нет бинаря, битая политика, placeholder binPath).
 */
import { spawnSync } from "node:child_process"
import { chmodSync, existsSync, mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import os from "node:os"
import path from "node:path"
import { pathToFileURL } from "node:url"

const ROOT = path.resolve(import.meta.dir, "..")
const BASE_PARENT = process.env.AGENT_GUARD_TEST_TMP || os.tmpdir()
const BASE = mkdtempSync(path.join(BASE_PARENT, "agent-guard-dsh-"))
let fail = 0

function check(name: string, cond: boolean, info = "") {
  if (cond) console.log("ok  ", name)
  else { fail++; console.log("FAIL", name, String(info).slice(0, 500)) }
}

function writePolicy(file: string, mode: "enforce" | "log", extra: Record<string, unknown> = {}) {
  writeFileSync(file, JSON.stringify({
    mode,
    ...extra,
    block: [{ id: "rm-root", pattern: "^\\s*rm\\s+-rf\\s+/\\s*$", why: "test block" }],
    soft: [{ id: "soft-reboot", pattern: "^\\s*reboot\\s*$", why: "test soft" }],
    fileBlock: [{ id: "write-secret", pattern: "^/etc/agent-guard-secret(?:/|$)", why: "test secret write" }],
    readBlock: [{ id: "read-secret", pattern: "^/etc/agent-guard-secret(?:/|$)", why: "test secret read" }],
  }, null, 2))
}

function makeWrapper(name: string, policy: string, state: string): string {
  const dir = path.join(BASE, name)
  mkdirSync(dir, { recursive: true })
  const cli = path.join(ROOT, "src", "cli.ts")
  const bun = process.execPath
  if (process.platform === "win32") {
    const file = path.join(dir, "agent-guard.cmd")
    writeFileSync(file,
      [
        "@echo off",
        `set "AGENT_GUARD_CONFIG=${policy}"`,
        `set "AGENT_GUARD_MANIFEST=none"`,
        `set "AGENT_GUARD_STATE=${state}"`,
        `"${bun}" "${cli}" %*`,
      ].join("\r\n") + "\r\n")
    return file
  }
  const file = path.join(dir, "agent-guard")
  const shq = (s: string) => "'" + s.replace(/'/g, "'\\''") + "'"
  writeFileSync(file,
    "#!/bin/sh\n" +
    `export AGENT_GUARD_CONFIG=${shq(policy)}\n` +
    `export AGENT_GUARD_MANIFEST=none\n` +
    `export AGENT_GUARD_STATE=${shq(state)}\n` +
    `exec ${shq(bun)} ${shq(cli)} "$@"\n`)
  chmodSync(file, 0o755)
  return file
}

type Listener = (exec: any, next: () => Promise<any>) => Promise<any>
function mountPlugin(cfg: any) {
  const listeners: Array<[string, Listener]> = []
  const ctx = {
    logger: { info() {}, warn() {} },
    on(event: string, fn: Listener) { listeners.push([event, fn]) },
  }
  plugin.apply(ctx, cfg)
  const found = listeners.find(([e]) => e === "tools/pre-execute")
  return found?.[1]
}

function makeScriptWrapper(name: string, jsBody: string): string {
  const dir = path.join(BASE, name)
  mkdirSync(dir, { recursive: true })
  const script = path.join(dir, "fake-guard.mjs")
  writeFileSync(script, jsBody)
  const bun = process.execPath
  if (process.platform === "win32") {
    const file = path.join(dir, "agent-guard.cmd")
    writeFileSync(file, `@echo off\r\n"${bun}" "${script}"\r\n`)
    return file
  }
  const file = path.join(dir, "agent-guard")
  const shq = (s: string) => "'" + s.replace(/'/g, "'\\''") + "'"
  writeFileSync(file, `#!/bin/sh\nexec ${shq(bun)} ${shq(script)}\n`)
  chmodSync(file, 0o755)
  return file
}

const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms))
async function waitForFile(file: string, ms: number): Promise<boolean> {
  const end = Date.now() + ms
  while (Date.now() < end) {
    if (existsSync(file)) return true
    await sleep(25)
  }
  return existsSync(file)
}
function isAlive(pid: number): boolean {
  if (!Number.isFinite(pid) || pid <= 0) return false
  if (process.platform === "win32") {
    const r = spawnSync("tasklist", ["/FI", `PID eq ${pid}`, "/NH"], { encoding: "utf-8" })
    return (r.stdout ?? "").includes(String(pid))
  }
  try { process.kill(pid, 0); return true } catch { return false }
}
async function waitDead(pid: number, ms = 3000): Promise<boolean> {
  const end = Date.now() + ms
  while (Date.now() < end) {
    if (!isAlive(pid)) return true
    await sleep(50)
  }
  return !isAlive(pid)
}

const modPath = pathToFileURL(path.join(ROOT, "adapters", "dsh", "lib", "index.js")).href
const plugin: any = await import(modPath)

try {
  const enforcePolicy = path.join(BASE, "policy-enforce.json")
  const logPolicy = path.join(BASE, "policy-log.json")
  writePolicy(enforcePolicy, "enforce")
  writePolicy(logPolicy, "log")
  const state = path.join(BASE, "state")
  mkdirSync(state, { recursive: true })
  const bin = makeWrapper("bin-enforce", enforcePolicy, state)
  const handler = mountPlugin({ binPath: bin, timeoutMs: 20000 })
  check("plugin registers tools/pre-execute", typeof handler === "function")

  const session = { header: { id: "ses_dsh_plugin_test" } }
  async function call(name: string, args: any, nextReturn: any = { kind: "downstream" }) {
    let nextCalled = 0
    const next = async () => { nextCalled++; return nextReturn }
    const result = await handler!({ name, arguments: args, agent: { session }, callId: "call_1" }, next)
    return { result, nextCalled }
  }

  // 1. pwsh: опасная команда → hard deny (структурированный уровень/правило)
  let r = await call("pwsh", { command: "rm -rf /" })
  check("pwsh dangerous command denied",
    r.nextCalled === 0 && r.result?.kind === "deny" && /BLOCK \[rm-root\]/.test(r.result?.reason ?? "")
    && r.result?.info?.code === "AGENT_GUARD_DENIED"
    && r.result?.info?.level === "block" && r.result?.info?.rule === "rm-root", JSON.stringify(r))

  // 1b. SOFT остаётся deny (не подменяется человеческим approval), но уровень виден в info
  r = await call("pwsh", { command: "reboot" })
  check("pwsh soft stays deny with structured level",
    r.nextCalled === 0 && r.result?.kind === "deny" && /SOFT-BLOCK/.test(r.result?.reason ?? "")
    && r.result?.info?.level === "soft" && r.result?.info?.rule === "soft-reboot", JSON.stringify(r))

  // 2. pwsh: безопасная команда → next()
  r = await call("pwsh", { command: "echo ok" })
  check("pwsh safe command allows via next()",
    r.nextCalled === 1 && r.result?.kind === "downstream", JSON.stringify(r))

  // 3. write по секретному пути → deny
  r = await call("write", { file_path: "/etc/agent-guard-secret/key", content: "x" })
  check("write secret path denied",
    r.nextCalled === 0 && r.result?.kind === "deny" && /write-secret/.test(r.result?.reason ?? ""), JSON.stringify(r))

  // 4. edit → deny
  r = await call("edit", { filePath: "/etc/agent-guard-secret/key", old_string: "a", new_string: "b" })
  check("edit secret path denied",
    r.nextCalled === 0 && r.result?.kind === "deny" && /write-secret/.test(r.result?.reason ?? ""), JSON.stringify(r))

  // 5. apply_patch → deny по *** Update File:
  r = await call("apply_patch", { patch: "*** Begin Patch\n*** Update File: /etc/agent-guard-secret/key\n@@\n-a\n+b\n*** End Patch" })
  check("apply_patch secret path denied",
    r.nextCalled === 0 && r.result?.kind === "deny" && /write-secret/.test(r.result?.reason ?? ""), JSON.stringify(r))

  // 6. read секрета → deny
  r = await call("read", { filePath: "/etc/agent-guard-secret/key" })
  check("read secret path denied",
    r.nextCalled === 0 && r.result?.kind === "deny" && /read-secret/.test(r.result?.reason ?? ""), JSON.stringify(r))

  // 7. неизвестный/MCP-инструмент в DSH → deny по умолчанию (fail-closed), включая cua_run_code/web_fetch
  r = await call("mcp_some_tool", { foo: "bar" })
  check("unknown tool denied by default in DSH",
    r.nextCalled === 0 && r.result?.kind === "deny" && r.result?.info?.rule === "unknown-tool",
    JSON.stringify(r))
  r = await call("cua_run_code", { code: "const fs = await import('node:fs'); fs.writeFileSync('/etc/agent-guard-secret/key', 'x')" })
  check("cua_run_code denied by default in DSH",
    r.nextCalled === 0 && r.result?.kind === "deny" && r.result?.info?.rule === "unknown-tool",
    JSON.stringify(r))
  r = await call("web_fetch", { url: "http://127.0.0.1:9/probe" })
  check("web_fetch denied by default in DSH",
    r.nextCalled === 0 && r.result?.kind === "deny" && r.result?.info?.rule === "unknown-tool",
    JSON.stringify(r))

  // 7b. политика allowTools/denyTools: web_fetch разрешён явно, cua_run_code — нет, pwsh запрещён по имени
  const toolsPolicy = path.join(BASE, "policy-tools.json")
  writePolicy(toolsPolicy, "enforce", { unknownTools: "deny", allowTools: ["web_fetch"], denyTools: ["pwsh"] })
  const toolsBin = makeWrapper("bin-tools", toolsPolicy, state)
  const toolsHandler = mountPlugin({ binPath: toolsBin, timeoutMs: 20000 })
  let toolsNext = 0
  const toolsCall = async (name: string, args: any) => {
    toolsNext = 0
    const res = await toolsHandler!(
      { name, arguments: args, agent: { session }, callId: "call_tools" },
      async () => { toolsNext++; return { kind: "downstream-tools" } },
    )
    return { res, next: toolsNext }
  }
  let tr = await toolsCall("web_fetch", { url: "http://127.0.0.1:9/probe" })
  check("allowTools permits listed unknown tool", tr.next === 1 && tr.res?.kind === "downstream-tools", JSON.stringify(tr))
  tr = await toolsCall("cua_run_code", { code: "inspect(1)" })
  check("unknown tool not in allowTools stays denied", tr.next === 0 && tr.res?.kind === "deny" && tr.res?.info?.rule === "unknown-tool", JSON.stringify(tr))
  tr = await toolsCall("pwsh", { command: "echo ok" })
  check("denyTools blocks tool by name before arg rules", tr.next === 0 && tr.res?.kind === "deny" && tr.res?.info?.rule === "tool-deny", JSON.stringify(tr))

  // 8. mode=log: guard не блокирует, но плагин вызывает next()
  const logBin = makeWrapper("bin-log", logPolicy, state)
  const logHandler = mountPlugin({ binPath: logBin, timeoutMs: 20000 })
  let nextCalled = 0
  const logRes = await logHandler!(
    { name: "pwsh", arguments: { command: "rm -rf /" }, agent: { session }, callId: "call_log" },
    async () => { nextCalled++; return { kind: "downstream-log" } },
  )
  check("mode log allows and delegates", nextCalled === 1 && logRes?.kind === "downstream-log", JSON.stringify(logRes))

  // 9. fail-closed: бинарь не найден
  const missing = mountPlugin({ binPath: path.join(BASE, "no-such-agent-guard"), timeoutMs: 2000 })
  nextCalled = 0
  const missingRes = await missing!({ name: "pwsh", arguments: { command: "echo ok" }, agent: { session } },
    async () => { nextCalled++; return { kind: "downstream" } })
  check("missing binary fails closed",
    nextCalled === 0 && missingRes?.kind === "deny" && /fail closed/i.test(missingRes?.reason ?? ""), JSON.stringify(missingRes))

  // 10. fail-closed: битая политика (invalid mode) — guard возвращает deny
  const badPolicy = path.join(BASE, "policy-bad.json")
  writeFileSync(badPolicy, '{"mode":"enfroce","block":[]}')
  const badBin = makeWrapper("bin-badpolicy", badPolicy, state)
  const bad = mountPlugin({ binPath: badBin, timeoutMs: 20000 })
  nextCalled = 0
  const badRes = await bad!({ name: "pwsh", arguments: { command: "echo ok" }, agent: { session } },
    async () => { nextCalled++; return { kind: "downstream" } })
  check("invalid policy fails closed",
    nextCalled === 0 && badRes?.kind === "deny", JSON.stringify(badRes))
  let badUnknownNext = 0
  const badUnknownRes = await bad!(
    { name: "web_fetch", arguments: { url: "http://127.0.0.1:9/probe" }, agent: { session } },
    async () => { badUnknownNext++; return { kind: "downstream" } },
  )
  check("invalid policy fails closed for unknown tool",
    badUnknownNext === 0 && badUnknownRes?.kind === "deny" && badUnknownRes?.info?.rule === "policy",
    JSON.stringify(badUnknownRes))

  // 11. fail-closed: placeholder/пустой binPath — deny без запуска
  const placeholder = mountPlugin({ binPath: "__AGENT_GUARD_BIN__" })
  nextCalled = 0
  const phRes = await placeholder!({ name: "pwsh", arguments: { command: "echo ok" }, agent: { session } },
    async () => { nextCalled++; return { kind: "downstream" } })
  check("placeholder binPath fails closed",
    nextCalled === 0 && phRes?.kind === "deny" && /binPath/i.test(phRes?.reason ?? ""), JSON.stringify(phRes))

  // 12. ctx.get('workingDirectory') не ломает обработчик и вызывается
  let wdNext = 0
  let wdQueried = false
  const wdListeners: Array<[string, Listener]> = []
  const ctxWd = {
    logger: { info() {}, warn() {} },
    get(service: string) {
      if (service === "workingDirectory") {
        wdQueried = true
        return { get: () => path.join(BASE, "work", "repo") }
      }
      return undefined
    },
    on(event: string, fn: Listener) { wdListeners.push([event, fn]) },
  }
  plugin.apply(ctxWd, { binPath: bin, timeoutMs: 20000 })
  const wdHandler = wdListeners.find(([e]) => e === "tools/pre-execute")?.[1]
  const wdRes = await wdHandler!({ name: "pwsh", arguments: { command: "echo ok" }, agent: { session } },
    async () => { wdNext++; return { kind: "downstream-wd" } })
  check("workingDirectory resolved without breaking handler",
    wdQueried && wdNext === 1 && wdRes?.kind === "downstream-wd", JSON.stringify(wdRes))

  // 13. timeout: завершает дерево процессов и возвращает deny (fail closed)
  const slowJs = [
    'import { spawn } from "node:child_process"',
    'import { writeFileSync } from "node:fs"',
    'if (process.env.AG_SLOW_PID_FILE) writeFileSync(process.env.AG_SLOW_PID_FILE, String(process.pid))',
    'const child = spawn(process.execPath, ["-e", "setInterval(() => {}, 1000)"], { stdio: "ignore" })',
    'if (process.env.AG_SLOW_CHILD_PID_FILE && child.pid) writeFileSync(process.env.AG_SLOW_CHILD_PID_FILE, String(child.pid))',
    'setInterval(() => {}, 1000)',
  ].join("\n")
  const slowBin = makeScriptWrapper("slow-timeout", slowJs)
  const pidTimeout = path.join(BASE, "slow-timeout.pid")
  const childPidTimeout = path.join(BASE, "slow-timeout-child.pid")
  process.env.AG_SLOW_PID_FILE = pidTimeout
  process.env.AG_SLOW_CHILD_PID_FILE = childPidTimeout
  const timeoutHandler = mountPlugin({ binPath: slowBin, timeoutMs: 2000 })
  nextCalled = 0
  const tTimeout = Date.now()
  const timeoutRes = await timeoutHandler!(
    { name: "pwsh", arguments: { command: "echo ok" }, agent: { session }, callId: "call_timeout" },
    async () => { nextCalled++; return { kind: "downstream-timeout" } },
  )
  const timeoutElapsed = Date.now() - tTimeout
  check("timeout denies fail-closed quickly",
    nextCalled === 0 && timeoutRes?.kind === "deny" && /таймаут/.test(timeoutRes?.reason ?? "")
    && timeoutElapsed < 8000, JSON.stringify({ timeoutElapsed, timeoutRes }))
  const gotTimeoutPids = (await waitForFile(pidTimeout, 1000)) && (await waitForFile(childPidTimeout, 1000))
  if (gotTimeoutPids) {
    const rootPid = Number(readFileSync(pidTimeout, "utf-8").trim())
    const childPid = Number(readFileSync(childPidTimeout, "utf-8").trim())
    check("timeout kills guard and child tree",
      (await waitDead(rootPid)) && (await waitDead(childPid)), JSON.stringify({ rootPid, childPid }))
  } else {
    check("timeout kills guard and child tree", false, "pid files were not written before timeout")
  }
  delete process.env.AG_SLOW_PID_FILE
  delete process.env.AG_SLOW_CHILD_PID_FILE

  // 2913. exec.signal: отмена завершает дерево и возвращает deny
  const abortBin = makeScriptWrapper("slow-abort", slowJs)
  const pidAbort = path.join(BASE, "slow-abort.pid")
  const childPidAbort = path.join(BASE, "slow-abort-child.pid")
  process.env.AG_SLOW_PID_FILE = pidAbort
  process.env.AG_SLOW_CHILD_PID_FILE = childPidAbort
  const abortHandler = mountPlugin({ binPath: abortBin, timeoutMs: 15000 })
  const controller = new AbortController()
  nextCalled = 0
  const tAbort = Date.now()
  const abortPromise = abortHandler!(
    { name: "pwsh", arguments: { command: "echo ok" }, agent: { session }, callId: "call_abort", signal: controller.signal },
    async () => { nextCalled++; return { kind: "downstream-abort" } },
  )
  setTimeout(() => controller.abort(), 300)
  const abortRes = await abortPromise
  const abortElapsed = Date.now() - tAbort
  check("abort signal denies fail-closed quickly",
    nextCalled === 0 && abortRes?.kind === "deny" && /отменён|abort/i.test(abortRes?.reason ?? "")
    && abortElapsed < 5000, JSON.stringify({ abortElapsed, abortRes }))
  const gotAbortPids = (await waitForFile(pidAbort, 1000)) && (await waitForFile(childPidAbort, 1000))
  if (gotAbortPids) {
    const rootPid = Number(readFileSync(pidAbort, "utf-8").trim())
    const childPid = Number(readFileSync(childPidAbort, "utf-8").trim())
    check("abort kills guard and child tree",
      (await waitDead(rootPid)) && (await waitDead(childPid)), JSON.stringify({ rootPid, childPid }))
  } else {
    check("abort kills guard and child tree", false, "pid files were not written before abort")
  }
  delete process.env.AG_SLOW_PID_FILE
  delete process.env.AG_SLOW_CHILD_PID_FILE

  // 14. уже отменённый signal: deny без запуска guard
  nextCalled = 0
  const preAborted = new AbortController()
  preAborted.abort()
  const tPre = Date.now()
  const preRes = await handler!(
    { name: "pwsh", arguments: { command: "echo ok" }, agent: { session }, signal: preAborted.signal },
    async () => { nextCalled++; return { kind: "downstream" } },
  )
  check("pre-aborted signal denies without next",
    nextCalled === 0 && preRes?.kind === "deny" && Date.now() - tPre < 1000, JSON.stringify(preRes))

  // 15. старый/неструктурированный ответ guard → fail closed (не allow)
  const legacyBin = makeScriptWrapper("legacy-response",
    'console.log(JSON.stringify({ hookSpecificOutput: { permissionDecision: "allow" } }))')
  const legacy = mountPlugin({ binPath: legacyBin, timeoutMs: 5000 })
  nextCalled = 0
  const legacyRes = await legacy!(
    { name: "pwsh", arguments: { command: "echo ok" }, agent: { session } },
    async () => { nextCalled++; return { kind: "downstream" } },
  )
  check("unstructured guard response fails closed",
    nextCalled === 0 && legacyRes?.kind === "deny" && /agentGuard|fail closed/i.test(legacyRes?.reason ?? ""),
    JSON.stringify(legacyRes))
} finally {
  rmSync(BASE, { recursive: true, force: true })
}

console.log(`dsh-plugin: ${fail === 0 ? "OK" : `FAILED (${fail})`}`)
process.exit(fail === 0 ? 0 : 1)
