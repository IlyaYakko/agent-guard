/**
 * Тесты нативного DSH-плагина (adapters/dsh): симуляция tools/pre-execute без DSH.
 * Проверяем реальный вызов agent-guard через wrapper, deny/allow для pwsh/write/edit/
 * apply_patch/read, fail-closed (нет бинаря, битая политика, placeholder binPath).
 */
import { chmodSync, mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs"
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

function writePolicy(file: string, mode: "enforce" | "log") {
  writeFileSync(file, JSON.stringify({
    mode,
    block: [{ id: "rm-root", pattern: "^\\s*rm\\s+-rf\\s+/\\s*$", why: "test block" }],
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

  // 1. pwsh: опасная команда → hard deny
  let r = await call("pwsh", { command: "rm -rf /" })
  check("pwsh dangerous command denied",
    r.nextCalled === 0 && r.result?.kind === "deny" && /BLOCK \[rm-root\]/.test(r.result?.reason ?? "")
    && r.result?.info?.code === "AGENT_GUARD_DENIED", JSON.stringify(r))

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

  // 7. неизвестный/MCP-инструмент без опасных полей → allow
  r = await call("mcp_some_tool", { foo: "bar" })
  check("unknown tool without risky args allows", r.nextCalled === 1 && r.result?.kind === "downstream", JSON.stringify(r))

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
} finally {
  rmSync(BASE, { recursive: true, force: true })
}

console.log(`dsh-plugin: ${fail === 0 ? "OK" : `FAILED (${fail})`}`)
process.exit(fail === 0 ? 0 : 1)
