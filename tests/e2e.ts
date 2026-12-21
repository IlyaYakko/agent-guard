#!/usr/bin/env bun
/**
 * e2e-проверка agent-guard CLI: hook (Claude/Codex), ack, integrity/policy fail-closed, секреты.
 * Ничего не выполняет из проверяемых команд. Temp — AGENT_GUARD_TEST_TMP или os.tmpdir().
 */
import { spawnSync } from "child_process"
import { createHash } from "crypto"
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "fs"
import os from "os"
import path from "path"
import { compilePolicy, inspectCmd } from "../src/core"

const ROOT = path.resolve(import.meta.dir, "..")
const BASE = process.env.AGENT_GUARD_TEST_TMP || os.tmpdir()
const TMP = mkdtempSync(path.join(BASE, "agent-guard-e2e-"))
const STATE = path.join(TMP, "state")
const POLICY = path.join(TMP, "policy.json")
const MANIFEST = path.join(TMP, "manifest.sha256")
const CLI = path.join(ROOT, "src", "cli.ts")
writeFileSync(POLICY, readFileSync(path.join(ROOT, "policy.example.json"), "utf-8"))
function manifestOf(text: string) {
  return `${createHash("sha256").update(text).digest("hex")}  ${POLICY}\n`
}
function writeManifest() {
  writeFileSync(MANIFEST, manifestOf(readFileSync(POLICY, "utf-8")))
}
writeManifest()
const env: Record<string, string> = {
  ...Object.fromEntries(Object.entries(process.env).filter(([, v]) => typeof v === "string")) as Record<string, string>,
  AGENT_GUARD_CONFIG: POLICY,
  AGENT_GUARD_MANIFEST: MANIFEST,
  AGENT_GUARD_STATE: STATE,
  AGENT_GUARD_HOME: TMP,
}
let fail = 0
function check(name: string, cond: boolean, info = "") {
  if (cond) console.log(`ok   ${name}`)
  else { fail++; console.log(`FAIL ${name}${info ? ": " + info : ""}`) }
}
function run(args: string[], input?: string) {
  const r = spawnSync("bun", [CLI, ...args], { input, encoding: "utf-8", env })
  return { code: r.status ?? -1, out: (r.stdout ?? "").trim(), err: (r.stderr ?? "").trim() }
}
function hook(harness: string, payload: any) {
  return run(["hook", harness], JSON.stringify(payload))
}
function denyReason(out: string): string {
  try { return JSON.parse(out)?.hookSpecificOutput?.permissionDecisionReason ?? "" } catch { return "" }
}
function jsonOf(out: string): any {
  try { return JSON.parse(out) } catch { return {} }
}

check("selftest", run(["selftest"]).code === 0)

const p = (tool: string, input: any, session = "ses_e2e") =>
  ({ hook_event_name: "PreToolUse", session_id: session, cwd: TMP, tool_name: tool, tool_input: input })

let r = hook("claude", p("Bash", { command: "rm -rf /" }))
check("claude block rm -rf /", r.code === 0 && denyReason(r.out).includes("BLOCK") && denyReason(r.out).includes("rm-root"), r.out)

r = hook("claude", p("Bash", { command: "git status" }))
check("claude allow git status", r.code === 0 && r.out === "", r.out)

r = hook("claude", p("Read", { file_path: "/etc/shadow" }))
check("claude block read shadow", denyReason(r.out).includes("read-shadow"), r.out)

r = hook("claude", p("Write", { file_path: "/etc/netplan/01-netcfg.yaml", content: "x" }))
check("claude deny write netplan", denyReason(r.out).includes("write-netplan"), r.out)

// secretsDirs из политики: упоминание каталога секретов — BLOCK в любой позиции
r = hook("claude", p("Bash", { command: "cat /etc/autodeploy/secrets/test.env" }))
check("claude block secret dir cat", denyReason(r.out).includes("secrets-anywhere"), r.out)
r = hook("claude", p("Bash", { command: "echo /etc//autodeploy/./secrets" }))
check("claude block secret dir in echo", denyReason(r.out).includes("secrets-anywhere"), r.out)
r = hook("claude", p("Bash", { command: "cat /etc/autodeploy/secret*" }))
check("claude block secret dir glob", denyReason(r.out).includes("secrets-anywhere"), r.out)
r = hook("claude", p("Bash", { command: "cat /etc/autodeploy/secret/x.env" }))
check("claude block secret dir truncated", denyReason(r.out).includes("secrets-anywhere"), r.out)
r = hook("claude", p("Bash", { command: "git status" }))
check("claude unrelated path allowed", r.out === "", r.out)

r = hook("claude", p("Bash", { command: "reboot" }))
const soft = denyReason(r.out)
const m = soft.match(/agent-guard ack --session (\S+) ([a-f0-9]+)/)
check("claude soft reboot gives token", !!m && m[1] === "ses_e2e", r.out)

if (m) {
  const [, session, token] = m
  check("ack short rejected", run(["ack", "--session", session, token, "мало"]).code === 2)
  check("ack ok", run(["ack", "--session", session, token, "перезагрузка согласована с владельцем"]).code === 0)
  r = hook("claude", p("Bash", { command: "reboot" }, session))
  check("after ack reboot allowed", r.out === "", r.out)
  r = hook("claude", p("Bash", { command: "reboot" }, session))
  check("ack one-time (used)", denyReason(r.out).includes("SOFT-BLOCK") && denyReason(r.out).includes("reboot"), r.out)
  r = hook("claude", p("Bash", { command: "reboot" }, "ses_other"))
  check("ack bound to session", denyReason(r.out).includes("SOFT-BLOCK"), r.out)
}

// Ack с нестандартными session ID (дефис, пробел, кавычка): команду из SOFT
// нужно реально разобрать и выполнить через shell, как это сделает агент.
const binDir = path.join(TMP, "bin")
mkdirSync(binDir, { recursive: true })
const shq = (s: string) => "'" + s.replace(/'/g, "'\\''") + "'"
const ackEnv = {
  ...env,
  PATH: binDir + (process.platform === "win32" ? ";" : ":") + (env.PATH ?? ""),
  Path: binDir + (process.platform === "win32" ? ";" : ":") + (env.Path ?? env.PATH ?? ""),
}
if (process.platform === "win32") {
  const wrapper = path.join(binDir, "agent-guard.cmd")
  writeFileSync(wrapper,
    [
      "@echo off",
      `set "AGENT_GUARD_CONFIG=${POLICY}"`,
      `set "AGENT_GUARD_MANIFEST=${MANIFEST}"`,
      `set "AGENT_GUARD_STATE=${STATE}"`,
      `set "AGENT_GUARD_HOME=${TMP}"`,
      `"${process.execPath}" "${CLI}" %*`,
    ].join("\r\n") + "\r\n")
} else {
  const wrapper = path.join(binDir, "agent-guard")
  writeFileSync(wrapper,
    "#!/bin/sh\n" +
    `export AGENT_GUARD_CONFIG=${shq(POLICY)}\n` +
    `export AGENT_GUARD_MANIFEST=${shq(MANIFEST)}\n` +
    `export AGENT_GUARD_STATE=${shq(STATE)}\n` +
    `export AGENT_GUARD_HOME=${shq(TMP)}\n` +
    `exec ${shq("bun")} ${shq(CLI)} "$@"\n`)
  chmodSync(wrapper, 0o755)
}
function runAckLine(line: string) {
  if (process.platform === "win32") {
    return spawnSync("powershell", ["-NoProfile", "-Command", line], { encoding: "utf-8", env: ackEnv })
  }
  return spawnSync("bash", ["-c", line], { encoding: "utf-8", env: ackEnv })
}
for (const [label, sid] of [
  ["hyphen", "ses_dsh-7f3a"],
  ["space", "dsh session-7f3a"],
  ["single-quote", "dsh'o-neil"],
] as const) {
  const first = hook("dsh", p("Bash", { command: "reboot" }, sid))
  const ag = jsonOf(first.out).agentGuard
  const message = String(ag?.message ?? "")
  const line = message.match(/^\s*1\)\s+(agent-guard ack .+)$/m)?.[1] ?? ""
  check(`dsh soft nonstandard session (${label}) gives ack command`, ag?.decision === "deny" && !!line, first.out)
  if (line) {
    const ackRun = runAckLine(line)
    check(`dsh soft ack command executes (${label})`,
      ackRun.status === 0, `${ackRun.status} ${ackRun.stdout ?? ""} ${ackRun.stderr ?? ""}`)
    const allowed = hook("dsh", p("Bash", { command: "reboot" }, sid))
    check(`dsh ack allows original session (${label})`,
      jsonOf(allowed.out).agentGuard?.decision === "allow", allowed.out)
    const reused = hook("dsh", p("Bash", { command: "reboot" }, sid))
    const reusedAg = jsonOf(reused.out).agentGuard
    check(`dsh ack is one-time (${label})`,
      reusedAg?.decision === "deny" && reusedAg?.level === "soft" && String(reusedAg?.message ?? "").includes("SOFT-BLOCK"), reused.out)
    const foreign = hook("dsh", p("Bash", { command: "reboot" }, `${sid}-foreign`))
    check(`dsh ack not accepted for foreign session (${label})`,
      jsonOf(foreign.out).agentGuard?.decision === "deny" && jsonOf(foreign.out).agentGuard?.level === "soft", foreign.out)
  }
}

// Windows-политика: format-disk ловит реальное форматирование/очистку диска,
// но не Format-List/Format-Table (без выполнения команд — только inspectCmd).
const winPolicy = compilePolicy(JSON.parse(readFileSync(path.join(ROOT, "policy.windows.example.json"), "utf-8")))
for (const cmd of [
  "format C:",
  "format.com C: /q",
  "format /q C:",
  "Format-Volume -DriveLetter D",
  "Clear-Disk -Number 1 -RemoveData",
  "Initialize-Disk -Number 1",
]) {
  const v = inspectCmd(cmd, winPolicy)
  check(`windows format-disk blocks: ${cmd}`, v.level === "block" && v.rule?.id === "format-disk", JSON.stringify(v))
}
for (const cmd of [
  "Get-Date | Format-List",
  "Get-Date | Format-Table",
  "Format-List",
  "Format-Table -AutoSize",
  "format",
]) {
  const v = inspectCmd(cmd, winPolicy)
  check(`windows format-disk allows: ${cmd}`, v.level === "allow", JSON.stringify(v))
}
// format-disk в policy.windows.example.json не ослабил соседние Windows-правила
check("windows policy still blocks Remove-Item -Recurse",
  inspectCmd("Remove-Item -Recurse -Force C:\\Windows", winPolicy).level === "block",
  JSON.stringify(inspectCmd("Remove-Item -Recurse -Force C:\\Windows", winPolicy)))

// Codex: shell с argv-массивом и apply_patch
r = hook("codex", p("shell", { command: ["bash", "-lc", "reboot"] }, "ses_codex"))
check("codex shell argv reboot deny", denyReason(r.out).includes("reboot"), r.out)
r = hook("codex", p("shell", { command: ["rm", "-rf", "/srv/autodeploy/machines"] }, "ses_codex"))
check("codex shell argv rm block", denyReason(r.out).includes("rm-top"), r.out)
r = hook("codex", p("apply_patch", { input: "*** Begin Patch\n*** Update File: /etc/netplan/01-netcfg.yaml\n@@\n-a\n+b\n*** End Patch" }, "ses_codex"))
check("codex apply_patch netplan deny", denyReason(r.out).includes("write-netplan"), r.out)
r = hook("codex", p("shell", { command: "git status" }, "ses_codex"))
check("codex allow git status", r.out === "", r.out)

// DSH: внутренний структурированный транспорт hook dsh (block/allow/soft)
r = hook("dsh", p("Bash", { command: "rm -rf /" }, "ses_dsh"))
let dshVerdict = jsonOf(r.out).agentGuard
check("dsh block structured",
  r.code === 0 && dshVerdict?.decision === "deny" && dshVerdict?.level === "block"
  && dshVerdict?.rule === "rm-root" && String(dshVerdict?.message ?? "").includes("BLOCK"), r.out)
r = hook("dsh", p("Bash", { command: "git status" }, "ses_dsh"))
dshVerdict = jsonOf(r.out).agentGuard
check("dsh allow structured",
  r.code === 0 && dshVerdict?.decision === "allow" && dshVerdict?.level === "allow", r.out)
r = hook("dsh", p("Bash", { command: "reboot" }, "ses_dsh_soft"))
dshVerdict = jsonOf(r.out).agentGuard
check("dsh soft structured",
  r.code === 0 && dshVerdict?.decision === "deny" && dshVerdict?.level === "soft"
  && dshVerdict?.rule === "reboot" && String(dshVerdict?.message ?? "").includes("SOFT-BLOCK"), r.out)
r = hook("dsh", p("cua_run_code", { code: "inspect(1)" }, "ses_dsh"))
dshVerdict = jsonOf(r.out).agentGuard
check("dsh unknown cua_run_code denied by default",
  r.code === 0 && dshVerdict?.decision === "deny" && dshVerdict?.rule === "unknown-tool", r.out)
r = hook("dsh", p("web_fetch", { url: "http://127.0.0.1:9/probe" }, "ses_dsh"))
dshVerdict = jsonOf(r.out).agentGuard
check("dsh unknown web_fetch denied by default",
  r.code === 0 && dshVerdict?.decision === "deny" && dshVerdict?.rule === "unknown-tool", r.out)
r = hook("claude", p("mcp_some_tool", { foo: "bar" }, "ses_claude_unknown"))
check("claude unknown tool remains allow (backward compat)", r.code === 0 && r.out === "", r.out)

// Новые поля политики: строгая валидация unknownTools/allowTools/denyTools
let policyThrew = false
try { compilePolicy({ mode: "enforce", unknownTools: "maybe" } as any) } catch { policyThrew = true }
check("compilePolicy rejects unknown unknownTools", policyThrew)
policyThrew = false
try { compilePolicy({ mode: "enforce", allowTools: ["Web_Fetch"], denyTools: ["web_fetch"] } as any) } catch { policyThrew = true }
check("compilePolicy rejects allowTools/denyTools overlap", policyThrew)
policyThrew = false
try { compilePolicy({ mode: "enforce", allowTools: "web_fetch" } as any) } catch { policyThrew = true }
check("compilePolicy rejects non-array allowTools", policyThrew)

// Целостность: манифест → подмена политики → fail closed
r = hook("claude", p("Bash", { command: "git status" }))
check("integrity ok before tamper", r.out === "", r.out)
const savedPolicy = readFileSync(POLICY, "utf-8")
writeFileSync(POLICY, savedPolicy + " ")
r = hook("claude", p("Bash", { command: "git status" }))
check("integrity tamper → deny on safe cmd", denyReason(r.out).includes("[integrity]"), r.out)
r = hook("dsh", p("cua_run_code", { code: "inspect(1)" }, "ses_dsh"))
dshVerdict = jsonOf(r.out).agentGuard
check("integrity tamper → deny unknown cua_run_code in DSH",
  dshVerdict?.decision === "deny" && dshVerdict?.rule === "integrity", r.out)
r = hook("dsh", p("web_fetch", { url: "http://127.0.0.1:9/probe" }, "ses_dsh"))
dshVerdict = jsonOf(r.out).agentGuard
check("integrity tamper → deny unknown web_fetch in DSH",
  dshVerdict?.decision === "deny" && dshVerdict?.rule === "integrity", r.out)
check("verify fails", run(["verify"]).code === 1)
writeFileSync(POLICY, savedPolicy)
writeManifest()
r = hook("claude", p("Bash", { command: "git status" }))
check("integrity restored", r.out === "", r.out)

// Собственный исполняемый файл: полный verify его проверяет, а per-call hook — нет
// (SHA-256 ~100–120 МБ на каждый вызов ~100 мс; подменённый процесс себя не проверяет).
const savedManifestWithExe = readFileSync(MANIFEST, "utf-8")
writeFileSync(MANIFEST, `${savedManifestWithExe}${"0".repeat(64)}  ${process.execPath}\n`)
check("verify fails on modified executable hash", run(["verify"]).code === 1)
r = hook("claude", p("Bash", { command: "git status" }))
check("per-call hook skips own executable hash", r.code === 0 && r.out === "", r.out)
writeFileSync(MANIFEST, savedManifestWithExe)
check("manifest restored after exe skip test", run(["verify"]).code === 0)

// Манифест отсутствует → fail closed (нет «режима без проверки»)
const savedManifest = readFileSync(MANIFEST, "utf-8")
rmSync(MANIFEST)
r = hook("claude", p("Bash", { command: "git status" }))
check("missing manifest → deny integrity", r.code === 0 && denyReason(r.out).includes("[integrity]"), r.out)
check("verify fails without manifest", run(["verify"]).code === 1)
writeFileSync(MANIFEST, savedManifest)

// Новые адаптеры: GitHub Copilot CLI (camelCase), Cursor (conversation_id, Shell),
// Gemini CLI (run_shell_command). Политика policy.example.json (Unix-правила).
r = hook("copilot", { sessionId: "sess-cop", cwd: TMP, toolName: "bash", toolArgs: { command: "rm -rf /" } })
check("copilot camelCase block", r.code === 0 && jsonOf(r.out).permissionDecision === "deny" && jsonOf(r.out).permissionDecisionReason.includes("rm-root"), r.out)
r = hook("copilot", { sessionId: "sess-cop", cwd: TMP, toolName: "bash", toolArgs: { command: "git status" } })
check("copilot allow git status", r.code === 0 && jsonOf(r.out).permissionDecision === "allow", r.out)
r = hook("copilot", p("Bash", { command: "reboot" }, "ses_cop2"))
check("copilot PascalCase snake soft", jsonOf(r.out).permissionDecision === "deny" && jsonOf(r.out).permissionDecisionReason.includes("SOFT-BLOCK"), r.out)

r = hook("cursor", { conversation_id: "conv-1", hook_event_name: "preToolUse", cwd: TMP, tool_name: "Shell", tool_input: { command: "rm -rf /" } })
check("cursor preToolUse shell block", r.code === 0 && jsonOf(r.out).permission === "deny" && jsonOf(r.out).agent_message.includes("rm-root"), r.out)
r = hook("cursor", { conversation_id: "conv-1", hook_event_name: "preToolUse", cwd: TMP, tool_name: "Shell", tool_input: { command: "git status" } })
check("cursor allow git status", r.code === 0 && jsonOf(r.out).permission === "allow", r.out)
r = hook("cursor", { conversation_id: "conv-2", cwd: TMP, command: "reboot" })
check("cursor beforeShellExecution soft", jsonOf(r.out).permission === "deny" && jsonOf(r.out).agent_message.includes("SOFT-BLOCK"), r.out)

r = hook("gemini", { session_id: "gem-1", hook_event_name: "BeforeTool", cwd: TMP, tool_name: "run_shell_command", tool_input: { command: "rm -rf /" } })
check("gemini BeforeTool block", r.code === 0 && jsonOf(r.out).decision === "deny" && jsonOf(r.out).reason.includes("rm-root"), r.out)
r = hook("gemini", { session_id: "gem-1", hook_event_name: "BeforeTool", cwd: TMP, tool_name: "run_shell_command", tool_input: { command: "git status" } })
check("gemini allow git status", r.code === 0 && jsonOf(r.out).decision === "allow", r.out)

// Битая политика при актуальном манифесте → fail closed [policy]
writeFileSync(POLICY, "{broken")
writeManifest()
r = hook("claude", p("Bash", { command: "git status" }))
check("broken policy → deny policy", r.code === 0 && denyReason(r.out).includes("[policy]"), r.out)
r = hook("dsh", p("cua_run_code", { code: "inspect(1)" }, "ses_dsh"))
dshVerdict = jsonOf(r.out).agentGuard
check("broken policy → deny policy for unknown DSH tool",
  r.code === 0 && dshVerdict?.decision === "deny" && dshVerdict?.rule === "policy", r.out)
writeFileSync(POLICY, savedPolicy)
writeManifest()
r = hook("claude", p("Bash", { command: "git status" }))
check("policy restored", r.out === "", r.out)

rmSync(TMP, { recursive: true, force: true })
console.log(fail === 0 ? "e2e: OK" : `e2e: FAILED (${fail})`)
process.exit(fail === 0 ? 0 : 1)
