#!/usr/bin/env bun
/**
 * e2e-проверка agent-guard CLI: hook (Claude/Codex), ack, integrity/policy fail-closed, секреты.
 * Ничего не выполняет из проверяемых команд. Temp — AGENT_GUARD_TEST_TMP или os.tmpdir().
 */
import { spawnSync } from "child_process"
import { createHash } from "crypto"
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "fs"
import os from "os"
import path from "path"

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

// Целостность: манифест → подмена политики → fail closed
r = hook("claude", p("Bash", { command: "git status" }))
check("integrity ok before tamper", r.out === "", r.out)
const savedPolicy = readFileSync(POLICY, "utf-8")
writeFileSync(POLICY, savedPolicy + " ")
r = hook("claude", p("Bash", { command: "git status" }))
check("integrity tamper → deny on safe cmd", denyReason(r.out).includes("[integrity]"), r.out)
check("verify fails", run(["verify"]).code === 1)
writeFileSync(POLICY, savedPolicy)
writeManifest()
r = hook("claude", p("Bash", { command: "git status" }))
check("integrity restored", r.out === "", r.out)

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
writeFileSync(POLICY, savedPolicy)
writeManifest()
r = hook("claude", p("Bash", { command: "git status" }))
check("policy restored", r.out === "", r.out)

rmSync(TMP, { recursive: true, force: true })
console.log(fail === 0 ? "e2e: OK" : `e2e: FAILED (${fail})`)
process.exit(fail === 0 ? 0 : 1)
