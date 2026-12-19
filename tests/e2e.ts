#!/usr/bin/env bun
/**
 * e2e-проверка agent-guard CLI: hook (Claude/Codex), ack, integrity.
 * Ничего не выполняет из проверяемых команд. Temp — AGENT_GUARD_TEST_TMP или os.tmpdir().
 */
import { spawnSync } from "child_process"
import { createHash } from "crypto"
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "fs"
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
const env: Record<string, string> = {
  ...Object.fromEntries(Object.entries(process.env).filter(([, v]) => typeof v === "string")) as Record<string, string>,
  AGENT_GUARD_CONFIG: POLICY,
  AGENT_GUARD_MANIFEST: path.join(TMP, "absent.manifest"),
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

// Целостность: манифест → подмена политики → fail closed
const hash = createHash("sha256").update(readFileSync(POLICY)).digest("hex")
writeFileSync(MANIFEST, `${hash}  ${POLICY}\n`)
env.AGENT_GUARD_MANIFEST = MANIFEST
r = hook("claude", p("Bash", { command: "git status" }))
check("integrity ok before tamper", r.out === "", r.out)
const saved = readFileSync(POLICY, "utf-8")
writeFileSync(POLICY, saved + " ")
r = hook("claude", p("Bash", { command: "git status" }))
check("integrity tamper → deny on safe cmd", denyReason(r.out).includes("[integrity]"), r.out)
check("verify fails", run(["verify"]).code === 1)
writeFileSync(POLICY, saved)
r = hook("claude", p("Bash", { command: "git status" }))
check("integrity restored", r.out === "", r.out)

rmSync(TMP, { recursive: true, force: true })
console.log(fail === 0 ? "e2e: OK" : `e2e: FAILED (${fail})`)
process.exit(fail === 0 ? 0 : 1)
