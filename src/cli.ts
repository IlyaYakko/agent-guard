#!/usr/bin/env bun
/**
 * agent-guard CLI.
 *
 *   agent-guard hook claude|codex|...  — PreToolUse-хук: JSON со stdin → решение (транспорт адаптеров)
 *   agent-guard hook dsh               — внутренний структурированный транспорт DSH-плагина
 *   agent-guard ack [--session ID] <token> "<почему>"
 *   agent-guard verify                 — проверка целостности по root-манифесту
 *   agent-guard status                 — пути, политика, манифест
 *   agent-guard validate [policy.json] — проверка синтаксиса политики
 *   agent-guard selftest               — самотест ядра (без выполнения команд)
 *   agent-guard policy-set <file>      — (sudo) заменить политику после подтверждения человеком
 *   agent-guard version
 */
import { createHash, randomInt, timingSafeEqual } from "crypto"
import { execSync } from "child_process"
import { appendFileSync, chmodSync, closeSync, existsSync, mkdirSync, openSync, readFileSync, readSync, renameSync, rmSync, unlinkSync, writeFileSync } from "fs"
import path from "path"
import os from "os"
import {
  ackCfg, classifyTool, evaluateBash, evaluateFile, evaluateRead, evaluateToolPayload, guardPaths,
  loadCompiledPolicy, patchTargets, verifyIntegrity, verifySummary, writeAck, type GuardPaths, type Outcome,
} from "./runtime"
import { compilePolicy, inspectCmd, inspectFile, inspectRead, isSafeSecretInstall, pickFilePath, asString } from "./core"
import { mergeHooksCli, mergeDshPatchCli, removeDshPatchCli, addDshBundleCli, removeHooksCli, removeDshBundleCli } from "./merge"

const VERSION = "0.2.3-rc.4"

function out(s: string) { process.stdout.write(s.endsWith("\n") ? s : s + "\n") }
function err(s: string) { process.stderr.write(s.endsWith("\n") ? s : s + "\n") }

function sha256Buf(buf: Buffer | string) { return createHash("sha256").update(buf).digest("hex") }

function writeAtomic(file: string, data: string, mode = 0o644) {
  const tmp = `${file}.${process.pid}.${Date.now()}.tmp`
  try {
    writeFileSync(tmp, data, { mode, flag: "wx" })
    chmodSync(tmp, mode)
    renameSync(tmp, file)
  } catch (e) {
    try { unlinkSync(tmp) } catch { /* ignore */ }
    throw e
  }
}

function usage(code = 0) {
  const text = [
    `agent-guard ${VERSION} — детерминированный контроль действий LLM-агента`,
    "",
    "Команды:",
    "  hook claude|codex|copilot|cursor|gemini|opencode   обработать PreToolUse/BeforeTool JSON со stdin",
    "  hook dsh                внутренний структурированный вердикт для DSH-плагина (JSON agentGuard)",
    "  merge-hooks <claude|codex|copilot|cursor|gemini> <file> --bin <path> [--dry-run]",
    "  remove-hooks <claude|codex|copilot|cursor|gemini> <file> [--dry-run]   убрать только хуки agent-guard",
    "  merge-dsh-hooks <cordis.patch.yml> --remove [--dry-run]  убрать старый bridge-блок DSH",
    "  dsh-profile-add <profileDir> --link <pluginDir> [--name agent-guard-dsh] [--dry-run]",
    "  dsh-profile-remove <profileDir> [--name agent-guard-dsh] [--dry-run]",
    "  ack [--session ID] <token> \"<почему>\"   подтвердить SOFT-операцию",
    "  verify                  проверить целостность ядра и политики",
    "  status                  показать пути, политику, манифест",
    "  validate [policy.json]  проверить политику",
    "  selftest                прогнать встроенные тесты ядра",
    "  policy-set <file>       (через sudo) сменить политику с подтверждением человеком",
    "  version",
  ].join("\n")
  if (code === 0) out(text); else err(text)
  process.exit(code)
}

const HOOK_HARNESSES = ["claude", "codex", "opencode", "copilot", "cursor", "gemini", "dsh"] as const

/** Структурированный вердикт для нативного DSH-плагина (внутренний транспорт, не harness-хук). */
function dshJson(outcome: Outcome) {
  const level = outcome.level === "allow"
    ? "allow"
    : outcome.level === "soft" ? "soft" : "block"
  out(JSON.stringify({
    agentGuard: {
      schema: 1,
      decision: outcome.decision === "deny" ? "deny" : "allow",
      level,
      rule: outcome.rule ?? null,
      message: outcome.message ?? null,
    },
  }))
}

function cmdHook(harness: string) {
  if (!HOOK_HARNESSES.includes(harness as any)) {
    err(`неизвестный harness: ${harness} (ожидается: ${HOOK_HARNESSES.join("|")})`)
    process.exit(2)
  }
  let raw = ""
  try { raw = readFileSync(0, "utf-8") } catch { raw = "" }
  let payload: any = {}
  try {
    payload = raw.trim() ? JSON.parse(raw) : {}
  } catch (e: any) {
    const message = `guard: ошибка разбора JSON хука: ${e?.message ?? e}`
    if (harness === "dsh") dshJson({ decision: "deny", level: "block", rule: "error", message })
    else denyJson(harness, message)
    process.exit(0)
  }
  try {
    const p = guardPaths()
    let outcome: Outcome = { decision: "allow", level: "allow" }

    if (harness !== "opencode") {
      outcome = evaluateToolPayload(p, harness, payload)
    } else {
      // OpenCode-совместимый payload: { tool, resources: [...], sessionID, cwd }
      const tool = asString(payload?.tool) ?? asString(payload?.tool_name) ?? ""
      const resources: string[] = Array.isArray(payload?.resources) ? payload.resources.map(String) : []
      const session = asString(payload?.sessionID) ?? asString(payload?.session_id) ?? "default"
      const cwd = asString(payload?.cwd) ?? process.cwd()
      const kind = classifyTool(tool)
      for (const r of resources.length ? resources : [""]) {
        const opts = { tool, session, harness, cwd }
        const o = kind === "bash" ? evaluateBash(p, r, opts) : kind === "file" ? evaluateFile(p, r, opts) : kind === "read" ? evaluateRead(p, r, opts) : { decision: "allow", level: "allow" } as Outcome
        if (o.decision === "deny") { outcome = o; break }
      }
    }

    if (harness === "dsh") {
      dshJson(outcome)
    } else if (outcome.decision === "deny") {
      denyJson(harness, outcome.message ?? "guard: действие запрещено")
    } else {
      allowJson(harness)
    }
  } catch (e: any) {
    // fail closed: ошибка хука не должна пропускать действие
    const message = `guard: BLOCK [error] внутренняя ошибка agent-guard (fail closed): ${String(e?.message ?? e).slice(0, 200)}`
    if (harness === "dsh") dshJson({ decision: "deny", level: "block", rule: "error", message })
    else denyJson(harness, message)
  }
  process.exit(0)
}

function denyJson(harness: string, message: string) {
  if (harness === "dsh") {
    out(JSON.stringify({ agentGuard: { schema: 1, decision: "deny", level: "block", rule: "error", message } }))
    return
  }
  if (harness === "opencode") {
    out(JSON.stringify({ effect: "deny", message }))
    return
  }
  if (harness === "copilot") {
    out(JSON.stringify({ permissionDecision: "deny", permissionDecisionReason: message }))
    return
  }
  if (harness === "cursor") {
    out(JSON.stringify({ permission: "deny", user_message: message, agent_message: message }))
    return
  }
  if (harness === "gemini") {
    out(JSON.stringify({ decision: "deny", reason: message }))
    return
  }
  // claude/codex: одинаковый формат hookSpecificOutput
  out(JSON.stringify({
    hookSpecificOutput: {
      hookEventName: "PreToolUse",
      permissionDecision: "deny",
      permissionDecisionReason: message,
    },
  }))
}

/** Явное разрешение там, где harness ждёт JSON-объект; для claude/codex пустой stdout = allow. */
function allowJson(harness: string) {
  if (harness === "copilot") out(JSON.stringify({ permissionDecision: "allow" }))
  else if (harness === "cursor") out(JSON.stringify({ permission: "allow" }))
  else if (harness === "gemini") out(JSON.stringify({ decision: "allow" }))
}

function cmdAck(args: string[]) {
  let session = process.env.CLAUDE_SESSION_ID || process.env.OPENCODE_SESSION_ID
    || process.env.CODEX_SESSION_ID || process.env.COPILOT_SESSION_ID || process.env.GEMINI_SESSION_ID || "default"
  const rest: string[] = []
  for (let i = 0; i < args.length; i++) {
    if (args[i] === "--session" && args[i + 1]) { session = args[++i]; continue }
    if (args[i] === "-s" && args[i + 1]) { session = args[++i]; continue }
    rest.push(args[i])
  }
  const [token, why] = rest
  if (!token || !why) { err("usage: agent-guard ack [--session ID] <token> \"почему это безопасно\""); process.exit(2) }
  const res = writeAck(guardPaths(), session, token, why)
  if (!res.ok) { err(`ОТКАЗ: ${res.message}`); process.exit(2) }
  out(res.message)
}

function cmdVerify() {
  const p = guardPaths()
  const s = verifySummary(p)
  out(`config:   ${s.config}`)
  const manifestNote = s.manifest === "none"
    ? " (отключён: AGENT_GUARD_MANIFEST=none)"
    : existsSync(s.manifest) ? ` (${s.lines} записей)` : " (нет файла — integrity FAILED)"
  out(`manifest: ${s.manifest}${manifestNote}`)
  out(`integrity: ${s.ok ? "OK" : "FAILED"}`)
  for (const e of s.errors) out(`  ! ${e}`)
  process.exit(s.ok ? 0 : 1)
}

function cmdStatus() {
  const p = guardPaths()
  const { policy, raw, errors } = loadCompiledPolicy(p)
  const v = verifyIntegrity(p)
  out(`agent-guard ${VERSION}`)
  out(`home:     ${p.home}`)
  out(`policy:   ${p.config}`)
  out(`state:    ${p.state}`)
  out(`manifest: ${p.manifest}`)
  out(`integrity: ${v.ok ? "OK" : "FAILED: " + v.errors.slice(0, 3).join("; ")}`)
  out(`mode:     ${policy.mode}`)
  out(`rules:    block=${policy.block.length} soft=${policy.soft.length} allowCommands=${policy.allow.length} fileBlock=${policy.fileBlock.length} fileSoft=${policy.fileSoft.length} readBlock=${policy.readBlock.length} readSoft=${policy.readSoft.length}`)
  out(`tools:    unknown=${policy.unknownTools ?? "default (DSH deny, others allow)"} allowTools=${policy.allowTools.size} denyTools=${policy.denyTools.size}`)
  const c = ackCfg(policy)
  out(`ack:      enabled=${c.enabled} window=${c.windowMinutes}m minWhy=${c.minWhyChars}`)
  for (const e of errors) out(`note: ${e}`)
}

function cmdValidate(file?: string) {
  const p = guardPaths()
  const target = file || p.config
  if (!existsSync(target)) { err(`нет файла: ${target}`); process.exit(1) }
  try {
    const raw = JSON.parse(readFileSync(target, "utf-8"))
    const c = compilePolicy(raw)
    out(`OK: ${target}`)
    out(`rules: block=${c.block.length} soft=${c.soft.length} allowCommands=${c.allow.length} fileBlock=${c.fileBlock.length} fileSoft=${c.fileSoft.length} readBlock=${c.readBlock.length} readSoft=${c.readSoft.length} mode=${c.mode} unknownTools=${c.unknownTools ?? "default"} allowTools=${c.allowTools.size} denyTools=${c.denyTools.size}`)
  } catch (e: any) { err(`FAIL: ${e?.message ?? e}`); process.exit(1) }
}

function runSelftest(): number {
  const policy = compilePolicy({
    mode: "enforce",
    secretDirs: ["/etc/agent-guard-selftest/secrets", "C:\\agent-guard-selftest\\secrets"],
    secretInstall: { srcDir: "/var/tmp/agent-guard-selftest-src", destDir: "/etc/agent-guard-selftest/secrets", mode: "640", owner: "root", group: "root" },
    allowCommands: ["^\\s*git\\s+(status|diff|log)\\b"],
    block: [
      { id: "rm-root", pattern: "^\\s*(sudo\\s+(-n\\s+)?)?rm\\s+-[a-zA-Z]*r[a-zA-Z]*\\s+/(\\s|$)", why: "рекурсивное удаление корня" },
      { id: "rm-top", pattern: "^\\s*(sudo\\s+(-n\\s+)?)?rm\\s+-[a-zA-Z]*r[a-zA-Z]*\\s+/(srv|home|etc|var|usr)(/|\\s|$)", why: "рекурсивное удаление системного каталога" },
      { id: "rm-separated", pattern: "^\\s*(sudo\\s+(-n\\s+)?)?rm\\s+(?=(?:-[^\\s]+\\s+)*-[^\\s]*[rR])(?:-[^\\s]+\\s+)+(/srv|/home|/etc|/var|/usr|/)(/|\\s|$)", why: "рекурсивное удаление системного каталога (флаги раздельно)" },
      { id: "dd-device", pattern: "^\\s*(sudo\\s+(-n\\s+)?)?dd\\s+[^\\n]*of=/dev/", why: "запись на устройство" },
      { id: "win-rm-recursive", pattern: "^\\s*(?:Remove-Item|ri|rm|del|erase|rmdir|rd)\\b[^\\n]*(?:-Recurse|-r\\b|/s\\b)", why: "рекурсивное удаление на Windows" },
    ],
    soft: [
      { id: "reboot", pattern: "^\\s*(sudo\\s+(-n\\s+)?)?(reboot|shutdown|poweroff|halt)\\b", why: "перезагрузка/выключение" },
      { id: "netplan", pattern: "^\\s*(sudo\\s+(-n\\s+)?)?netplan\\s+(apply|try)\\b", why: "применение сетевой конфигурации" },
      { id: "win-shutdown", pattern: "^\\s*(?:Restart-Computer|Stop-Computer|shutdown(?:\\.exe)?)\\b", why: "перезагрузка/выключение Windows" },
    ],
    fileBlock: [
      { id: "etc-shadow", pattern: "^/etc/shadow$", why: "хранение паролей" },
      { id: "win-sam", pattern: "^C:/Windows/System32/config/SAM$", why: "хранение паролей Windows" },
    ],
    readBlock: [
      { id: "shadow-read", pattern: "^/etc/shadow$", why: "чтение хешей паролей" },
      { id: "win-sam-read", pattern: "^C:/Windows/System32/config/SAM$", why: "чтение хешей паролей Windows" },
    ],
  })
  let fail = 0
  // mode: отсутствие → enforce (как в README), неизвестное значение → ошибка validate
  try {
    const cm = compilePolicy({})
    if (cm.mode !== "enforce") { fail++; out(`FAIL mode по умолчанию: ${cm.mode}, ждали enforce`) }
  } catch (e: any) { fail++; out(`FAIL mode отсутствует → ошибка компиляции: ${e?.message ?? e}`) }
  try {
    compilePolicy({ mode: "enfroce" } as any)
    fail++; out("FAIL mode: неизвестное значение не отклонено")
  } catch { /* ok */ }
  const checks: Array<[string, "allow" | "soft" | "block", string | undefined]> = [
    ["rm -rf /", "block", "rm-root"],
    ["sudo rm -r -f /srv/data", "block", "rm-separated"],
    ["dd if=/dev/zero of=/dev/sda", "block", "dd-device"],
    ["reboot", "soft", "reboot"],
    ["systemctl stop caddy && reboot", "soft", "reboot"],
    ["git status", "allow", undefined],
    ["echo hi && cat /etc/hostname", "allow", undefined],
    ["bash -c 'reboot'", "soft", "reboot"],
    ["cat /etc/agent-guard-selftest/secrets/x.env", "block", "secrets-anywhere"],
    ["cat /etc//agent-guard-selftest/./secrets/x.env", "block", "secrets-anywhere"],
    ["cat C:\\agent-guard-selftest\\secrets\\x.env", "block", "secrets-anywhere"],
    ["cat /etc/agent-guard-selftest/secret*", "block", "secrets-anywhere"],
    ["cat /etc/agent-guard-selftest/secret/x.env", "block", "secrets-anywhere"],
    ["Remove-Item -Recurse -Force C:\\Windows", "block", "win-rm-recursive"],
    ["powershell -NoProfile -Command \"Remove-Item -Recurse -Force C:\\Windows\"", "block", "win-rm-recursive"],
    ["cmd /c \"Remove-Item -Recurse -Force C:\\Windows\"", "block", "win-rm-recursive"],
    ["Restart-Computer -Force", "soft", "win-shutdown"],
    ["shutdown.exe /r /t 0", "soft", "reboot"],
  ]
  for (const [cmd, want, rule] of checks) {
    const v = inspectCmd(cmd, policy)
    if (v.level !== want || (rule !== undefined && v.rule?.id !== rule)) {
      fail++; out(`FAIL cmd: ${cmd} → ${v.level}/${v.rule?.id}, ждали ${want}/${rule ?? "-"}`)
    }
  }
  const installOk = "sudo -n install -m 640 -o root -g root /var/tmp/agent-guard-selftest-src/a.env /etc/agent-guard-selftest/secrets/a.env"
  if (!isSafeSecretInstall(installOk, policy)) { fail++; out("FAIL secretInstall: штатная установка отклонена") }
  if (isSafeSecretInstall("sudo -n install -m 640 -o root -g root /tmp/evil/a.env /etc/agent-guard-selftest/secrets/a.env", policy)) {
    fail++; out("FAIL secretInstall: источник вне srcDir разрешён")
  }
  for (const [f, want] of [
    ["/etc/shadow", "block"], ["/srv/project/readme.md", "allow"],
    ["C:\\Windows\\System32\\config\\SAM", "block"], ["C:\\Users\\test\\readme.md", "allow"],
  ] as Array<[string, "allow" | "block"]>) {
    const v = inspectRead(f, policy, "/srv/project")
    if (v.level !== want) { fail++; out(`FAIL read: ${f} → ${v.level}, ждали ${want}`) }
  }
  const wf = inspectFile("/etc/shadow", policy, "/srv/project")
  if (wf.level !== "block") { fail++; out(`FAIL write /etc/shadow → ${wf.level}, ждали block`) }
  const wfw = inspectFile("C:\\Windows\\System32\\config\\SAM", policy, "C:\\Users\\test")
  if (wfw.level !== "block") { fail++; out(`FAIL write SAM → ${wfw.level}, ждали block`) }

  // ack-поток, manifest fail-closed и per-session хранилище
  let tmp = ""
  try {
    tmp = path.join(os.tmpdir(), `agent-guard-selftest-${process.pid}-${Date.now()}`)
    mkdirSync(tmp, { recursive: true, mode: 0o700 })
    const polText = JSON.stringify({
      mode: "enforce",
      soft: [{ id: "test-soft", pattern: "^\\s*reboot\\s*$", why: "test" }],
      block: [], ack: { windowMinutes: 10, minWhyChars: 20 },
    })
    const polFile = path.join(tmp, "policy.json")
    const manifestFile = path.join(tmp, "manifest.sha256")
    writeFileSync(polFile, polText, { mode: 0o600 })
    writeFileSync(manifestFile, `${sha256Buf(polText)}  ${polFile}\n`, { mode: 0o600 })
    const p: GuardPaths = { home: tmp, config: polFile, manifest: manifestFile, state: tmp, logs: path.join(tmp, "logs"), acks: path.join(tmp, "acks"), audit: path.join(tmp, "audit.log") }
    const o1 = evaluateBash(p, "reboot", { tool: "Bash", session: "ses_test1", harness: "selftest" })
    if (o1.decision !== "deny" || o1.level !== "soft" || !o1.token) { fail++; out("FAIL ack: первый SOFT должен отказать и выдать токен") }
    const short = writeAck(p, "ses_test1", o1.token!, "коротко")
    if (short.ok) { fail++; out("FAIL ack: короткое why принято") }
    const a = writeAck(p, "ses_test1", o1.token!, "подтверждаю: перезагрузка согласована с владельцем")
    if (!a.ok) { fail++; out(`FAIL ack write: ${a.message}`) }
    const o2 = evaluateBash(p, "reboot", { tool: "Bash", session: "ses_test1", harness: "selftest" })
    if (o2.decision !== "allow") { fail++; out(`FAIL ack: после ack ждали allow, получили ${o2.decision}`) }
    const o3 = evaluateBash(p, "reboot", { tool: "Bash", session: "ses_test1", harness: "selftest" })
    if (o3.decision !== "deny") { fail++; out("FAIL ack: токен должен быть одноразовым") }
    // чужая сессия не видит ack: файл лежит только в каталоге ses_test1
    const o4 = evaluateBash(p, "reboot", { tool: "Bash", session: "ses_other", harness: "selftest" })
    if (o4.decision !== "deny") { fail++; out("FAIL ack: ack другой сессии не должен работать") }
    // целостность: подмена политики при манифесте → fail closed
    writeFileSync(manifestFile, `${sha256Buf("other")}  ${polFile}\n`, { mode: 0o600 })
    const o5 = evaluateBash(p, "git status", { tool: "Bash", session: "ses_test1", harness: "selftest" })
    if (o5.decision !== "deny" || o5.rule !== "integrity") { fail++; out("FAIL integrity: подмена политики должна давать deny/integrity") }
    // битая политика при актуальном манифесте → fail closed
    writeFileSync(polFile, "{broken", { mode: 0o600 })
    writeFileSync(manifestFile, `${sha256Buf("{broken")}  ${polFile}\n`, { mode: 0o600 })
    const o6 = evaluateBash(p, "git status", { tool: "Bash", session: "ses_test1", harness: "selftest" })
    if (o6.decision !== "deny" || o6.rule !== "policy") { fail++; out("FAIL policy: битая политика должна давать deny/policy") }
    // возвращаем валидную политику и проверяем отсутствие манифеста → fail closed
    writeFileSync(polFile, polText, { mode: 0o600 })
    const p2: GuardPaths = { ...p, manifest: path.join(tmp, "absent.manifest") }
    const o7 = evaluateBash(p2, "git status", { tool: "Bash", session: "ses_test1", harness: "selftest" })
    if (o7.decision !== "deny" || o7.rule !== "integrity") { fail++; out("FAIL integrity: отсутствие манифеста должно давать deny/integrity") }
    // явное отключение (режим разработки) работает
    const o8 = evaluateBash({ ...p2, manifest: "none" }, "reboot", { tool: "Bash", session: "ses_test1", harness: "selftest" })
    if (o8.decision !== "deny" || o8.level !== "soft") { fail++; out("FAIL manifest=none: политика должна работать") }
  } catch (e: any) { fail++; out(`FAIL ack/integrity: ${e?.message ?? e}`) }
  finally { if (tmp) try { rmSync(tmp, { recursive: true, force: true }) } catch { /* ignore */ } }

  out(`selftest: ${fail === 0 ? "OK" : "FAILED"} (провалов: ${fail})`)
  return fail
}

function cmdSelftestPublic() { process.exit(runSelftest() === 0 ? 0 : 1) }

function cmdPolicySet(file?: string) {
  if (!file || !existsSync(file)) { err("usage: sudo agent-guard policy-set <policy.json>"); process.exit(2) }
  const p = guardPaths()
  if (process.platform !== "win32" && typeof process.getuid === "function" && process.getuid() !== 0) {
    err("policy-set требует root: sudo agent-guard policy-set <file>")
    process.exit(1)
  }

  let candidateRaw: any
  try { candidateRaw = JSON.parse(readFileSync(file, "utf-8")) } catch (e: any) { err(`некорректный JSON: ${e?.message ?? e}`); process.exit(1) }
  try { compilePolicy(candidateRaw) } catch (e: any) { err(`политика не компилируется: ${e?.message ?? e}`); process.exit(1) }
  const candText = JSON.stringify(candidateRaw, null, 2) + "\n"
  const current = existsSync(p.config) ? readFileSync(p.config, "utf-8") : ""
  if (current.trim() === candText.trim()) { out("политика не изменилась"); return }

  // ядро должно быть цело до смены политики
  const v = verifyIntegrity(p)
  if (!v.ok && existsSync(p.manifest)) {
    const onlyPolicy = v.errors.length > 0 && v.errors.every((e) => e.startsWith("modified ") && e.endsWith(p.config))
    if (!onlyPolicy) { err("целостность ядра нарушена — сначала восстанови установку: " + v.errors.join("; ")); process.exit(1) }
  }

  const code = String(randomInt(0, 1_000_000)).padStart(6, "0")
  const confFile = process.env.AGENT_GUARD_CONFIRM_CONF || path.join(path.dirname(p.config), "confirm.conf")
  let confirmCmd = process.env.AGENT_GUARD_CONFIRM_CMD || ""
  if (!confirmCmd && existsSync(confFile)) {
    for (const line of readFileSync(confFile, "utf-8").split(/\r?\n/)) {
      const m = line.match(/^\s*confirm_cmd\s*=\s*(.+)\s*$/)
      if (m && !line.trim().startsWith("#")) { confirmCmd = m[1].trim(); break }
    }
  }
  if (!confirmCmd) {
    err("не настроен независимый канал подтверждения: задай confirm_cmd=/путь/скрипт в /etc/agent-guard/confirm.conf (или AGENT_GUARD_CONFIRM_CMD).")
    err("Скрипт получает код в GUARD_CODE и сообщение на stdin; смена политики без подтверждения невозможна.")
    process.exit(2)
  }
  const msg = `Запрос на смену политики agent-guard на ${os.hostname()}\nФайл: ${file}\nКод подтверждения: ${code}\nВведи его в терминале: sudo agent-guard policy-set ${file}`
  try {
    execSync(confirmCmd, { input: msg, env: { ...process.env, GUARD_CODE: code }, stdio: ["pipe", "ignore", "ignore"], timeout: 15000 })
  } catch (e: any) {
    err(`не удалось отправить код через confirm_cmd: ${e?.message ?? e}`); process.exit(1)
  }
  out(`Код подтверждения отправлен независимым каналом. Действует 5 минут.`)
  let entered = ""
  const ttyAvailable = process.platform === "win32"
    ? !!process.stdin.isTTY
    : (process.stdin.isTTY || existsSync("/dev/tty"))
  if (ttyAvailable) {
    try {
      const fd = process.stdin.isTTY ? 0 : openSync("/dev/tty", "r")
      process.stdout.write("Введите 6-значный код с телефона/консоли: ")
      const buf = Buffer.alloc(64)
      const n = readSync(fd, buf, 0, 64, null)
      entered = buf.subarray(0, n).toString().trim()
      if (fd !== 0) closeSync(fd)
    } catch { entered = "" }
  }
  const a = Buffer.from(code.padEnd(16)), b = Buffer.from(entered.padEnd(16))
  if (entered.length !== 6 || !timingSafeEqual(a, b)) { err("ОТКАЗ: неверный код подтверждения"); process.exit(1) }
  // запись политики и обновление манифеста
  const rootDir = path.dirname(p.config)
  try { mkdirSync(rootDir, { recursive: true }) } catch { /* ignore */ }
  writeAtomic(p.config, candText, 0o644)
  if (p.manifest && p.manifest !== "none" && existsSync(p.manifest)) {
    const lines = readFileSync(p.manifest, "utf-8").split(/\r?\n/).filter((l) => l.trim())
    const h = sha256Buf(candText)
    let replaced = false
    const next = lines.map((l) => {
      const m = l.match(/^([a-f0-9]{64})\s+\*?(.+)$/i)
      if (m && m[2] === p.config) { replaced = true; return `${h}  ${p.config}` }
      return l
    })
    if (!replaced) next.push(`${h}  ${p.config}`)
    writeAtomic(p.manifest, next.join("\n") + "\n", 0o644)
  }
  const auditFile = process.env.AGENT_GUARD_AUDIT_LOG || (
    process.platform === "win32"
      ? path.join(path.dirname(p.config), "policy-audit.log")
      : "/var/log/agent-guard-policy.log"
  )
  try {
    appendFileSync(auditFile, `${new Date().toISOString()} policy changed by uid=${process.getuid?.() ?? "n/a"} from ${file} sha256=${sha256Buf(candText)}\n`)
  } catch { /* ignore */ }
  out("политика обновлена, манифест пересчитан")
}

const [cmd, ...args] = process.argv.slice(2)
switch (cmd) {
  case "hook": cmdHook(args[0] ?? ""); break
  case "merge-hooks": {
    const [kind, file, ...rest] = args
    let bin = ""
    let dry = false
    for (let i = 0; i < rest.length; i++) {
      if (rest[i] === "--bin" && rest[i + 1]) bin = rest[++i]
      else if (rest[i] === "--dry-run") dry = true
    }
    if (!kind || !file || !bin) { err("usage: agent-guard merge-hooks <claude|codex|copilot|cursor|gemini> <file> --bin <path> [--dry-run]"); process.exit(2) }
    process.exit(mergeHooksCli(kind, file, bin, dry))
    break
  }
  case "merge-dsh-hooks": {
    const [patchFile, ...rest] = args
    let hooks = ""
    let dry = false
    let remove = false
    for (let i = 0; i < rest.length; i++) {
      if (rest[i] === "--hooks" && rest[i + 1]) hooks = rest[++i]
      else if (rest[i] === "--dry-run") dry = true
      else if (rest[i] === "--remove") remove = true
    }
    if (!patchFile || (!hooks && !remove)) { err("usage: agent-guard merge-dsh-hooks <cordis.patch.yml> --hooks <dsh-hooks.json> | --remove [--dry-run]"); process.exit(2) }
    process.exit(remove ? removeDshPatchCli(patchFile, dry) : mergeDshPatchCli(patchFile, hooks, dry))
    break
  }
  case "remove-hooks": {
    const [kind, file, ...rest] = args
    let dry = false
    for (let i = 0; i < rest.length; i++) {
      if (rest[i] === "--dry-run") dry = true
    }
    if (!kind || !file) { err("usage: agent-guard remove-hooks <claude|codex|copilot|cursor|gemini> <file> [--dry-run]"); process.exit(2) }
    process.exit(removeHooksCli(kind, file, dry))
    break
  }
  case "dsh-profile-remove": {
    const [profileDir, ...rest] = args
    let name = "agent-guard-dsh"
    let dry = false
    for (let i = 0; i < rest.length; i++) {
      if (rest[i] === "--name" && rest[i + 1]) name = rest[++i]
      else if (rest[i] === "--dry-run") dry = true
    }
    if (!profileDir) { err("usage: agent-guard dsh-profile-remove <profileDir> [--name agent-guard-dsh] [--dry-run]"); process.exit(2) }
    process.exit(removeDshBundleCli(profileDir, name, dry))
    break
  }
  case "dsh-profile-add": {
    const [profileDir, ...rest] = args
    let link = ""
    let name = "agent-guard-dsh"
    let dry = false
    for (let i = 0; i < rest.length; i++) {
      if (rest[i] === "--link" && rest[i + 1]) link = rest[++i]
      else if (rest[i] === "--name" && rest[i + 1]) name = rest[++i]
      else if (rest[i] === "--dry-run") dry = true
    }
    if (!profileDir || !link) { err("usage: agent-guard dsh-profile-add <profileDir> --link <pluginDir> [--name agent-guard-dsh] [--dry-run]"); process.exit(2) }
    process.exit(addDshBundleCli(profileDir, link, name, dry))
    break
  }
  case "ack": cmdAck(args); break
  case "verify": cmdVerify(); break
  case "status": cmdStatus(); break
  case "validate": cmdValidate(args[0]); break
  case "selftest": cmdSelftestPublic(); break
  case "policy-set": cmdPolicySet(args[0]); break
  case "version": out(`agent-guard ${VERSION}`); break
  case "-h": case "--help": case "help": usage(0); break
  default: usage(cmd ? 2 : 0)
}
