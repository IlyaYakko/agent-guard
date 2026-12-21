/**
 * agent-guard runtime: окружение, проверка целостности, загрузка политики,
 * оценка вызовов, подтверждения и журналы. Без зависимостей от harness —
 * используется адаптерами OpenCode / Claude Code / Codex и CLI.
 */
import { createHash } from "crypto"
import { chmodSync, existsSync, mkdirSync, readFileSync, realpathSync, renameSync, unlinkSync, writeFileSync } from "fs"
import os from "os"
import path from "path"
import {
  appendJson, ackToken, asString, compilePolicy, ensureDir, inspectCmd, inspectFile, inspectRead,
  nowIso, pickCommand, pickFilePath, stripAck, type CompiledPolicy, type Policy, type Rule, type Verdict,
} from "./core"
export { asString, pickCommand, pickFilePath } from "./core"

export type GuardPaths = {
  home: string
  config: string
  manifest: string
  state: string
  logs: string
  acks: string
  audit: string
}

export type Outcome = {
  decision: "allow" | "deny"
  level: "allow" | "soft" | "block" | "error"
  rule?: string
  message?: string
  token?: string
  why?: string
  path?: string
  cmd?: string
}

const DEFAULT_POLICY = { mode: "enforce" as const }

export function guardPaths(env: NodeJS.ProcessEnv = process.env): GuardPaths {
  const isWin = process.platform === "win32"
  const programData = env.ProgramData || env.PROGRAMDATA || "C:\\ProgramData"
  const localAppData = env.LOCALAPPDATA || env.LocalAppData
    || path.win32.join(env.USERPROFILE || os.homedir(), "AppData", "Local")
  const home = env.AGENT_GUARD_HOME || (isWin ? path.win32.join(programData, "agent-guard") : "/opt/agent-guard")
  const systemDir = isWin ? path.win32.join(programData, "agent-guard") : "/etc/agent-guard"
  const config = env.AGENT_GUARD_CONFIG
    || (existsSync(path.join(systemDir, "policy.json")) ? path.join(systemDir, "policy.json") : path.join(home, "policy.json"))
  const manifest = env.AGENT_GUARD_MANIFEST
    || (existsSync(path.join(systemDir, "manifest.sha256")) ? path.join(systemDir, "manifest.sha256") : path.join(path.dirname(config), "manifest.sha256"))
  const state = env.AGENT_GUARD_STATE
    || (isWin
      ? path.win32.join(localAppData, "agent-guard")
      : path.join(env.XDG_STATE_HOME || path.join(os.homedir(), ".local", "state"), "agent-guard"))
  const logs = path.join(state, "logs")
  return { home, config, manifest, state, logs, acks: path.join(state, "acks"), audit: env.AGENT_GUARD_AUDIT || path.join(state, "audit.log") }
}

export function sha256File(file: string): string {
  return createHash("sha256").update(readFileSync(file)).digest("hex")
}

export type VerifyOptions = {
  /**
   * Пропустить строку манифеста с собственным исполняемым файлом (process.execPath).
   * Используется на каждом hook: SHA-256 self-contained бинаря (~100–120 МБ) стоит
   * ~100 мс на вызов, а подменённый процесс всё равно не станет проверять себя.
   * Полную проверку (включая exe) делают `verify`/`status`.
   */
  skipExecutable?: boolean
}

function sameFsPath(a: string, b: string): boolean {
  const norm = (p: string) => {
    let s = p
    try { s = realpathSync(s) } catch { /* путь может ещё не существовать */ }
    s = path.resolve(s)
    return process.platform === "win32" ? s.toLowerCase() : s
  }
  return norm(a) === norm(b)
}

/**
 * Проверка целостности по манифесту: строки "<sha256>  <путь>".
 * Fail-closed: отсутствие или пустой манифест — ошибка. Отключение только явным
 * `AGENT_GUARD_MANIFEST=none` (режим разработки/запуск из исходников).
 */
export function verifyIntegrity(p: GuardPaths, opts: VerifyOptions = {}): { ok: boolean; errors: string[] } {
  if (!p.manifest || p.manifest === "none") return { ok: true, errors: [] }
  if (!existsSync(p.manifest)) return { ok: false, errors: [`manifest not found: ${p.manifest}`] }
  const errors: string[] = []
  const lines = readFileSync(p.manifest, "utf-8").split(/\r?\n/)
  let records = 0
  for (const raw of lines) {
    const line = raw.trim()
    if (!line || line.startsWith("#")) continue
    const m = line.match(/^([a-f0-9]{64})\s+\*?(.+)$/i)
    if (!m) { errors.push(`bad manifest line: ${line.slice(0, 120)}`); continue }
    const [, want, file] = m
    if (opts.skipExecutable && process.execPath && sameFsPath(file, process.execPath)) continue
    records++
    if (!existsSync(file)) { errors.push(`missing ${file}`); continue }
    let got = ""
    try { got = sha256File(file) } catch (e: any) { errors.push(`unreadable ${file}: ${e?.message ?? e}`); continue }
    if (got.toLowerCase() !== want.toLowerCase()) errors.push(`modified ${file}`)
  }
  if (records === 0) errors.push("manifest is empty")
  return { ok: errors.length === 0, errors }
}

export function loadCompiledPolicy(p: GuardPaths): { policy: CompiledPolicy; raw: Policy; errors: string[] } {
  const errors: string[] = []
  let raw: Policy = { ...DEFAULT_POLICY }
  if (existsSync(p.config)) {
    try {
      raw = JSON.parse(readFileSync(p.config, "utf-8"))
    } catch (e: any) {
      errors.push(`policy load failed: ${e?.message ?? e}`)
      raw = { ...DEFAULT_POLICY }
    }
  } else {
    errors.push(`policy not found: ${p.config}`)
  }
  let policy: CompiledPolicy
  try {
    policy = compilePolicy(raw)
  } catch (e: any) {
    errors.push(`policy invalid: ${e?.message ?? e}`)
    policy = compilePolicy({ ...DEFAULT_POLICY })
  }
  return { policy, raw, errors }
}

/** Сессия → безопасное имя каталога (идемпотентно: безопасное имя не хешируется повторно). */
function safeSession(id: string): string {
  const s = String(id || "").trim()
  if (!s) return "default"
  // Безопасное имя каталога: только [A-Za-z0-9_.-], без ведущей/конечной точки
  // (path traversal, Windows trailing dot, зарезервированные "." / ".." исключены).
  if (/^[A-Za-z0-9_-](?:[A-Za-z0-9_.-]{0,126}[A-Za-z0-9_-])?$/.test(s)) return s
  const slug = s.replace(/[^A-Za-z0-9_-]/g, "_").slice(0, 64) || "_"
  return `${slug}-${createHash("sha256").update(s).digest("hex").slice(0, 8)}`
}

/**
 * Session ID для показа в shell-команде `agent-guard ack --session ...`:
 * безопасный токен — как есть, иначе одинарные кавычки (литерально в bash/sh и
 * PowerShell). Если внутри есть одинарная кавычка/перевод строки — показываем
 * идемпотентное нормализованное имя (safeSession), оно безопасно и указывает на
 * тот же каталог ack.
 */
function sessionShellArg(id: string): string {
  const s = String(id ?? "")
  if (!s) return "''"
  if (/^[A-Za-z0-9_.-]+$/.test(s) && !s.startsWith("-")) return s
  if (!/['\r\n\0]/.test(s)) return `'${s}'`
  return safeSession(s)
}

export function ackFile(p: GuardPaths, session: string, token: string): string {
  return path.join(p.acks, safeSession(session), `${token}.json`)
}

export function ackCfg(policy: CompiledPolicy) {
  const a = policy.raw.ack
  return {
    enabled: a?.enabled !== false,
    windowMinutes: a?.windowMinutes ?? 10,
    minWhyChars: a?.minWhyChars ?? 20,
  }
}

export function writeAck(p: GuardPaths, session: string, token: string, why: string): { ok: boolean; message: string } {
  if (!/^[a-f0-9]{6,16}$/i.test(token)) return { ok: false, message: "token должен быть 6–16 hex-символов" }
  const loaded = loadCompiledPolicy(p)
  if (loaded.errors.length) return { ok: false, message: "политика недоступна — подтверждение отклонено" }
  const c = ackCfg(loaded.policy)
  const text = String(why ?? "").trim().slice(0, 1000)
  if (text.length < c.minWhyChars) return { ok: false, message: `объяснение короче ${c.minWhyChars} символов — это не подтверждение, а отписка` }
  ensureDir(p.state)
  ensureDir(p.acks)
  try { chmodSync(p.acks, 0o700) } catch { /* ignore */ }
  const dir = path.join(p.acks, safeSession(session))
  ensureDir(dir)
  try { chmodSync(dir, 0o700) } catch { /* ignore */ }
  const file = ackFile(p, session, token)
  const tmp = `${file}.${process.pid}.${Date.now()}.tmp`
  try {
    writeFileSync(tmp, JSON.stringify({ token: token.toLowerCase(), why: text, ts: Date.now(), used: false }), { mode: 0o600, flag: "wx" })
    renameSync(tmp, file)
    try { chmodSync(file, 0o600) } catch { /* ignore */ }
  } catch {
    try { unlinkSync(tmp) } catch { /* ignore */ }
    return { ok: false, message: "не удалось записать подтверждение" }
  }
  return { ok: true, message: `ack записан: ${token} (сессия ${safeSession(session)}; действует 15 минут, одноразовый)` }
}

export function tryAck(p: GuardPaths, policy: CompiledPolicy, cmd: string, session: string, tool: string, rule?: string) {
  const c = ackCfg(policy)
  if (!c.enabled) return { ok: true, why: "ack disabled" } as const
  const window = Math.floor(Date.now() / (c.windowMinutes * 60000))
  const good = [window, window - 1].map((w) => ackToken(cmd, w))
  let st: any = null
  let usedFile = ""
  for (const tok of good) {
    const f = ackFile(p, session, tok)
    try { st = JSON.parse(readFileSync(f, "utf-8")); usedFile = f; break } catch { /* соседнее окно */ }
  }
  if (!st) return { ok: false, reason: "no-ack" } as const
  if (st.used) return { ok: false, reason: "used" } as const
  if (Date.now() - Number(st.ts ?? 0) > 15 * 60000) return { ok: false, reason: "expired" } as const
  const why = String(st.why ?? "").trim()
  if (why.length < c.minWhyChars) return { ok: false, reason: "short-why" } as const
  if (!good.includes(String(st.token ?? "").toLowerCase())) return { ok: false, reason: "bad-token" } as const
  try {
    writeFileSync(usedFile, JSON.stringify({ ...st, used: true, usedAt: Date.now() }), { mode: 0o600 })
    try { chmodSync(usedFile, 0o600) } catch { /* ignore */ }
  } catch { /* ignore */ }
  appendJson(path.join(p.logs, "guard-ack.log"), {
    ts: nowIso(), session: safeSession(session), tool, rule, why, command: cmd.slice(0, 500), window,
  })
  return { ok: true, why } as const
}

function denyText(v: Verdict, policy: CompiledPolicy, softCmd: string | undefined, session: string): string {
  if (v.level === "block") {
    return `guard: BLOCK [${v.rule?.id}] ${v.rule?.why}. Действие запрещено без обхода.`
  }
  if (softCmd !== undefined) {
    const c = ackCfg(policy)
    const window = Math.floor(Date.now() / (c.windowMinutes * 60000))
    const token = ackToken(softCmd, window)
    return [
      `guard: SOFT-BLOCK [${v.rule?.id}] ${v.rule?.why}. Команда НЕ выполнена.`,
      `Это не приговор. Ответь себе:`,
      `1) безопасно ли это сейчас?`,
      `2) необходимо ли, или есть штатный путь?`,
      `3) безопаснее: ${v.rule?.hint ?? "проверь альтернативы"}`,
      ``,
      `Если действительно нужно, сделай два шага:`,
      `  1) agent-guard ack --session ${sessionShellArg(session)} ${token} "почему это безопасно"`,
      `  2) повтори эту же команду`,
      `Подтверждение одноразовое, живёт 15 минут, привязано к сессии и команде, логируется.`,
    ].join("\n")
  }
  return `guard: ${v.level === "block" ? "BLOCK" : "SOFT-BLOCK"} [${v.rule?.id}] ${v.rule?.why}. Действие не выполнено.`
}

function recordDeny(p: GuardPaths, rec: Record<string, unknown>) {
  appendJson(path.join(p.logs, "guard.log"), { ts: nowIso(), ...rec })
}

/**
 * Проверка целостности перед любым решением: политика/адаптеры/обёртка — fail closed
 * при расхождении. Собственный exe не хэшируется (см. verifyIntegrity.skipExecutable),
 * его проверяют `verify`/`status`.
 */
export function integrityOutcome(p: GuardPaths, harness: string, tool: string, session: string): Outcome | null {
  const v = verifyIntegrity(p, { skipExecutable: true })
  if (v.ok) return null
  appendJson(p.audit, { ts: nowIso(), level: "error", what: "integrity", harness, tool, session: safeSession(session), errors: v.errors })
  recordDeny(p, { tool, level: "block", rule: "integrity", applied: true, harness, reason: v.errors.join("; ").slice(0, 500) })
  return {
    decision: "deny", level: "block", rule: "integrity",
    message: `guard: BLOCK [integrity] целостность agent-guard нарушена (${v.errors.slice(0, 3).join("; ")}). Действие не выполнено. Восстанови установку: sudo agent-guard verify; при необходимости переустанови guard.`,
  }
}

/** Ошибка политики/конфигурации — fail closed, как и нарушение целостности. */
function policyFailureOutcome(
  p: GuardPaths,
  opts: { tool: string; session: string; harness: string },
  errors: string[],
): Outcome {
  appendJson(p.audit, { ts: nowIso(), level: "error", what: "policy", harness: opts.harness, tool: opts.tool, session: safeSession(opts.session), errors })
  recordDeny(p, { tool: opts.tool, level: "block", rule: "policy", applied: true, harness: opts.harness, reason: errors.join("; ").slice(0, 500) })
  return {
    decision: "deny", level: "block", rule: "policy",
    message: `guard: BLOCK [policy] политика agent-guard недоступна или некорректна (${errors.slice(0, 3).join("; ")}). Действие не выполнено. Восстанови установку: sudo agent-guard verify.`,
  }
}

type EvalOpts = { tool: string; session: string; harness: string; cwd?: string; _policy?: CompiledPolicy }

/** Echo подготовленной политики: прямой вызов проверяет integrity/policy, evaluateToolPayload передаёт уже проверенную. */
function policyOrOutcome(p: GuardPaths, opts: EvalOpts): { policy: CompiledPolicy } | { outcome: Outcome } {
  if (opts._policy) return { policy: opts._policy }
  const bad = integrityOutcome(p, opts.harness, opts.tool, opts.session)
  if (bad) return { outcome: bad }
  const loaded = loadCompiledPolicy(p)
  if (loaded.errors.length) return { outcome: policyFailureOutcome(p, opts, loaded.errors) }
  return { policy: loaded.policy }
}

export function evaluateBash(p: GuardPaths, cmd: string, opts: EvalOpts): Outcome {
  const prepared = policyOrOutcome(p, opts)
  if ("outcome" in prepared) return prepared.outcome
  const policy = prepared.policy
  const v = inspectCmd(cmd, policy)
  if (v.level === "allow") return { decision: "allow", level: "allow", cmd }
  if (policy.mode === "log") {
    recordDeny(p, { tool: opts.tool, level: v.level, rule: v.rule?.id, mode: "log", target: cmd.slice(0, 300), harness: opts.harness })
    return { decision: "allow", level: "allow", cmd }
  }
  if (v.level === "soft") {
    const softCmd = v.cmd ?? cmd
    const ack = tryAck(p, policy, softCmd, opts.session, opts.tool, v.rule?.id)
    if (ack.ok) {
      recordDeny(p, { tool: opts.tool, level: "soft", rule: v.rule?.id, ack: true, why: ack.why, harness: opts.harness })
      return { decision: "allow", level: "soft", rule: v.rule?.id, cmd: softCmd, why: ack.why }
    }
    const message = denyText(v, policy, softCmd, opts.session)
    recordDeny(p, { tool: opts.tool, level: "soft", rule: v.rule?.id, applied: true, ack: ack.reason, target: softCmd.slice(0, 300), harness: opts.harness })
    const window = Math.floor(Date.now() / (ackCfg(policy).windowMinutes * 60000))
    return { decision: "deny", level: "soft", rule: v.rule?.id, message, token: ackToken(softCmd, window), cmd: softCmd }
  }
  const message = denyText(v, policy, undefined, opts.session)
  recordDeny(p, { tool: opts.tool, level: "block", rule: v.rule?.id, applied: true, target: cmd.slice(0, 300), harness: opts.harness })
  return { decision: "deny", level: "block", rule: v.rule?.id, message, cmd }
}

export function evaluateFile(p: GuardPaths, file: string, opts: EvalOpts): Outcome {
  const prepared = policyOrOutcome(p, opts)
  if ("outcome" in prepared) return prepared.outcome
  const policy = prepared.policy
  const base = opts.cwd || process.cwd()
  const v = inspectFile(file, policy, base)
  if (v.level === "allow") return { decision: "allow", level: "allow", path: v.path }
  if (policy.mode === "log") {
    recordDeny(p, { tool: opts.tool, level: v.level, rule: v.rule?.id, mode: "log", target: v.path, harness: opts.harness })
    return { decision: "allow", level: "allow", path: v.path }
  }
  const message = `guard: ${v.level === "block" ? "BLOCK" : "SOFT-BLOCK"} [${v.rule?.id}] ${v.rule?.why}. Правка файла не выполнена.${v.level === "soft" ? " Сделай чекпоинт и diff; безопаснее: " + (v.rule?.hint ?? "проверь альтернативы") : ""}`
  recordDeny(p, { tool: opts.tool, level: v.level, rule: v.rule?.id, applied: true, target: v.path, harness: opts.harness })
  return { decision: "deny", level: v.level, rule: v.rule?.id, message, path: v.path }
}

export function evaluateRead(p: GuardPaths, file: string, opts: EvalOpts): Outcome {
  const prepared = policyOrOutcome(p, opts)
  if ("outcome" in prepared) return prepared.outcome
  const policy = prepared.policy
  const base = opts.cwd || process.cwd()
  const v = inspectRead(file, policy, base)
  if (v.level === "allow") return { decision: "allow", level: "allow", path: v.path }
  if (policy.mode === "log") {
    recordDeny(p, { tool: opts.tool, level: v.level, rule: v.rule?.id, mode: "log", target: v.path, harness: opts.harness })
    return { decision: "allow", level: "allow", path: v.path }
  }
  const message = `guard: ${v.level === "block" ? "BLOCK" : "SOFT-BLOCK"} [${v.rule?.id}] ${v.rule?.why}. Чтение файла запрещено.${v.level === "soft" ? " Безопаснее: " + (v.rule?.hint ?? "проверь альтернативы") : ""}`
  recordDeny(p, { tool: opts.tool, level: v.level, rule: v.rule?.id, applied: true, target: v.path, harness: opts.harness })
  return { decision: "deny", level: v.level, rule: v.rule?.id, message, path: v.path }
}

export const BASH_TOOLS = [
  "bash", "shell", "sh", "powershell", "cmd", "pwsh", "shell_command", "exec_command",
  "run_command", "run_terminal_cmd", "run_shell_command", "terminal", "terminal_command",
  "execute_command", "shellcommand",
]
export const FILE_TOOLS = [
  "edit", "write", "patch", "multiedit", "apply_patch", "applypatch", "write_file",
  "edit_file", "notebookedit", "create_file", "replace", "replace_in_file", "write_to_file",
]
export const READ_TOOLS = [
  "read", "read-doc", "read_doc", "grep", "read-image", "read_image", "read_file",
  "view_file", "view", "read_many_files",
]

export function classifyTool(toolName: string): "bash" | "file" | "read" | "unknown" {
  const t = String(toolName || "").toLowerCase()
  if (BASH_TOOLS.includes(t)) return "bash"
  if (FILE_TOOLS.includes(t)) return "file"
  if (READ_TOOLS.includes(t)) return "read"
  if (/\b(apply_patch|patch)\b/.test(t)) return "file"
  if (/(write|edit|create|replace)/.test(t) && !/(read|view)/.test(t)) return "file"
  if (/(read|view|grep|glob)/.test(t)) return "read"
  return "unknown"
}

/** Приводит payload разных harness к единой форме (claude/codex/copilot/cursor/gemini). */
export function normalizeToolPayload(payload: any, harness: string): any {
  const p = payload && typeof payload === "object" ? payload : {}
  const tool = asString(p.tool_name) ?? asString(p.toolName) ?? asString(p.tool) ?? ""
  let input: any = p.tool_input ?? p.toolInput ?? p.tool_args ?? p.toolArgs ?? p.input
  if (input === undefined) input = p.command !== undefined ? p : {}
  const session = asString(p.session_id) ?? asString(p.sessionId) ?? asString(p.conversation_id)
    ?? asString(p.conversationId) ?? "default"
  const cwd = asString(p.cwd) ?? asString(p.working_directory) ?? asString(p.workspace_cwd)
    ?? (Array.isArray(p.workspace_roots) && p.workspace_roots.length ? String(p.workspace_roots[0]) : undefined)
  let toolName = tool
  if (!toolName && (harness === "cursor" || p.command !== undefined)) toolName = "shell"
  return { ...p, tool_name: toolName, tool_input: input, session_id: session, cwd }
}

export function patchTargets(input: any): string[] {
  const out: string[] = []
  const texts: string[] = []
  if (typeof input === "string") texts.push(input)
  else if (input && typeof input === "object") {
    for (const k of ["patch", "input", "diff", "content"]) if (typeof input[k] === "string") texts.push(input[k])
  }
  for (const t of texts) {
    for (const m of t.matchAll(/^\*\*\*\s+(?:Update|Add|Delete) File:\s*(.+)$/gm)) out.push(m[1].trim())
  }
  return [...new Set(out)]
}

/**
 * Универсальная оценка вызова инструмента Claude Code / Codex (и похожих harness):
 * вход — объект PreToolUse, выход — Outcome (deny с текстом или allow).
 */
export function evaluateToolPayload(p: GuardPaths, harness: string, rawPayload: any, env: NodeJS.ProcessEnv = process.env): Outcome {
  const payload = normalizeToolPayload(rawPayload, harness)
  const tool = asString(payload?.tool_name) ?? asString(payload?.tool) ?? ""
  const input = payload?.tool_input ?? payload?.input ?? payload ?? {}
  const session = asString(payload?.session_id) ?? asString(env.CLAUDE_SESSION_ID) ?? asString(env.OPENCODE_SESSION_ID) ?? "default"
  const cwd = asString(payload?.cwd) ?? asString(payload?.workspace_cwd) ?? process.cwd()
  const opts = { tool, session, harness, cwd }

  // Fail-closed для ЛЮБОГО вызова: даже неизвестный инструмент без command/path
  // сначала проходит проверку целостности и загрузку политики.
  const bad = integrityOutcome(p, harness, tool, session)
  if (bad) return bad
  const loaded = loadCompiledPolicy(p)
  if (loaded.errors.length) return policyFailureOutcome(p, opts, loaded.errors)
  const policy = loaded.policy
  const evalOpts: EvalOpts = { ...opts, _policy: policy }
  const kind = classifyTool(tool)
  const lower = tool.trim().toLowerCase()
  const denyTool = policy.denyTools.has(lower)
  const allowTool = policy.allowTools.has(lower)
  const unknownMode = policy.unknownTools ?? (harness === "dsh" ? "deny" : "allow")

  if (denyTool || (kind === "unknown" && !allowTool && unknownMode === "deny")) {
    const rule = denyTool ? "tool-deny" : "unknown-tool"
    const why = denyTool
      ? `инструмент ${tool || "<без имени>"} запрещён политикой denyTools`
      : `инструмент ${tool || "<без имени>"} не распознан политикой; разреши его в allowTools или unknownTools="allow"`
    if (policy.mode === "log") {
      recordDeny(p, { tool, level: "block", rule, mode: "log", target: tool.slice(0, 300), harness })
      return { decision: "allow", level: "allow" }
    }
    recordDeny(p, { tool, level: "block", rule, applied: true, target: tool.slice(0, 300), harness, reason: why })
    return {
      decision: "deny", level: "block", rule,
      message: `guard: BLOCK [${rule}] ${why}. Действие не выполнено.`,
    }
  }

  if (kind === "bash") {
    const cmd = pickCommand(input) ?? (typeof input?.command === "string" ? input.command : undefined)
    if (!cmd) return { decision: "allow", level: "allow" }
    return evaluateBash(p, cmd, evalOpts)
  }
  if (kind === "file" || kind === "read") {
    const file = pickFilePath(input)
    const fn = kind === "file" ? evaluateFile : evaluateRead
    if (file) return fn(p, file, evalOpts)
    const targets = patchTargets(input)
    if (targets.length) {
      let last: Outcome = { decision: "allow", level: "allow" }
      for (const t of targets) {
        const o = fn(p, t, evalOpts)
        if (o.decision === "deny") return o
        last = o
      }
      return last
    }
    return { decision: "allow", level: "allow" }
  }
  // неизвестный инструмент, явно разрешённый (allowTools или unknownTools=allow):
  // пробуем распознать по полям ввода.
  const cmd = pickCommand(input)
  if (cmd && typeof cmd === "string") return evaluateBash(p, cmd, evalOpts)
  const file = pickFilePath(input)
  if (file) {
    if (/(write|edit|patch|create)/i.test(tool)) return evaluateFile(p, file, evalOpts)
    if (/(read|view|grep|glob)/i.test(tool)) return evaluateRead(p, file, evalOpts)
  }
  return { decision: "allow", level: "allow" }
}

export function verifySummary(p: GuardPaths): { ok: boolean; config: string; manifest: string; lines: number; errors: string[] } {
  const v = verifyIntegrity(p)
  let lines = 0
  if (existsSync(p.manifest)) lines = readFileSync(p.manifest, "utf-8").split(/\r?\n/).filter((l) => l.trim() && !l.startsWith("#")).length
  return { ok: v.ok, config: p.config, manifest: p.manifest, lines, errors: v.errors }
}
