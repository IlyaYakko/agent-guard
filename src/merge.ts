/**
 * Безопасное слияние hook-конфигураций разных harness:
 *   claude   — ~/.claude/settings.json (hooks.PreToolUse)
 *   codex    — ~/.codex/hooks.json (hooks.PreToolUse)
 *   copilot  — ~/.copilot/hooks/agent-guard.json (version 1, hooks.preToolUse)
 *   cursor   — ~/.cursor/hooks.json (version 1, hooks.preToolUse)
 *   gemini   — ~/.gemini/settings.json (hooks.BeforeTool)
 *
 * Правила: чужие ключи и хуки сохраняются; удаляем только прежние хуки agent-guard;
 * битый JSON/неожиданная структура → файл не трогаем (fail closed);
 * backup (.bak-<ts>) только при реальном изменении; запись атомарная; symlink сохраняется.
 */
import { chmodSync, copyFileSync, existsSync, lstatSync, mkdirSync, readFileSync, realpathSync, renameSync, unlinkSync, writeFileSync } from "fs"
import path from "path"

export type HookHarness = "claude" | "codex" | "copilot" | "cursor" | "gemini"
export const HOOK_HARNESSES: HookHarness[] = ["claude", "codex", "copilot", "cursor", "gemini"]

type Json = any
type Kind = HookHarness

export type MergeOutcome = { code: number; changed: boolean; existed: boolean; target: string; foreign: number; message: string; backup?: string }

function stamp(): string {
  const d = new Date()
  const p = (n: number) => String(n).padStart(2, "0")
  return `${d.getFullYear()}${p(d.getMonth() + 1)}${p(d.getDate())}-${p(d.getHours())}${p(d.getMinutes())}${p(d.getSeconds())}`
}

function shellQuote(p: string): string {
  if (!/[\s"'$`&|;<>()*?]/.test(p)) return p
  if (process.platform === "win32") return `"${p.replace(/"/g, '\\"')}"`
  return `'${p.replace(/'/g, "'\\''")}'`
}

export function hookCommand(kind: Kind, binLink: string): string {
  return `${shellQuote(binLink)} hook ${kind}`
}

function hookCommandText(h: any): string {
  if (!h || typeof h !== "object") return ""
  const parts: string[] = []
  for (const k of ["command", "bash", "powershell", "exec", "cmd", "script"]) {
    if (typeof h[k] === "string") parts.push(h[k])
  }
  if (Array.isArray(h.args)) parts.push(h.args.map(String).join(" "))
  return parts.join(" ")
}

/** Наш старый/новый хук: в команде есть agent-guard и hook <kind>. */
function isOurs(h: any, kind: Kind): boolean {
  const text = hookCommandText(h)
  return /agent-guard/i.test(text) && new RegExp(`hook\\s+${kind}\\b`, "i").test(text)
}

function hookLabel(kind: Kind): string {
  return kind === "gemini" ? "BeforeTool" : "PreToolUse"
}

function desiredHook(kind: Kind, binLink: string): any {
  const event = hookLabel(kind)
  if (kind === "claude") {
    return {
      matcher: "Bash|Edit|Write|MultiEdit|NotebookEdit|Read|Grep|Glob|PowerShell",
      hooks: [{ type: "command", command: hookCommand(kind, binLink), timeout: 10 }],
    }
  }
  if (kind === "codex") {
    return { matcher: ".*", hooks: [{ type: "command", command: hookCommand(kind, binLink), timeout: 10 }] }
  }
  if (kind === "gemini") {
    return {
      matcher: ".*",
      hooks: [{ name: "agent-guard", type: "command", command: hookCommand(kind, binLink), timeout: 5000 }],
    }
  }
  if (kind === "cursor") {
    return { command: hookCommand(kind, binLink), matcher: "", timeout: 30, failClosed: true }
  }
  // copilot: bash на Unix, powershell на Windows — поля из hooks-reference
  if (process.platform === "win32") {
    const ps = binLink.replace(/'/g, "''")
    return { type: "command", powershell: `& '${ps}' hook copilot`, timeoutSec: 30 }
  }
  return { type: "command", bash: hookCommand(kind, binLink), timeoutSec: 30 }
}

function ensureObj(parent: any, key: string, label: string): any {
  if (parent[key] === undefined || parent[key] === null) {
    parent[key] = {}
    return parent[key]
  }
  if (typeof parent[key] !== "object" || Array.isArray(parent[key])) throw new Error(`${label} должно быть объектом`)
  return parent[key]
}

function ensureArr(parent: any, key: string, label: string): any[] {
  if (parent[key] === undefined || parent[key] === null) {
    parent[key] = []
    return parent[key]
  }
  if (!Array.isArray(parent[key])) throw new Error(`${label} должно быть массивом`)
  return parent[key]
}

/** Формат Claude/Codex/Gemini: hooks.<event> = [ {matcher, hooks:[...]} ]. */
function mergeNested(data: Json, kind: Kind, desired: any): { foreign: number } {
  const hooks = ensureObj(data, "hooks", "hooks")
  const event = hookLabel(kind)
  const list: any[] = ensureArr(hooks, event, `hooks.${event}`)
  let foreign = 0
  const kept: any[] = []
  let have = false
  for (const g of list) {
    if (JSON.stringify(g) === JSON.stringify(desired)) {
      have = true
      kept.push(g)
      continue
    }
    if (g && typeof g === "object" && Array.isArray(g.hooks)) {
      const others = g.hooks.filter((h: any) => {
        const ours = isOurs(h, kind)
        if (!ours) foreign++
        return !ours
      })
      if (others.length) {
        if (others.length !== g.hooks.length) kept.push({ ...g, hooks: others })
        else kept.push(g)
      }
      continue
    }
    kept.push(g)
  }
  if (!have) kept.push(desired)
  hooks[event] = kept
  return { foreign }
}

/** Cursor: hooks.<event> = [ {command, matcher, timeout, failClosed} ]. */
function mergeCursor(data: Json, desired: any): { foreign: number } {
  if (data.version === undefined) data.version = 1
  const hooks = ensureObj(data, "hooks", "hooks")
  const list: any[] = ensureArr(hooks, "preToolUse", "hooks.preToolUse")
  let foreign = 0
  const kept: any[] = []
  let have = false
  for (const h of list) {
    if (JSON.stringify(h) === JSON.stringify(desired)) {
      have = true
      kept.push(h)
      continue
    }
    if (isOurs(h, "cursor")) continue
    foreign++
    kept.push(h)
  }
  if (!have) kept.push(desired)
  hooks.preToolUse = kept
  // Чужие beforeShellExecution не трогаем; наши старые (если были) убираем.
  if (Array.isArray(hooks.beforeShellExecution)) {
    hooks.beforeShellExecution = hooks.beforeShellExecution.filter((h: any) => !isOurs(h, "cursor"))
  }
  return { foreign }
}

/** Copilot: отдельный файл hooks/agent-guard.json, version 1, hooks.preToolUse. */
function mergeCopilot(data: Json, desired: any): { foreign: number } {
  if (data.version === undefined) data.version = 1
  const hooks = ensureObj(data, "hooks", "hooks")
  const list: any[] = ensureArr(hooks, "preToolUse", "hooks.preToolUse")
  let foreign = 0
  const kept: any[] = []
  let have = false
  for (const h of list) {
    if (JSON.stringify(h) === JSON.stringify(desired)) {
      have = true
      kept.push(h)
      continue
    }
    if (isOurs(h, "copilot")) continue
    foreign++
    kept.push(h)
  }
  if (!have) kept.push(desired)
  hooks.preToolUse = kept
  return { foreign }
}

function readJson(file: string): { exists: boolean; data: Json; raw: string } {
  if (!existsSync(file)) return { exists: false, data: {}, raw: "" }
  const raw = readFileSync(file, "utf-8").replace(/^\uFEFF/, "")
  if (!raw.trim()) return { exists: true, data: {}, raw }
  let data: Json
  try {
    data = JSON.parse(raw)
  } catch (e: any) {
    throw new Error(`файл не разобран как JSON (${e?.message ?? e})`)
  }
  if (!data || typeof data !== "object" || Array.isArray(data)) throw new Error("ожидается JSON-объект")
  return { exists: true, data, raw }
}

function atomicWrite(target: string, text: string) {
  const dir = path.dirname(target) || "."
  mkdirSync(dir, { recursive: true })
  const tmp = path.join(dir, `.${path.basename(target)}.${process.pid}.${Date.now()}.tmp`)
  try {
    writeFileSync(tmp, text, { mode: 0o600 })
    try { chmodSync(tmp, 0o600) } catch { /* Windows */ }
    renameSync(tmp, target)
    try { chmodSync(target, 0o600) } catch { /* Windows */ }
  } catch (e) {
    try { unlinkSync(tmp) } catch { /* ignore */ }
    throw e
  }
}

export function mergeHooksFile(kind: Kind, filePath: string, binLink: string, opts: { dryRun?: boolean } = {}): MergeOutcome {
  if (!HOOK_HARNESSES.includes(kind)) throw new Error(`неизвестный harness: ${kind}`)
  const dry = !!opts.dryRun
  const { exists, data } = readJson(filePath)
  const orig = JSON.stringify(data)
  const copy: Json = JSON.parse(orig)
  const desired = desiredHook(kind, binLink)
  const { foreign } = kind === "cursor"
    ? mergeCursor(copy, desired)
    : kind === "copilot"
      ? mergeCopilot(copy, desired)
      : mergeNested(copy, kind, desired)
  const event = hookLabel(kind)
  const changed = JSON.stringify(copy) !== orig
  const link = existsSync(filePath) && lstatSync(filePath).isSymbolicLink() ? realpathSync(filePath) : filePath

  if (!changed) {
    const msg = dry
      ? `   ${kind}: хук уже настроен, изменений нет (чужих хуков: ${foreign})`
      : `   ${kind}: уже настроено, изменений нет (чужих хуков сохранено: ${foreign})`
    return { code: 0, changed: false, existed: exists, target: filePath, foreign, message: msg }
  }
  if (dry) {
    const verb = exists ? "обновлён" : "создан"
    const msg = `   ${kind}: [dry-run] будет ${verb} хук ${event} в ${filePath}; чужих хуков сохранено: ${foreign}; остальные ключи не меняются`
    return { code: 0, changed: true, existed: exists, target: filePath, foreign, message: msg }
  }

  let backup: string | undefined
  if (exists) {
    const ts = stamp()
    let bak = `${filePath}.bak-${ts}`
    let i = 1
    while (existsSync(bak)) bak = `${filePath}.bak-${ts}-${i++}`
    try {
      copyFileSync(link, bak)
      try { chmodSync(bak, 0o600) } catch { /* Windows */ }
    } catch (e: any) {
      throw new Error(`не удалось сделать backup ${filePath}: ${e?.message ?? e}`)
    }
    backup = bak
  }
  const text = JSON.stringify(copy, null, 2) + "\n"
  try {
    atomicWrite(link, text)
  } catch (e: any) {
    throw new Error(`не удалось записать ${filePath}: ${e?.message ?? e}; файл не изменён`)
  }
  const verb = exists ? "обновлён" : "добавлен"
  const msgs = [] as string[]
  if (backup) msgs.push(`   ${kind}: backup ${backup}`)
  msgs.push(`   ${kind}: хук ${event} ${verb} в ${filePath} (чужих хуков сохранено: ${foreign}, прочие ключи сохранены)`)
  return { code: 0, changed: true, existed: exists, target: filePath, foreign, message: msgs.join("\n"), backup }
}

export function mergeHooksCli(kind: string, filePath: string, binLink: string, dryRun: boolean): number {
  try {
    const r = mergeHooksFile(kind as Kind, filePath, binLink, { dryRun })
    process.stdout.write(r.message + "\n")
    return 0
  } catch (e: any) {
    process.stderr.write(`   ОШИБКА: ${filePath}: ${e?.message ?? e}; файл не изменён\n`)
    return 2
  }
}
