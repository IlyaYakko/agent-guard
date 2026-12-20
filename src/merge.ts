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
import { chmodSync, existsSync, lstatSync, mkdirSync, readFileSync, realpathSync, renameSync, unlinkSync, writeFileSync } from "fs"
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

function resolveWriteTarget(filePath: string): string {
  try {
    return lstatSync(filePath).isSymbolicLink() ? realpathSync(filePath) : filePath
  } catch {
    return filePath
  }
}

function sleepMs(ms: number) {
  try { Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms) } catch { /* ignore */ }
}

function isTransientFsError(e: any): boolean {
  const code = String(e?.code ?? "")
  return code === "EPERM" || code === "EACCES" || code === "EBUSY"
}

/**
 * Резервная копия рядом с filePath (имя `.bak-<ts>`, при занятом/существующем —
 * `-1`, `-2`, ...). Пишем байты самим с флагом wx: нет TOCTOU-гонки и не
 * переносим read-only/системные атрибуты исходника на бэкап (Windows EPERM),
 * а занятый существующий бэкап просто пропускаем, взяв следующее имя.
 * Для symlink читаем цель, бэкап кладём рядом с исходной ссылкой.
 */
function backupFile(filePath: string): string {
  const link = resolveWriteTarget(filePath)
  let data: Buffer
  try {
    data = readFileSync(link)
  } catch (e: any) {
    throw new Error(`не удалось сделать backup ${filePath}: чтение ${link}: ${e?.message ?? e}`)
  }
  const ts = stamp()
  let lastErr: any
  for (let i = 0; i < 50; i++) {
    const bak = i === 0 ? `${filePath}.bak-${ts}` : `${filePath}.bak-${ts}-${i}`
    try {
      writeFileSync(bak, data, { mode: 0o600, flag: "wx" })
      try { chmodSync(bak, 0o600) } catch { /* Windows */ }
      return bak
    } catch (e: any) {
      lastErr = e
      if (e?.code === "EEXIST") continue
      // Гонка/read-only/занятый файл под тем же именем — пробуем следующее.
      if (existsSync(bak)) continue
      // Кратковременная блокировка (антивирус/индексатор/открытый файл).
      if (isTransientFsError(e) && i < 9) { sleepMs(20); continue }
      break
    }
  }
  throw new Error(`не удалось сделать backup ${filePath}: ${lastErr?.message ?? lastErr}`)
}

function atomicWrite(target: string, text: string) {
  const dir = path.dirname(target) || "."
  mkdirSync(dir, { recursive: true })
  const tmp = path.join(dir, `.${path.basename(target)}.${process.pid}.${Date.now()}.${Math.random().toString(36).slice(2, 8)}.tmp`)
  try {
    writeFileSync(tmp, text, { mode: 0o600 })
    try { chmodSync(tmp, 0o600) } catch { /* Windows */ }
    let renamed = false
    let lastErr: any
    for (let attempt = 0; attempt < 5; attempt++) {
      try {
        renameSync(tmp, target)
        renamed = true
        break
      } catch (e: any) {
        lastErr = e
        // Windows: цель может быть временно занята/read-only; снимаем read-only и пробуем ещё.
        if (isTransientFsError(e) && attempt < 4) {
          try { chmodSync(target, 0o600) } catch { /* ignore */ }
          sleepMs(30 * (attempt + 1))
          continue
        }
        break
      }
    }
    if (!renamed) throw lastErr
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
  const link = resolveWriteTarget(filePath)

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
  if (exists) backup = backupFile(filePath)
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

// --- DeepSeek Harness: монтаж штатного Claude-hooks bridge в cordis.patch.yml ---

const DSH_BEGIN = "# >>> agent-guard dsh-hooks-claude-code >>>"
const DSH_END = "# <<< agent-guard dsh-hooks-claude-code <<<"

function yamlSingleQuote(s: string): string {
  return `'${s.replace(/'/g, "''")}'`
}

export function mergeDshPatchFile(patchFile: string, hooksPath: string, opts: { dryRun?: boolean } = {}): MergeOutcome {
  const dry = !!opts.dryRun
  const block = [
    DSH_BEGIN,
    "- insert:",
    "    - id: agent-guard-hooks-claude-code",
    "      name: '@deepseek-ai/dsh-hooks-claude-code'",
    "      config:",
    `        configPath: ${yamlSingleQuote(hooksPath)}`,
    DSH_END,
  ].join("\n")
  const exists = existsSync(patchFile)
  let raw = ""
  if (exists) {
    try { raw = readFileSync(patchFile, "utf-8") } catch (e: any) { throw new Error(`не удалось прочитать ${patchFile}: ${e?.message ?? e}`) }
  }
  const b = raw.indexOf(DSH_BEGIN)
  const e = b >= 0 ? raw.indexOf(DSH_END, b) : -1
  if (b >= 0 && e < 0) throw new Error(`повреждённый блок agent-guard в ${patchFile}: нет завершающего маркера`)
  let next: string
  if (b >= 0 && e >= 0) {
    next = raw.slice(0, b) + block + raw.slice(e + DSH_END.length)
  } else {
    const sep = !raw.trim() ? "" : (raw.endsWith("\n") ? "\n" : "\n\n")
    next = raw + sep + block + "\n"
  }
  if (next === raw) {
    return { code: 0, changed: false, existed: exists, target: patchFile, foreign: 0, message: `   dsh: мост уже настроен, изменений нет (${patchFile})` }
  }
  if (dry) {
    return { code: 0, changed: true, existed: exists, target: patchFile, foreign: 0, message: `   dsh: [dry-run] будет ${exists ? "обновлён" : "создан"} блок в ${patchFile} (configPath: ${hooksPath})` }
  }
  const link = resolveWriteTarget(patchFile)
  let backup: string | undefined
  if (exists) backup = backupFile(patchFile)
  try { atomicWrite(link, next) } catch (e: any) { throw new Error(`не удалось записать ${patchFile}: ${e?.message ?? e}; файл не изменён`) }
  const msgs: string[] = []
  if (backup) msgs.push(`   dsh: backup ${backup}`)
  msgs.push(`   dsh: мост @deepseek-ai/dsh-hooks-claude-code ${exists ? "обновлён" : "добавлен"} в ${patchFile} (configPath: ${hooksPath})`)
  return { code: 0, changed: true, existed: exists, target: patchFile, foreign: 0, message: msgs.join("\n"), backup }
}

export function mergeDshPatchCli(patchFile: string, hooksPath: string, dryRun: boolean): number {
  try {
    const r = mergeDshPatchFile(patchFile, hooksPath, { dryRun })
    process.stdout.write(r.message + "\n")
    return 0
  } catch (e: any) {
    process.stderr.write(`   ОШИБКА: ${patchFile}: ${e?.message ?? e}; файл не изменён\n`)
    return 2
  }
}

/** Убрать старый блок моста agent-guard из cordis.patch.yml (переход на нативный плагин). */
export function removeDshPatchFile(patchFile: string, opts: { dryRun?: boolean } = {}): MergeOutcome {
  const dry = !!opts.dryRun
  const exists = existsSync(patchFile)
  if (!exists) {
    return { code: 0, changed: false, existed: false, target: patchFile, foreign: 0, message: `   dsh: ${patchFile} нет — старый мост не найден` }
  }
  let raw = ""
  try { raw = readFileSync(patchFile, "utf-8") } catch (e: any) { throw new Error(`не удалось прочитать ${patchFile}: ${e?.message ?? e}`) }
  const b = raw.indexOf(DSH_BEGIN)
  if (b < 0) {
    return { code: 0, changed: false, existed: true, target: patchFile, foreign: 0, message: `   dsh: старый мост в ${patchFile} не найден` }
  }
  const e = raw.indexOf(DSH_END, b)
  if (e < 0) throw new Error(`повреждённый блок agent-guard в ${patchFile}: нет завершающего маркера`)
  let next = raw.slice(0, b) + raw.slice(e + DSH_END.length)
  // убрать пустые строки, оставшиеся от удалённого блока (но не трогать содержимое вокруг)
  next = next.replace(/^\n+/, "").replace(/\n{3,}/g, "\n\n").replace(/[ \t]+\n/g, "\n").trimStart()
  if (next.trim()) next = next.replace(/\n*$/, "\n")
  if (dry) {
    return { code: 0, changed: true, existed: true, target: patchFile, foreign: 0, message: `   dsh: [dry-run] старый мост будет удалён из ${patchFile}` }
  }
  const link = resolveWriteTarget(patchFile)
  const bak = backupFile(patchFile)
  try { atomicWrite(link, next) } catch (e: any) { throw new Error(`не удалось записать ${patchFile}: ${e?.message ?? e}; файл не изменён`) }
  return {
    code: 0, changed: true, existed: true, target: patchFile, foreign: 0, backup: bak,
    message: `   dsh: backup ${bak}\n   dsh: старый мост @deepseek-ai/dsh-hooks-claude-code удалён из ${patchFile} (переход на нативный плагин)`,
  }
}

export function removeDshPatchCli(patchFile: string, dryRun: boolean): number {
  try {
    const r = removeDshPatchFile(patchFile, { dryRun })
    process.stdout.write(r.message + "\n")
    return 0
  } catch (e: any) {
    process.stderr.write(`   ОШИБКА: ${patchFile}: ${e?.message ?? e}; файл не изменён\n`)
    return 2
  }
}

// --- DeepSeek Harness: fallback-регистрация bundle-плагина в package.json профиля ---

export function addDshBundleToProfile(profileDir: string, linkDir: string, name = "agent-guard-dsh", opts: { dryRun?: boolean } = {}): MergeOutcome {
  const dry = !!opts.dryRun
  const manifestPath = path.join(profileDir, "package.json")
  if (!existsSync(manifestPath)) {
    throw new Error(`профиль DSH не инициализирован: нет ${manifestPath} (открой DSH Desktop/CLI один раз)`)
  }
  let raw = ""
  try { raw = readFileSync(manifestPath, "utf-8") } catch (e: any) { throw new Error(`не удалось прочитать ${manifestPath}: ${e?.message ?? e}`) }
  let data: Json
  try { data = JSON.parse(raw) } catch (e: any) { throw new Error(`некорректный JSON в ${manifestPath}: ${e?.message ?? e}`) }
  if (!data || typeof data !== "object" || Array.isArray(data)) throw new Error(`${manifestPath}: ожидается JSON-объект`)
  if (data.dependencies === undefined || data.dependencies === null) data.dependencies = {}
  if (typeof data.dependencies !== "object" || Array.isArray(data.dependencies)) throw new Error(`${manifestPath}: dependencies должен быть объектом`)
  if (data.dsh === undefined || data.dsh === null) data.dsh = {}
  if (typeof data.dsh !== "object" || Array.isArray(data.dsh)) throw new Error(`${manifestPath}: dsh должен быть объектом`)
  if (data.dsh.profile === undefined || data.dsh.profile === null) data.dsh.profile = {}
  if (typeof data.dsh.profile !== "object" || Array.isArray(data.dsh.profile)) throw new Error(`${manifestPath}: dsh.profile должен быть объектом`)
  const bundles = data.dsh.profile.bundles
  if (bundles !== undefined && !Array.isArray(bundles)) throw new Error(`${manifestPath}: dsh.profile.bundles должен быть массивом`)
  if (bundles !== undefined && !bundles.every((x: any) => typeof x === "string")) throw new Error(`${manifestPath}: dsh.profile.bundles должен быть массивом строк`)

  const depSpec = `link:${linkDir}`
  data.dependencies[name] = depSpec
  if (!Array.isArray(data.dsh.profile.bundles)) data.dsh.profile.bundles = []
  let addedBundle = false
  if (!data.dsh.profile.bundles.includes(name)) { data.dsh.profile.bundles.push(name); addedBundle = true }
  const next = JSON.stringify(data, null, 2) + "\n"
  if (next === raw) {
    return { code: 0, changed: false, existed: true, target: manifestPath, foreign: 0, message: `   dsh: профиль уже содержит ${name} (${manifestPath})` }
  }
  if (dry) {
    return { code: 0, changed: true, existed: true, target: manifestPath, foreign: 0, message: `   dsh: [dry-run] будет добавлен bundle ${name} (${depSpec})${addedBundle ? " и включён в dsh.profile.bundles" : ""} в ${manifestPath}` }
  }
  const link = resolveWriteTarget(manifestPath)
  const bak = backupFile(manifestPath)
  try { atomicWrite(link, next) } catch (e: any) { throw new Error(`не удалось записать ${manifestPath}: ${e?.message ?? e}; файл не изменён`) }
  return {
    code: 0, changed: true, existed: true, target: manifestPath, foreign: 0, backup: bak,
    message: `   dsh: backup ${bak}\n   dsh: bundle ${name} добавлен в ${manifestPath} (${depSpec})${addedBundle ? " и включён в dsh.profile.bundles" : ""}`,
  }
}

export function addDshBundleCli(profileDir: string, linkDir: string, name: string, dryRun: boolean): number {
  try {
    const r = addDshBundleToProfile(profileDir, linkDir, name || "agent-guard-dsh", { dryRun })
    process.stdout.write(r.message + "\n")
    return 0
  } catch (e: any) {
    process.stderr.write(`   ОШИБКА: ${profileDir}: ${e?.message ?? e}; файл не изменён\n`)
    return 2
  }
}

// --- Удаление только хуков agent-guard (uninstall/rollback), чужие хуки сохраняются ---

export function removeHooksFile(kind: Kind, filePath: string, opts: { dryRun?: boolean } = {}): MergeOutcome {
  if (!HOOK_HARNESSES.includes(kind)) throw new Error(`неизвестный harness: ${kind}`)
  const dry = !!opts.dryRun
  const { exists, data } = readJson(filePath)
  if (!exists) {
    return { code: 0, changed: false, existed: false, target: filePath, foreign: 0, message: `   ${kind}: ${filePath} нет — пропуск` }
  }
  const orig = JSON.stringify(data)
  const copy: Json = JSON.parse(orig)
  let removed = 0
  let foreign = 0
  const hooks = copy.hooks
  if (hooks && typeof hooks === "object" && !Array.isArray(hooks)) {
    if (kind === "cursor" || kind === "copilot") {
      const list = kind === "cursor" ? hooks.preToolUse : hooks.preToolUse
      if (Array.isArray(list)) {
        const kept: any[] = []
        for (const h of list) {
          if (isOurs(h, kind)) removed++
          else { foreign++; kept.push(h) }
        }
        if (removed > 0) {
          if (kept.length) hooks.preToolUse = kept
          else delete hooks.preToolUse
        }
      }
      if (kind === "cursor" && Array.isArray(hooks.beforeShellExecution)) {
        const kept = hooks.beforeShellExecution.filter((h: any) => {
          if (isOurs(h, "cursor")) { removed++; return false }
          return true
        })
        if (kept.length) hooks.beforeShellExecution = kept
        else delete hooks.beforeShellExecution
      }
    } else {
      const event = hookLabel(kind)
      const list = hooks[event]
      if (Array.isArray(list)) {
        const keptGroups: any[] = []
        for (const g of list) {
          if (g && typeof g === "object" && Array.isArray(g.hooks)) {
            const others = g.hooks.filter((h: any) => {
              if (isOurs(h, kind)) { removed++; return false }
              return true
            })
            const keptOwn = g.hooks.length - others.length
            if (others.length) {
              if (keptOwn > 0) keptGroups.push({ ...g, hooks: others })
              else keptGroups.push(g)
              foreign += others.length
            }
            continue
          }
          keptGroups.push(g)
        }
        if (removed > 0) {
          if (keptGroups.length) hooks[event] = keptGroups
          else delete hooks[event]
        }
      }
    }
    if (Object.keys(hooks).length === 0) delete copy.hooks
  }
  const changed = JSON.stringify(copy) !== orig
  if (!changed) {
    return {
      code: 0, changed: false, existed: true, target: filePath, foreign,
      message: `   ${kind}: хуков agent-guard нет — изменений нет${dry ? " [dry-run]" : ""}`,
    }
  }
  const link = resolveWriteTarget(filePath)
  if (dry) {
    return {
      code: 0, changed: true, existed: true, target: filePath, foreign,
      message: `   ${kind}: [dry-run] будет удалено хуков agent-guard: ${removed} из ${filePath}; чужих сохранено: ${foreign}`,
    }
  }
  const bak = backupFile(filePath)
  try {
    atomicWrite(link, JSON.stringify(copy, null, 2) + "\n")
  } catch (e: any) {
    throw new Error(`не удалось записать ${filePath}: ${e?.message ?? e}; файл не изменён`)
  }
  return {
    code: 0, changed: true, existed: true, target: filePath, foreign, backup: bak,
    message: `   ${kind}: backup ${bak}\n   ${kind}: удалено хуков agent-guard: ${removed} из ${filePath} (чужих сохранено: ${foreign}, прочие ключи сохранены)`,
  }
}

export function removeHooksCli(kind: string, filePath: string, dryRun: boolean): number {
  try {
    const r = removeHooksFile(kind as Kind, filePath, { dryRun })
    process.stdout.write(r.message + "\n")
    return 0
  } catch (e: any) {
    process.stderr.write(`   ОШИБКА: ${filePath}: ${e?.message ?? e}; файл не изменён\n`)
    return 2
  }
}

export function removeDshBundleFromProfile(profileDir: string, name = "agent-guard-dsh", opts: { dryRun?: boolean } = {}): MergeOutcome {
  const dry = !!opts.dryRun
  const manifestPath = path.join(profileDir, "package.json")
  if (!existsSync(manifestPath)) {
    return { code: 0, changed: false, existed: false, target: manifestPath, foreign: 0, message: `   dsh: ${manifestPath} нет — пропуск` }
  }
  let raw = ""
  try { raw = readFileSync(manifestPath, "utf-8") } catch (e: any) { throw new Error(`не удалось прочитать ${manifestPath}: ${e?.message ?? e}`) }
  let data: Json
  try { data = JSON.parse(raw) } catch (e: any) { throw new Error(`некорректный JSON в ${manifestPath}: ${e?.message ?? e}`) }
  if (!data || typeof data !== "object" || Array.isArray(data)) throw new Error(`${manifestPath}: ожидается JSON-объект`)
  let removed = 0
  if (data.dependencies && typeof data.dependencies === "object" && !Array.isArray(data.dependencies)) {
    if (Object.prototype.hasOwnProperty.call(data.dependencies, name)) {
      delete data.dependencies[name]
      removed++
    }
  }
  if (data.dsh && typeof data.dsh === "object" && data.dsh.profile && typeof data.dsh.profile === "object" && Array.isArray(data.dsh.profile.bundles)) {
    const before = data.dsh.profile.bundles.length
    data.dsh.profile.bundles = data.dsh.profile.bundles.filter((x: any) => x !== name)
    if (data.dsh.profile.bundles.length !== before) removed++
  }
  if (removed === 0) {
    return {
      code: 0, changed: false, existed: true, target: manifestPath, foreign: 0,
      message: `   dsh: bundle ${name} не найден в ${manifestPath} — изменений нет${dry ? " [dry-run]" : ""}`,
    }
  }
  const next = JSON.stringify(data, null, 2) + "\n"
  if (dry) {
    return {
      code: 0, changed: true, existed: true, target: manifestPath, foreign: 0,
      message: `   dsh: [dry-run] будет удалён bundle ${name} из ${manifestPath}`,
    }
  }
  const link = resolveWriteTarget(manifestPath)
  const bak = backupFile(manifestPath)
  try { atomicWrite(link, next) } catch (e: any) { throw new Error(`не удалось записать ${manifestPath}: ${e?.message ?? e}; файл не изменён`) }
  return {
    code: 0, changed: true, existed: true, target: manifestPath, foreign: 0, backup: bak,
    message: `   dsh: backup ${bak}\n   dsh: bundle ${name} удалён из ${manifestPath}`,
  }
}

export function removeDshBundleCli(profileDir: string, name: string, dryRun: boolean): number {
  try {
    const r = removeDshBundleFromProfile(profileDir, name || "agent-guard-dsh", { dryRun })
    process.stdout.write(r.message + "\n")
    return 0
  } catch (e: any) {
    process.stderr.write(`   ОШИБКА: ${profileDir}: ${e?.message ?? e}; файл не изменён\n`)
    return 2
  }
}
