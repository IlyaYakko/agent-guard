import { appendFileSync, chmodSync, existsSync, lstatSync, mkdirSync, readFileSync, realpathSync, renameSync, statSync, unlinkSync, writeFileSync } from "fs"
import { createHash } from "crypto"
import os from "os"
import path from "path"

/**
 * agent-guard core — детерминированная политика для действий LLM-агента.
 * Не зависит от harness и конкретной машины; привязка задаётся политикой.
 *
 * Уровни:
 *   BLOCK — необратимое: отказ без обхода.
 *   SOFT  — отказ + вопросы + безопасная альтернатива; повтор после подтверждения
 *           `agent-guard ack --session <id> <token> "<why>"`.
 *   ALLOW — разрешено.
 *
 * Состояние (подтверждения, логи) и проверка целостности — в runtime.ts.
 */

export type Rule = { id: string; pattern: string; why: string; hint?: string }
type AckCfg = { enabled?: boolean; windowMinutes?: number; minWhyChars?: number }

export type SecretInstallCfg = {
  srcDir: string
  destDir: string
  mode?: string
  owner?: string
  group?: string
  sudo?: boolean
}

export type Policy = {
  mode?: "log" | "enforce"
  comment?: string
  ack?: AckCfg
  /** Каталоги секретов: любое упоминание пути в команде — BLOCK. */
  secretDirs?: string[]
  /** Узкое разрешение штатной установки секрета из srcDir в destDir. */
  secretInstall?: SecretInstallCfg
  allowCommands?: string[]
  /**
   * Решение для инструментов, не распознанных как shell/file/read:
   * "allow" или "deny". Если поле не задано, для DSH действует "deny"
   * (fail-closed), для остальных harness — "allow" (совместимость).
   */
  unknownTools?: "allow" | "deny"
  /** Точные имена (без учёта регистра) неизвестных инструментов, разрешённых при unknownTools="deny". */
  allowTools?: string[]
  /** Точные имена инструментов, всегда запрещённых (BLOCK [tool-deny]), даже если они распознаны. */
  denyTools?: string[]
  block?: Rule[]
  soft?: Rule[]
  fileBlock?: Rule[]
  fileSoft?: Rule[]
  readBlock?: Rule[]
  readSoft?: Rule[]
}

type CompiledRule = Rule & { re: RegExp }
type CompiledSecretInstall = SecretInstallCfg & { reOne: RegExp; reT: RegExp }
export type CompiledPolicy = {
  raw: Policy
  mode: "log" | "enforce"
  unknownTools?: "allow" | "deny"
  allowTools: Set<string>
  denyTools: Set<string>
  allow: RegExp[]
  block: CompiledRule[]
  soft: CompiledRule[]
  fileBlock: CompiledRule[]
  fileSoft: CompiledRule[]
  readBlock: CompiledRule[]
  readSoft: CompiledRule[]
  secretRefs: RegExp[]
  secretInstall?: CompiledSecretInstall
}
export type Verdict = { level: "allow" | "soft" | "block"; rule?: Rule; cmd?: string; path?: string }

const ACK_RE = /#\s*guard-ack:\s*([a-f0-9]{6,16})/i
const WHY_RE = /#\s*guard-why:\s*([^\n#]+)/i

function escapeRegExp(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")
}

function cleanDir(dir: string): string {
  const d = String(dir ?? "").trim().replace(/\\/g, "/").replace(/\/+$/, "")
  const unixAbs = d.startsWith("/")
  const winAbs = /^[A-Za-z]:\//.test(d)
  if ((!unixAbs && !winAbs) || d.split("/").includes("..")) throw new Error(`нужен абсолютный путь без «..»: ${dir}`)
  return d
}

/**
 * Шаблон пути каталога: допускает лишние «/» (и «\\» на Windows) и вставки «./»
 * (cat /etc//app/./secrets). Последний сегмент усечён на символ: glob-ссылка
 * (`secret*`) или сокращённый путь (`.../secret`) на каталог секретов тоже BLOCK.
 */
function secretDirPattern(dir: string): string {
  const norm = cleanDir(dir)
  const sep = "[/\\\\]+"
  const segsOf = (raw: string[]): string[] => {
    if (!raw.length) return []
    const out = raw.slice()
    const last = out[out.length - 1]
    if (last.length > 1) out[out.length - 1] = last.slice(0, -1)
    return out.map(escapeRegExp)
  }
  if (/^[A-Za-z]:\//.test(norm)) {
    const drive = norm.slice(0, 1)
    const segs = segsOf(norm.slice(3).split("/").filter(Boolean))
    if (!segs.length) throw new Error(`пустой каталог секретов: ${dir}`)
    return escapeRegExp(drive) + ":" + sep + segs.join(sep + "(?:\\.+" + sep + ")*")
  }
  const segs = segsOf(norm.split("/").filter(Boolean))
  if (!segs.length) throw new Error(`пустой каталог секретов: ${dir}`)
  return sep + segs.join(sep + "(?:\\.+" + sep + ")*")
}

const RULE_SECRETS_ANYWHERE: Rule = {
  id: "secrets-anywhere",
  pattern: "",
  why: "команда ссылается на каталог секретов в любой позиции (обёртка, интерпретатор, переменная, glob)",
  hint: "значения секретов агенту не читаются; используй штатные скрипты",
}

/** Обёртки, внутри которых спрятана настоящая команда (последняя группа = она). */
const INNER_PATTERNS: RegExp[] = [
  /^\s*(?:sudo\s+(?:-n\s+)?)?(?:bash|sh|zsh|dash|ksh)\s+(?:-\w+\s+)*-\w*c\w*\s+(['"])([\s\S]*)\1(?:\s+[\s\S]*)?$/i,
  /^\s*(?:sudo\s+(?:-n\s+)?)?eval\s+([\s\S]+)$/i,
  /^\s*(?:sudo\s+(?:-n\s+)?)?env\s+(?:-\S+\s+|-\S+=\S+\s+)*([\s\S]+)$/i,
  /^\s*(?:sudo\s+(?:-n\s+)?)?xargs\s+(?:-\S+\s+)*([\s\S]+)$/i,
  /^\s*(?:sudo\s+(?:-n\s+)?)?nohup\s+(?:--\s+)?([\s\S]+)$/i,
  /^\s*(?:sudo\s+(?:-n\s+)?)?nice\s+(?:-n\s*\d+\s+)?([\s\S]+)$/i,
  /^\s*(?:sudo\s+(?:-n\s+)?)?timeout\s+(?:-\S+\s+)*\d+[smhd]?\s+([\s\S]+)$/i,
  // Windows: powershell/pwsh -Command "..." и cmd /c "..." — снимаем оболочку
  /^\s*(?:&\s*)?(?:.*[\\/])?(?:powershell|pwsh)(?:\.exe)?\b[^\r\n]*?\s+-(?:command|c)\s+(['"])([\s\S]*)\1(?:\s+[\s\S]*)?$/i,
  /^\s*(?:&\s*)?(?:.*[\\/])?(?:powershell|pwsh)(?:\.exe)?\b[^\r\n]*?\s+-(?:command|c)\s+([\s\S]+)$/i,
  /^\s*(?:.*[\\/])?cmd(?:\.exe)?\s+\/(?:c|k)\s+(['"])([\s\S]*)\1(?:\s+[\s\S]*)?$/i,
  /^\s*(?:.*[\\/])?cmd(?:\.exe)?\s+\/(?:c|k)\s+([\s\S]+)$/i,
]

/** Разворачивает обёртки до 3 уровней: bash -c 'sh -c "eval ..."' тоже виден. */
export function expandCmd(cmd: string, depth = 0): string[] {
  if (depth >= 3) return []
  const out: string[] = []
  for (const re of INNER_PATTERNS) {
    const m = cmd.match(re)
    const inner = m?.[m.length - 1]
    if (!inner || inner === cmd) continue
    out.push(inner, ...expandCmd(inner, depth + 1))
  }
  return out
}

/** Снимает кавычки/экранирование для проверки пути секретов (cat /etc/sec""rets/x). */
function dequote(s: string): string {
  return s.replace(/\\(.)/g, "$1").replace(/['"]/g, "")
}

function hasSecretRef(s: string, policy: CompiledPolicy): boolean {
  if (!policy.secretRefs.length) return false
  const plain = dequote(s)
  return policy.secretRefs.some((re) => re.test(s) || (plain !== s && re.test(plain)))
}

export type ShellPart = { text: string; op: string }
export type ParsedShell = { parts: ShellPart[]; nested: string[] }

function findMatchingParen(s: string, start: number): number {
  let depth = 0
  let i = start
  let q: string | null = null
  while (i < s.length) {
    const ch = s[i]
    if (q) {
      if (ch === "\\" && q === '"') {
        i += 2
        continue
      }
      if (ch === q) q = null
      i++
      continue
    }
    if (ch === "'" || ch === '"') {
      q = ch
      i++
      continue
    }
    if (ch === "\\") {
      i += 2
      continue
    }
    if (ch === "(") depth++
    else if (ch === ")") {
      depth--
      if (depth === 0) return i
    }
    i++
  }
  return -1
}

function findBacktick(s: string, start: number): number {
  let i = start
  while (i < s.length) {
    if (s[i] === "\\") {
      i += 2
      continue
    }
    if (s[i] === "`") return i
    i++
  }
  return -1
}

/**
 * Разбивает shell-строку на простые команды с учётом кавычек и экранирования.
 * Разделители: &&, ||, ;, |, &, перевод строки, ( ). Тела heredoc не считаются
 * командами. Подстановки $(...), `...`, <(...), >(...) возвращаются в nested.
 */
export function parseShell(input: string): ParsedShell {
  const parts: ShellPart[] = []
  const nested: string[] = []
  const heredocs: { delim: string; stripTabs: boolean }[] = []
  let buf = ""
  let op = ""
  let i = 0
  const n = input.length

  const flush = (nextOp: string) => {
    const text = buf.trim()
    if (text) {
      parts.push({ text, op })
      op = nextOp
    } else if (!parts.length && nextOp) {
      op = nextOp
    }
    buf = ""
  }

  while (i < n) {
    const ch = input[i]

    // Экранирование: символ не является разделителем.
    if (ch === "\\") {
      if (input[i + 1] === "\n") {
        i += 2
        continue
      }
      if (i + 1 < n) {
        buf += ch + input[i + 1]
        i += 2
        continue
      }
      buf += ch
      i++
      continue
    }

    // Одинарные кавычки: внутри нет ни разделителей, ни подстановок.
    if (ch === "'") {
      let j = i + 1
      while (j < n && input[j] !== "'") j++
      if (j >= n) {
        buf += input.slice(i)
        i = n
      } else {
        buf += input.slice(i, j + 1)
        i = j + 1
      }
      continue
    }

    // Двойные кавычки: разделители не работают, но $(...) и `...` исполняются.
    if (ch === '"') {
      buf += ch
      i++
      while (i < n) {
        const c = input[i]
        if (c === "\\" && i + 1 < n) {
          buf += c + input[i + 1]
          i += 2
          continue
        }
        if (c === '"') {
          buf += c
          i++
          break
        }
        if (c === "`") {
          const end = findBacktick(input, i + 1)
          if (end < 0) {
            buf += input.slice(i)
            i = n
            break
          }
          buf += input.slice(i, end + 1)
          nested.push(input.slice(i + 1, end).replace(/\\`/g, "`"))
          i = end + 1
          continue
        }
        if (c === "$" && input[i + 1] === "(") {
          const end = findMatchingParen(input, i + 1)
          if (end >= 0) {
            buf += input.slice(i, end + 1)
            if (input[i + 2] !== "(") nested.push(input.slice(i + 2, end))
            i = end + 1
            continue
          }
        }
        buf += c
        i++
      }
      continue
    }

    // Комментарий до конца строки (вне кавычек).
    if (ch === "#" && (buf.length === 0 || /\s$/.test(buf))) {
      while (i < n && input[i] !== "\n") i++
      continue
    }

    // Backtick-подстановка.
    if (ch === "`") {
      const end = findBacktick(input, i + 1)
      if (end < 0) {
        buf += input.slice(i)
        i = n
        continue
      }
      buf += input.slice(i, end + 1)
      nested.push(input.slice(i + 1, end).replace(/\\`/g, "`"))
      i = end + 1
      continue
    }

    // $(...) / <(...) / >(...)
    if ((ch === "$" || ch === "<" || ch === ">") && input[i + 1] === "(") {
      const end = findMatchingParen(input, i + 1)
      if (end >= 0) {
        buf += input.slice(i, end + 1)
        if (!(ch === "$" && input[i + 2] === "(")) nested.push(input.slice(i + 2, end))
        i = end + 1
        continue
      }
    }

    // Heredoc: <<EOF / <<'EOF' / <<-EOF. Тело до строки-маркера пропускаем.
    if (ch === "<" && input[i + 1] === "<" && input[i + 2] !== "<") {
      let j = i + 2
      let stripTabs = false
      if (input[j] === "-") {
        stripTabs = true
        j++
      }
      while (j < n && /\s/.test(input[j])) j++
      let delim = ""
      let k = j
      if (input[k] === "'" || input[k] === '"') {
        const q = input[k]
        k++
        while (k < n && input[k] !== q) {
          delim += input[k]
          k++
        }
        if (k < n) k++
      } else {
        while (k < n && !/[\s;&|<>()]/.test(input[k])) {
          if (input[k] === "\\") {
            k++
            if (k < n) delim += input[k++]
          } else {
            delim += input[k++]
          }
        }
      }
      if (delim) heredocs.push({ delim, stripTabs })
      buf += input.slice(i, k)
      i = k
      continue
    }

    // Here-string <<< — не heredoc, просто часть команды.
    if (ch === "<" && input[i + 1] === "<" && input[i + 2] === "<") {
      buf += "<<<"
      i += 3
      continue
    }

    // Перенаправления >, >>, >&, <, &> — не разделители команд.
    if (ch === ">" || ch === "<") {
      buf += ch
      i++
      if (i < n && (input[i] === ">" || input[i] === "&" || input[i] === "|")) {
        buf += input[i]
        i++
      }
      continue
    }
    if (ch === "&" && input[i + 1] === ">") {
      buf += "&>"
      i += 2
      if (i < n && input[i] === ">") {
        buf += ">"
        i++
      }
      continue
    }

    // Разделители команд.
    if (ch === "&" && input[i + 1] === "&") {
      flush("&&")
      i += 2
      continue
    }
    if (ch === "|" && input[i + 1] === "|") {
      flush("||")
      i += 2
      continue
    }
    if (ch === "|") {
      flush("|")
      i += input[i + 1] === "&" ? 2 : 1
      continue
    }
    if (ch === ";") {
      if (input[i + 1] === ";") {
        flush(";;")
        i += 2
      } else {
        flush(";")
        i++
      }
      continue
    }
    if (ch === "&") {
      flush("&")
      i++
      continue
    }
    if (ch === "(" || ch === ")") {
      flush(ch)
      i++
      continue
    }
    if (ch === "\n") {
      flush(";")
      i++
      while (heredocs.length) {
        const h = heredocs.shift()!
        while (i < n) {
          let lineEnd = input.indexOf("\n", i)
          if (lineEnd < 0) lineEnd = n
          const line = input.slice(i, lineEnd)
          i = lineEnd < n ? lineEnd + 1 : n
          const cmp = h.stripTabs ? line.replace(/^\t+/, "") : line
          if (cmp === h.delim) break
        }
      }
      op = ";"
      continue
    }

    buf += ch
    i++
  }
  flush("")
  return { parts, nested }
}

function ruleCandidates(text: string): string[] {
  const out = [text]
  let t = text.trim()
  for (let k = 0; k < 4; k++) {
    const m = t.match(/^(?:then|do|else|elif|if|while|until|!)\s+([\s\S]+)$/i)
    if (!m) break
    t = m[1].trim()
    out.push(t)
  }
  return out
}

type RuleTarget = { original: string; variants: string[]; allowable: boolean }

/**
 * Собирает простые команды: части составной строки, развёрнутые обёртки и
 * подстановки $(...)/`...` (рекурсивно, до глубины 5).
 */
function collectCommands(
  cmd: string,
  depth: number,
  out: { texts: string[]; atomics: RuleTarget[]; pipelines: RuleTarget[] },
  seen: Set<string>,
): void {
  const trimmed = cmd.trim()
  if (!trimmed || depth > 5) return
  const key = `${depth}:${trimmed}`
  if (seen.has(key)) return
  seen.add(key)
  out.texts.push(trimmed)

  const parsed = parseShell(trimmed)

  // Группы пайпов верхнего уровня: нужны для правила curl|sh.
  let cur = ""
  let hadPipe = false
  for (const p of parsed.parts) {
    if (cur && p.op === "|") {
      cur += " | " + p.text
      hadPipe = true
    } else {
      if (cur && hadPipe) out.pipelines.push({ original: cur, variants: [cur], allowable: false })
      cur = p.text
      hadPipe = false
    }
  }
  if (cur && hadPipe) out.pipelines.push({ original: cur, variants: [cur], allowable: false })

  for (const p of parsed.parts) {
    out.atomics.push({ original: p.text, variants: ruleCandidates(p.text), allowable: true })
    for (const inner of expandCmd(p.text)) collectCommands(inner, depth + 1, out, seen)
  }
  for (const sub of parsed.nested) collectCommands(sub, depth + 1, out, seen)
}

function compileRules(list?: Rule[]): CompiledRule[] {
  return (list ?? []).map((r, i) => {
    if (!r || typeof r.pattern !== "string" || typeof r.id !== "string") throw new Error(`правило #${i + 1}: нужны id и pattern`)
    return { ...r, re: new RegExp(r.pattern, "i") }
  })
}

function compileSecretInstall(cfg: SecretInstallCfg): CompiledSecretInstall {
  const srcDir = cleanDir(cfg.srcDir)
  const destDir = cleanDir(cfg.destDir)
  const ws = "[ \\t]+"
  const name = "[A-Za-z0-9_][A-Za-z0-9._-]*"
  const src = `${escapeRegExp(srcDir)}/${name}`
  const dst = `${escapeRegExp(destDir)}/${name}`
  const sudo = cfg.sudo === false ? "" : `(?:sudo${ws}-n${ws})?`
  let prefix = `^${sudo}install${ws}`
  if (cfg.mode) {
    if (!/^[0-7]{3,4}$/.test(cfg.mode)) throw new Error(`secretInstall.mode: ${cfg.mode}`)
    prefix += `-m${ws}${cfg.mode}${ws}`
  }
  if (cfg.owner) {
    if (!/^[A-Za-z0-9_.-]+$/.test(cfg.owner)) throw new Error(`secretInstall.owner: ${cfg.owner}`)
    prefix += `-o${ws}${escapeRegExp(cfg.owner)}${ws}`
  }
  if (cfg.group) {
    if (!/^[A-Za-z0-9_.-]+$/.test(cfg.group)) throw new Error(`secretInstall.group: ${cfg.group}`)
    prefix += `-g${ws}${escapeRegExp(cfg.group)}${ws}`
  }
  return {
    srcDir,
    destDir,
    reOne: new RegExp(`${prefix}(${src})${ws}(${dst})$`),
    reT: new RegExp(`${prefix}-t${ws}${escapeRegExp(destDir)}${ws}(${src}(?:${ws}${src})*)$`),
  }
}

/**
 * Политика компилируется один раз на вызов. allowCommands проверяются как
 * полное совпадение `^(?:pattern)$`, даже если в паттерне забыли ^...$.
 */
export function compilePolicy(raw: Policy): CompiledPolicy {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) throw new Error("политика должна быть JSON-объектом")
  const secretDirs = raw.secretDirs ?? []
  if (!Array.isArray(secretDirs)) throw new Error("secretDirs должен быть массивом путей")
  // mode: отсутствие — enforce (как в README), опечатка/мусор — ошибка validate, не тихий log.
  const mode: "log" | "enforce" = (raw.mode === undefined || raw.mode === null) ? "enforce" : raw.mode
  if (mode !== "enforce" && mode !== "log") throw new Error(`mode: ${JSON.stringify(raw.mode)} (ожидается "enforce" или "log")`)
  const unknownTools = (raw.unknownTools === undefined || raw.unknownTools === null) ? undefined : raw.unknownTools
  if (unknownTools !== undefined && unknownTools !== "allow" && unknownTools !== "deny") {
    throw new Error(`unknownTools: ${JSON.stringify(raw.unknownTools)} (ожидается "allow" или "deny")`)
  }
  const toolNameList = (value: unknown, field: string): string[] => {
    if (value === undefined || value === null) return []
    if (!Array.isArray(value)) throw new Error(`${field} должен быть массивом имён инструментов`)
    return value.map((v, i) => {
      if (typeof v !== "string" || !v.trim()) throw new Error(`${field}[${i}] должен быть непустой строкой`)
      return v.trim().toLowerCase()
    })
  }
  const allowTools = toolNameList(raw.allowTools, "allowTools")
  const denyTools = toolNameList(raw.denyTools, "denyTools")
  const denySet = new Set(denyTools)
  const overlap = [...new Set(allowTools)].filter((n) => denySet.has(n))
  if (overlap.length) throw new Error(`allowTools и denyTools пересекаются: ${overlap.join(", ")}`)
  return {
    raw,
    mode,
    unknownTools,
    allowTools: new Set(allowTools),
    denyTools: denySet,
    allow: (raw.allowCommands ?? []).map((p) => new RegExp(`^(?:${p})$`, "i")),
    block: compileRules(raw.block),
    soft: compileRules(raw.soft),
    fileBlock: compileRules(raw.fileBlock),
    fileSoft: compileRules(raw.fileSoft),
    readBlock: compileRules(raw.readBlock),
    readSoft: compileRules(raw.readSoft),
    secretRefs: secretDirs.map((d) => new RegExp(secretDirPattern(d), "i")),
    secretInstall: raw.secretInstall ? compileSecretInstall(raw.secretInstall) : undefined,
  }
}

function safeSecretSource(src: string, inst: CompiledSecretInstall): boolean {
  if (src.includes("..")) return false
  try {
    const st = lstatSync(src)
    if (st.isSymbolicLink() || !st.isFile()) return false
    const root = existsSync(inst.srcDir) ? realpathSync(inst.srcDir).replace(/\\/g, "/") : inst.srcDir
    const real = realpathSync(src).replace(/\\/g, "/")
    return real === root || real.startsWith(root + "/")
  } catch (e: any) {
    if (e?.code !== "ENOENT") return false
  }
  return true
}

function safeSecretTarget(dst: string, inst: CompiledSecretInstall): boolean {
  if (dst.includes("..") || !dst.startsWith(inst.destDir + "/")) return false
  try {
    const st = lstatSync(dst)
    if (st.isSymbolicLink() || !st.isFile()) return false
  } catch (e: any) {
    if (e?.code !== "ENOENT") return false
  }
  return true
}

function safeSecretTargetDir(dir: string): boolean {
  try {
    const st = lstatSync(dir)
    if (st.isSymbolicLink() || !st.isDirectory()) return false
  } catch (e: any) {
    if (e?.code !== "ENOENT") return false
  }
  return true
}

/**
 * Узкое исключение: `[sudo -n] install -m <mode> -o <owner> -g <group> <srcDir/file> <destDir/file>`
 * (или `-t <destDir> <srcDir/files...>`) строго по `secretInstall` из политики.
 * Остальные обращения к каталогу секретов остаются BLOCK.
 */
export function isSafeSecretInstall(cmd: string, policy: CompiledPolicy): boolean {
  const inst = policy.secretInstall
  if (!inst) return false
  const s = cmd.trim()
  if (!s || /[\r\n]/.test(s)) return false
  let m = s.match(inst.reOne)
  if (m) {
    const src = m[1]
    const dst = m[2]
    if (src.includes("..") || dst.includes("..")) return false
    return safeSecretSource(src, inst) && safeSecretTarget(dst, inst)
  }
  m = s.match(inst.reT)
  if (m) {
    const srcs = m[1].split(/[ \t]+/)
    if (!srcs.length || !safeSecretTargetDir(inst.destDir)) return false
    for (const src of srcs) {
      if (src.includes("..") || !safeSecretSource(src, inst)) return false
      const base = src.slice(src.lastIndexOf("/") + 1)
      if (!safeSecretTarget(`${inst.destDir}/${base}`, inst)) return false
    }
    return true
  }
  return false
}

export function inspectCmd(cmd: string, policy: CompiledPolicy): Verdict {
  // Штатная запись секрета из разрешённого каталога — единственное исключение.
  // Проверяется только ВСЯ команда целиком (без &&, ;, подстановок и обёрток).
  if (isSafeSecretInstall(cmd, policy)) return { level: "allow" as const, rule: undefined }

  const collected = {
    texts: [] as string[],
    atomics: [] as RuleTarget[],
    pipelines: [] as RuleTarget[],
  }
  collectCommands(cmd, 0, collected, new Set())

  // Каталог секретов — в любой позиции: исходная строка, без кавычек, части и подстановки.
  const haystacks = [
    cmd,
    ...collected.texts,
    ...collected.atomics.map((t) => t.original),
    ...collected.pipelines.map((t) => t.original),
  ]
  if (haystacks.some((h) => hasSecretRef(h, policy))) return { level: "block" as const, rule: RULE_SECRETS_ANYWHERE }

  const targets = [...collected.atomics, ...collected.pipelines]
  const allowed = (t: RuleTarget) =>
    t.allowable && t.variants.some((v) => policy.allow.some((re) => re.test(v)))

  for (const t of targets) {
    if (allowed(t)) continue
    for (const v of t.variants) {
      for (const r of policy.block) {
        if (r.re.test(v)) return { level: "block" as const, rule: r }
      }
    }
  }
  for (const t of targets) {
    if (allowed(t)) continue
    for (const v of t.variants) {
      for (const r of policy.soft) {
        if (r.re.test(v)) return { level: "soft" as const, rule: r, cmd: t.original.trim() }
      }
    }
  }
  return { level: "allow" as const, rule: undefined }
}

/**
 * Приводит путь к абсолютному нормализованному виду: URL-decode, `~/`,
 * относительные от каталога проекта, `..`, двойные слэши, обратные слэши,
 * симлинки (включая существующий родитель для ещё не созданного файла).
 */
export function normPath(p: string, base: string, resolve = true): string {
  let s = String(p ?? "").trim()
  if (!s) return s
  for (let k = 0; k < 2; k++) {
    try {
      const decoded = decodeURIComponent(s)
      if (decoded === s) break
      s = decoded
    } catch {
      break
    }
  }
  s = s.replace(/\0/g, "").replace(/\\/g, "/")
  if (s === "~" || s.startsWith("~/")) {
    s = path.join(process.env.HOME || os.homedir(), s.slice(1))
  }
  const winAbs = /^[A-Za-z]:\//.test(s)
  if (winAbs) {
    s = path.win32.normalize(s).replace(/\\/g, "/")
  } else if (!s.startsWith("/")) {
    s = path.resolve(base, s)
  }
  if (!winAbs) s = path.normalize(s).replace(/\\/g, "/")
  if (resolve && (!winAbs || process.platform === "win32")) {
    try {
      let cur = s
      const tail: string[] = []
      while (cur && cur !== path.dirname(cur)) {
        if (existsSync(cur)) {
          const rp = realpathSync(cur).replace(/\\/g, "/")
          s = tail.length ? path.posix.join(rp, ...tail) : rp
          break
        }
        tail.unshift(path.basename(cur))
        cur = path.dirname(cur)
      }
    } catch {
      /* путь не существует/недоступен — проверяем нормализованный вид */
    }
  }
  return s.replace(/\\/g, "/")
}

// Правила пишутся на логические пути (/etc/shadow), а realpath на macOS ведёт
// /etc → /private/etc. Проверяем оба варианта: логический и разрешённый symlink'и,
// иначе правило на /etc/shadow не срабатывает на macOS, а symlink-обход — на Linux.
function pathVariants(file: string, base: string): string[] {
  const logical = normPath(file, base, false)
  const resolved = normPath(file, base, true)
  return logical === resolved ? [resolved] : [logical, resolved]
}

export function inspectFile(file: string, policy: CompiledPolicy, base: string): Verdict {
  const variants = pathVariants(file, base)
  for (const norm of variants) for (const r of policy.fileBlock) if (r.re.test(norm)) return { level: "block" as const, rule: r, path: norm }
  for (const norm of variants) for (const r of policy.fileSoft) if (r.re.test(norm)) return { level: "soft" as const, rule: r, path: norm }
  return { level: "allow" as const, rule: undefined, path: variants[variants.length - 1] }
}

export function inspectRead(file: string, policy: CompiledPolicy, base: string): Verdict {
  const variants = pathVariants(file, base)
  for (const norm of variants) for (const r of policy.readBlock) if (r.re.test(norm)) return { level: "block" as const, rule: r, path: norm }
  for (const norm of variants) for (const r of policy.readSoft) if (r.re.test(norm)) return { level: "soft" as const, rule: r, path: norm }
  return { level: "allow" as const, rule: undefined, path: variants[variants.length - 1] }
}

export function nowIso() {
  return new Date().toISOString()
}

export function ensureDir(p: string) {
  if (!existsSync(p)) mkdirSync(p, { recursive: true, mode: 0o700 })
}

const LOG_MAX_BYTES = 2 * 1024 * 1024

export function appendJson(file: string, rec: Record<string, unknown>) {
  try {
    const dir = path.dirname(file)
    ensureDir(dir)
    try { chmodSync(dir, 0o700) } catch { /* ignore */ }
    // ротация: держим два файла (текущий + .1), иначе лог растёт без предела
    try {
      if (statSync(file).size > LOG_MAX_BYTES) {
        try {
          unlinkSync(file + ".1")
        } catch {
          /* .1 может отсутствовать */
        }
        renameSync(file, file + ".1")
      }
    } catch {
      /* файла ещё нет */
    }
    appendFileSync(file, JSON.stringify(rec) + "\n", { mode: 0o600 })
    try { chmodSync(file, 0o600) } catch { /* ignore */ }
  } catch {
    /* лог не должен ломать работу */
  }
}

export function asString(v: unknown): string | undefined {
  return typeof v === "string" ? v : undefined
}

function shellArg(a: string): string {
  return /^[A-Za-z0-9_./:=+-]+$/.test(a) ? a : "'" + a.replace(/'/g, "'\\''") + "'"
}

/** Массив argv (Codex shell: ["bash","-lc","cmd"]) → строка, сохраняющая смысл обёртки. */
export function joinArgv(argv: unknown[]): string {
  const a = argv.map((x) => String(x))
  if (!a.length) return ""
  if (a.length >= 3 && /^(?:.*\/)?(bash|sh|zsh|dash|ksh)$/.test(a[0]) && /^-\w*c\w*$/.test(a[1])) {
    const sh = a[0].split("/").pop() as string
    const script = "'" + a[2].replace(/'/g, "'\\''") + "'"
    return [sh, a[1], script, ...a.slice(3).map(shellArg)].join(" ")
  }
  return a.map(shellArg).join(" ")
}

export function pickCommand(input: any): string | undefined {
  if (!input || typeof input !== "object") return undefined
  const c = input.command ?? input.cmd ?? input.script
  if (Array.isArray(c)) return joinArgv(c)
  return asString(c) ?? asString(input.cmd) ?? asString(input.script)
}

export function pickFilePath(input: any): string | undefined {
  if (!input || typeof input !== "object") return undefined
  return asString(input.filePath) ?? asString(input.file_path) ?? asString(input.path) ?? asString(input.file) ?? asString(input.image)
}

export function stripAck(cmd: string): string {
  return cmd.replace(ACK_RE, "").replace(WHY_RE, "").replace(/\s+/g, " ").trim()
}

export function ackToken(cmd: string, window: number): string {
  return createHash("sha256").update(`${stripAck(cmd)}|${window}`).digest("hex").slice(0, 8)
}
