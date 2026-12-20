/**
 * agent-guard — нативный плагин DeepSeek Harness (DSH).
 *
 * Слушает `tools/pre-execute` (DSH 0.3.x) для всех инструментов без матчеров:
 * pwsh, read, write, edit, apply_patch, grep, glob, MCP и т. д. Отдаёт вызов
 * `agent-guard hook claude` по stdin и возвращает типизированный PreToolDecision:
 *   allow → next() (передаём решение дальше по цепочке DSH);
 *   deny  → { kind: 'deny', reason, info }.
 *
 * Fail-closed: отсутствие/поломка бинарника, таймаут, невалидный ответ, ошибка
 * самого плагина или политики → deny. Режим log/enforce задаёт политика guard.
 * Плагин не заменяет sandbox/approval DSH.
 */
import { spawn } from 'node:child_process'

export const name = 'agent-guard'

const PLACEHOLDER = '__AGENT_GUARD_BIN__'
const MAX_STDOUT = 1024 * 1024
const DEFAULT_TIMEOUT_MS = 15000
const ERROR_NAME = 'AgentGuardError'
const ERROR_CODE = 'AGENT_GUARD_DENIED'

function deny(reason) {
  return {
    kind: 'deny',
    reason: String(reason || 'agent-guard: действие запрещено'),
    info: { name: ERROR_NAME, code: ERROR_CODE },
  }
}

function sessionIdOf(exec) {
  const session = exec?.agent?.session
  return String(
    session?.header?.id
    ?? session?.id
    ?? exec?.sessionId
    ?? exec?.session?.id
    ?? '',
  )
}

function workspaceOf(ctx, exec) {
  try {
    const wd = typeof ctx?.get === 'function' ? ctx.get('workingDirectory') : ctx?.workingDirectory
    const session = exec?.agent?.session
    if (wd && typeof wd.get === 'function' && session !== undefined) {
      const value = wd.get(session)
      if (typeof value === 'string' && value) return value
      if (value && typeof value.cwd === 'string' && value.cwd) return value.cwd
    }
    if (wd && typeof wd.get === 'function' && typeof session === 'string') {
      const value = wd.get(session)
      if (typeof value === 'string' && value) return value
    }
  } catch {
    // рабочая директория — необязательное уточнение; ниже fallback на cwd процесса
  }
  const direct = exec?.cwd ?? exec?.agent?.cwd ?? exec?.session?.cwd
  return typeof direct === 'string' && direct ? direct : process.cwd()
}

function classifyResponse(code, signal, stdout, stderr) {
  const text = stdout.trim()
  if (code === 0) {
    // Протокол claude-хука agent-guard: пустой stdout = allow.
    if (!text) return { kind: 'allow' }
    try {
      const parsed = JSON.parse(text)
      const out = parsed?.hookSpecificOutput
      const decision = out?.permissionDecision
      if (decision === 'deny') {
        return { kind: 'deny', reason: String(out?.permissionDecisionReason || 'agent-guard: BLOCK') }
      }
      if (decision === 'allow') return { kind: 'allow' }
    } catch (e) {
      return { kind: 'deny', reason: `agent-guard: некорректный JSON ответа guard (fail closed): ${String(e?.message ?? e)}` }
    }
    return { kind: 'deny', reason: `agent-guard: неожиданный ответ guard (fail closed): ${text.slice(0, 200)}` }
  }
  const detail = stderr.trim().slice(0, 300)
  return {
    kind: 'deny',
    reason: `agent-guard: guard завершился с ошибкой (${code ?? signal ?? 'unknown'}) — fail closed${detail ? `: ${detail}` : ''}`,
  }
}

function runGuard(binPath, payload, timeoutMs) {
  return new Promise((resolve) => {
    let child
    try {
      if (process.platform === 'win32' && /\.(?:cmd|bat)$/i.test(binPath)) {
        // .cmd/.bat нельзя запускать напрямую; shell:true в Bun на Windows иногда
        // роняет процесс, поэтому вызываем cmd.exe сами с фиксированными аргументами.
        const comspec = process.env.ComSpec || 'cmd.exe'
        const command = `"${binPath}" hook claude`
        child = spawn(comspec, ['/d', '/s', '/c', `"${command}"`], {
          stdio: ['pipe', 'pipe', 'pipe'],
          windowsHide: true,
          windowsVerbatimArguments: true,
          env: process.env,
        })
      } else {
        child = spawn(binPath, ['hook', 'claude'], {
          stdio: ['pipe', 'pipe', 'pipe'],
          windowsHide: true,
          env: process.env,
        })
      }
    } catch (e) {
      resolve({ kind: 'deny', reason: `agent-guard: не удалось запустить ${binPath}: ${String(e?.message ?? e)} (fail closed)` })
      return
    }

    let stdout = ''
    let stderr = ''
    let settled = false
    let timer = null

    const finish = (result) => {
      if (settled) return
      settled = true
      if (timer !== null) clearTimeout(timer)
      resolve(result)
    }

    timer = setTimeout(() => {
      try { child.kill() } catch { /* ignore */ }
      finish({ kind: 'deny', reason: `agent-guard: таймаут ${timeoutMs} мс (fail closed)` })
    }, timeoutMs)
    if (typeof timer.unref === 'function') timer.unref()

    child.on('error', (e) => {
      finish({ kind: 'deny', reason: `agent-guard: ошибка запуска ${binPath}: ${String(e?.message ?? e)} (fail closed)` })
    })
    child.stdout?.on('data', (chunk) => {
      if (stdout.length < MAX_STDOUT) stdout += chunk.toString('utf8')
    })
    child.stderr?.on('data', (chunk) => {
      if (stderr.length < 4096) stderr += chunk.toString('utf8')
    })
    child.on('close', (code, signal) => {
      finish(classifyResponse(code, signal, stdout, stderr))
    })

    try {
      child.stdin.end(JSON.stringify(payload))
    } catch (e) {
      finish({ kind: 'deny', reason: `agent-guard: не удалось передать вызов guard: ${String(e?.message ?? e)} (fail closed)` })
    }
  })
}

export function apply(ctx, config = {}) {
  const cfg = config && typeof config === 'object' ? config : {}
  const rawBin = typeof cfg.binPath === 'string' ? cfg.binPath.trim() : ''
  const binPath = rawBin && rawBin !== PLACEHOLDER ? rawBin : ''
  const rawTimeout = Number(cfg.timeoutMs)
  const timeoutMs = Number.isFinite(rawTimeout) && rawTimeout > 0 ? Math.floor(rawTimeout) : DEFAULT_TIMEOUT_MS

  try {
    ctx?.logger?.info?.(`agent-guard: native DSH plugin active (bin=${binPath || '<не настроен>'}, timeoutMs=${timeoutMs}, fail-closed)`)
  } catch { /* logging не должен ломать загрузку */ }

  ctx.on('tools/pre-execute', async (exec, next) => {
    if (typeof next !== 'function') {
      return deny('agent-guard: next() недоступен — fail closed')
    }
    if (!binPath) {
      return deny('agent-guard: binPath не настроен — вызов заблокирован (fail closed). Переустанови адаптер DSH.')
    }
    const payload = {
      hook_event_name: 'PreToolUse',
      tool_name: String(exec?.name ?? ''),
      tool_input: exec?.arguments ?? {},
      tool_use_id: exec?.callId ?? '',
      session_id: sessionIdOf(exec),
      cwd: workspaceOf(ctx, exec),
    }
    const result = await runGuard(binPath, payload, timeoutMs)
    if (result.kind === 'allow') return next()
    const reason = result.reason || 'agent-guard: действие запрещено'
    try { ctx?.logger?.warn?.(`agent-guard: deny ${payload.tool_name}: ${reason.slice(0, 300)}`) } catch { /* ignore */ }
    return deny(reason)
  })
}
