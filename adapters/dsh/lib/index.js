/**
 * agent-guard — нативный плагин DeepSeek Harness (DSH).
 *
 * Слушает `tools/pre-execute` (DSH 0.3.x) для всех инструментов без матчеров:
 * pwsh, read, write, edit, apply_patch, grep, glob, MCP и т. д. Отдаёт вызов
 * `agent-guard hook dsh` по stdin (внутренний структурированный транспорт) и
 * возвращает типизированный PreToolDecision:
 *   allow → next() (передаём решение дальше по цепочке DSH);
 *   deny  → { kind: 'deny', reason, info }.
 *
 * Fail-closed: отсутствие/поломка бинарника, таймаут, отмена (exec.signal),
 * невалидный ответ, ошибка самого плагина или политики → deny. Режим log/enforce
 * задаёт политика guard. Плагин не заменяет sandbox/approval DSH.
 */
import { spawn } from 'node:child_process'

export const name = 'agent-guard'

const PLACEHOLDER = '__AGENT_GUARD_BIN__'
const MAX_STDOUT = 1024 * 1024
const DEFAULT_TIMEOUT_MS = 15000
const ERROR_NAME = 'AgentGuardError'
const ERROR_CODE = 'AGENT_GUARD_DENIED'

function deny(reason, meta) {
  const info = { name: ERROR_NAME, code: ERROR_CODE }
  if (meta && typeof meta === 'object') {
    if (meta.level) info.level = String(meta.level)
    if (meta.rule) info.rule = String(meta.rule)
  }
  return {
    kind: 'deny',
    reason: String(reason || 'agent-guard: действие запрещено'),
    info,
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
    if (!text) {
      return deny('agent-guard: пустой ответ guard (fail closed): ожидался структурированный вердикт')
    }
    try {
      const parsed = JSON.parse(text)
      const verdict = parsed?.agentGuard
      if (!verdict || typeof verdict !== 'object') {
        return deny(`agent-guard: ответ guard без agentGuard (fail closed): ${text.slice(0, 200)}`)
      }
      if (verdict.decision === 'allow') return { kind: 'allow' }
      if (verdict.decision === 'deny') {
        const level = verdict.level === 'soft' ? 'soft' : 'block'
        const fallback = level === 'soft' ? 'agent-guard: SOFT-BLOCK' : 'agent-guard: BLOCK'
        return {
          kind: 'deny',
          reason: String(verdict.message || fallback),
          level,
          rule: typeof verdict.rule === 'string' ? verdict.rule : '',
        }
      }
      return deny(`agent-guard: неожиданное решение guard '${String(verdict.decision)}' (fail closed)`)
    } catch (e) {
      return deny(`agent-guard: некорректный JSON ответа guard (fail closed): ${String(e?.message ?? e)}`)
    }
  }
  const detail = stderr.trim().slice(0, 300)
  return deny(
    `agent-guard: guard завершился с ошибкой (${code ?? signal ?? 'unknown'}) — fail closed${detail ? `: ${detail}` : ''}`,
  )
}

/** Завершает дочерний процесс вместе с его деревом (таймаут/отмена). */
function terminateTree(child) {
  if (!child) return
  try {
    if (process.platform === 'win32') {
      if (!child.pid) {
        try { child.kill() } catch { /* ignore */ }
        return
      }
      // cmd.exe/.cmd запускает дочерний процесс: убиваем всё дерево через taskkill.
      const killer = spawn('taskkill', ['/PID', String(child.pid), '/T', '/F'], {
        stdio: 'ignore',
        windowsHide: true,
      })
      killer.on('error', () => { try { child.kill() } catch { /* ignore */ } })
      killer.on('exit', (code) => {
        if (code !== 0) { try { child.kill() } catch { /* ignore */ } }
      })
      if (typeof killer.unref === 'function') killer.unref()
      return
    }
    if (!child.pid) {
      try { child.kill('SIGKILL') } catch { /* ignore */ }
      return
    }
    // POSIX: guard запущен в собственной группе (detached: true), поэтому -pid
    // завершает и обёртку, и всех её потомков.
    try { process.kill(-child.pid, 'SIGKILL') } catch {
      try { child.kill('SIGKILL') } catch { /* ignore */ }
    }
  } catch {
    try { child.kill('SIGKILL') } catch { /* ignore */ }
  }
}

function abortedResult() {
  return deny('agent-guard: вызов отменён (abort signal) — fail closed', { level: 'block' })
}

function runGuard(binPath, payload, timeoutMs, signal) {
  if (signal && signal.aborted) return Promise.resolve(abortedResult())
  return new Promise((resolve) => {
    let child
    try {
      if (process.platform === 'win32' && /\.(?:cmd|bat)$/i.test(binPath)) {
        // .cmd/.bat нельзя запускать напрямую; shell:true в Bun на Windows иногда
        // роняет процесс, поэтому вызываем cmd.exe сами с фиксированными аргументами.
        const comspec = process.env.ComSpec || 'cmd.exe'
        const command = `"${binPath}" hook dsh`
        child = spawn(comspec, ['/d', '/s', '/c', `"${command}"`], {
          stdio: ['pipe', 'pipe', 'pipe'],
          windowsHide: true,
          windowsVerbatimArguments: true,
          env: process.env,
        })
      } else {
        child = spawn(binPath, ['hook', 'dsh'], {
          stdio: ['pipe', 'pipe', 'pipe'],
          windowsHide: true,
          env: process.env,
          detached: process.platform !== 'win32',
        })
      }
    } catch (e) {
      resolve(deny(`agent-guard: не удалось запустить ${binPath}: ${String(e?.message ?? e)} (fail closed)`))
      return
    }

    let stdout = ''
    let stderr = ''
    let settled = false
    let timer = null
    let abortListener = null

    const removeAbort = () => {
      if (!signal || !abortListener) return
      try {
        if (typeof signal.removeEventListener === 'function') signal.removeEventListener('abort', abortListener)
        else if (typeof signal.removeListener === 'function') signal.removeListener('abort', abortListener)
      } catch { /* ignore */ }
      abortListener = null
    }

    const finish = (result) => {
      if (settled) return
      settled = true
      if (timer !== null) clearTimeout(timer)
      removeAbort()
      resolve(result)
    }

    timer = setTimeout(() => {
      terminateTree(child)
      finish(deny(`agent-guard: таймаут ${timeoutMs} мс (fail closed)`, { level: 'block' }))
    }, timeoutMs)
    if (typeof timer.unref === 'function') timer.unref()

    if (signal) {
      abortListener = () => {
        terminateTree(child)
        finish(abortedResult())
      }
      try {
        if (typeof signal.addEventListener === 'function') signal.addEventListener('abort', abortListener, { once: true })
        else if (typeof signal.addListener === 'function') signal.addListener('abort', abortListener)
        else abortListener = null
      } catch {
        abortListener = null
      }
    }

    child.on('error', (e) => {
      finish(deny(`agent-guard: ошибка запуска ${binPath}: ${String(e?.message ?? e)} (fail closed)`))
    })
    child.stdout?.on('data', (chunk) => {
      if (stdout.length < MAX_STDOUT) stdout += chunk.toString('utf8')
    })
    child.stderr?.on('data', (chunk) => {
      if (stderr.length < 4096) stderr += chunk.toString('utf8')
    })
    child.stdin?.on('error', () => { /* guard мог завершиться до записи; итог даст close/timeout */ })
    child.on('close', (code, closeSignal) => {
      finish(classifyResponse(code, closeSignal, stdout, stderr))
    })

    try {
      child.stdin.end(JSON.stringify(payload))
    } catch (e) {
      terminateTree(child)
      finish(deny(`agent-guard: не удалось передать вызов guard: ${String(e?.message ?? e)} (fail closed)`))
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
      return deny('agent-guard: next() недоступен — fail closed', { level: 'block' })
    }
    if (!binPath) {
      return deny('agent-guard: binPath не настроен — вызов заблокирован (fail closed). Переустанови адаптер DSH.', { level: 'block' })
    }
    const payload = {
      hook_event_name: 'PreToolUse',
      tool_name: String(exec?.name ?? ''),
      tool_input: exec?.arguments ?? {},
      tool_use_id: exec?.callId ?? '',
      session_id: sessionIdOf(exec),
      cwd: workspaceOf(ctx, exec),
    }
    const result = await runGuard(binPath, payload, timeoutMs, exec?.signal)
    if (result.kind === 'allow') return next()
    const reason = result.reason || 'agent-guard: действие запрещено'
    const level = result.level || 'block'
    const rule = result.rule || ''
    try {
      const suffix = rule ? ` [${rule}]` : ''
      ctx?.logger?.warn?.(`agent-guard: deny ${level}${suffix} ${payload.tool_name}: ${reason.slice(0, 300)}`)
    } catch { /* ignore */ }
    return deny(reason, { level, rule })
  })
}
