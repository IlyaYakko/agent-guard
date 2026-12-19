import { Plugin } from "@opencode/plugin"
import {
  asString, classifyTool, evaluateBash, evaluateFile, evaluateRead, guardPaths, pickCommand, pickFilePath,
  type Outcome,
} from "__AGENT_GUARD_RUNTIME__"

/**
 * Тонкий адаптер OpenCode для agent-guard.
 * Вся логика решений — в root-owned ядре /opt/agent-guard (runtime.ts),
 * плагин только передаёт события permission.evaluate / tool.execute.before.
 * Путь __AGENT_GUARD_RUNTIME__ подставляет install.sh.
 */
export default Plugin.define({
  id: "agent-guard",
  async setup(ctx) {
    const p = guardPaths()
    const dir = ctx.location?.directory ?? process.cwd()

    await ctx.permission.hook("evaluate", async (e: any) => {
      const action = (asString(e?.action) ?? "").toLowerCase()
      const kind = classifyTool(action)
      if (kind === "unknown") return
      const resources: string[] = Array.isArray(e?.resources) && e.resources.length ? e.resources.map(String) : [""]
      const session = String(e?.sessionID ?? "default")
      const opts = { tool: action, session, harness: "opencode", cwd: dir }
      let deny: Outcome | null = null
      for (const r of resources) {
        const o = kind === "bash" ? evaluateBash(p, r, opts)
          : kind === "file" ? evaluateFile(p, r, opts)
          : evaluateRead(p, r, opts)
        if (o.decision === "deny") { deny = o; break }
      }
      // «curl … | sh»: ресурсы приходят разбитыми на части
      if (!deny && kind === "bash") {
        const fetch = resources.some((r) => /^\s*(sudo\s+(-n\s+)?)?(curl|wget)\b/.test(r))
        const shell = resources.some((r) => /^\s*(sudo\s+(-n\s+)?)?(sh|bash|zsh)\s*$/.test(r))
        if (fetch && shell) {
          e.effect = "deny"
          e.message = "guard: SOFT-BLOCK [curl-sh] выполнение скачанного скрипта. Скачай файл, прочитай его и выполни осознанно."
          return
        }
      }
      if (deny) {
        e.effect = "deny"
        e.message = deny.message ?? "guard: действие запрещено"
      }
    })

    await ctx.tool.hook("execute.before", async (e: any) => {
      // Вторая линия для чтения: кастомные тулы (read-doc и др.) могут не иметь permission.evaluate.
      const tool = asString(e?.tool) ?? ""
      if (classifyTool(tool) !== "read") return
      const target = pickFilePath(e?.input) ?? pickCommand(e?.input)
      if (!target) return
      const o = evaluateRead(p, target, { tool, session: "execute-before", harness: "opencode", cwd: dir })
      if (o.decision === "deny" && o.level === "block") throw new Error(o.message ?? "guard: BLOCK")
    })
  },
})
