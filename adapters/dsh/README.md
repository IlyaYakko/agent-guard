# agent-guard-dsh — нативный плагин для DeepSeek Harness

Bundle-плагин DSH (`dsh.bundle.patch` → `cordis.patch.yml`), слушающий
`tools/pre-execute` для всех инструментов (`pwsh`, `read`, `write`, `edit`,
`apply_patch`, `grep`, `glob`, MCP и др.). Не использует Claude/Codex-hooks
bridge и матчеры.

Плагин вызывает установленный `agent-guard hook claude` (Claude-формат — это
внутренний транспорт guard, а не внешний мост) и возвращает DSH:

- allow → `next()` (решение идёт дальше по цепочке DSH);
- deny → `{ kind: 'deny', reason, info: { name: 'AgentGuardError', code: 'AGENT_GUARD_DENIED' } }`.

**Fail-closed:** ошибка запуска guard, таймаут, пустой/некорректный ответ,
ошибка политики или целостности → `deny`. Режим `enforce`/`log` задаётся
`mode` в JSON-политике agent-guard. Плагин не отключает штатные sandbox и
approval DSH.

Установка выполняется установщиком agent-guard:

```bash
sudo ./install.sh --harness dsh --dsh-profile desktop
```

```powershell
.\install.ps1 -Harness dsh -DshProfile desktop
```

Установщик кладёт плагин в `<prefix>/adapters/dsh`, подставляет путь к
обёртке `agent-guard` в `cordis.patch.yml` и ставит bundle в профиль DSH
(`dsh plugin --profile <profile> add link:<prefix>/adapters/dsh`, либо
безопасный fallback в `package.json` + `node_modules`). После установки
перезапусти DSH.
