# agent-guard-dsh — нативный плагин для DeepSeek Harness

Bundle-плагин DSH (`dsh.bundle.patch` → `cordis.patch.yml`), слушающий
`tools/pre-execute` для всех инструментов (`pwsh`, `read`, `write`, `edit`,
`apply_patch`, `grep`, `glob`, MCP и др.). Не использует Claude/Codex-hooks
bridge и матчеры.

Плагин вызывает установленный `agent-guard hook dsh` (внутренний структурированный
транспорт guard, не внешний мост) и возвращает DSH:

- allow → `next()` (решение идёт дальше по цепочке DSH);
- deny → `{ kind: 'deny', reason, info: { name: 'AgentGuardError', code: 'AGENT_GUARD_DENIED', level, rule } }`.

`hook dsh` отдаёт JSON `{agentGuard: {schema: 1, decision: "allow"|"deny",
level: "allow"|"soft"|"block", rule, message}}`. `SOFT` остаётся `deny` с
`level: "soft"` — это пауза и ack агента, а не человеческий approval; нативный
`ask` DSH в rc не включается. `SOFT`+ack есть только у shell-правил (`soft`);
`fileSoft`/`readSoft` — SOFT-отказ без ack-токена.

**Fail-closed и покрытие:** ошибка запуска guard, таймаут, отмена (`exec.signal`), пустой,
некорректный или неструктурированный ответ, ошибка политики или целостности → `deny` для
**любого** вызова, включая неизвестные инструменты; при таймауте/отмене дерево процессов guard
завершается. Инструменты, не распознанные как shell/file/read (`cua_run_code`, `plugin_manager`,
`schedule_list`, `web_fetch`, MCP и др.), в DSH по умолчанию запрещены `BLOCK [unknown-tool]`;
явно разрешить конкретные можно через `allowTools` (или `unknownTools: "allow"`), запретить по
имени — `denyTools`. `allowTools` не отключает проверку целостности; если разрешить
`cua_run_code`/`run_code`, произвольный код внутри может обойти файловые/shell-regex правила.
Режим
`enforce`/`log` задаётся `mode` в JSON-политике agent-guard (`log` — наблюдение,
а не выключение guard: сбой плагина/guard всё равно даёт `deny`). Плагин не
отключает штатные sandbox и approval DSH.

Установка выполняется установщиком agent-guard:

```bash
sudo ./install.sh --harness dsh --dsh-profile desktop
```

```powershell
.\install.ps1 -Harness dsh -DshProfile desktop
```

Установщик кладёт плагин в `<prefix>/adapters/dsh`, подставляет путь к ядру
(`agent-guard` на Linux/macOS; на Windows в binary-режиме — `agent-guard-core.exe`
напрямую, без `.cmd`/`cmd.exe`) в `cordis.patch.yml` и ставит bundle в профиль DSH
(`dsh plugin --profile <profile> add link:<prefix>/adapters/dsh`, либо
безопасный fallback в `package.json` + `node_modules`). После установки
перезапусти DSH. Откат: `sudo ./uninstall.sh --dry-run` → `sudo ./uninstall.sh`
(Windows: `.\uninstall.ps1`); удаляются только bundle/ссылка agent-guard-dsh,
чужие bundle в `package.json` сохраняются.
