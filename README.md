# agent-guard — детерминированный контроль действий LLM-агента

Репозиторий: <https://github.com/IlyaYakko/agent-guard> (MIT; сейчас private до одобрения владельцем).

`agent-guard` перехватывает вызовы инструментов LLM-агента (shell, запись и чтение
файлов) и принимает решение по явной JSON-политике: **BLOCK** (запрет), **SOFT**
(отказ до осознанного подтверждения), **ALLOW**. В контуре решения нет языковой
модели — только чистый код. Ядро (`src/core.ts`, `src/runtime.ts`) не привязано
к harness и к конкретной машине: правила, пути секретов и каталоги установки задаются
политикой и установщиком.

Работает как адаптер к harness:
- **OpenCode** — плагин `.opencode/plugins/agent-guard.ts` (хук `permission.evaluate`);
- **Claude Code** — хук `PreToolUse` в `~/.claude/settings.json`;
- **Codex CLI** — хук `PreToolUse` в `~/.codex/hooks.json`;
- любой другой harness — через `agent-guard hook <harness>` (JSON PreToolUse со stdin).

## Установка агенту (по ссылке на репозиторий)

```bash
git clone https://github.com/IlyaYakko/agent-guard.git
cd agent-guard
sudo ./install.sh --harness auto --policy policy.example.json
```

Или одной командой:

```bash
curl -fsSL https://raw.githubusercontent.com/IlyaYakko/agent-guard/main/install.sh | sudo bash
```

Установщик:
1. кладёт ядро в `/opt/agent-guard` (root:root, только чтение агентом);
2. ставит политику `/etc/agent-guard/policy.json` и манифест целостности
   `/etc/agent-guard/manifest.sha256` (root:root); перед установкой политика
   проверяется `validate`;
3. создаёт `/usr/local/bin/agent-guard` — обёртку с **зафиксированными** путями
   (`AGENT_GUARD_HOME/CONFIG/MANIFEST` из env агента не переопределяют установку);
4. подключает адаптеры выбранных harness (`--harness opencode|claude|codex|all|auto`;
   `none` — только root-owned ядро/CLI/политика без адаптеров);
5. настраивает независимый канал подтверждения смены политики (`--confirm-cmd`).

Проверка: `agent-guard verify`, `agent-guard status`, `agent-guard selftest`.

## Политика

JSON-файл, читается на каждом вызове:
- `block` / `soft` — правила для shell-команд (`pattern` — регулярное выражение,
  `why`, `hint`);
- `fileBlock` / `fileSoft` — запись/правка файлов;
- `readBlock` / `readSoft` — чтение;
- `allowCommands` — явные разрешения (сравниваются с командой целиком);
- `secretDirs` — каталоги секретов: любое упоминание пути в команде (в т.ч. через
  кавычки, переменные, `//`, `./`, обёртки, подстановки) — `BLOCK [secrets-anywhere]`;
- `secretInstall` — узкое исключение для штатной установки секрета:
  `{ "srcDir": "...", "destDir": "...", "mode": "640", "owner": "root", "group": "...", "sudo": true }`
  (разрешается только `[sudo -n] install ... <srcDir/file> <destDir/file>` и `-t <destDir>`;
  симлинк-источник/цель и выход за каталоги отклоняются);
- `mode`: `enforce` (по умолчанию) или `log` (только журнал);
- `ack`: `enabled`, `windowMinutes` (окно токена), `minWhyChars` (минимальная длина объяснения).

> `policy.example.json` — рабочий **пример** для homeserver AutoDeploy (`/srv/autodeploy`,
> `/etc/autodeploy/secrets`). На другой машине скопируй файл и поправь `allowCommands`,
> `block`/`soft`, `secretDirs`, `secretInstall` под свои каталоги. Ядро не содержит
> зашитых путей секретов: всё берётся из этих полей.

Смена политики — только через подтверждение человеком независимым каналом:

```bash
sudo agent-guard policy-set my-policy.json
```

`confirm_cmd` (в `/etc/agent-guard/confirm.conf`, строка `confirm_cmd=/путь/скрипт`,
или env `AGENT_GUARD_CONFIRM_CMD`) получает код в `GUARD_CODE` и сообщение на stdin;
человек вводит 6-значный код в терминале. Без кода смена отклоняется, старый файл
остаётся. Пример канала для homeserver — `scripts/confirm-homeserver.sh`
(шлёт через `/srv/autodeploy/tools/notify`); для любой машины подойдёт свой скрипт.

## Подтверждение SOFT (ack)

После SOFT-отказа команда не выполнена; агент получает вопросы, безопасную
альтернативу и токен. Повтор возможен только после явного подтверждения:

```bash
agent-guard ack --session <session_id> <token> "почему это безопасно (>=20 символов)"
```

- токен привязан к опасной подкоманде и окну 10 минут, живёт 15 минут, одноразовый;
- файл подтверждения — `<state>/acks/<session>/<token>.json` (каталоги 700, файл 600);
- глобального лимита на число подтверждений нет (квота вредила и провоцировала обход);
- в лог пишутся команда, правило, причина, сессия (`<state>/logs/guard*.log`, 600).
  В логах могут быть фрагменты команд — держи `<state>` приватным (700).

## Самозащита

- ядро и политика — root-owned вне каталога агента; агент может только читать;
- манифест `sha256` проверяется **перед каждым решением**; отсутствие/пустота манифеста,
  расхождение хэшей, отсутствие или некорректность политики → **fail closed** deny
  (`[integrity]` / `[policy]`) и запись в `<state>/audit.log`;
- исключение только явным `AGENT_GUARD_MANIFEST=none` при запуске из исходников
  (установленная обёртка всегда фиксирует путь к `/etc/agent-guard/manifest.sha256`);
- изменения политики — только через `sudo agent-guard policy-set` + код в независимом
  канале, с атомарной записью политики/манифеста;
- ошибка внутри обработчика хука не пропускает действие: `hook` отвечает `deny` (fail closed).

Ограничения: адаптер в конфиге harness (`.opencode/plugins/`, `~/.claude/settings.json`,
`~/.codex/hooks.json`) остаётся в зоне записи пользователя; при наличии у агента
неограниченного `sudo` он может переписать и root-owned файлы. Полная гарантия — только
если у агента нет `sudo` либо смена root-файлов требует второго фактора.
Файлы настроек Claude/Codex после установки — 600, владелец — пользователь.

## CLI

| Команда | Действие |
|---|---|
| `agent-guard hook claude\|codex\|opencode` | PreToolUse-хук: JSON со stdin → deny/allow |
| `agent-guard ack [--session ID] <token> "<why>"` | записать одноразовое подтверждение |
| `agent-guard verify` | проверить манифест целостности |
| `agent-guard status` | пути, режим, счётчики правил, состояние ack |
| `agent-guard validate [file]` | проверить синтаксис политики |
| `agent-guard selftest` | встроенные тесты ядра + ack + integrity/policy |
| `agent-guard policy-set <file>` | (sudo) сменить политику после подтверждения |

Переменные окружения (при прямом запуске `bun src/cli.ts`; установленная обёртка
фиксирует первые три): `AGENT_GUARD_HOME` (`/opt/agent-guard`), `AGENT_GUARD_CONFIG`
(`/etc/agent-guard/policy.json`), `AGENT_GUARD_MANIFEST`
(`/etc/agent-guard/manifest.sha256`; `none` — отключить для разработки),
`AGENT_GUARD_STATE` (`~/.local/state/agent-guard`), `AGENT_GUARD_AUDIT`,
`AGENT_GUARD_CONFIRM_CONF`, `AGENT_GUARD_CONFIRM_CMD`.

## Разработка и тесты

```bash
bun src/cli.ts selftest
bun src/cli.ts validate policy.example.json
bun tests/e2e.ts        # hook/ack/integrity/secretDirs во временном state
```

Структура: `src/core.ts` — разбор shell-команд/путей и компиляция политики;
`src/runtime.ts` — оценка вызовов, ack, журналы, целостность; `src/cli.ts` — CLI и
хук-режим; `adapters/` — шаблон OpenCode-адаптера; `scripts/` — пример канала
подтверждения; `install.sh` — root-установка и манифест.

## Статус MVP (19.12.2026)

- Проверено e2e (26 проверок): `hook claude`/`hook codex` (block/soft/allow, чтение,
  запись, `apply_patch`, argv-массивы Codex), ack per-session/одноразовый,
  fail-closed при подмене/отсутствии манифеста и битой политике, `secretDirs`,
  установка `install.sh` и `policy-set` (код в независимом канале + TTY).
- Форматы хуков сверены с документацией Claude Code и схемами/кодом Codex (`PreToolUse`;
  `hooks.json` в папке конфигурации Codex); живой прогон внутри Claude Code и Codex CLI
  не выполнялся. OpenCode-адаптер собирается Bun и повторяет API `.opencode/plugins/guard.ts`.
- Установлен на homeserver (root-owned `/opt/agent-guard`, `/etc/agent-guard`,
  `/usr/local/bin/agent-guard`); живой OpenCode пока на прототипе `.opencode/plugins/guard.ts`.

## Лицензия

MIT (см. `LICENSE`).
