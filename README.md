# agent-guard — детерминированный контроль действий LLM-агента

Репозиторий: <https://github.com/IlyaYakko/agent-guard> (MIT).

`agent-guard` перехватывает вызовы инструментов LLM-агента (shell, запись и чтение
файлов) и принимает решение по явной JSON-политике: **BLOCK** (запрет), **SOFT**
(отказ до осознанного подтверждения человеком), **ALLOW**. В контуре решения нет
языковой модели — только чистый код.

Работает как адаптер к harness:
- **OpenCode** — плагин `.opencode/plugins/agent-guard.ts` (хук `permission.evaluate`);
- **Claude Code** — хук `PreToolUse` в `~/.claude/settings.json` (exec-form команда);
- **Codex CLI** — хук `PreToolUse` в `~/.codex/hooks.json`;
- любой другой harness — через `agent-guard hook <harness>` (JSON PreToolUse со stdin).

## Установка агенту (по ссылке на репозиторий)

Попроси агента: «прочитай README репозитория agent-guard и установи». Агент скачает
репозиторий и выполнит установку:

```bash
git clone https://github.com/IlyaYakko/agent-guard.git
cd agent-guard
sudo ./install.sh --harness auto --policy policy.example.json
```

Или одной командой (после публикации репозитория):

```bash
curl -fsSL https://raw.githubusercontent.com/IlyaYakko/agent-guard/main/install.sh | sudo bash
```

Установщик:
1. кладёт ядро в `/opt/agent-guard` (root:root, только чтение агентом);
2. ставит политику `/etc/agent-guard/policy.json` и манифест целостности
   `/etc/agent-guard/manifest.sha256` (root:root);
3. создаёт `/usr/local/bin/agent-guard`;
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
- `mode`: `enforce` (по умолчанию) или `log` (только журнал);
- `ack`: `windowMinutes` (окно токена), `minWhyChars` (минимальная длина объяснения).

> `policy.example.json` — рабочий набор с homeserver AutoDeploy: в нём есть пути
> `/srv/autodeploy` и `/etc/autodeploy/secrets`; на другой машине скопируй файл и поправь
> `allowCommands`/пути под свои каталоги. Ядро (`src/core.ts`) дополнительно всегда
> блокирует ссылки на `/etc/autodeploy/secrets` (унаследовано от прототипа).

Пример боевого набора — `policy.example.json` (23 block / 38 soft / 10 allowCommands:
корень ФС, секреты, диск, сеть, сервисы, `/etc`, git, процессы, контейнеры,
`rm -rf ~`, wipefs/parted, чтение shadow и приватных ключей).

Смена политики — только через подтверждение человеком независимым каналом:

```bash
sudo agent-guard policy-set my-policy.json
```

`confirm_cmd` (в `/etc/agent-guard/confirm.conf`, строка `confirm_cmd=/путь/скрипт`
или env `AGENT_GUARD_CONFIRM_CMD`) получает код в `GUARD_CODE` и сообщение на stdin;
человек вводит 6-значный код в терминале. Без кода смена отклоняется, старый файл
остаётся. На homeserver пример — `bin/confirm-homeserver.sh` (шлёт через
`/srv/autodeploy/tools/notify` в Telegram).

## Подтверждение SOFT (ack)

После SOFT-отказа команда не выполнена; агент получает три вопроса, безопасную
альтернативу и токен. Повтор возможен только после явного подтверждения:

```bash
agent-guard ack --session <session_id> <token> "почему это безопасно (>=20 символов)"
```

- токен привязан к опасной подкоманде и окну 10 минут, живёт 15 минут, одноразовый;
- файл подтверждения — `<state>/acks/<session>/<token>.json` (600);
- глобального лимита на число подтверждений нет (квота вредила и провоцировала обход);
- в лог пишется команда, правило, причина, сессия (`<state>/logs/guard*.log`).

## Самозащита

- ядро и политика — root-owned вне каталога агента; агент может только читать;
- манифест `sha256` проверяется **перед каждым решением**; при расхождении — fail-closed
  deny и запись в `<state>/audit.log`;
- изменения политики — только через `sudo agent-guard policy-set` + код в независимом
  канале (Telegram/консоль), ввод кода — в TTY;
- журналы решений и подтверждений — в `<state>/logs`.

Ограничения: адаптер в конфиге harness (`.opencode/plugins/`, `~/.claude/settings.json`,
`~/.codex/hooks.json`) остаётся в зоне записи пользователя; при наличии у агента
неограниченного `sudo` он может переписать и root-owned файлы. Полная гарантия — только
если у агента нет `sudo` либо смена root-файлов требует физического/второго фактора.
Для сервера без `sudo` у агента: политика и ядро защищены правами root.

## CLI

| Команда | Действие |
|---|---|
| `agent-guard hook claude\|codex` | PreToolUse-хук: JSON со stdin → `permissionDecision: deny` или allow |
| `agent-guard ack [--session ID] <token> "<why>"` | записать одноразовое подтверждение |
| `agent-guard verify` | проверить манифест целостности |
| `agent-guard status` | пути, режим, счётчики правил, состояние ack |
| `agent-guard validate [file]` | проверить синтаксис политики |
| `agent-guard selftest` | встроенные тесты ядра + ack + integrity |
| `agent-guard policy-set <file>` | (sudo) сменить политику после подтверждения |

Переменные окружения: `AGENT_GUARD_HOME` (`/opt/agent-guard`), `AGENT_GUARD_CONFIG`
(`/etc/agent-guard/policy.json`), `AGENT_GUARD_MANIFEST` (`/etc/agent-guard/manifest.sha256`),
`AGENT_GUARD_STATE` (`~/.local/state/agent-guard`), `AGENT_GUARD_CONFIRM_CONF`,
`AGENT_GUARD_CONFIRM_CMD`.

## Разработка и тесты

```bash
bun src/cli.ts selftest
bun src/cli.ts validate policy.example.json
bun tests/e2e.ts        # прогон hook/ack/verify/integrity во временном state
```

Структура: `src/core.ts` — разбор shell-команд/путей и компиляция политики;
`src/runtime.ts` — оценка вызовов, ack, журналы, целостность; `src/cli.ts` — CLI и
хук-режим; `adapters/` — шаблоны адаптеров; `install.sh` — root-установка и манифест.

## Статус MVP (19.12.2026)

- Проверено e2e: `hook claude`/`hook codex` (block/soft/allow, чтение, запись, `apply_patch`,
  argv-массивы Codex), ack per-session/одноразовый, проверка целостности fail-closed,
  `policy-set` с кодом в независимом канале и вводом в TTY, установка install.sh.
- Форматы хуков сверены с документацией Claude Code и схемами/кодом Codex (`PreToolUse`;
  `hooks.json` в папке конфигурации Codex). Живой прогон внутри Claude Code и Codex CLI
  не выполнялся — проверены JSON-контракты; OpenCode-плагин собирается Bun и повторяет
  API `.opencode/plugins/guard.ts`.
- Ограничения: адаптеры в конфигах harness может изменить пользователь/агент с теми же
  правами; при неограниченном `sudo` агент может переписать и root-файлы (нужен
  отдельный пользователь без sudo или второй фактор). `secrets-anywhere` привязан к
  пути `/etc/autodeploy/secrets`.

## Лицензия

MIT (см. `LICENSE`).
