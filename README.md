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

## Требования

- Linux (пути `/opt`, `/etc`, `/usr/local`; на Windows — WSL);
- `bash`, `realpath`, `sha256sum`, `sed`, `mktemp`;
- **bun ≥ 1.1** — исполняет ядро/CLI; **python3** — для слияния настроек Claude/Codex;
- `sudo`/root: пароль вводит человек, агенту нужно его явное согласие;
- доступ к репозиторию (сейчас private — владелец даёт доступ; после одобрения — public).

## Установка

```bash
git clone https://github.com/IlyaYakko/agent-guard.git
cd agent-guard

# 1) план без изменений (показать человеку):
./install.sh --dry-run --harness codex --policy policy.example.json

# 2) после явного «да» человека:
sudo ./install.sh --harness codex --policy policy.example.json
```

Явный `--harness` надёжнее `auto`:
- свежий **Codex** — `--harness codex` (каталог `~/.codex` может ещё не существовать, пока Codex не запускали);
- **Claude Code** — `--harness claude`;
- **OpenCode** — `--harness opencode --project DIR` (нужен `DIR/.opencode`);
- `--harness auto` — opencode, если в текущем каталоге есть `.opencode`; claude, если
  есть `~/.claude` или бинарь `claude`; codex, если есть `~/.codex` или бинарь `codex`;
- `--harness none` — только root-owned ядро/CLI/политика, без адаптеров;
- `--harness all` — opencode (если есть `.opencode`) + claude + codex.

Установщик:
1. кладёт ядро в `/opt/agent-guard` (root:root, только чтение агентом);
2. ставит политику `/etc/agent-guard/policy.json` и манифест целостности
   `/etc/agent-guard/manifest.sha256` (root:root); перед установкой политика
   проверяется `validate`; существующая политика не перезаписывается без `--policy`;
3. создаёт `/usr/local/bin/agent-guard` — обёртку с **зафиксированными** путями
   (`AGENT_GUARD_HOME/CONFIG/MANIFEST` из env агента не переопределяют установку);
4. подключает адаптеры harness безопасным слиянием JSON (см. ниже);
5. настраивает независимый канал подтверждения смены политики (`--confirm-cmd`).

`--dry-run` (без sudo) проверяет политику и настройки, печатает, что будет создано
или изменено (в т.ч. сколько чужих хуков сохранится), и **ничего не записывает**.

Проверка: `agent-guard verify`, `agent-guard status`, `agent-guard selftest`.

## Агенту, которому поручена установка (правило согласия)

1. **Без явного «да» человека ничего не ставить и не менять.** Сначала план — потом действие.
   Пароль `sudo` вводит человек; если у агента нет root-доступа, он просит человека выполнить команду.
2. Проверить предпосылки: ОС, `bun`, `python3`, `git`, наличие harness (`codex --version`,
   `claude --version`), существующие конфиги, права `sudo`. Чего-то нет — сказать человеку,
   что нужно поставить (и спросить разрешение), а не обходить.
3. Клонировать репозиторий во временный каталог, прочитать README и `install.sh`, выбрать
   политику: `policy.example.json` — пример для homeserver AutoDeploy, поэтому скопировать
   в свою (например `my-policy.json`) и поправить `allowCommands`, `secretDirs`,
   `secretInstall`, пути под машину (лишние пути убрать). Показать человеку.
4. Запустить `./install.sh --dry-run ...`, показать вывод человеку, получить «да».
5. После установки — проверить (`verify`, `selftest`, `status`, тест хука) и отчитаться.

### Сценарий 1: свежий Codex

Человек только что поставил Codex; `~/.codex` может отсутствовать до первого запуска —
это нормально, `--harness codex` создаст его сам.

```bash
./install.sh --dry-run --harness codex --policy policy.example.json
sudo ./install.sh --harness codex --policy policy.example.json
agent-guard verify && agent-guard selftest
# тест JSON-контракта без реальной опасной команды:
printf '%s' '{"hook_event_name":"PreToolUse","session_id":"ses_test","cwd":"'$PWD'","tool_name":"shell","tool_input":{"command":"git status"}}' | agent-guard hook codex
printf '%s' '{"hook_event_name":"PreToolUse","session_id":"ses_test","cwd":"'$PWD'","tool_name":"shell","tool_input":{"command":["bash","-lc","reboot"]}}' | agent-guard hook codex
```

- первая команда — пустой вывод/exit 0 (allow), вторая — JSON с `permissionDecision: "deny"` и токеном SOFT;
- запустить Codex: он может запросить доверие новому хуку (`hooks.json`) — подтверждает человек;
- ничего существующего у Codex не перезаписывается (файл `hooks.json` только создаётся/дополняется).

### Сценарий 2: давно настроенный Claude Code (существующие правила и хуки)

Обычно у человека уже есть `~/.claude/settings.json` (права/deny-правила, свои хуки,
env, statusLine, плагины, MCP) и, возможно, проектные `.claude/settings.json`,
`.claude/settings.local.json`, `CLAUDE.md`, managed-settings.

Что делает агент:
1. **Только чтение:** осмотреть все слои настроек и `CLAUDE.md`; перечислить человеку
   существующие правила/хуки. Ничего в них не удалять и не переписывать.
2. `--dry-run --harness claude ...`: видит, что установится, и выведет число сохраняемых чужих
   хуков; показать человеку вместе с планом. Получить «да».
3. `sudo ./install.sh --harness claude ...`. Установщик правит **только user-scope
   `~/.claude/settings.json`**:
   - добавляет **одну** группу `PreToolUse` для `agent-guard hook claude`;
   - сохраняет все прочие ключи (`permissions`, `env`, `statusLine`, `mcpServers`,
     `enabledPlugins`, прочие события/хуки, порядок и формат);
   - чужие хуки не удаляет (даже если их команда заканчивается на `hook claude`);
   - прежние хуки `agent-guard` (старая версия) заменяет на новый;
   - перед изменением делает бэкап `~/.claude/settings.json.bak-<timestamp>`; пишет
     атомарно, файл становится `600`; повторный запуск идемпотентен (изменений/бэкапов нет);
   - если `settings.json` — symlink, обновляет цель, ссылку сохраняет;
   - **если JSON не разбирается, это не объект или `hooks`/`PreToolUse` неожиданного типа —
     установщик останавливается, файл и настройки не меняются**; агент показывает ошибку
     человеку и не «чинит» перезаписью (ручной merge — только с согласия).
4. **Существующие 50 правил не трогаются и продолжают действовать.** `agent-guard` — отдельный
   слой поверх: если штатное правило Claude запрещает — запрет остаётся; если запрещает
   `agent-guard` — тоже запрет (Claude применяет самый строгий). Если старые правила лежат
   в `permissions.deny`/`allow`, своих хуках или `CLAUDE.md`, их не нужно удалять или
   переносить при установке. Дублирование правил допустимо; переносить/сокращать старые
   правила можно позже и отдельно, после сравнения логов и согласия человека.
5. Проверить: `agent-guard verify`, `selftest`; `diff -u` бэкап ↔ новый файл (должен
   добавиться только хук `agent-guard`); ручной тест `agent-guard hook claude`; перезапустить
   Claude Code. Откат: `cp -p ~/.claude/settings.json.bak-<ts> ~/.claude/settings.json`.
   Удаление root-части (`/opt/agent-guard`, `/etc/agent-guard`, `/usr/local/bin/agent-guard`) —
   только по отдельному согласию человека.

### Обновление уже установленного

Клонировать свежий репозиторий → `--dry-run` → показать человеку → `sudo ./install.sh --harness ...`
(существующая политика сохраняется без `--policy`; hook обновляется, бэкап создаётся) →
`verify`/`selftest`. Смена политики — отдельно: `sudo agent-guard policy-set FILE` (код из
независимого канала + ввод в TTY).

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
> `block`/`soft`, `secretDirs`, `secretInstall` под свои каталоги (или убери ненужные).
> Ядро не содержит зашитых путей секретов: всё берётся из этих полей.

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
bun tests/e2e.ts                 # hook/ack/integrity/secretDirs во временном state
python3 tests/install-scenarios.py  # install.sh: свежий Codex, богатый Claude, dry-run, битый JSON, symlink
```

Структура: `src/core.ts` — разбор shell-команд/путей и компиляция политики;
`src/runtime.ts` — оценка вызовов, ack, журналы, целостность; `src/cli.ts` — CLI и
хук-режим; `adapters/` — шаблон OpenCode-адаптера; `scripts/` — пример канала
подтверждения; `install.sh` — root-установка и манифест; `tests/` — проверки.

## Статус MVP (19.12.2026)

- Проверено e2e (26 проверок): hook/ack/целостность/fail-closed/`secretDirs`; сценарные
  тесты `install.sh`: свежий Codex (`auto` по бинарю), существующий Claude с чужими
  хуками/правилами/старым agent-guard, идемпотентность, бэкапы, symlink, битый JSON.
- Форматы хуков сверены с документацией Claude Code и схемами/кодом Codex (`PreToolUse`;
  `hooks.json` в папке конфигурации Codex); живой прогон внутри Claude Code и Codex CLI
  не выполнялся. OpenCode-адаптер собирается Bun и повторяет API `.opencode/plugins/guard.ts`.
- Установлен на homeserver (root-owned `/opt/agent-guard`, `/etc/agent-guard`,
  `/usr/local/bin/agent-guard`); живой OpenCode пока на прототипе `.opencode/plugins/guard.ts`.

## Лицензия

MIT (см. `LICENSE`).
