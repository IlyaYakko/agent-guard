#!/usr/bin/env bash
# install.sh — установка agent-guard (root-owned ядро + политика + адаптеры harness).
#
# Требования: Linux, bash, realpath, sha256sum, bun >= 1.1; python3 — для claude/codex;
# root/sudo для системной установки (пароль вводит человек).
#
#   sudo ./install.sh [--harness auto|opencode|claude|codex|all|none]
#                     [--project DIR] [--policy FILE] [--confirm-cmd 'CMD']
#                     [--home DIR] [--etc DIR] [--bin DIR] [--target-home DIR] [--no-root]
#   ./install.sh --dry-run ...   показать план БЕЗ изменений (перед согласием человека)
#
# Ядро и политика ставятся root:root (только чтение агентом), манифест sha256 —
# для проверки целостности перед каждым решением guard.
set -euo pipefail

SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PREFIX="/opt/agent-guard"
ETC_DIR="/etc/agent-guard"
BIN_DIR="/usr/local/bin"
POLICY_FILE=""
POLICY_EXPLICIT=0
HARNESS="auto"
PROJECT="$PWD"
CONFIRM_CMD=""
TARGET_HOME=""
NO_ROOT=0
DRY_RUN=0

while [ $# -gt 0 ]; do
  case "$1" in
    --harness) HARNESS="${2:?}"; shift 2 ;;
    --project) PROJECT="${2:?}"; shift 2 ;;
    --policy) POLICY_FILE="${2:?}"; POLICY_EXPLICIT=1; shift 2 ;;
    --confirm-cmd) CONFIRM_CMD="${2:?}"; shift 2 ;;
    --home) PREFIX="${2:?}"; shift 2 ;;
    --etc) ETC_DIR="${2:?}"; shift 2 ;;
    --bin) BIN_DIR="${2:?}"; shift 2 ;;
    --target-home) TARGET_HOME="${2:?}"; shift 2 ;;
    --no-root) NO_ROOT=1; shift ;;
    --dry-run) DRY_RUN=1; shift ;;
    -h|--help) sed -n '2,15p' "$0"; exit 0 ;;
    *) echo "неизвестный аргумент: $1" >&2; exit 2 ;;
  esac
done

normalize_path() {
  local p="$1"
  case "$p" in /*) ;; *) p="$PWD/$p" ;; esac
  realpath -m -- "$p"
}
validate_sys_path() {
  case "$1" in
    *[!A-Za-z0-9_./@+-]*|"") echo "недопустимый путь для системной установки: $1" >&2; exit 2 ;;
  esac
}
PREFIX="$(normalize_path "$PREFIX")"
ETC_DIR="$(normalize_path "$ETC_DIR")"
BIN_DIR="$(normalize_path "$BIN_DIR")"
validate_sys_path "$PREFIX"
validate_sys_path "$ETC_DIR"
validate_sys_path "$BIN_DIR"

if [ "$NO_ROOT" = 0 ] && [ "$DRY_RUN" = 0 ]; then
  [ "$(id -u)" = 0 ] || { echo "нужен root: sudo $0 ... (или --dry-run для плана)" >&2; exit 1; }
fi
[ -n "$POLICY_FILE" ] || POLICY_FILE="$SRC_DIR/policy.example.json"
[ -f "$POLICY_FILE" ] || { echo "нет политики: $POLICY_FILE" >&2; exit 1; }
POLICY_FILE="$(realpath -- "$POLICY_FILE")"
for c in bun realpath sha256sum; do
  command -v "$c" >/dev/null || { echo "нужен $c в PATH" >&2; exit 1; }
done
bun "$SRC_DIR/src/cli.ts" validate "$POLICY_FILE" >/dev/null || { echo "политика не прошла validate: $POLICY_FILE" >&2; exit 1; }

if [ -z "$TARGET_HOME" ]; then
  if [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != "root" ]; then
    TARGET_HOME="$(getent passwd "$SUDO_USER" | cut -d: -f6)"
  else
    TARGET_HOME="$HOME"
  fi
fi
TARGET_USER="${SUDO_USER:-$(id -un)}"
if [ "$(id -u)" != 0 ]; then TARGET_USER="$(id -un)"; fi
BIN_LINK="$BIN_DIR/agent-guard"

fix_owner() {
  [ "$(id -u)" = 0 ] || return 0
  [ -e "$1" ] || return 0
  chown "$TARGET_USER:" "$1" 2>/dev/null || true
}

# Безопасное слияние JSON-настроек harness:
#   - сохраняет все чужие ключи/хуки/правила; убирает только прежние хуки agent-guard;
#   - не трогает файл при ошибке разбора/неожиданной структуре (fail closed);
#   - пишет атомарно (tmp + rename), сохраняет symlink (правит цель), ставит 600;
#   - backup (.bak-<ts>) только когда файл реально меняется; повтор идемпотентен.
merge_hooks() {
  local kind="$1" path="$2" binlink="$3" dry="$4"
  command -v python3 >/dev/null || { echo "нужен python3 для настройки $kind" >&2; return 1; }
  python3 - "$kind" "$path" "$binlink" "$dry" <<'PY'
import copy, json, os, shutil, sys, tempfile, time

kind, path, binlink, dry = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4] == "1"
matcher = "Bash|Edit|Write|MultiEdit|NotebookEdit|Read|Grep|Glob|PowerShell" if kind == "claude" else ".*"
command = f"{binlink} hook {kind}"
desired = {"matcher": matcher, "hooks": [{"type": "command", "command": command, "timeout": 10}]}
target = os.path.realpath(path) if os.path.islink(path) else path
exists = os.path.exists(target)

if exists:
    try:
        with open(target, encoding="utf-8-sig") as f:
            raw = f.read()
        data = {} if raw.strip() == "" else json.loads(raw)
    except Exception as e:
        print(f"ОШИБКА: {path} не разобран как JSON ({e}); файл не изменён", file=sys.stderr)
        sys.exit(2)
    if not isinstance(data, dict):
        print(f"ОШИБКА: {path}: ожидается JSON-объект; файл не изменён", file=sys.stderr)
        sys.exit(2)
else:
    data = {}
orig = copy.deepcopy(data)

hooks = data.get("hooks")
if hooks is None:
    hooks = {}
    data["hooks"] = hooks
if not isinstance(hooks, dict):
    print(f"ОШИБКА: {path}: поле hooks должно быть объектом; файл не изменён", file=sys.stderr)
    sys.exit(2)
pre = hooks.get("PreToolUse")
if pre is None:
    pre = []
    hooks["PreToolUse"] = pre
if not isinstance(pre, list):
    print(f"ОШИБКА: {path}: hooks.PreToolUse должно быть массивом; файл не изменён", file=sys.stderr)
    sys.exit(2)

def ours(h):
    if not isinstance(h, dict):
        return False
    c = str(h.get("command", ""))
    # Только наши хуки: чужой скрипт с именем «* hook claude» удалять нельзя.
    return "agent-guard" in c and f"hook {kind}" in c

kept, have_desired, foreign = [], False, 0
for g in pre:
    if g == desired:
        have_desired = True
        kept.append(g)
        continue
    if isinstance(g, dict) and isinstance(g.get("hooks"), list):
        others = [h for h in g["hooks"] if not ours(h)]
        foreign += len(others)
        if others:
            if len(others) != len(g["hooks"]):
                ng = dict(g)
                ng["hooks"] = others
                kept.append(ng)
            else:
                kept.append(g)
    else:
        kept.append(g)
if not have_desired:
    kept.append(desired)
hooks["PreToolUse"] = kept

if exists and data == orig:
    if dry:
        print(f"   {kind}: хук уже настроен, изменений нет (чужих хуков: {foreign})")
    else:
        print(f"   {kind}: уже настроено, изменений нет (чужих хуков сохранено: {foreign})")
    sys.exit(0)

if dry:
    verb = "обновлён" if exists else "создан"
    print(f"   {kind}: [dry-run] будет {verb} хук PreToolUse в {path}; "
          f"чужих хуков сохранено: {foreign}; остальные ключи не меняются")
    sys.exit(0)

if exists:
    ts = time.strftime("%Y%m%d-%H%M%S")
    bak = f"{path}.bak-{ts}"
    i = 1
    while os.path.exists(bak):
        bak = f"{path}.bak-{ts}-{i}"
        i += 1
    shutil.copy2(target, bak)
    print(f"   {kind}: backup {bak}")

text = json.dumps(data, ensure_ascii=False, indent=2) + "\n"
d = os.path.dirname(target) or "."
fd, tmp = tempfile.mkstemp(prefix=f".{os.path.basename(target)}.", dir=d)
try:
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(text)
    os.chmod(tmp, 0o600)
    os.replace(tmp, target)
except Exception as e:
    try:
        os.unlink(tmp)
    except OSError:
        pass
    print(f"ОШИБКА: не удалось записать {path}: {e}; файл не изменён", file=sys.stderr)
    sys.exit(2)
verb = "добавлен" if not exists else "обновлён"
print(f"   {kind}: хук PreToolUse {verb} в {path} (чужих хуков сохранено: {foreign}, прочие ключи сохранены)")
PY
}

# Предпросмотр: ничего не пишем; удобно показать человеку план и получить «да».
if [ "$DRY_RUN" = 1 ]; then
  echo "== agent-guard dry-run (изменения НЕ вносятся): $PREFIX (etc $ETC_DIR, bin $BIN_DIR)"
  echo "   ядро/CLI: $PREFIX/src, $BIN_LINK"
  if [ -f "$ETC_DIR/policy.json" ] && [ "$POLICY_EXPLICIT" = 0 ]; then
    echo "   политика: существующая $ETC_DIR/policy.json будет сохранена"
  else
    echo "   политика: $POLICY_FILE -> $ETC_DIR/policy.json"
  fi
  [ -n "$CONFIRM_CMD" ] && echo "   confirm_cmd: $CONFIRM_CMD"
  did=0
  case "$HARNESS" in
    opencode)
      if [ -d "$PROJECT/.opencode" ]; then
        echo "   opencode: будет записан $PROJECT/.opencode/plugins/agent-guard.ts"; did=1
      else
        echo "   opencode: нет $PROJECT/.opencode — пропуск"
      fi
      ;;
    claude) merge_hooks claude "$TARGET_HOME/.claude/settings.json" "$BIN_LINK" 1; did=1 ;;
    codex)  merge_hooks codex "$TARGET_HOME/.codex/hooks.json" "$BIN_LINK" 1; did=1 ;;
    all)
      if [ -d "$PROJECT/.opencode" ]; then
        echo "   opencode: будет записан $PROJECT/.opencode/plugins/agent-guard.ts"; did=1
      else
        echo "   opencode: нет $PROJECT/.opencode — пропуск"
      fi
      merge_hooks claude "$TARGET_HOME/.claude/settings.json" "$BIN_LINK" 1; did=1
      merge_hooks codex "$TARGET_HOME/.codex/hooks.json" "$BIN_LINK" 1; did=1
      ;;
    auto)
      if [ -d "$PROJECT/.opencode" ]; then
        echo "   opencode: будет записан $PROJECT/.opencode/plugins/agent-guard.ts"; did=1
      fi
      if [ -d "$TARGET_HOME/.claude" ] || command -v claude >/dev/null 2>&1; then
        merge_hooks claude "$TARGET_HOME/.claude/settings.json" "$BIN_LINK" 1; did=1
      fi
      if [ -d "$TARGET_HOME/.codex" ] || command -v codex >/dev/null 2>&1; then
        merge_hooks codex "$TARGET_HOME/.codex/hooks.json" "$BIN_LINK" 1; did=1
      fi
      ;;
    none) echo "   адаптеры не устанавливаются (--harness none)"; did=1 ;;
    *) echo "неизвестный harness: $HARNESS" >&2; exit 2 ;;
  esac
  [ "$did" = 1 ] || echo "   адаптеры не обнаружены: укажи --harness opencode|claude|codex"
  echo "== dry-run завершён: покажи план человеку, получи согласие и запусти без --dry-run"
  exit 0
fi

echo "== agent-guard install: $PREFIX (etc $ETC_DIR, bin $BIN_DIR)"

# 1. Ядро и шаблоны адаптеров
install -d -m 755 "$PREFIX" "$PREFIX/src" "$PREFIX/bin" "$PREFIX/adapters/opencode"
install -m 644 "$SRC_DIR/src/core.ts" "$SRC_DIR/src/runtime.ts" "$SRC_DIR/src/cli.ts" "$PREFIX/src/"
install -m 644 "$SRC_DIR/adapters/opencode/plugin.template.ts" "$PREFIX/adapters/opencode/"
if [ -f "$SRC_DIR/scripts/confirm-homeserver.sh" ]; then
  install -m 755 "$SRC_DIR/scripts/confirm-homeserver.sh" "$PREFIX/bin/confirm-homeserver.sh"
fi

# Обёртка CLI (запоминает пути установки; env агента их не переопределяет)
cat > "$PREFIX/bin/agent-guard" <<EOF
#!/usr/bin/env bash
# Пути зафиксированы установщиком: AGENT_GUARD_HOME/CONFIG/MANIFEST из env игнорируются.
export AGENT_GUARD_HOME="$PREFIX"
export AGENT_GUARD_CONFIG="$ETC_DIR/policy.json"
export AGENT_GUARD_MANIFEST="$ETC_DIR/manifest.sha256"
exec bun "$PREFIX/src/cli.ts" "\$@"
EOF
chmod 755 "$PREFIX/bin/agent-guard"
install -d -m 755 "$BIN_DIR"
ln -sfn "$PREFIX/bin/agent-guard" "$BIN_LINK"

# 2. Политика и канал подтверждения
install -d -m 755 "$ETC_DIR"
if [ -f "$ETC_DIR/policy.json" ] && [ "$POLICY_EXPLICIT" = 0 ]; then
  echo "   политика уже есть — сохраняю $ETC_DIR/policy.json (замена: --policy FILE или sudo agent-guard policy-set FILE)"
else
  install -m 644 "$POLICY_FILE" "$ETC_DIR/policy.json"
  echo "   политика установлена из $POLICY_FILE"
fi
if [ -n "$CONFIRM_CMD" ]; then
  printf 'confirm_cmd=%s\n' "$CONFIRM_CMD" > "$ETC_DIR/confirm.conf"
  chmod 644 "$ETC_DIR/confirm.conf"
  echo "   confirm_cmd записан в $ETC_DIR/confirm.conf"
fi
if [ ! -f "$ETC_DIR/confirm.conf" ]; then
  cat > "$ETC_DIR/confirm.conf.example" <<'EOF'
# Скопируй в /etc/agent-guard/confirm.conf (chmod 644 root:root) и укажи скрипт
# независимого канала: он получает сообщение с кодом на stdin и GUARD_CODE в env,
# например отправляет в Telegram. Без confirm.conf смена политики невозможна.
# confirm_cmd=/usr/local/bin/agent-guard-confirm
EOF
  chmod 644 "$ETC_DIR/confirm.conf.example"
fi

# 3. Манифест целостности (root-owned)
MANIFEST="$ETC_DIR/manifest.sha256"
{
  sha256sum "$PREFIX/bin/agent-guard" \
            "$PREFIX/src/core.ts" "$PREFIX/src/runtime.ts" "$PREFIX/src/cli.ts" \
            "$PREFIX/adapters/opencode/plugin.template.ts" \
            "$ETC_DIR/policy.json"
  if [ -f "$ETC_DIR/confirm.conf" ]; then sha256sum "$ETC_DIR/confirm.conf"; fi
  if [ -f "$PREFIX/bin/confirm-homeserver.sh" ]; then sha256sum "$PREFIX/bin/confirm-homeserver.sh"; fi
} > "$MANIFEST"
chmod 644 "$MANIFEST"

# 4. Владелец root:root
if [ "$(id -u)" = 0 ]; then
  chown -R root:root "$PREFIX" "$ETC_DIR"
fi

# 5. Адаптеры
install_opencode() {
  local proj="$1"
  [ -d "$proj/.opencode" ] || { echo "   opencode: нет $proj/.opencode — пропуск"; return 1; }
  install -d -m 755 "$proj/.opencode/plugins"
  local dst="$proj/.opencode/plugins/agent-guard.ts"
  local tmp
  tmp="$(mktemp)"
  sed "s#__AGENT_GUARD_RUNTIME__#$PREFIX/src/runtime.ts#g" "$PREFIX/adapters/opencode/plugin.template.ts" > "$tmp"
  if [ -f "$dst" ] && ! cmp -s "$tmp" "$dst"; then
    cp -p "$dst" "$dst.bak-$(date +%Y%m%d-%H%M%S)"
  fi
  install -m 644 "$tmp" "$dst"
  rm -f "$tmp"
  if [ "$(id -u)" = 0 ]; then chown root:root "$dst"; fi
  echo "   opencode: подключён $dst"
  return 0
}

install_claude() {
  local dir="$TARGET_HOME/.claude"
  local settings="$dir/settings.json"
  mkdir -p "$dir"
  fix_owner "$dir"
  merge_hooks claude "$settings" "$BIN_LINK" 0 || return 1
  fix_owner "$settings"
  return 0
}

install_codex() {
  local dir="$TARGET_HOME/.codex"
  local file="$dir/hooks.json"
  mkdir -p "$dir"
  fix_owner "$dir"
  merge_hooks codex "$file" "$BIN_LINK" 0 || return 1
  fix_owner "$file"
  return 0
}

did=0
case "$HARNESS" in
  opencode) install_opencode "$PROJECT"; did=1 ;;
  claude)   install_claude; did=1 ;;
  codex)    install_codex; did=1 ;;
  all)
    if [ -d "$PROJECT/.opencode" ]; then install_opencode "$PROJECT"; did=1; else echo "   opencode: нет $PROJECT/.opencode — пропуск"; fi
    install_claude; did=1
    install_codex; did=1
    ;;
  auto)
    if [ -d "$PROJECT/.opencode" ]; then install_opencode "$PROJECT"; did=1; fi
    if [ -d "$TARGET_HOME/.claude" ] || command -v claude >/dev/null 2>&1; then install_claude; did=1; fi
    if [ -d "$TARGET_HOME/.codex" ] || command -v codex >/dev/null 2>&1; then install_codex; did=1; fi
    ;;
  none) did=1; echo "   адаптеры не устанавливаются (--harness none)" ;;
  *) echo "неизвестный harness: $HARNESS" >&2; exit 2 ;;
esac
[ "$did" = 1 ] || echo "   адаптеры не установлены: укажи --harness opencode|claude|codex|all (для opencode — --project DIR с .opencode)"

# 6. Проверка
export AGENT_GUARD_HOME="$PREFIX" AGENT_GUARD_CONFIG="$ETC_DIR/policy.json" AGENT_GUARD_MANIFEST="$MANIFEST"
bun "$PREFIX/src/cli.ts" verify || { echo "ПРОВЕРКА ЦЕЛОСТНОСТИ НЕ ПРОЙДЕНА" >&2; exit 1; }
bun "$PREFIX/src/cli.ts" selftest || { echo "САМОТЕСТ НЕ ПРОЙДЕН" >&2; exit 1; }
echo "== готово: agent-guard установлен ($("$BIN_LINK" version 2>/dev/null || echo 'agent-guard'))"
