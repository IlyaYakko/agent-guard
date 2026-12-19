#!/usr/bin/env bash
# install.sh — установка agent-guard (root-owned ядро + политика + адаптеры harness).
#
#   sudo ./install.sh [--harness auto|opencode|claude|codex|all|none]
#                     [--project DIR] [--policy FILE] [--confirm-cmd 'CMD']
#                     [--home DIR] [--etc DIR] [--bin DIR] [--target-home DIR] [--no-root]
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
    -h|--help) sed -n '2,12p' "$0"; exit 0 ;;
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

[ "$NO_ROOT" = 1 ] || { [ "$(id -u)" = 0 ] || { echo "нужен root: sudo $0 ..." >&2; exit 1; }; }
[ -n "$POLICY_FILE" ] || POLICY_FILE="$SRC_DIR/policy.example.json"
[ -f "$POLICY_FILE" ] || { echo "нет политики: $POLICY_FILE" >&2; exit 1; }
POLICY_FILE="$(realpath -- "$POLICY_FILE")"
command -v bun >/dev/null || { echo "нужен bun в PATH" >&2; exit 1; }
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
ln -sfn "$PREFIX/bin/agent-guard" "$BIN_DIR/agent-guard"
BIN_LINK="$BIN_DIR/agent-guard"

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

# 4. Владелец root:root (кроме --no-root)
chown_root() {
  if [ "$(id -u)" = 0 ]; then chown -R root:root "$PREFIX" "$ETC_DIR"; fi
}

# 5. Адаптеры
install_opencode() {
  local proj="$1"
  [ -d "$proj/.opencode" ] || { echo "   opencode: нет $proj/.opencode — пропуск"; return 1; }
  install -d -m 755 "$proj/.opencode/plugins"
  local dst="$proj/.opencode/plugins/agent-guard.ts"
  local tmp; tmp="$(mktemp)"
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
  local settings="$TARGET_HOME/.claude/settings.json"
  mkdir -p "$TARGET_HOME/.claude"
  [ -f "$settings" ] && cp -p "$settings" "$settings.bak-$(date +%Y%m%d-%H%M%S)"
  python3 - "$settings" "$BIN_LINK" <<'PY'
import json, os, sys
path, binlink = sys.argv[1], sys.argv[2]
data = {}
if os.path.exists(path):
    try: data = json.load(open(path, encoding="utf-8"))
    except Exception: data = {}
hooks = data.setdefault("hooks", {})
pre = hooks.setdefault("PreToolUse", [])
cmd = f"{binlink} hook claude"
# идемпотентность: убрать прежние группы agent-guard
for g in pre:
    if isinstance(g, dict) and isinstance(g.get("hooks"), list):
        g["hooks"] = [h for h in g["hooks"] if not (isinstance(h, dict) and "agent-guard" in str(h.get("command", "")) or isinstance(h, dict) and str(h.get("command","")).endswith("hook claude"))]
pre[:] = [g for g in pre if not (isinstance(g, dict) and isinstance(g.get("hooks"), list) and not g["hooks"])]
pre.append({
    "matcher": "Bash|Edit|Write|MultiEdit|NotebookEdit|Read|Grep|Glob|PowerShell",
    "hooks": [{"type": "command", "command": cmd, "timeout": 10}],
})
json.dump(data, open(path, "w", encoding="utf-8"), ensure_ascii=False, indent=2)
PY
  chmod 600 "$settings"
  [ "$(id -u)" = 0 ] && chown "$TARGET_USER:$TARGET_USER" "$settings" 2>/dev/null || true
  echo "   claude: хук PreToolUse добавлен в $settings"
  return 0
}

install_codex() {
  local dir="$TARGET_HOME/.codex"
  mkdir -p "$dir"
  local file="$dir/hooks.json"
  [ -f "$file" ] && cp -p "$file" "$file.bak-$(date +%Y%m%d-%H%M%S)"
  python3 - "$file" "$BIN_LINK" <<'PY'
import json, os, sys
path, binlink = sys.argv[1], sys.argv[2]
data = {}
if os.path.exists(path):
    try: data = json.load(open(path, encoding="utf-8"))
    except Exception: data = {}
hooks = data.setdefault("hooks", {})
pre = hooks.setdefault("PreToolUse", [])
for g in pre:
    if isinstance(g, dict) and isinstance(g.get("hooks"), list):
        g["hooks"] = [h for h in g["hooks"] if not (isinstance(h, dict) and ("agent-guard" in str(h.get("command", "")) or str(h.get("command","")).endswith("hook codex")))]
pre[:] = [g for g in pre if not (isinstance(g, dict) and isinstance(g.get("hooks"), list) and not g["hooks"])]
pre.append({
    "matcher": ".*",
    "hooks": [{"type": "command", "command": f"{binlink} hook codex", "timeout": 10}],
})
json.dump(data, open(path, "w", encoding="utf-8"), ensure_ascii=False, indent=2)
PY
  chmod 600 "$file"
  [ "$(id -u)" = 0 ] && chown "$TARGET_USER:$TARGET_USER" "$file" 2>/dev/null || true
  echo "   codex: хук PreToolUse добавлен в $file (Codex может запросить доверие хуку при первом запуске)"
  return 0
}

chown_root

did=0
case "$HARNESS" in
  opencode) install_opencode "$PROJECT" && did=1 ;;
  claude)   install_claude && did=1 ;;
  codex)    install_codex && did=1 ;;
  all)      install_opencode "$PROJECT" && did=1; install_claude && did=1; install_codex && did=1 ;;
  auto)
    if [ -d "$PROJECT/.opencode" ]; then install_opencode "$PROJECT" && did=1; fi
    if [ -d "$TARGET_HOME/.claude" ]; then install_claude && did=1; fi
    if [ -d "$TARGET_HOME/.codex" ]; then install_codex && did=1; fi
    ;;
  none)     did=1; echo "   адаптеры не устанавливаются (--harness none)" ;;
  *) echo "неизвестный harness: $HARNESS" >&2; exit 2 ;;
esac
[ "$did" = 1 ] || echo "   адаптеры не установлены: укажи --harness opencode|claude|codex|all (для opencode — --project DIR с .opencode)"

# 6. Проверка
export AGENT_GUARD_HOME="$PREFIX" AGENT_GUARD_CONFIG="$ETC_DIR/policy.json" AGENT_GUARD_MANIFEST="$MANIFEST"
bun "$PREFIX/src/cli.ts" verify || { echo "ПРОВЕРКА ЦЕЛОСТНОСТИ НЕ ПРОЙДЕНА" >&2; exit 1; }
bun "$PREFIX/src/cli.ts" selftest || { echo "САМОТЕСТ НЕ ПРОЙДЕН" >&2; exit 1; }
echo "== готово: agent-guard установлен ($("$BIN_LINK" version 2>/dev/null || echo 'agent-guard'))"
