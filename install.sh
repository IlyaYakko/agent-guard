#!/usr/bin/env bash
# install.sh — установка agent-guard на Linux и macOS (нативный Windows — install.ps1).
# Root-owned ядро + политика + адаптеры harness (Claude Code, Codex CLI, GitHub Copilot CLI,
# Cursor, Gemini CLI, OpenCode, DeepSeek Harness через нативный Cordis-плагин). Требования: bash,
# bun >= 1.1; python3/realpath не нужны.
#
#   sudo ./install.sh [--harness auto|opencode|claude|codex|copilot|cursor|gemini|dsh|all|none]
#                     [--project DIR] [--policy FILE] [--confirm-cmd 'CMD'] [--dsh-profile NAME]
#                     [--home DIR] [--etc DIR] [--bin DIR] [--target-home DIR] [--no-root]
#   Профиль DSH (desktop/web/...) определяется сам: desktop → web → первый; явно — --dsh-profile.
#   ./install.sh --dry-run ...   показать план БЕЗ изменений (перед согласием человека)
#
# Ядро и политика ставятся root (только чтение агентом), манифест sha256 —
# для проверки целостности перед каждым решением guard.
set -euo pipefail

SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OS_NAME="$(uname -s 2>/dev/null || echo unknown)"
case "$OS_NAME" in
  Linux|Darwin) ;;
  *) echo "install.sh поддерживает Linux и macOS (сейчас $OS_NAME); для Windows запусти install.ps1" >&2; exit 2 ;;
esac

PREFIX="/opt/agent-guard"
ETC_DIR="/etc/agent-guard"
BIN_DIR="/usr/local/bin"
POLICY_FILE=""
POLICY_EXPLICIT=0
HARNESS="auto"
PROJECT="$PWD"
CONFIRM_CMD=""
TARGET_HOME=""
DSH_PROFILE=""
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
    --dsh-profile) DSH_PROFILE="${2:?}"; shift 2 ;;
    --no-root) NO_ROOT=1; shift ;;
    --dry-run) DRY_RUN=1; shift ;;
    -h|--help) sed -n '2,15p' "$0"; exit 0 ;;
    *) echo "неизвестный аргумент: $1" >&2; exit 2 ;;
  esac
done

normalize_path() {
  local p="$1" d b
  case "$p" in /*) ;; *) p="$PWD/$p" ;; esac
  while [ "${p%/}" != "$p" ] && [ "$p" != "/" ]; do p="${p%/}"; done
  if [ -d "$p" ]; then
    (cd -P -- "$p" >/dev/null 2>&1 && pwd -P)
    return 0
  fi
  d="$(dirname "$p")"
  b="$(basename "$p")"
  if [ -d "$d" ]; then
    printf '%s/%s\n' "$(cd -P -- "$d" >/dev/null 2>&1 && pwd -P)" "$b"
  else
    printf '%s\n' "$p"
  fi
}
validate_sys_path() {
  case "$1" in
    ""|"/") echo "недопустимый путь для системной установки: $1" >&2; exit 2 ;;
  esac
  case "$1" in
    *$'\n'*|*$'\r'*) echo "недопустимый путь для системной установки: $1" >&2; exit 2 ;;
  esac
}
PREFIX="$(normalize_path "$PREFIX")"
ETC_DIR="$(normalize_path "$ETC_DIR")"
BIN_DIR="$(normalize_path "$BIN_DIR")"
PROJECT="$(normalize_path "$PROJECT")"
validate_sys_path "$PREFIX"
validate_sys_path "$ETC_DIR"
validate_sys_path "$BIN_DIR"

if [ "$NO_ROOT" = 0 ] && [ "$DRY_RUN" = 0 ]; then
  [ "$(id -u)" = 0 ] || { echo "нужен root: sudo $0 ... (или --dry-run для плана)" >&2; exit 1; }
fi

[ -n "$POLICY_FILE" ] || POLICY_FILE="$SRC_DIR/policy.example.json"
[ -f "$POLICY_FILE" ] || { echo "нет политики: $POLICY_FILE" >&2; exit 1; }
POLICY_FILE="$(normalize_path "$POLICY_FILE")"
command -v bun >/dev/null || { echo "нужен bun >= 1.1 в PATH (https://bun.sh)" >&2; exit 1; }
BUN_BIN="$(command -v bun)"
"$BUN_BIN" "$SRC_DIR/src/cli.ts" validate "$POLICY_FILE" >/dev/null || { echo "политика не прошла validate: $POLICY_FILE" >&2; exit 1; }

if [ -z "$TARGET_HOME" ]; then
  if [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != "root" ]; then
    TARGET_HOME="$(getent passwd "$SUDO_USER" 2>/dev/null | cut -d: -f6 || true)"
    if [ -z "$TARGET_HOME" ] && [ "$OS_NAME" = "Darwin" ]; then
      TARGET_HOME="$(dscl . -read "/Users/$SUDO_USER" NFSHomeDirectory 2>/dev/null | awk '{print $2}' || true)"
    fi
    if [ -z "$TARGET_HOME" ]; then TARGET_HOME="$(eval echo "~$SUDO_USER")"; fi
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
  chown "$TARGET_USER": "$1" 2>/dev/null || chown "$TARGET_USER" "$1" 2>/dev/null || true
}

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum -- "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

# Слияние JSON-настроек harness делает встроенный CLI (кроссплатформенно, без python3).
merge_hooks() {
  local kind="$1" file="$2" dry="$3"
  if [ "$dry" = 1 ]; then
    "$BUN_BIN" "$SRC_DIR/src/cli.ts" merge-hooks "$kind" "$file" --bin "$BIN_LINK" --dry-run
  else
    "$BUN_BIN" "$SRC_DIR/src/cli.ts" merge-hooks "$kind" "$file" --bin "$BIN_LINK"
  fi
}

cursor_file() {
  if [ -d "$PROJECT/.cursor" ]; then echo "$PROJECT/.cursor/hooks.json"; else echo "$TARGET_HOME/.cursor/hooks.json"; fi
}

DSH_PLUGIN_DIR="$PREFIX/adapters/dsh"
dsh_home() {
  if [ -n "${DSH_HOME:-}" ]; then echo "$DSH_HOME"; else echo "$TARGET_HOME/.dsh"; fi
}
resolve_dsh_profile() {
  local root d
  root="$(dsh_home)/profiles"
  if [ -n "$DSH_PROFILE" ] && [ "$DSH_PROFILE" != "auto" ]; then echo "$DSH_PROFILE"; return 0; fi
  if [ -d "$root/desktop" ]; then echo "desktop"; return 0; fi
  if [ -d "$root/web" ]; then echo "web"; return 0; fi
  if [ -d "$root" ]; then
    for d in "$root"/*; do
      if [ -d "$d" ]; then basename "$d"; return 0; fi
    done
  fi
  echo "web"
}
DSH_PROFILE_RESOLVED="$(resolve_dsh_profile)"
dsh_profile_dir() { echo "$(dsh_home)/profiles/$DSH_PROFILE_RESOLVED"; }
dsh_patch_file() { echo "$(dsh_profile_dir)/cordis.patch.yml"; }

render_dsh_plugin_patch() {
  local dst="$DSH_PLUGIN_DIR/cordis.patch.yml" bin_yaml
  bin_yaml="$(printf '%s' "$BIN_LINK" | sed "s/'/''/g")"
  {
    printf -- "- insert:\n"
    printf -- "    - id: agent-guard\n"
    printf -- "      name: agent-guard-dsh\n"
    printf -- "      config:\n"
    printf -- "        binPath: '%s'\n" "$bin_yaml"
    printf -- "        timeoutMs: 15000\n"
  } > "$dst"
  chmod 644 "$dst" 2>/dev/null || true
}

# Подключение нативного DSH-плагина: предпочтительно `dsh plugin ... add link:`,
# иначе безопасный fallback: package.json профиля + symlink в node_modules.
# Также убирает старый блок Claude-hooks bridge (v0.2.1), чтобы не было двух хуков.
install_dsh_plugin() {
  local pdir="$1" prof="$2" plugin="$3" dry="$4" patch="$pdir/cordis.patch.yml"
  if [ -f "$patch" ]; then
    if [ "$dry" = 1 ]; then
      "$BUN_BIN" "$SRC_DIR/src/cli.ts" merge-dsh-hooks "$patch" --remove --dry-run || return 1
    else
      "$BUN_BIN" "$SRC_DIR/src/cli.ts" merge-dsh-hooks "$patch" --remove || return 1
      fix_owner "$patch" 2>/dev/null || true
    fi
  fi
  if [ "$dry" = 1 ]; then
    echo "   dsh: нативный плагин $plugin (bin $BIN_LINK) → профиль $prof ($pdir)"
    "$BUN_BIN" "$SRC_DIR/src/cli.ts" dsh-profile-add "$pdir" --link "$plugin" --dry-run || return 1
    if command -v dsh >/dev/null 2>&1; then
      echo "   dsh: будет выполнен dsh plugin --profile $prof add link:$plugin (предпочтительно)"
    else
      echo "   dsh: dsh CLI не найден — fallback: запись в package.json профиля + symlink node_modules/agent-guard-dsh"
    fi
    return 0
  fi
  if command -v dsh >/dev/null 2>&1; then
    if dsh plugin --profile "$prof" add "link:$plugin"; then
      echo "   dsh: нативный плагин установлен: dsh plugin --profile $prof add link:$plugin"
      return 0
    fi
    echo "   dsh: WARN: dsh plugin не сработал — fallback на package.json + node_modules" >&2
  fi
  "$BUN_BIN" "$SRC_DIR/src/cli.ts" dsh-profile-add "$pdir" --link "$plugin" || return 1
  fix_owner "$pdir/package.json"
  mkdir -p "$pdir/node_modules"
  fix_owner "$pdir/node_modules" 2>/dev/null || true
  local target="$pdir/node_modules/agent-guard-dsh"
  if [ -e "$target" ] && [ ! -L "$target" ]; then
    echo "   dsh: WARN: $target уже существует и не symlink — оставляю как есть" >&2
  else
    ln -sfn "$plugin" "$target"
  fi
  echo "   dsh: плагин подключён в профиль $prof ($pdir) через fallback package.json + node_modules"
  return 0
}

plan_dsh() {
  local pdir
  pdir="$(dsh_profile_dir)"
  echo "   dsh: файлы нативного плагина → $DSH_PLUGIN_DIR (binPath: $BIN_LINK)"
  if [ -d "$pdir" ]; then
    install_dsh_plugin "$pdir" "$DSH_PROFILE_RESOLVED" "$DSH_PLUGIN_DIR" 1
  else
    echo "   dsh: профиль $pdir не найден — плагин не будет подключён (открой DSH Desktop/CLI или укажи --dsh-profile)"
  fi
}

# Предпросмотр: ничего не пишем; удобно показать человеку план и получить «да».
if [ "$DRY_RUN" = 1 ]; then
  echo "== agent-guard dry-run (изменения НЕ вносятся): $PREFIX (etc $ETC_DIR, bin $BIN_DIR); ОС $OS_NAME"
  echo "   ядро/CLI: $PREFIX/src, $BIN_LINK (bun: $BUN_BIN)"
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
    claude)  merge_hooks claude "$TARGET_HOME/.claude/settings.json" 1; did=1 ;;
    codex)   merge_hooks codex "$TARGET_HOME/.codex/hooks.json" 1; did=1 ;;
    copilot) merge_hooks copilot "$TARGET_HOME/.copilot/hooks/agent-guard.json" 1; did=1 ;;
    cursor)  merge_hooks cursor "$(cursor_file)" 1; did=1 ;;
    gemini)  merge_hooks gemini "$TARGET_HOME/.gemini/settings.json" 1; did=1 ;;
    dsh)     plan_dsh; did=1 ;;
    all)
      if [ -d "$PROJECT/.opencode" ]; then
        echo "   opencode: будет записан $PROJECT/.opencode/plugins/agent-guard.ts"; did=1
      else
        echo "   opencode: нет $PROJECT/.opencode — пропуск"
      fi
      merge_hooks claude "$TARGET_HOME/.claude/settings.json" 1; did=1
      merge_hooks codex "$TARGET_HOME/.codex/hooks.json" 1; did=1
      merge_hooks copilot "$TARGET_HOME/.copilot/hooks/agent-guard.json" 1; did=1
      merge_hooks cursor "$(cursor_file)" 1; did=1
      merge_hooks gemini "$TARGET_HOME/.gemini/settings.json" 1; did=1
      plan_dsh; did=1
      ;;
    auto)
      if [ -d "$PROJECT/.opencode" ]; then
        echo "   opencode: будет записан $PROJECT/.opencode/plugins/agent-guard.ts"; did=1
      fi
      if [ -d "$TARGET_HOME/.claude" ] || command -v claude >/dev/null 2>&1; then
        merge_hooks claude "$TARGET_HOME/.claude/settings.json" 1; did=1
      fi
      if [ -d "$TARGET_HOME/.codex" ] || command -v codex >/dev/null 2>&1; then
        merge_hooks codex "$TARGET_HOME/.codex/hooks.json" 1; did=1
      fi
      if [ -d "$TARGET_HOME/.copilot" ] || command -v copilot >/dev/null 2>&1; then
        merge_hooks copilot "$TARGET_HOME/.copilot/hooks/agent-guard.json" 1; did=1
      fi
      if [ -d "$PROJECT/.cursor" ] || [ -d "$TARGET_HOME/.cursor" ] || command -v cursor >/dev/null 2>&1; then
        merge_hooks cursor "$(cursor_file)" 1; did=1
      fi
      if [ -d "$TARGET_HOME/.gemini" ] || command -v gemini >/dev/null 2>&1 || command -v gemini-cli >/dev/null 2>&1; then
        merge_hooks gemini "$TARGET_HOME/.gemini/settings.json" 1; did=1
      fi
      if [ -d "$(dsh_profile_dir)" ]; then
        plan_dsh; did=1
      fi
      ;;
    none) echo "   адаптеры не устанавливаются (--harness none)"; did=1 ;;
    *) echo "неизвестный harness: $HARNESS" >&2; exit 2 ;;
  esac
  [ "$did" = 1 ] || echo "   адаптеры не обнаружены: укажи --harness opencode|claude|codex|copilot|cursor|gemini|dsh|all"
  echo "== dry-run завершён: покажи план человеку, получи согласие и запусти без --dry-run"
  exit 0
fi

echo "== agent-guard install: $PREFIX (etc $ETC_DIR, bin $BIN_DIR); ОС $OS_NAME"

# 1. Ядро и шаблоны адаптеров
install -d -m 755 "$PREFIX" "$PREFIX/src" "$PREFIX/bin" "$PREFIX/adapters/opencode" "$DSH_PLUGIN_DIR/lib"
for f in core.ts runtime.ts cli.ts merge.ts; do
  install -m 644 "$SRC_DIR/src/$f" "$PREFIX/src/$f"
done
install -m 644 "$SRC_DIR/adapters/opencode/plugin.template.ts" "$PREFIX/adapters/opencode/"
install -m 644 "$SRC_DIR/adapters/dsh/package.json" "$DSH_PLUGIN_DIR/package.json"
install -m 644 "$SRC_DIR/adapters/dsh/lib/index.js" "$DSH_PLUGIN_DIR/lib/index.js"
install -m 644 "$SRC_DIR/adapters/dsh/README.md" "$DSH_PLUGIN_DIR/README.md"
render_dsh_plugin_patch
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
exec "$BUN_BIN" "$PREFIX/src/cli.ts" "\$@"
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
# Скопируй в /etc/agent-guard/confirm.conf (chmod 644 root) и укажи скрипт
# независимого канала: он получает сообщение с кодом на stdin и GUARD_CODE в env,
# например отправляет в Telegram. Без confirm.conf смена политики невозможна.
# confirm_cmd=/usr/local/bin/agent-guard-confirm
EOF
  chmod 644 "$ETC_DIR/confirm.conf.example"
fi

# 3. Манифест целостности (root-owned); пути без пробелов в стандартной установке
MANIFEST="$ETC_DIR/manifest.sha256"
{
  for f in "$PREFIX/bin/agent-guard" \
           "$PREFIX/src/core.ts" "$PREFIX/src/runtime.ts" "$PREFIX/src/cli.ts" "$PREFIX/src/merge.ts" \
           "$PREFIX/adapters/opencode/plugin.template.ts" \
           "$DSH_PLUGIN_DIR/package.json" "$DSH_PLUGIN_DIR/lib/index.js" "$DSH_PLUGIN_DIR/cordis.patch.yml" \
           "$ETC_DIR/policy.json"; do
    [ -f "$f" ] && printf '%s  %s\n' "$(sha256_file "$f")" "$f"
  done
  if [ -f "$ETC_DIR/confirm.conf" ]; then
    printf '%s  %s\n' "$(sha256_file "$ETC_DIR/confirm.conf")" "$ETC_DIR/confirm.conf"
  fi
  if [ -f "$PREFIX/bin/confirm-homeserver.sh" ]; then
    printf '%s  %s\n' "$(sha256_file "$PREFIX/bin/confirm-homeserver.sh")" "$PREFIX/bin/confirm-homeserver.sh"
  fi
} > "$MANIFEST"
chmod 644 "$MANIFEST"

# 4. Владелец root
if [ "$(id -u)" = 0 ]; then
  ROOT_GROUP="$(id -gn root 2>/dev/null || echo root)"
  chown -R "root:$ROOT_GROUP" "$PREFIX" "$ETC_DIR"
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
  if [ "$(id -u)" = 0 ]; then chown "root:$ROOT_GROUP" "$dst" 2>/dev/null || true; fi
  echo "   opencode: подключён $dst"
  return 0
}

install_json_hook() {
  local kind="$1" file="$2" dir
  dir="$(dirname "$file")"
  mkdir -p "$dir"
  fix_owner "$dir"
  merge_hooks "$kind" "$file" 0 || return 1
  fix_owner "$file"
  return 0
}

install_dsh() {
  local pdir
  pdir="$(dsh_profile_dir)"
  rm -f "$ETC_DIR/dsh-hooks.json" 2>/dev/null || true
  if [ -d "$pdir" ]; then
    install_dsh_plugin "$pdir" "$DSH_PROFILE_RESOLVED" "$DSH_PLUGIN_DIR" 0 || return 1
    echo "   dsh: перезапусти DSH; нативный плагин слушает tools/pre-execute (fail-closed), режим — mode в политике"
  else
    echo "   dsh: профиль $pdir не найден — плагин скопирован в $DSH_PLUGIN_DIR, но не подключён (открой DSH Desktop/CLI или укажи --dsh-profile)"
  fi
  return 0
}

did=0
case "$HARNESS" in
  opencode) install_opencode "$PROJECT"; did=1 ;;
  claude)   install_json_hook claude "$TARGET_HOME/.claude/settings.json"; did=1 ;;
  codex)    install_json_hook codex "$TARGET_HOME/.codex/hooks.json"; did=1 ;;
  copilot)  install_json_hook copilot "$TARGET_HOME/.copilot/hooks/agent-guard.json"; did=1 ;;
  cursor)   install_json_hook cursor "$(cursor_file)"; did=1 ;;
  gemini)   install_json_hook gemini "$TARGET_HOME/.gemini/settings.json"; did=1 ;;
  dsh)      install_dsh; did=1 ;;
  all)
    if [ -d "$PROJECT/.opencode" ]; then install_opencode "$PROJECT"; did=1; else echo "   opencode: нет $PROJECT/.opencode — пропуск"; fi
    install_json_hook claude "$TARGET_HOME/.claude/settings.json"; did=1
    install_json_hook codex "$TARGET_HOME/.codex/hooks.json"; did=1
    install_json_hook copilot "$TARGET_HOME/.copilot/hooks/agent-guard.json"; did=1
    install_json_hook cursor "$(cursor_file)"; did=1
    install_json_hook gemini "$TARGET_HOME/.gemini/settings.json"; did=1
    install_dsh; did=1
    ;;
  auto)
    if [ -d "$PROJECT/.opencode" ]; then install_opencode "$PROJECT"; did=1; fi
    if [ -d "$TARGET_HOME/.claude" ] || command -v claude >/dev/null 2>&1; then install_json_hook claude "$TARGET_HOME/.claude/settings.json"; did=1; fi
    if [ -d "$TARGET_HOME/.codex" ] || command -v codex >/dev/null 2>&1; then install_json_hook codex "$TARGET_HOME/.codex/hooks.json"; did=1; fi
    if [ -d "$TARGET_HOME/.copilot" ] || command -v copilot >/dev/null 2>&1; then install_json_hook copilot "$TARGET_HOME/.copilot/hooks/agent-guard.json"; did=1; fi
    if [ -d "$PROJECT/.cursor" ] || [ -d "$TARGET_HOME/.cursor" ] || command -v cursor >/dev/null 2>&1; then install_json_hook cursor "$(cursor_file)"; did=1; fi
    if [ -d "$TARGET_HOME/.gemini" ] || command -v gemini >/dev/null 2>&1 || command -v gemini-cli >/dev/null 2>&1; then install_json_hook gemini "$TARGET_HOME/.gemini/settings.json"; did=1; fi
    if [ -d "$(dsh_profile_dir)" ]; then install_dsh; did=1; fi
    ;;
  none) did=1; echo "   адаптеры не устанавливаются (--harness none)" ;;
  *) echo "неизвестный harness: $HARNESS" >&2; exit 2 ;;
esac
[ "$did" = 1 ] || echo "   адаптеры не установлены: укажи --harness opencode|claude|codex|copilot|cursor|gemini|dsh|all (для opencode — --project DIR с .opencode)"

# 6. Проверка
export AGENT_GUARD_HOME="$PREFIX" AGENT_GUARD_CONFIG="$ETC_DIR/policy.json" AGENT_GUARD_MANIFEST="$MANIFEST"
"$BUN_BIN" "$PREFIX/src/cli.ts" verify || { echo "ПРОВЕРКА ЦЕЛОСТНОСТИ НЕ ПРОЙДЕНА" >&2; exit 1; }
"$BUN_BIN" "$PREFIX/src/cli.ts" selftest || { echo "САМОТЕСТ НЕ ПРОЙДЕН" >&2; exit 1; }
echo "== готово: agent-guard установлен ($("$BIN_LINK" version 2>/dev/null || echo 'agent-guard'))"
