#!/usr/bin/env bash
# uninstall.sh — откат установки agent-guard на Linux и macOS (нативный Windows — uninstall.ps1).
# Убирает хуки/адаптеры agent-guard из конфигов harness, DSH-плагин, symlink и ядро.
# По умолчанию политика и журналы сохраняются; --purge удаляет и их.
#
#   sudo ./uninstall.sh [--dry-run] [--purge] [--project DIR] [--dsh-profile NAME]
#                       [--home DIR] [--etc DIR] [--bin DIR] [--target-home DIR] [--no-root]
#   ./uninstall.sh --dry-run ...   показать план БЕЗ изменений
#
#   --dry-run   только показать, что будет удалено
#   --purge     удалить также /etc/agent-guard (политику/confirm) и state/logs
set -euo pipefail

SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OS_NAME="$(uname -s 2>/dev/null || echo unknown)"
case "$OS_NAME" in
  Linux|Darwin) ;;
  *) echo "uninstall.sh поддерживает Linux и macOS (сейчас $OS_NAME); для Windows запусти uninstall.ps1" >&2; exit 2 ;;
esac

PREFIX="/opt/agent-guard"
ETC_DIR="/etc/agent-guard"
BIN_DIR="/usr/local/bin"
PROJECT="$PWD"
TARGET_HOME=""
DSH_PROFILE=""
NO_ROOT=0
DRY_RUN=0
PURGE=0

while [ $# -gt 0 ]; do
  case "$1" in
    --project) PROJECT="${2:?}"; shift 2 ;;
    --dsh-profile) DSH_PROFILE="${2:?}"; shift 2 ;;
    --home) PREFIX="${2:?}"; shift 2 ;;
    --etc) ETC_DIR="${2:?}"; shift 2 ;;
    --bin) BIN_DIR="${2:?}"; shift 2 ;;
    --target-home) TARGET_HOME="${2:?}"; shift 2 ;;
    --no-root) NO_ROOT=1; shift ;;
    --dry-run) DRY_RUN=1; shift ;;
    --purge) PURGE=1; shift ;;
    -h|--help) sed -n '2,13p' "$0"; exit 0 ;;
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
    ""|"/") echo "недопустимый путь: $1" >&2; exit 2 ;;
  esac
  case "$1" in
    *$'\n'*|*$'\r'*) echo "недопустимый путь: $1" >&2; exit 2 ;;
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
command -v bun >/dev/null || { echo "нужен bun >= 1.1 в PATH (для безопасного удаления хуков из JSON)" >&2; exit 1; }
BUN_BIN="$(command -v bun)"
BIN_LINK="$BIN_DIR/agent-guard"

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

fix_owner() {
  [ "$DRY_RUN" = 0 ] || return 0
  [ "$(id -u)" = 0 ] || return 0
  [ -e "$1" ] || return 0
  chown "$TARGET_USER": "$1" 2>/dev/null || chown "$TARGET_USER" "$1" 2>/dev/null || true
}

cursor_files() {
  # Установщик пишет в .cursor проекта, если он есть, иначе в ~/.cursor; чистим оба возможных места.
  if [ -d "$PROJECT/.cursor" ]; then echo "$PROJECT/.cursor/hooks.json"; fi
  if [ -d "$TARGET_HOME/.cursor" ]; then echo "$TARGET_HOME/.cursor/hooks.json"; fi
}

failed=0
remove_hooks() {
  local kind="$1" file="$2"
  if [ "$DRY_RUN" = 1 ]; then
    "$BUN_BIN" "$SRC_DIR/src/cli.ts" remove-hooks "$kind" "$file" --dry-run || failed=1
  else
    "$BUN_BIN" "$SRC_DIR/src/cli.ts" remove-hooks "$kind" "$file" || failed=1
    fix_owner "$file"
  fi
}

dsh_home() {
  if [ -n "${DSH_HOME:-}" ]; then echo "$DSH_HOME"; else echo "$TARGET_HOME/.dsh"; fi
}

remove_dsh_plugin() {
  local root pdir prof pkg link
  root="$(dsh_home)/profiles"
  [ -d "$root" ] || { echo "   dsh: профили $root не найдены — пропуск"; return 0; }
  for pdir in "$root"/*; do
    [ -d "$pdir" ] || continue
    prof="$(basename "$pdir")"
    if [ -n "$DSH_PROFILE" ] && [ "$DSH_PROFILE" != "auto" ] && [ "$prof" != "$DSH_PROFILE" ]; then continue; fi
    pkg="$pdir/package.json"
    link="$pdir/node_modules/agent-guard-dsh"
    if [ -f "$pkg" ]; then
      if [ "$DRY_RUN" = 1 ]; then
        "$BUN_BIN" "$SRC_DIR/src/cli.ts" dsh-profile-remove "$pdir" --dry-run || failed=1
      else
        "$BUN_BIN" "$SRC_DIR/src/cli.ts" dsh-profile-remove "$pdir" || failed=1
        fix_owner "$pkg"
      fi
    fi
    if [ -L "$link" ]; then
      if [ "$DRY_RUN" = 1 ]; then
        echo "   dsh: [dry-run] будет удалён symlink $link"
      else
        rm -f -- "$link" && echo "   dsh: удалён symlink $link"
      fi
    elif [ -e "$link" ]; then
      echo "   dsh: WARN: $link не symlink — не удаляю"
    fi
  done
}

echo "== agent-guard uninstall ($([ "$DRY_RUN" = 1 ] && echo "dry-run, изменения НЕ вносятся" || echo "реальный откат")): $PREFIX (etc $ETC_DIR, bin $BIN_DIR)"

# 1. Хуки и плагины harness — до удаления ядра, чтобы не оставить хук без guard.
remove_hooks claude "$TARGET_HOME/.claude/settings.json"
remove_hooks codex "$TARGET_HOME/.codex/hooks.json"
remove_hooks copilot "$TARGET_HOME/.copilot/hooks/agent-guard.json"
remove_hooks gemini "$TARGET_HOME/.gemini/settings.json"
while IFS= read -r cf; do
  [ -n "$cf" ] || continue
  remove_hooks cursor "$cf"
done < <(cursor_files)
remove_dsh_plugin

oc_plugin="$PROJECT/.opencode/plugins/agent-guard.ts"
if [ -f "$oc_plugin" ]; then
  if [ "$DRY_RUN" = 1 ]; then
    echo "   opencode: [dry-run] будет удалён $oc_plugin"
  else
    rm -f -- "$oc_plugin" && echo "   opencode: удалён $oc_plugin"
  fi
else
  echo "   opencode: $oc_plugin не найден — пропуск"
fi

if [ "$failed" != 0 ]; then
  echo "ОШИБКА: не все хуки/плагины удалось убрать; ядро и бинарь НЕ удалены, чтобы не оставить harness без guard." >&2
  exit 1
fi

# 2. Symlink CLI
if [ -L "$BIN_LINK" ]; then
  target="$(readlink "$BIN_LINK" 2>/dev/null || true)"
  if [ "$target" = "$PREFIX/bin/agent-guard" ]; then
    if [ "$DRY_RUN" = 1 ]; then echo "   bin: [dry-run] будет удалён symlink $BIN_LINK"; else rm -f -- "$BIN_LINK" && echo "   bin: удалён $BIN_LINK"; fi
  else
    echo "   bin: WARN: $BIN_LINK указывает на $target — не трогаю"
  fi
elif [ -e "$BIN_LINK" ]; then
  echo "   bin: WARN: $BIN_LINK существует и не symlink — не трогаю"
else
  echo "   bin: $BIN_LINK не найден — пропуск"
fi

# 3. Ядро и адаптеры
if [ -d "$PREFIX" ]; then
  if [ -f "$PREFIX/bin/agent-guard" ] || [ -f "$PREFIX/src/cli.ts" ] || [ -d "$PREFIX/adapters/dsh" ]; then
    if [ "$DRY_RUN" = 1 ]; then
      echo "   ядро: [dry-run] будет удалён $PREFIX"
    else
      rm -rf -- "$PREFIX" && echo "   ядро: удалён $PREFIX"
    fi
  else
    echo "   ядро: WARN: $PREFIX не похож на установку agent-guard — не удаляю"
  fi
else
  echo "   ядро: $PREFIX не найден — пропуск"
fi

# 4. Политика/logs: по умолчанию сохраняем, --purge удаляет
state_dir="${XDG_STATE_HOME:-$TARGET_HOME/.local/state}/agent-guard"
if [ "$PURGE" = 1 ]; then
  if [ -d "$ETC_DIR" ] && { [ -f "$ETC_DIR/policy.json" ] || [ -f "$ETC_DIR/manifest.sha256" ] || [ -f "$ETC_DIR/confirm.conf" ]; }; then
    if [ "$DRY_RUN" = 1 ]; then echo "   purge: [dry-run] будет удалён $ETC_DIR"; else rm -rf -- "$ETC_DIR" && echo "   purge: удалён $ETC_DIR"; fi
  fi
  if [ -d "$state_dir" ]; then
    if [ "$DRY_RUN" = 1 ]; then echo "   purge: [dry-run] будет удалён $state_dir"; else rm -rf -- "$state_dir" && echo "   purge: удалён $state_dir"; fi
  fi
else
  echo "   сохранено (удалить: --purge): политика/confirm в $ETC_DIR; журналы/ack в $state_dir"
fi

if [ "$DRY_RUN" = 1 ]; then
  echo "== dry-run завершён: покажи план человеку и запусти без --dry-run"
else
  echo "== готово: agent-guard удалён (перезапусти harness; бэкапы конфигов .bak-* оставлены рядом с файлами)"
fi
