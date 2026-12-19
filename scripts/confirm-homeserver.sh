#!/bin/bash
# confirm_homeserver.sh — независимый канал подтверждения agent-guard на homeserver.
# Получает сообщение с кодом на stdin, отправляет в Telegram/ntfy через notifyd.
msg="$(cat)"
exec /srv/autodeploy/tools/notify -l critical -s agent-guard -e policy-confirm -t guard-confirm \
  "agent-guard: запрос смены политики" "$msg"
