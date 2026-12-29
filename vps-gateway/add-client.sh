#!/usr/bin/env bash
set -euo pipefail
SELF=$(readlink -f "${BASH_SOURCE[0]}")
# shellcheck source=lib.sh
source "$(dirname "$SELF")/lib.sh"
require_root

if [[ $# != 1 ]]; then
  echo "Использование: add-client.sh NAME" >&2
  echo "Если клиент уже существует, скрипт повторно покажет его текущий QR-код." >&2
  exit 1
fi
load_config
lock_gateway
load_config
name=$1
valid_name "$name" || die "Имя должно содержать 1–32 латинские буквы, цифры, _ или - и начинаться с буквы или цифры."
if [[ -f "$STATE/peers/$name" ]]; then
  log "Клиент $name уже существует; показываю существующий профиль."
else
  create_peer "$name"
fi
write_configs
if [[ -z "$VG_ROOT" ]] && ip link show dev wg0 >/dev/null 2>&1; then
  wg syncconf wg0 <(wg-quick strip wg0)
fi
show_client "$name"
