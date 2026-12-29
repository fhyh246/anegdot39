#!/usr/bin/env bash
set -euo pipefail
SELF=$(readlink -f "${BASH_SOURCE[0]}")
# shellcheck source=lib.sh
source "$(dirname "$SELF")/lib.sh"
require_root

[[ $# == 0 ]] || die "Использование: mitm-off.sh"
load_config
lock_gateway
if [[ -z "$VG_ROOT" ]]; then
  # Remove redirection first so clients immediately return to plain routing.
  "$LIB/firewall.sh" mitm-down
  if uses_systemd; then
    systemctl stop vps-gateway-mitm.service
    systemctl disable vps-gateway-mitm.service 2>/dev/null || true
  fi
  "$LIB/firewall.sh" mitm-down
fi
echo "mitmproxy ВЫКЛЮЧЕН: работает обычная маршрутизация."
echo "Если сертификат больше не нужен, удалите профиль mitmproxy с iPhone: Настройки → Основные → VPN и управление устройством."
