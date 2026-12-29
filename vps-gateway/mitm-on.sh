#!/usr/bin/env bash
set -euo pipefail
SELF=$(readlink -f "${BASH_SOURCE[0]}")
# shellcheck source=lib.sh
source "$(dirname "$SELF")/lib.sh"
require_root

[[ $# == 0 ]] || die "Использование: mitm-on.sh"
load_config
lock_gateway
if ! uses_systemd; then die "Для включения mitmproxy нужен запущенный systemd. Повторите установку без --no-systemd."; fi
systemctl is-active --quiet wg-quick@wg0.service || die "WireGuard не запущен: systemctl start wg-quick@wg0"
if ! systemctl is-active --quiet vps-gateway-mitm.service; then
  busy=$(ss -H -lnt | awk '{print $4}' | grep -E ':(8080|8081)$' || true)
  [[ -z "$busy" ]] || die "TCP-порт 8080 или 8081 уже занят: $busy"
fi
if ! systemctl start vps-gateway-mitm.service; then
  systemctl stop vps-gateway-mitm.service || true
  "$LIB/firewall.sh" mitm-down
  die "Не удалось запустить mitmproxy. Смотрите: journalctl -u vps-gateway-mitm.service -n 50"
fi
if ! iptables -w 5 -t nat -C PREROUTING -i wg0 -j VPGW_MITM 2>/dev/null; then
  "$LIB/firewall.sh" mitm-wait
fi

cat <<EOF

mitmproxy ВКЛЮЧЁН. TCP 80/443 клиентов VPN проходит через прокси.
UDP 443 (QUIC/HTTP/3) заблокирован, чтобы приложения перешли на TCP.

Откройте SSH-туннель со своего компьютера:
  $(ssh_command)
Если вы входите не под root, замените root на своего пользователя.

Затем откройте в браузере:
  http://127.0.0.1:8081/
Пароль веб-интерфейса:
  $(cat "$STATE/mitm-password")

Установка сертификата на iPhone (VPN должен быть включён):
  1. Откройте в Safari http://mitm.it и скачайте профиль Apple.
  2. Настройки → Основные → VPN и управление устройством → установите скачанный профиль.
  3. Настройки → Основные → Об этом устройстве → Доверие сертификатам →
     включите полное доверие для сертификата mitmproxy.

Банковские и другие приложения с проверкой сертификата могут перестать работать.
Выключение: vps-gateway mitm-off
После завершения удалите профиль mitmproxy с iPhone.
После перезагрузки сервера mitmproxy будет выключен.
EOF
