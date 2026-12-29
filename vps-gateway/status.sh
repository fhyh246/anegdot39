#!/usr/bin/env bash
set -euo pipefail
SELF=$(readlink -f "${BASH_SOURCE[0]}")
# shellcheck source=lib.sh
source "$(dirname "$SELF")/lib.sh"
require_root

[[ $# == 0 ]] || die "Использование: status.sh"
load_config
printf 'Сервер: %s:%s/udp; интерфейс: %s; MTU: %s\n' "$ENDPOINT" "$PORT" "$OUT_IFACE" "$MTU"
printf '\n=== WireGuard ===\n'
if [[ -n "$VG_ROOT" ]]; then
  echo "Тестовая установка: WireGuard не запускался."
else
  wg show wg0 2>/dev/null || echo "wg0 не запущен."
fi
printf '\nКлиенты:\n'
while IFS= read -r name; do
  [[ -n "$name" ]] || continue
  printf '  %-20s %s\n' "$name" "$(peer_value "$name" IP)"
done < <(client_names)

printf '\n=== Службы ===\n'
for unit in wg-quick@wg0.service vps-gateway-mitm.service vps-gateway-dns.service; do
  if uses_systemd; then
    active=$(systemctl is-active "$unit" 2>/dev/null || true)
    enabled=$(systemctl is-enabled "$unit" 2>/dev/null || true)
    printf '%-30s %s (%s)\n' "$unit" "$active" "$enabled"
  else
    printf '%-30s systemd не используется\n' "$unit"
  fi
done

printf '\n=== mitmproxy ===\n'
redirect=0
active_mitm=0
if [[ -z "$VG_ROOT" ]] && iptables -w 5 -t nat -C PREROUTING -i wg0 -j VPGW_MITM 2>/dev/null; then redirect=1; fi
if uses_systemd && systemctl is-active --quiet vps-gateway-mitm.service; then active_mitm=1; fi
if (( redirect && active_mitm )); then
  echo "mitmproxy: ВКЛЮЧЁН"
  printf 'SSH-туннель: '; ssh_command
elif (( redirect || active_mitm )); then
  echo "mitmproxy: НЕСОГЛАСОВАННОЕ СОСТОЯНИЕ (служба=$active_mitm, перенаправление=$redirect). Выполните vps-gateway mitm-off."
else
  echo "mitmproxy: ВЫКЛЮЧЕН"
fi

printf '\n=== Захват трафика ===\n'
du -sh "$STATE/captures"
find "$STATE/captures" -maxdepth 1 -type f -printf '  %s байт  %p\n' | sort -k4
df -h "$STATE/captures"
