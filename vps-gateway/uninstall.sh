#!/usr/bin/env bash
set -euo pipefail
SELF=$(readlink -f "${BASH_SOURCE[0]}")
# shellcheck source=lib.sh
source "$(dirname "$SELF")/lib.sh"
require_root

main() {
  local yes=0 purge=0 answer unit p dir pid arg mine
  while (( $# )); do
    case "$1" in
      -y|--yes) yes=1 ;;
      --purge-packages) purge=1 ;;
      -h|--help)
        echo "Использование: uninstall.sh [--yes] [--purge-packages]"
        echo "Удаляет шлюз, ключи всех клиентов, сертификаты mitmproxy и файлы захвата."
        echo "--purge-packages также удаляет системные пакеты, установленные этим установщиком."
        exit 0 ;;
      *) die "Неизвестный параметр: $1" ;;
    esac
    shift
  done

  if [[ ! -f "$STATE/.managed" ]]; then
    echo "Управляемая установка vps-gateway не найдена. Ничего не удалено."
    exit 0
  fi
  defaults
  if [[ -f "$STATE/config.env" ]]; then load_config; fi

  if (( ! yes )); then
    echo "Будут удалены шлюз, все ключи VPN, профили, сертификаты mitmproxy и записи трафика."
    answer=""
    if { exec 7</dev/tty; } 2>/dev/null; then
      read -r -p "Для продолжения введите yes: " answer <&7 || answer=""
      exec 7<&-
    else
      answer=""
    fi
    [[ "$answer" == yes ]] || die "Удаление отменено. Для удаления без запроса используйте --yes."
  fi
  lock_gateway

  # Stop foreground capture helpers and their capture processes.
  if [[ -z "$VG_ROOT" ]]; then
    for dir in /proc/[0-9]*; do
      pid=${dir##*/}
      [[ "$pid" != "$$" && -r "$dir/cmdline" ]] || continue
      mine=0
      local -a cmdline=()
      mapfile -d '' -t cmdline < "$dir/cmdline" 2>/dev/null || true
      (( ${#cmdline[@]} )) || continue
      case "$(basename "${cmdline[0]}")" in
        bash|capture.sh)
          for arg in "${cmdline[@]}"; do
            [[ "$arg" == /usr/local/lib/vps-gateway/capture.sh ]] && mine=1
          done ;;
        vps-gateway|tcpdump)
          for arg in "${cmdline[@]}"; do
            [[ "$arg" == /root/vps-gateway/captures/wg0-* ]] && mine=1
          done ;;
      esac
      if (( mine )); then kill -TERM "$pid" 2>/dev/null || true; fi
    done
  fi

  if [[ -z "$VG_ROOT" ]]; then
    if [[ -d /run/systemd/system ]]; then
      for unit in vps-gateway-mitm.service vps-gateway-dns.service wg-quick@wg0.service; do
        systemctl disable --now "$unit" >/dev/null 2>&1 || true
      done
    fi
    if ip link show dev wg0 >/dev/null 2>&1; then
      if [[ -f "$WG_CONF" ]] && command -v wg-quick >/dev/null; then
        wg-quick down wg0 || true
      fi
      if ip link show dev wg0 >/dev/null 2>&1; then ip link delete dev wg0; fi
    fi

    if [[ -f "$STATE/config.env" ]]; then
      local fw
      fw="$(dirname "$SELF")/firewall.sh"
      if [[ -x "$fw" ]]; then
        "$fw" down || warn "Не все правила брандмауэра удалось удалить."
      fi
    fi

    if command -v ufw >/dev/null && [[ -f "$STATE/ufw-ports" ]]; then
      while IFS= read -r p; do
        [[ -n "$p" ]] || continue
        ufw --force delete allow "$p/udp" >/dev/null || warn "Не удалось удалить правило ufw $p/udp."
      done < "$STATE/ufw-ports"
    fi
    rm -f -- "$SYSCTL_FILE"
    if [[ "$ORIGINAL_FORWARD" == 0 || "$ORIGINAL_FORWARD" == 1 ]]; then
      sysctl -q -w "net.ipv4.ip_forward=$ORIGINAL_FORWARD" || warn "Не удалось восстановить net.ipv4.ip_forward."
    fi
  fi

  rm -f -- "$WG_CONF" "$SYSCTL_FILE" \
    "$UNITS/vps-gateway-mitm.service" "$UNITS/vps-gateway-dns.service" \
    "$UNITS/wg-quick@wg0.service.d/vps-gateway.conf" \
    "$VG_ROOT/etc/vps-gateway-dnsmasq.conf" \
    "$VG_ROOT/usr/local/bin/vps-gateway"
  rmdir "$UNITS/wg-quick@wg0.service.d" 2>/dev/null || true
  if [[ -z "$VG_ROOT" && -d /run/systemd/system ]]; then
    systemctl daemon-reload
    systemctl reset-failed wg-quick@wg0.service vps-gateway-mitm.service vps-gateway-dns.service >/dev/null 2>&1 || true
  fi

  rm -rf -- "$MITM_OPT" "$MITM_DIR"
  if [[ -z "$VG_ROOT" && "$MITM_USER_CREATED" == 1 ]]; then
    if id vps-gateway >/dev/null 2>&1; then
      # The proxy should already be stopped; terminate only remaining owned processes.
      pkill -u vps-gateway || true
      userdel vps-gateway || warn "Не удалось удалить пользователя vps-gateway."
    fi
  fi

  if (( purge )) && [[ -z "$VG_ROOT" && -f "$STATE/installed-packages" ]]; then
    local -a packages=()
    while IFS= read -r p; do
      [[ -n "$p" ]] || continue
      if [[ "$(dpkg-query -W -f='${db:Status-Status}' "$p" 2>/dev/null || true)" == installed ]]; then
        packages+=("$p")
      fi
    done < "$STATE/installed-packages"
    if (( ${#packages[@]} )); then
      DEBIAN_FRONTEND=noninteractive apt-get -y purge "${packages[@]}" </dev/null
    fi
  fi

  rm -rf -- "$LIB" "$STATE"
  echo "vps-gateway удалён."
  echo "Удалите туннель WireGuard и профиль mitmproxy с iPhone вручную."
  if (( ! purge )); then
    echo "Системные пакеты оставлены, так как их могут использовать другие программы."
  fi
}
main "$@"
exit $?
