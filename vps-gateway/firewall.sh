#!/usr/bin/env bash
set -euo pipefail
SELF=$(readlink -f "${BASH_SOURCE[0]}")
# shellcheck source=lib.sh
source "$(dirname "$SELF")/lib.sh"

ipt() { iptables -w 5 "$@"; }

remove_jump() {
  local table=$1 parent=$2
  shift 2
  while ipt -t "$table" -C "$parent" "$@" 2>/dev/null; do
    ipt -t "$table" -D "$parent" "$@"
  done
}

remove_chain() {
  local table=$1 chain=$2
  if ipt -t "$table" -S "$chain" >/dev/null 2>&1; then
    ipt -t "$table" -F "$chain"
    ipt -t "$table" -X "$chain"
  fi
}

attach() {
  local table=$1 parent=$2
  shift 2
  ipt -t "$table" -C "$parent" "$@" 2>/dev/null || ipt -t "$table" -I "$parent" 1 "$@"
}

ensure_chain() {
  local table=$1 chain=$2
  ipt -t "$table" -S "$chain" >/dev/null 2>&1 || ipt -t "$table" -N "$chain"
}

PRIVATE_NETS=(0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 192.168.0.0/16 224.0.0.0/3)

mitm_down() {
  [[ -z "$VG_ROOT" ]] || return 0
  command -v iptables >/dev/null || return 0
  remove_jump nat PREROUTING -i wg0 -j VPGW_MITM
  remove_chain nat VPGW_MITM
  remove_jump filter FORWARD -i wg0 -j VPGW_QUIC
  remove_chain filter VPGW_QUIC
}

mitm_up() {
  local net
  mitm_down
  ensure_chain nat VPGW_MITM
  ensure_chain filter VPGW_QUIC
  for net in "${PRIVATE_NETS[@]}"; do
    ipt -t nat -A VPGW_MITM -d "$net" -j RETURN
  done
  ipt -t nat -A VPGW_MITM -s 10.8.0.0/24 -p tcp --dport 80 -j REDIRECT --to-ports 8080
  ipt -t nat -A VPGW_MITM -s 10.8.0.0/24 -p tcp --dport 443 -j REDIRECT --to-ports 8080
  # Force HTTP/3 traffic to fall back to TCP while interception is enabled.
  ipt -A VPGW_QUIC -s 10.8.0.0/24 -p udp --dport 443 -j REJECT --reject-with icmp-port-unreachable
  attach nat PREROUTING -i wg0 -j VPGW_MITM
  attach filter FORWARD -i wg0 -j VPGW_QUIC
}

verify_listeners() {
  local listeners
  listeners=$(ss -H -lnt | awk '{print $4}')
  grep -Fxq '127.0.0.1:8081' <<< "$listeners" || return 1
  grep -Fxq '10.8.0.1:8080' <<< "$listeners" || return 1
  if grep -E ':8081$' <<< "$listeners" | grep -Fvxq '127.0.0.1:8081'; then return 2; fi
  if grep -E ':8080$' <<< "$listeners" | grep -Fvxq '10.8.0.1:8080'; then return 2; fi
}

mitm_wait() {
  local i rc
  for ((i=0; i<60; i++)); do
    rc=0
    verify_listeners || rc=$?
    if (( rc == 0 )); then
      mitm_up
      return 0
    elif (( rc == 2 )); then
      die "Обнаружен неожиданный адрес прослушивания mitmproxy."
    fi
    sleep 0.5
  done
  die "mitmproxy не запустился вовремя."
}

base_down() {
  [[ -z "$VG_ROOT" ]] || return 0
  mitm_down
  command -v iptables >/dev/null || return 0
  remove_jump filter INPUT -i wg0 -j VPGW_INPUT
  remove_jump filter FORWARD -i wg0 -j VPGW_FWD
  remove_jump filter FORWARD -o wg0 -j VPGW_FWD
  remove_jump nat POSTROUTING -s 10.8.0.0/24 -j VPGW_NAT
  remove_chain filter VPGW_INPUT
  remove_chain filter VPGW_FWD
  remove_chain nat VPGW_NAT
  if command -v ip6tables >/dev/null; then
    while ip6tables -w 5 -C INPUT -i wg0 -m comment --comment vps-gateway -j DROP 2>/dev/null; do
      ip6tables -w 5 -D INPUT -i wg0 -m comment --comment vps-gateway -j DROP
    done
    while ip6tables -w 5 -C FORWARD -i wg0 -m comment --comment vps-gateway -j DROP 2>/dev/null; do
      ip6tables -w 5 -D FORWARD -i wg0 -m comment --comment vps-gateway -j DROP
    done
  fi
}

base_up() {
  local net
  base_down
  ensure_chain filter VPGW_INPUT
  ensure_chain filter VPGW_FWD
  ensure_chain nat VPGW_NAT

  ipt -A VPGW_INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
  ipt -A VPGW_INPUT -s 10.8.0.0/24 -p icmp -j ACCEPT
  ipt -A VPGW_INPUT -s 10.8.0.0/24 -d 10.8.0.1 -p tcp --dport 8080 -j ACCEPT
  if [[ "$LOCAL_DNS" == 1 ]]; then
    ipt -A VPGW_INPUT -s 10.8.0.0/24 -d 10.8.0.1 -p udp --dport 53 -j ACCEPT
    ipt -A VPGW_INPUT -s 10.8.0.0/24 -d 10.8.0.1 -p tcp --dport 53 -j ACCEPT
  fi
  ipt -A VPGW_INPUT -j DROP

  ipt -A VPGW_FWD -i wg0 -m conntrack --ctstate INVALID -j DROP
  for net in "${PRIVATE_NETS[@]}"; do
    ipt -A VPGW_FWD -i wg0 -d "$net" -j REJECT
  done
  ipt -A VPGW_FWD -i wg0 -o "$OUT_IFACE" -s 10.8.0.0/24 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu || warn "TCPMSS недоступен; используется только заданный MTU."
  ipt -A VPGW_FWD -i wg0 -o "$OUT_IFACE" -s 10.8.0.0/24 -m conntrack --ctstate NEW,ESTABLISHED,RELATED -j ACCEPT
  ipt -A VPGW_FWD -i "$OUT_IFACE" -o wg0 -d 10.8.0.0/24 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
  # VPN clients cannot reach one another or other interfaces.
  ipt -A VPGW_FWD -i wg0 -j DROP

  ipt -t nat -A VPGW_NAT -s 10.8.0.0/24 -o "$OUT_IFACE" -j MASQUERADE

  attach filter INPUT -i wg0 -j VPGW_INPUT
  attach filter FORWARD -i wg0 -j VPGW_FWD
  attach filter FORWARD -o wg0 -j VPGW_FWD
  attach nat POSTROUTING -s 10.8.0.0/24 -j VPGW_NAT

  if command -v ip6tables >/dev/null && [[ -e /proc/net/if_inet6 ]]; then
    ip6tables -w 5 -I INPUT 1 -i wg0 -m comment --comment vps-gateway -j DROP || warn "Не удалось добавить правило IPv6 INPUT."
    ip6tables -w 5 -I FORWARD 1 -i wg0 -m comment --comment vps-gateway -j DROP || warn "Не удалось добавить правило IPv6 FORWARD."
  fi
}

case "${1:-}" in
  up|down|mitm-up|mitm-down|mitm-wait) ;;
  *) die "Использование: firewall.sh {up|down|mitm-up|mitm-down|mitm-wait}" ;;
esac
require_root
load_config
case "$1" in
  up)
    [[ -z "$VG_ROOT" ]] || exit 0
    base_up ;;
  down) base_down ;;
  mitm-up) [[ -z "$VG_ROOT" ]] || exit 0; mitm_up ;;
  mitm-down) mitm_down ;;
  mitm-wait) [[ -z "$VG_ROOT" ]] || exit 0; mitm_wait ;;
esac
