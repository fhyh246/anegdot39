#!/usr/bin/env bash
set -euo pipefail
SELF=$(readlink -f "${BASH_SOURCE[0]}")
# shellcheck source=lib.sh
source "$(dirname "$SELF")/lib.sh"
require_root

usage() {
cat <<'EOF'
Использование:
  capture.sh [record] [--client NAME] [--size MB] [--files N] [-- BPF-фильтр]
  capture.sh live [--client NAME]
  capture.sh list
  capture.sh clear

record (по умолчанию): запись в /root/vps-gateway/captures с циклической ротацией.
  --size MB       размер одного файла, по умолчанию 20 МиБ
  --files N       число файлов в кольце, по умолчанию 10 (1–1000)
  --client NAME   только трафик указанного клиента
live: DNS-запросы, TLS SNI и HTTP Host в реальном времени по клиентам.
list: показать сохранённые файлы.
clear: удалить сохранённые файлы захвата.
Остановка записи или просмотра: Ctrl+C.
Новая запись удаляет предыдущие файлы захвата, чтобы ограничить общий объём.
EOF
}

load_config
mode=record
if (( $# )); then
  case "$1" in
    record|live|list|clear) mode=$1; shift ;;
    -h|--help) usage; exit 0 ;;
  esac
fi

size=20
count=10
client=""
while (( $# )); do
  case "$1" in
    --client|--size|--files)
      (( $# >= 2 )) && [[ -n "$2" ]] || die "Укажите значение для $1"
      case "$1" in
        --client) client=$2 ;;
        --size) size=$2 ;;
        --files) count=$2 ;;
      esac
      shift 2 ;;
    --) shift; break ;;
    -h|--help) usage; exit 0 ;;
    *) usage >&2; die "Неизвестный параметр: $1" ;;
  esac
done

is_num "$size" 1 1000 || die "--size должен быть от 1 до 1000."
is_num "$count" 1 1000 || die "--files должен быть от 1 до 1000."
client_ip=""
if [[ -n "$client" ]]; then
  valid_name "$client" && [[ -f "$STATE/peers/$client" ]] || die "Неизвестный клиент: $client"
  client_ip=$(peer_value "$client" IP)
fi

umask 077
install -d -m 700 "$STATE/captures"

case "$mode" in
  list)
    find "$STATE/captures" -maxdepth 1 -type f -printf '%TY-%Tm-%Td %TH:%TM  %10s  %p\n' | sort -k4
    du -sh "$STATE/captures"
    exit 0 ;;
  clear)
    exec 8>"$STATE/.capture.lock"
    flock -n 8 || die "Сейчас идёт запись. Сначала остановите её."
    find "$STATE/captures" -maxdepth 1 -type f -name 'wg0-*.pcap*' -delete
    echo "Файлы захвата удалены."
    exit 0 ;;
esac

if [[ -z "$VG_ROOT" ]]; then
  ip link show dev wg0 >/dev/null 2>&1 || die "Интерфейс wg0 не запущен."
fi

if [[ "$mode" == live ]]; then
  (( $# == 0 )) || die "В режиме live дополнительный фильтр не поддерживается."
  filter='(dns.flags.response == 0 && dns.qry.name) || tls.handshake.extensions_server_name || http.host'
  if [[ -n "$client_ip" ]]; then filter="ip.src == $client_ip && ($filter)"; fi
  mapping=""
  while IFS= read -r name; do
    [[ -n "$name" ]] || continue
    mapping+="$(peer_value "$name" IP)=$name "
  done < <(client_names)
  printf '%-8s  %-20s  %-6s  %s\n' TIME CLIENT TYPE DESTINATION
  set +e
  tshark -l -n -i wg0 -Y "$filter" -T fields -E separator=/t -E occurrence=f \
    -e frame.time_relative -e ip.src -e dns.qry.name \
    -e tls.handshake.extensions_server_name -e http.host |
    awk -F '\t' -v mapping="$mapping" '
      BEGIN {
        n=split(mapping, pairs, " ")
        for (i=1; i<=n; i++) { split(pairs[i], p, "="); names[p[1]]=p[2] }
      }
      {
        who=($2 in names) ? names[$2] : $2
        type=""; value=""
        if ($3 != "") {type="DNS"; value=$3}
        else if ($4 != "") {type="TLS"; value=$4}
        else if ($5 != "") {type="HTTP"; value=$5}
        if (type != "") {
          printf "%-8d  %-20s  %-6s  %s\n", $1, who, type, value
          fflush()
        }
      }'
  rc=${PIPESTATUS[0]}
  set -e
  if (( rc == 130 || rc == 143 )); then exit 0; fi
  exit "$rc"
fi

exec 8>"$STATE/.capture.lock"
flock -n 8 || die "Запись уже идёт."
if find "$STATE/captures" -maxdepth 1 -type f -name 'wg0-*.pcap*' -print -quit | grep -q .; then
  warn "Предыдущие файлы захвата будут удалены. Скопируйте нужные перед новым запуском."
fi
find "$STATE/captures" -maxdepth 1 -type f -name 'wg0-*.pcap*' -delete

args=(-i wg0 -nn -U -s 0 -Z root -C "$size" -W "$count" -w "$STATE/captures/wg0-ring.pcap")

bpf=""
if [[ -n "$client_ip" ]]; then bpf="host $client_ip"; fi
if (( $# )); then
  if [[ -n "$bpf" ]]; then bpf="($bpf) and ($*)"; else bpf=$*; fi
fi
log "Запись wg0 в $STATE/captures: до $count файлов по $size МиБ. Остановка: Ctrl+C."
if [[ -n "$bpf" ]]; then args+=("$bpf"); fi

rc=0
tcpdump "${args[@]}" || rc=$?
if (( rc == 130 || rc == 143 )); then exit 0; fi
exit "$rc"
