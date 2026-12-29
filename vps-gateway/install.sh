#!/usr/bin/env bash
set -euo pipefail

FILES=(install.sh lib.sh firewall.sh add-client.sh mitm-on.sh mitm-off.sh capture.sh status.sh uninstall.sh vps-gateway README.md)
MITM_VERSION=12.3.2
UV_VERSION=0.14.0

usage() {
cat <<'EOF'
Использование: install.sh [параметры]
  --port PORT          UDP-порт WireGuard (по умолчанию 51820; env WG_PORT)
  --endpoint HOST      публичный IPv4 или домен VPS (автоопределение; env WG_ENDPOINT)
  --interface IFACE    исходящий сетевой интерфейс (автоопределение; env WG_INTERFACE)
  --mtu MTU            MTU 1280–1420 (по умолчанию 1380; env WG_MTU)
  --dns IPS            DNS через запятую (по умолчанию 1.1.1.1,1.0.0.1; env WG_DNS)
  --local-dns          использовать dnsmasq на сервере (env WG_LOCAL_DNS=1)
  --no-local-dns       отключить локальный dnsmasq
  --block-ipv6         направлять IPv6 клиента в туннель и отбрасывать (env WG_BLOCK_IPV6=1)
  --no-block-ipv6      не направлять IPv6 в туннель (по умолчанию)
  --ssh-port PORT      порт SSH для подсказки туннеля (env WG_SSH_PORT)
  --refresh            заново определить публичный IP и исходящий интерфейс
  --no-systemd         установить файлы и создать конфиги, но не запускать службы и сеть
  --dry-run            только сгенерировать тестовые конфиги; нужны wg и qrencode
  --output-dir DIR     каталог для --dry-run (новый, пустой или предыдущий тестовый)
  -h, --help           эта справка

Повторный запуск сохраняет ключи и клиентов. Параметры сохраняются между запусками.
EOF
}

TMP_WORK=""
cleanup_install() {
  if [[ -n "$TMP_WORK" && -d "$TMP_WORK" ]]; then rm -rf -- "$TMP_WORK"; fi
}

fetch() {
  curl -fsSL --retry 3 --connect-timeout 15 --proto '=https' --proto-redir '=https' "$1" -o "$2"
}

detect_public_ip() {
  local url value
  if command -v curl >/dev/null; then
    for url in https://api.ipify.org https://ipv4.icanhazip.com https://ifconfig.me/ip; do
      value=$(curl -4 -fsS --connect-timeout 5 --max-time 10 "$url" 2>/dev/null || true)
      value=${value//[[:space:]]/}
      if valid_ipv4 "$value"; then printf '%s\n' "$value"; return 0; fi
    done
  fi
  return 1
}

detect_interface() {
  ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}'
}

ip_int() {
  local a b c d
  IFS=. read -r a b c d <<< "$1"
  printf '%s' "$(( (a << 24) + (b << 16) + (c << 8) + d ))"
}

check_subnet() {
  local dest dev prefix addr start end other_start other_end size mine
  [[ "$DRY_RUN" != 1 ]] || return 0
  mine=$(ip_int 10.8.0.0)
  while read -r dest dev; do
    [[ "$dev" == wg0 || "$dest" == default ]] && continue
    [[ "$dest" == */* ]] && { addr=${dest%/*}; prefix=${dest#*/}; } || { addr=$dest; prefix=32; }
    valid_ipv4 "$addr" || continue
    is_num "$prefix" 0 32 || continue
    (( prefix == 0 )) && continue
    size=$(( 2 ** (32 - prefix) ))
    other_start=$(ip_int "$addr")
    other_start=$(( (other_start / size) * size ))
    other_end=$((other_start + size - 1))
    start=$mine
    end=$((mine + 255))
    if (( other_start <= end && start <= other_end )); then
      if (( prefix >= 24 )); then
        die "Существующий маршрут $dest ($dev) пересекается с 10.8.0.0/24."
      else
        warn "Сеть VPN пересекается с более широким маршрутом $dest ($dev)."
      fi
    fi
  done < <(ip -4 route show table main | awk '{d=""; for(i=1;i<=NF;i++) if($i=="dev") d=$(i+1); print $1, d}')
}

check_conflicts() {
  local p
  if [[ ! -f "$STATE/.managed" ]]; then
    for p in "$STATE" "$WG_CONF" "$LIB" "$MITM_OPT" "$MITM_DIR" "$SYSCTL_FILE" \
      "$UNITS/vps-gateway-mitm.service" "$UNITS/vps-gateway-dns.service" \
      "$UNITS/wg-quick@wg0.service.d/vps-gateway.conf" "$VG_ROOT/usr/local/bin/vps-gateway" \
      "$VG_ROOT/etc/vps-gateway-dnsmasq.conf"; do
      if [[ -e "$p" || -L "$p" ]]; then
        die "$p уже существует и не принадлежит vps-gateway. Ничего не перезаписано."
      fi
    done
    if [[ -z "$VG_ROOT" ]]; then
      if ip link show dev wg0 >/dev/null 2>&1; then
        die "Интерфейс wg0 уже существует и не принадлежит vps-gateway."
      fi
      if id vps-gateway >/dev/null 2>&1; then
        die "Пользователь vps-gateway уже существует и не принадлежит этой установке."
      fi
      if command -v iptables >/dev/null; then
        for p in VPGW_INPUT VPGW_FWD VPGW_QUIC; do
          if iptables -w 5 -S "$p" >/dev/null 2>&1; then die "Цепочка iptables $p уже существует."; fi
        done
        for p in VPGW_NAT VPGW_MITM; do
          if iptables -w 5 -t nat -S "$p" >/dev/null 2>&1; then die "Цепочка iptables $p уже существует."; fi
        done
      fi
    fi
  fi
}

install_packages() {
  local -a packages=(wireguard wireguard-tools qrencode iptables tcpdump tshark curl ca-certificates tar gzip iproute2 procps kmod debconf util-linux passwd)
  local p missing=()
  [[ "$LOCAL_DNS" != 1 ]] || packages+=(dnsmasq-base)
  export DEBIAN_FRONTEND=noninteractive DEBIAN_PRIORITY=critical NEEDRESTART_MODE=l
  for p in "${packages[@]}"; do
    if [[ "$(dpkg-query -W -f='${db:Status-Status}' "$p" 2>/dev/null || true)" != installed ]]; then
      missing+=("$p")
    fi
  done
  log "Установка системных пакетов"
  printf '%s\n' 'wireshark-common wireshark-common/install-setuid boolean false' | debconf-set-selections
  apt-get update </dev/null
  for p in "${missing[@]}"; do
    grep -Fxq -- "$p" "$STATE/installed-packages" || printf '%s\n' "$p" >> "$STATE/installed-packages"
  done
  apt-get -y --no-install-recommends \
    -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold \
    install "${packages[@]}" </dev/null
}

verified_download() {
  local url=$1 dest=$2 hash=$3
  fetch "$url" "$dest" || return 1
  if ! printf '%s  %s\n' "$hash" "$dest" | sha256sum -c --status -; then
    die "Контрольная сумма не совпадает: $url"
  fi
}

install_mitm() {
  local arch binary_hash uv_hash url bin work
  if [[ -x "$MITM_OPT/mitmweb" && -f "$MITM_OPT/.version" ]] && [[ "$(cat "$MITM_OPT/.version")" == "$MITM_VERSION" ]]; then
    if HOME=/tmp "$MITM_OPT/mitmweb" --version >/dev/null 2>&1; then
      log "mitmproxy $MITM_VERSION уже установлен"
      return 0
    fi
  fi
  arch=$(uname -m)
  case "$arch" in
    x86_64|amd64)
      arch=x86_64
      binary_hash=76d44fbaaf15eeedad04477e768de6e13053ce03ca137be9676c1a90d80e4042
      uv_hash=faea6f7a44be208b108a0356a889cad02491e558920276c8622cf8c9d2caca08 ;;
    aarch64|arm64)
      arch=aarch64
      binary_hash=5fb889f1366628d15ebbdfd713a82548fa76a2e94cc4e64dcb41b76dea1148a3
      uv_hash=b2e6fd5c9810c7a510850c23d53b673c46c38cbdf88c20c20a4e2f2fcc6c699c ;;
    *) die "Неподдерживаемая архитектура: $arch (нужны x86_64 или aarch64)." ;;
  esac

  work=$(mktemp -d /opt/.vps-gateway-mitm.XXXXXX)
  log "Загрузка официального mitmproxy $MITM_VERSION"
  url="https://downloads.mitmproxy.org/$MITM_VERSION/mitmproxy-$MITM_VERSION-linux-$arch.tar.gz"
  if verified_download "$url" "$work/mitm.tar.gz" "$binary_hash" &&
     tar -xzf "$work/mitm.tar.gz" -C "$work" mitmproxy mitmdump mitmweb &&
     chmod 755 "$work/mitmproxy" "$work/mitmdump" "$work/mitmweb" &&
     HOME=/tmp "$work/mitmweb" --version >/dev/null 2>&1; then
    rm -f -- "$work/mitm.tar.gz"
  else
    warn "Официальная бинарная сборка недоступна или не запускается. Устанавливаю mitmproxy в отдельное окружение uv."
    rm -rf -- "$work" "$MITM_OPT"
    # A Python virtual environment must be created at its final location.
    mkdir -p "$MITM_OPT"
    work=$MITM_OPT
    url="https://github.com/astral-sh/uv/releases/download/$UV_VERSION/uv-$arch-unknown-linux-musl.tar.gz"
    verified_download "$url" "$work/uv.tar.gz" "$uv_hash" || die "Не удалось скачать uv для запасного способа установки."
    tar -xzf "$work/uv.tar.gz" -C "$work" --strip-components=1
    (
      export HOME="$work"
      export UV_PYTHON_INSTALL_DIR="$MITM_OPT/python"
      export UV_CACHE_DIR="$MITM_OPT/cache"
      export UV_PYTHON_PREFERENCE=only-managed
      "$work/uv" venv --python 3.12 "$MITM_OPT/venv"
      "$work/uv" pip install --python "$MITM_OPT/venv/bin/python" "mitmproxy==$MITM_VERSION"
    )
    for bin in mitmproxy mitmdump mitmweb; do
      ln -s "venv/bin/$bin" "$MITM_OPT/$bin"
    done
    rm -rf -- "$work/uv.tar.gz" "$work/cache" "$work/uv" "$work/uvx" "$work/.cache"
    chmod -R a+rX "$MITM_OPT"
    HOME=/tmp "$MITM_OPT/mitmweb" --version >/dev/null || die "Запасная установка mitmproxy не работает."
    printf '%s\n' "$MITM_VERSION" > "$MITM_OPT/.version"
    return 0
  fi
  printf '%s\n' "$MITM_VERSION" > "$work/.version"
  chmod 755 "$work"
  chmod 644 "$work/.version"
  rm -rf -- "$MITM_OPT"
  mv -- "$work" "$MITM_OPT"
}

prepare_state() {
  install -d -m 700 "$STATE" "$STATE/clients" "$STATE/peers" "$STATE/captures"
  touch "$STATE/.managed" "$STATE/installed-packages" "$STATE/ufw-ports"
  chmod 600 "$STATE/.managed" "$STATE/installed-packages" "$STATE/ufw-ports"
  if [[ ! -s "$STATE/server.key" ]]; then
    (umask 077; wg genkey > "$STATE/server.key")
  fi
  chmod 600 "$STATE/server.key"
  create_peer iphone
}

write_units() {
  mkdir -p "$UNITS/wg-quick@wg0.service.d"
  atomic_file "$UNITS/wg-quick@wg0.service.d/vps-gateway.conf" 644 <<'EOF'
[Unit]
Wants=network-online.target
After=network-online.target

[Service]
Restart=on-failure
RestartSec=5
EOF

  atomic_file "$UNITS/vps-gateway-mitm.service" 644 <<'EOF'
[Unit]
Description=vps-gateway optional transparent mitmproxy
Requires=wg-quick@wg0.service
BindsTo=wg-quick@wg0.service
After=network-online.target wg-quick@wg0.service

[Service]
Type=simple
User=vps-gateway
Group=vps-gateway
Environment=HOME=/var/lib/vps-gateway-mitm
WorkingDirectory=/var/lib/vps-gateway-mitm
UMask=0077
ExecStart=/opt/mitmproxy/mitmweb --mode transparent --showhost --listen-host 10.8.0.1 --listen-port 8080 --web-host 127.0.0.1 --web-port 8081 --no-web-open-browser --set confdir=/var/lib/vps-gateway-mitm
ExecStartPost=+/usr/local/lib/vps-gateway/firewall.sh mitm-wait
ExecStopPost=+/usr/local/lib/vps-gateway/firewall.sh mitm-down
Restart=on-failure
RestartSec=3
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ReadWritePaths=/var/lib/vps-gateway-mitm
CapabilityBoundingSet=
RestrictSUIDSGID=true

[Install]
WantedBy=multi-user.target
EOF

  atomic_file "$UNITS/vps-gateway-dns.service" 644 <<'EOF'
[Unit]
Description=vps-gateway DNS for WireGuard clients
Requires=wg-quick@wg0.service
BindsTo=wg-quick@wg0.service
After=wg-quick@wg0.service
PartOf=wg-quick@wg0.service

[Service]
Type=simple
ExecStart=/usr/sbin/dnsmasq --keep-in-foreground --conf-file=/etc/vps-gateway-dnsmasq.conf
Restart=on-failure
RestartSec=3

[Install]
WantedBy=wg-quick@wg0.service
EOF
  {
    printf '%s\n' 'no-resolv' 'no-hosts' 'listen-address=10.8.0.1' 'bind-interfaces' 'domain-needed' 'pid-file=' 'user=nobody'
    local_dns_servers=()
    IFS=, read -r -a local_dns_servers <<< "$DNS"
    local d
    for d in "${local_dns_servers[@]}"; do printf 'server=%s\n' "$d"; done
  } | atomic_file "$VG_ROOT/etc/vps-gateway-dnsmasq.conf" 644

  mkdir -p "$(dirname "$SYSCTL_FILE")"
  printf 'net.ipv4.ip_forward=1\n' | atomic_file "$SYSCTL_FILE" 644
}

prepare_mitm_data() {
  install -d -m 700 "$MITM_DIR"
  if [[ ! -s "$STATE/mitm-password" ]]; then
    (umask 077; od -An -N24 -tx1 /dev/urandom | tr -d ' \n' > "$STATE/mitm-password")
  fi
  chmod 600 "$STATE/mitm-password"
  # Never follow symlinks in the directory writable by the mitmproxy user.
  rm -f -- "$MITM_DIR/config.yaml"
  printf 'web_password: "%s"\nweb_host: 127.0.0.1\nblock_global: true\ntermlog_verbosity: warn\n' \
    "$(cat "$STATE/mitm-password")" | atomic_file "$MITM_DIR/config.yaml" 600
  if [[ -z "$VG_ROOT" ]]; then
    chown -hR vps-gateway:vps-gateway "$MITM_DIR"
  fi
}

configure_ufw() {
  local p
  command -v ufw >/dev/null || return 0
  while IFS= read -r p; do
    [[ -n "$p" ]] || continue
    if [[ "$p" != "$PORT" ]]; then
      ufw --force delete allow "$p/udp" >/dev/null || warn "Не удалось удалить старое правило ufw для $p/udp."
    fi
  done < "$STATE/ufw-ports"

  if grep -Fxq "$PORT" "$STATE/ufw-ports"; then
    printf '%s\n' "$PORT" | atomic_file "$STATE/ufw-ports" 600
  else
    : > "$STATE/ufw-ports"
    if ! LC_ALL=C ufw show added 2>/dev/null | grep -Fxq "ufw allow $PORT/udp"; then
      printf '%s\n' "$PORT" > "$STATE/ufw-ports"
    fi
  fi
  ufw allow "$PORT/udp" >/dev/null
}

check_proxy_ports() {
  local busy
  if uses_systemd && systemctl is-active --quiet vps-gateway-mitm.service; then return 0; fi
  busy=$(ss -H -lnt | awk '{print $4}' | grep -E ':(8080|8081)$' || true)
  [[ -z "$busy" ]] || die "TCP-порт 8080 или 8081 уже занят: $busy"
}

main() {
  local SRC="" script_path dir f key ref
  local DRY_RUN=0 OUTPUT_DIR="" REFRESH=0 existing=0 was_mitm=0
  local before="" after="" old_snapshot="" new_snapshot=""
  declare -A OPT=()

  while (( $# )); do
    case "$1" in
      --port|--public-ip|--endpoint|--interface|--mtu|--dns|--ssh-port|--output-dir)
        (( $# >= 2 )) && [[ -n "$2" ]] || { echo "Укажите значение для $1" >&2; exit 1; }
        case "$1" in
          --port) OPT[PORT]=$2 ;;
          --public-ip|--endpoint) OPT[ENDPOINT]=$2 ;;
          --interface) OPT[OUT_IFACE]=$2 ;;
          --mtu) OPT[MTU]=$2 ;;
          --dns) OPT[DNS]=$2 ;;
          --ssh-port) OPT[SSH_PORT]=$2 ;;
          --output-dir) OUTPUT_DIR=$2 ;;
        esac
        shift 2 ;;
      --local-dns) OPT[LOCAL_DNS]=1; shift ;;
      --no-local-dns) OPT[LOCAL_DNS]=0; shift ;;
      --block-ipv6) OPT[BLOCK_IPV6]=1; shift ;;
      --no-block-ipv6) OPT[BLOCK_IPV6]=0; shift ;;
      --refresh) REFRESH=1; shift ;;
      --no-systemd) OPT[NO_SYSTEMD]=1; shift ;;
      --dry-run) DRY_RUN=1; shift ;;
      -h|--help) usage; exit 0 ;;
      *) echo "Неизвестный параметр: $1" >&2; usage >&2; exit 1 ;;
    esac
  done

  if [[ -n "$OUTPUT_DIR" && "$DRY_RUN" != 1 ]]; then
    echo "--output-dir используется только вместе с --dry-run" >&2; exit 1
  fi
  if (( ! DRY_RUN && EUID != 0 )); then
    echo "Запустите установщик от root (sudo)." >&2; exit 1
  fi

  trap cleanup_install EXIT
  script_path=${BASH_SOURCE[0]:-}
  if [[ -n "$script_path" && -f "$script_path" ]]; then
    dir=$(cd -- "$(dirname -- "$script_path")" && pwd)
    if [[ -f "$dir/lib.sh" ]]; then SRC=$dir; fi
  fi
  if [[ -z "$SRC" ]]; then
    TMP_WORK=$(mktemp -d)
    SRC=$TMP_WORK
    ref=${VPS_GATEWAY_REF:-main}
    [[ "$ref" =~ ^[a-zA-Z0-9._/-]+$ ]] || { echo "Некорректный VPS_GATEWAY_REF" >&2; exit 1; }
    command -v curl >/dev/null || { echo "Нужен curl. Используйте вариант установки через git clone." >&2; exit 1; }
    for f in "${FILES[@]}"; do
      fetch "https://raw.githubusercontent.com/fhyh246/anegdot39/$ref/vps-gateway/$f" "$SRC/$f"
    done
  fi
  for f in "${FILES[@]}"; do
    [[ -f "$SRC/$f" ]] || { echo "Отсутствует файл пакета: $f" >&2; exit 1; }
  done

  if (( DRY_RUN )); then
    command -v wg >/dev/null && command -v qrencode >/dev/null || {
      echo "--dry-run требует уже установленные wireguard-tools и qrencode." >&2; exit 1;
    }
    if [[ -z "$OUTPUT_DIR" ]]; then OUTPUT_DIR=$(mktemp -d /tmp/vps-gateway-dryrun.XXXXXX); fi
    mkdir -p -- "$OUTPUT_DIR"
    OUTPUT_DIR=$(cd -- "$OUTPUT_DIR" && pwd -P)
    [[ "$OUTPUT_DIR" != / ]] || { echo "Нельзя использовать / как тестовый каталог." >&2; exit 1; }
    if [[ ! -f "$OUTPUT_DIR/root/vps-gateway/.managed" && -n "$(ls -A "$OUTPUT_DIR")" ]]; then
      # The parent may be created by previous checks; reject unrelated contents.
      echo "Тестовый каталог должен быть пустым: $OUTPUT_DIR" >&2; exit 1
    fi
    export VPS_GATEWAY_ROOT=$OUTPUT_DIR
  else
    unset VPS_GATEWAY_ROOT
  fi

  # shellcheck source=lib.sh
  source "$SRC/lib.sh"
  require_root

  if [[ -z "$VG_ROOT" ]]; then
    [[ -r /etc/os-release ]] || die "Не удалось определить операционную систему."
    # shellcheck source=/dev/null
    . /etc/os-release
    case "${ID:-}:${VERSION_ID:-}" in
      debian:12|debian:13|ubuntu:22.04|ubuntu:24.04) ;;
      *) die "Поддерживаются Debian 12/13 и Ubuntu 22.04/24.04." ;;
    esac
    case "$(uname -m)" in
      x86_64|aarch64) ;;
      *) die "Поддерживаются только x86_64 и aarch64." ;;
    esac
    if [[ -z "${OPT[NO_SYSTEMD]:-}" && ! -d /run/systemd/system ]]; then
      die "systemd не запущен. Для установки без запуска служб используйте --no-systemd."
    fi
  fi

  lock_gateway
  check_conflicts
  defaults
  if [[ -f "$STATE/config.env" ]]; then
    load_config
    existing=1
  elif [[ -z "$VG_ROOT" ]]; then
    # shellcheck disable=SC2034
    ORIGINAL_FORWARD=$(cat /proc/sys/net/ipv4/ip_forward)
  fi

  if (( REFRESH )); then ENDPOINT=""; OUT_IFACE=""; fi
  local -A ENVS=(
    [PORT]=WG_PORT [ENDPOINT]=WG_ENDPOINT [OUT_IFACE]=WG_INTERFACE
    [MTU]=WG_MTU [DNS]=WG_DNS [LOCAL_DNS]=WG_LOCAL_DNS
    [BLOCK_IPV6]=WG_BLOCK_IPV6 [SSH_PORT]=WG_SSH_PORT
  )
  local envname
  for key in "${!ENVS[@]}"; do
    envname=${ENVS[$key]}
    if [[ -n "${!envname:-}" ]]; then printf -v "$key" '%s' "${!envname}"; fi
    if [[ -n "${OPT[$key]+x}" ]]; then printf -v "$key" '%s' "${OPT[$key]}"; fi
  done
  NO_SYSTEMD=${OPT[NO_SYSTEMD]:-0}

  if (( ! existing )) && [[ -z "${OPT[SSH_PORT]:-}" && -z "${WG_SSH_PORT:-}" && -n "${SSH_CONNECTION:-}" ]]; then
    SSH_PORT=${SSH_CONNECTION##* }
  fi

  validate_config() {
    local d
    local -a servers
    is_num "$PORT" 1 65535 || die "Порт должен быть числом от 1 до 65535."
    is_num "$SSH_PORT" 1 65535 || die "Некорректный порт SSH."
    is_num "$MTU" 1280 1420 || die "MTU должен быть от 1280 до 1420."
    [[ "$LOCAL_DNS" == 0 || "$LOCAL_DNS" == 1 ]] || die "WG_LOCAL_DNS должен быть 0 или 1."
    [[ "$BLOCK_IPV6" == 0 || "$BLOCK_IPV6" == 1 ]] || die "WG_BLOCK_IPV6 должен быть 0 или 1."
    [[ -n "$DNS" && "$DNS" != ,* && "$DNS" != *, && "$DNS" != *,,* ]] || die "Некорректный список DNS."
    IFS=, read -r -a servers <<< "$DNS"
    for d in "${servers[@]}"; do valid_ipv4 "$d" || die "DNS должен быть списком IPv4-адресов через запятую."; done
    if [[ -n "$ENDPOINT" ]]; then valid_endpoint "$ENDPOINT" || die "Некорректный адрес сервера: $ENDPOINT"; fi
    if [[ -n "$OUT_IFACE" ]]; then
      [[ "$OUT_IFACE" =~ ^[a-zA-Z0-9_.-]{1,15}$ && "$OUT_IFACE" != wg0 && "$OUT_IFACE" != lo ]] || die "Некорректный исходящий интерфейс: $OUT_IFACE"
    fi
  }
  validate_config
  check_subnet

  # Snapshot runtime-relevant settings before changing anything.
  old_snapshot=""
  if [[ -f "$WG_CONF" ]]; then old_snapshot=$(cat "$WG_CONF"); fi
  if (( existing )); then
    old_snapshot+=$'\n'"$(grep -E '^(OUT_IFACE|LOCAL_DNS)=' "$STATE/config.env" || true)"
  fi
  if uses_systemd && systemctl is-active --quiet vps-gateway-mitm.service; then was_mitm=1; fi

  if [[ -f "$STATE/clients/iphone.conf" ]]; then
    before=$(cd "$STATE/clients" && sha256sum ./*.conf)
  fi

  prepare_state
  save_config

  if [[ -z "$VG_ROOT" ]]; then
    install_packages
    check_proxy_ports
  fi

  if [[ -z "$OUT_IFACE" ]]; then
    OUT_IFACE=$(detect_interface || true)
    [[ -n "$OUT_IFACE" ]] || die "Не удалось определить исходящий интерфейс. Укажите --interface."
  fi
  if [[ -z "$ENDPOINT" ]]; then
    ENDPOINT=$(detect_public_ip || true)
    [[ -n "$ENDPOINT" ]] || die "Не удалось определить публичный IPv4. Укажите --endpoint."
  fi
  validate_config
  if [[ -z "$VG_ROOT" ]]; then
    ip link show dev "$OUT_IFACE" >/dev/null 2>&1 || die "Интерфейс $OUT_IFACE не найден."
    if ! ip link show dev wg0 >/dev/null 2>&1 || ! cmp -s <(grep -F "ListenPort = $PORT" "$WG_CONF" 2>/dev/null || true) <(printf 'ListenPort = %s\n' "$PORT"); then
      if ss -H -lun | awk '{print $4}' | grep -Eq ":$PORT$"; then
        die "UDP-порт $PORT уже занят."
      fi
    fi

    if ! id vps-gateway >/dev/null 2>&1; then
      useradd --system --user-group --no-create-home --home-dir /var/lib/vps-gateway-mitm --shell /usr/sbin/nologin vps-gateway
      # shellcheck disable=SC2034
      MITM_USER_CREATED=1
    fi
  fi
  save_config

  # Avoid replacing files underneath a running proxy.
  if (( was_mitm )); then
    systemctl stop vps-gateway-mitm.service
  fi

  install -d -m 755 "$LIB"
  for f in "${FILES[@]}"; do
    if [[ "$(readlink -f "$SRC/$f")" != "$(readlink -f "$LIB/$f" 2>/dev/null || true)" ]]; then
      if [[ "$f" == README.md ]]; then
        atomic_file "$LIB/$f" 644 < "$SRC/$f"
      elif [[ "$f" == lib.sh ]]; then
        atomic_file "$LIB/$f" 644 < "$SRC/$f"
      else
        atomic_file "$LIB/$f" 755 < "$SRC/$f"
      fi
    fi
  done
  mkdir -p "$VG_ROOT/usr/local/bin"
  ln -sfn /usr/local/lib/vps-gateway/vps-gateway "$VG_ROOT/usr/local/bin/vps-gateway"

  if [[ -z "$VG_ROOT" ]]; then install_mitm; fi

  log "Создание конфигурации WireGuard и QR-кодов"
  write_configs
  write_units
  prepare_mitm_data

  new_snapshot=$(cat "$WG_CONF")
  new_snapshot+=$'\n'"$(grep -E '^(OUT_IFACE|LOCAL_DNS)=' "$STATE/config.env" || true)"

  if uses_systemd; then
    sysctl -q -w net.ipv4.ip_forward=1
    modprobe wireguard 2>/dev/null || true
    configure_ufw
    systemctl daemon-reload
    systemctl enable wg-quick@wg0.service
    systemctl disable vps-gateway-mitm.service 2>/dev/null || true
    if [[ "$LOCAL_DNS" == 1 ]]; then
      systemctl enable vps-gateway-dns.service
    else
      systemctl disable --now vps-gateway-dns.service 2>/dev/null || true
    fi
    if systemctl is-active --quiet wg-quick@wg0.service; then
      if [[ "$old_snapshot" != "$new_snapshot" ]]; then
        systemctl restart wg-quick@wg0.service
      else
        # Reapply base rules; preserve an already installed set by rebuilding it below.
        "$LIB/firewall.sh" up
      fi
    else
      systemctl start wg-quick@wg0.service
    fi
    if [[ "$LOCAL_DNS" == 1 ]]; then systemctl restart vps-gateway-dns.service; fi
    if (( was_mitm )); then
      if ! systemctl start vps-gateway-mitm.service; then
        "$LIB/firewall.sh" mitm-down
        warn "Не удалось восстановить режим mitmproxy; работает обычная маршрутизация."
      fi
    else
      "$LIB/firewall.sh" mitm-down
    fi
  else
    log "Режим без systemd: сетевые интерфейсы, правила брандмауэра и службы не изменялись."
  fi

  after=$(cd "$STATE/clients" && sha256sum ./*.conf)
  if [[ -n "$before" && "$before" != "$after" ]]; then
    warn "Параметры изменились: импортируйте новые профили на все подключённые устройства."
  fi

  show_client iphone
  printf '\nСервер: %s:%s/udp; исходящий интерфейс: %s\n' "$ENDPOINT" "$PORT" "$OUT_IFACE"
  if (( was_mitm )) && uses_systemd && systemctl is-active --quiet vps-gateway-mitm.service; then
    printf 'mitmproxy: ВКЛЮЧЁН (восстановлен предыдущий режим)\n'
  else
    printf 'mitmproxy: ВЫКЛЮЧЕН — обычная маршрутизация.\n'
  fi
  printf '\nУправление: vps-gateway help\n'
  if (( DRY_RUN )); then printf 'Тестовые файлы: %s\n' "$VG_ROOT"; fi
}
# Bootstrap marker: the installer starts only after the whole script is read.
main "$@"
