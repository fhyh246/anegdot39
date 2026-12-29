#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
PORT="${BBS_PORT:-8787}"
mkdir -p logs
# Не даём боту и сторожу перезапускать туннель одновременно.
exec 9>>"$ROOT/logs/tunnel-control.lock"
flock -w 180 9 || exit 1
if [[ "${BBS_TUNNEL_AUTO:-}" == "1" ]]; then
  current=$(cat logs/tunnel.pid 2>/dev/null || true)
  current_url=$(cat logs/public_url.txt 2>/dev/null || true)
  if [[ -n "$current" ]] && kill -0 "$current" 2>/dev/null; then
    if [[ -n "${BBS_TUNNEL_PREVIOUS_PID:-}" && "$current" != "${BBS_TUNNEL_PREVIOUS_PID:-}" ]]; then
      echo "Туннель уже перезапущен другим процессом"
      exit 0
    fi
    if [[ -n "$current_url" ]] && curl -fs -m 7 "$current_url/api/health" >/dev/null; then
      echo "Туннель уже отвечает"
      exit 0
    fi
  fi
fi
if [[ -f logs/tunnel.pid ]]; then
  old=$(cat logs/tunnel.pid || true)
  if [[ -n "${old}" ]] && kill -0 "$old" 2>/dev/null; then
    kill "$old" || true
    sleep 1
  fi
fi
if [[ -n "${CLOUDFLARE_TUNNEL_TOKEN:-}" ]]; then
  nohup cloudflared tunnel run --token "$CLOUDFLARE_TUNNEL_TOKEN" > logs/tunnel.log 2>&1 9>&- &
else
  export HTTPS_PROXY="${HTTPS_PROXY:-http://127.0.0.1:8791}"
export HTTP_PROXY="${HTTP_PROXY:-http://127.0.0.1:8791}"
setsid nohup cloudflared tunnel --url "http://127.0.0.1:${PORT}" --no-autoupdate --protocol http2 > logs/tunnel.log 2>&1 9>&- &
fi
echo $! > logs/tunnel.pid
echo "Туннель PID $(cat logs/tunnel.pid). URL появится в logs/tunnel.log"
# wait for URL
for i in $(seq 1 30); do
  url=$(grep -oE 'https://[a-zA-Z0-9.-]+\.trycloudflare\.com' logs/tunnel.log | tail -1 || true)
  if [[ -n "$url" ]]; then
    echo "$url" | tee logs/public_url.txt
    exit 0
  fi
  sleep 1
done
echo "URL ещё не появился — смотрите logs/tunnel.log"
