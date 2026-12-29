#!/usr/bin/env bash
# Постоянный туннель meowkaliningrad.ru -> сканер :8787
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"; mkdir -p logs
pid=$(cat logs/named-tunnel.pid 2>/dev/null || true)
if [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null; then exit 0; fi
export HTTPS_PROXY="${HTTPS_PROXY:-http://127.0.0.1:8791}"
setsid nohup cloudflared --config data/cloudflared/config.yml tunnel run > logs/named-tunnel.log 2>&1 &
echo $! > logs/named-tunnel.pid
