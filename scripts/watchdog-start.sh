#!/usr/bin/env bash
# Запускает сторожа в фоне (один экземпляр). Отдельно от сервера и сканов.
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"; mkdir -p logs
if [[ -f logs/watchdog.pid ]] && kill -0 "$(cat logs/watchdog.pid)" 2>/dev/null; then
  echo "Сторож уже работает, PID $(cat logs/watchdog.pid)"; exit 0
fi
setsid nohup ./scripts/watchdog.sh >/dev/null 2>&1 < /dev/null &
sleep 1; echo "Сторож запущен, PID $(cat logs/watchdog.pid)"
