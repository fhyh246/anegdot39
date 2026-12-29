#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")" && pwd)"
cd "$ROOT"
export PATH="/workspace/go/bin:/usr/local/bin:$PATH"
if [[ ! -d .venv ]]; then
  echo "Нет .venv — сначала запустите ./install.sh"
  exit 1
fi
mkdir -p data reports logs
# stop previous
if [[ -f logs/server.pid ]]; then
  old=$(cat logs/server.pid || true)
  if [[ -n "${old}" ]] && kill -0 "$old" 2>/dev/null; then
    kill "$old" || true
    sleep 1
  fi
fi
# Общая локальная нейросеть; запускается отдельно и не перезапускается вместе со сканером.
if [[ -x "${BBS_OLLAMA_DIR:-/workspace/ollama}/bin/ollama" ]]; then
  ( bash ./scripts/ollama-start.sh >> logs/ollama-start.log 2>&1 < /dev/null & )
fi
nohup .venv/bin/python -m uvicorn app.main:app \
  --app-dir backend \
  --host 0.0.0.0 \
  --port "${BBS_PORT:-8787}" \
  --workers 1 \
  > logs/server.log 2>&1 &
echo $! > logs/server.pid
echo "Сервер запущен PID $(cat logs/server.pid) на порту ${BBS_PORT:-8787}"
# Telegram-бот работает отдельно от панели и сканирований
if [[ -x .venv/bin/python ]]; then ./scripts/tg-poller-start.sh || true; fi
# сторож сервера и туннеля (если ещё не запущен)
if [[ "${BBS_NO_WATCHDOG:-0}" != "1" ]]; then ./scripts/watchdog-start.sh || true; fi
