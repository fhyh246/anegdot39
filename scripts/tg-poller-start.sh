#!/usr/bin/env bash
# Запускает единственный отдельный процесс Telegram-бота.
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT" || exit 1
mkdir -p logs data
[[ -x .venv/bin/python ]] || exit 1
exec 7>>logs/tg-poller-start.lock
flock -w 10 7 || exit 1

# С этого момента панель не запускает собственный опрос Telegram.
[[ -f data/telegram-standalone ]] || touch data/telegram-standalone
if [[ "${1:-}" == "--watch" && -f logs/tg-poller.pid ]]; then
  .venv/bin/python - <<'PY'
import json, os, signal, time
from pathlib import Path
try:
    pid = int(Path("logs/tg-poller.pid").read_text())
    state = json.loads(Path("data/telegram-poller-state.json").read_text())
    cmd = Path(f"/proc/{pid}/cmdline").read_bytes().split(bytes([0]))
    expected = str(Path("scripts/tg_poller.py").resolve()).encode()
    if expected in cmd and int(state["pid"]) == pid and time.time() - float(state["time"]) > 180:
        os.kill(pid, signal.SIGKILL)
        time.sleep(0.5)
        print(f"{time.strftime('%F %T')} зависший Telegram-бот остановлен, PID {pid}")
except (OSError, ValueError, KeyError, TypeError):
    pass
PY
fi

exec 8>>logs/tg-poller.lock
if flock -n 8; then
  flock -u 8
  exec 8>&-
  setsid nohup .venv/bin/python "$ROOT/scripts/tg_poller.py" >>logs/tg-poller.log 2>&1 < /dev/null 7>&- &
  launched=$!
  for _ in 1 2 3 4 5 6 7 8 9 10; do
    sleep 0.2
    if [[ "$(cat logs/tg-poller.pid 2>/dev/null)" == "$launched" ]] && kill -0 "$launched" 2>/dev/null; then
      echo "$(date '+%F %T') Telegram-бот запущен, PID $launched"
      exit 0
    fi
  done
  echo "$(date '+%F %T') Telegram-бот пока не запустился" >&2
  exit 1
fi
exit 0
