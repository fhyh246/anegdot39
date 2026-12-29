#!/usr/bin/env bash
# Поднимает общую локальную Ollama. Работающий экземпляр не трогает.
set -uo pipefail
OLLAMA_DIR="${BBS_OLLAMA_DIR:-/workspace/ollama}"

health() {
  curl -fs -m 3 --noproxy '*' http://127.0.0.1:11434/api/tags >/dev/null 2>&1
}
health && exit 0

if [[ ! -x "$OLLAMA_DIR/bin/ollama" ]]; then
  echo "Ollama не установлена в $OLLAMA_DIR" >&2
  exit 1
fi

mkdir -p "$OLLAMA_DIR/logs" "$OLLAMA_DIR/models"
LOCK="$OLLAMA_DIR/logs/start.lock"
REMOTE=/workspace/phone-remote
if [[ -d "$REMOTE/logs" && -w "$REMOTE/logs" && "$OLLAMA_DIR" == /workspace/ollama ]]; then
  LOCK="$REMOTE/logs/control.lock"
fi
exec 8>>"$LOCK"
flock -w 20 8 || exit 1
health && exit 0

find_ollama() {
  local pid
  for pid in $(pgrep -x ollama || true); do
    if [[ "$(readlink "/proc/$pid/cwd" 2>/dev/null)" == "$OLLAMA_DIR" ]] &&
       [[ "$(tr '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null)" == *"ollama serve"* ]]; then
      echo "$pid"
      return 0
    fi
  done
  return 1
}

pid="$(find_ollama || true)"
if [[ -n "$pid" ]]; then
  # Не запускаем второй экземпляр и не убиваем процесс, который уже стартует.
  for _ in $(seq 1 12); do
    health && break
    sleep 0.25
  done
else
  (
    cd "$OLLAMA_DIR" || exit 1
    OLLAMA_HOST=127.0.0.1:11434 OLLAMA_MODELS="$OLLAMA_DIR/models" \
    OLLAMA_NUM_PARALLEL=1 OLLAMA_MAX_LOADED_MODELS=1 OLLAMA_KEEP_ALIVE=30m \
      setsid nohup "$OLLAMA_DIR/bin/ollama" serve >> "$OLLAMA_DIR/logs/ollama.log" 2>&1 < /dev/null 8>&- 9>&- &
    pid=$!
    echo "$pid" > "$OLLAMA_DIR/logs/ollama.pid"
    if [[ -d "$REMOTE/logs" && -w "$REMOTE/logs" && "$OLLAMA_DIR" == /workspace/ollama ]]; then
      echo "$pid" > "$REMOTE/logs/ollama.pid"
    fi
  )
  pid="$(cat "$OLLAMA_DIR/logs/ollama.pid" 2>/dev/null || true)"
  for _ in $(seq 1 40); do
    health && break
    sleep 0.25
  done
fi

if health; then
  if [[ -n "$pid" && -d "$REMOTE/logs" && -w "$REMOTE/logs" && "$OLLAMA_DIR" == /workspace/ollama ]]; then
    echo "$pid" > "$REMOTE/logs/ollama.pid"
  fi
  exit 0
fi
echo "Ollama не отвечает — смотрите $OLLAMA_DIR/logs/ollama.log" >&2
exit 1
