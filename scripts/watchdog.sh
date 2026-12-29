#!/usr/bin/env bash
# Сторож BLACKBOX SCANNER: следит за сервером и туннелем trycloudflare,
# поднимает их при падении и шлёт новую ссылку в Telegram.
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
PORT="${BBS_PORT:-8787}"
INTERVAL="${BBS_WATCH_INTERVAL:-30}"
FAILS_TO_RESTART="${BBS_WATCH_FAILS:-3}"
LOG=logs/watchdog.log
mkdir -p logs
echo $$ > logs/watchdog.pid
log(){ echo "$(date '+%F %T') $*" >> "$LOG"; }
alive(){ [[ -f "$1" ]] && kill -0 "$(cat "$1" 2>/dev/null)" 2>/dev/null; }
pub_fail=0
log "сторож запущен (PID $$)"
ensure_ollama(){
  if [[ -x "${BBS_OLLAMA_DIR:-/workspace/ollama}/bin/ollama" ]]; then
    if curl -fs -m 3 --noproxy '*' http://127.0.0.1:11434/api/tags >/dev/null 2>&1; then
      ollama_fail=0
    else
      ollama_fail=$(( ${ollama_fail:-0} + 1 ))
      if (( ollama_fail >= 2 )); then
        log "Ollama не отвечает — запускаю"
        bash ./scripts/ollama-start.sh >> "$LOG" 2>&1 < /dev/null || true
        ollama_fail=0
      fi
    fi
  fi
  return 0
}
ensure_bot(){ ./scripts/tg-poller-start.sh --watch >> "$LOG" 2>&1 || true; }
while true; do
  "$ROOT/scripts/named-tunnel.sh" >/dev/null 2>&1 || true
  ensure_bot
  ensure_ollama
  now=$(date +%s)
  if [[ -n "${last_tick:-}" ]] && (( now - last_tick > 120 )); then
    log "машина была на паузе $((now - last_tick)) с — проверяю туннель сразу"
    url="$(cat logs/public_url.txt 2>/dev/null)"
    curl -fs -m 15 "$url/api/health" >/dev/null || pub_fail=$((FAILS_TO_RESTART-1))
  fi
  last_tick=$now
  # 1) сервер
  if ! curl -fs -m 8 "http://127.0.0.1:${PORT}/api/health" >/dev/null; then
    sleep 5
    if ! curl -fs -m 8 "http://127.0.0.1:${PORT}/api/health" >/dev/null; then
      log "сервер не отвечает — перезапуск"
      ./start.sh >> "$LOG" 2>&1
      sleep 8
    fi
  fi
  # 2) туннель: процесс жив и ссылка отвечает снаружи
  url="$(cat logs/public_url.txt 2>/dev/null)"
  if alive logs/tunnel.pid && [[ -n "$url" ]] && curl -fs -m 15 "$url/api/health" >/dev/null; then
    pub_fail=0
  else
    pub_fail=$((pub_fail+1))
    log "ссылка не отвечает ($pub_fail/$FAILS_TO_RESTART): ${url:-нет}"
  fi
  if (( pub_fail >= FAILS_TO_RESTART )); then
    log "перезапуск туннеля"
    BBS_TUNNEL_AUTO=1 ./scripts/tunnel.sh >> "$LOG" 2>&1
    new="$(cat logs/public_url.txt 2>/dev/null)"
    ok=0
    # новой ссылке нужно до пары минут, чтобы заработать снаружи
    for i in $(seq 1 24); do
      sleep 5
      if [[ -n "$new" ]] && curl -fs -m 10 "$new/api/health" >/dev/null; then ok=1; break; fi
    done
    if (( ok )); then
      log "новая ссылка работает: $new"
      .venv/bin/python scripts/tg_notify.py "🛰 BLACKBOX SCANNER: туннель упал и поднят заново. Новая ссылка: $new" >> "$LOG" 2>&1
    else
      log "новая ссылка пока не отвечает: ${new:-нет}"
    fi
    pub_fail=0
  fi
  # подрезаем лог
  if [[ $(wc -l < "$LOG") -gt 5000 ]]; then tail -2000 "$LOG" > "$LOG.tmp" && mv "$LOG.tmp" "$LOG"; fi
  waited=0
  while (( waited < INTERVAL )); do
    step=5
    (( INTERVAL - waited < step )) && step=$((INTERVAL - waited))
    sleep "$step"
    waited=$((waited + step))
    ensure_bot
  done
done
