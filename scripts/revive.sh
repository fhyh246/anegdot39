#!/usr/bin/env bash
# Кнопка «Оживить сервер»: поднимает сканер, нейросеть, туннели и сторожа, если что-то упало.
ROOT=/workspace/blackbox-scanner; cd "$ROOT"
echo "=== Оживляю BLACKBOX SCANNER ==="
if curl -fs -m 5 http://127.0.0.1:8787/api/health >/dev/null; then echo "Сканер: работает"; else echo "Сканер: не отвечает, запускаю..."; ./start.sh; sleep 4; fi
( bash ./scripts/ollama-start.sh >> logs/ollama-start.log 2>&1 < /dev/null & )
./scripts/watchdog-start.sh
./scripts/named-tunnel.sh && echo "Постоянный туннель: запущен"
[ -x /workspace/phone-remote/start.sh ] && pgrep -f "phone-remote/scripts/watchdog.sh" >/dev/null || (cd /workspace/phone-remote && ./start.sh >/dev/null 2>&1 &) 
echo "Жду временную ссылку..."
for i in $(seq 1 20); do U=$(cat logs/public_url.txt 2>/dev/null); if [ -n "$U" ] && curl -fs -m 6 "$U/api/health" >/dev/null; then break; fi; BBS_TUNNEL_AUTO=1 ./scripts/tunnel.sh >/dev/null 2>&1; sleep 5; done
curl -fs -m5 http://127.0.0.1:8787/api/health >/dev/null && echo "Сканер: OK" || echo "Сканер: ОШИБКА, смотри logs/server.log"
echo "Временная ссылка: $U"
echo "Постоянная: https://meowkaliningrad.ru"
.venv/bin/python scripts/tg_notify.py "🔄 Сервер оживлён кнопкой. Сканер: $U  (постоянно: https://meowkaliningrad.ru)"
echo; read -n1 -r -p "Готово. Нажми любую клавишу, чтобы закрыть..."
