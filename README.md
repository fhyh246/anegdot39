# BLACKBOX SCANNER

Персональная лаборатория аудита безопасности **ваших** сайтов.  
Управление с iPhone через браузер. Сервер — Linux.

## Важно

- Сканируются **только** домены из белого списка (Настройки).
- Защита от SSRF: localhost и внутренние IP блокируются после DNS.
- Инструменты запускаются фиксированным argv без shell, с лимитами времени.

## Быстрый старт

```bash
cd /workspace/blackbox-scanner
./install.sh
./start.sh
./scripts/tunnel.sh
```

Пароль администратора при первом запуске: `data/admin_password.txt`.

Публичный URL туннеля: `logs/public_url.txt`.

## Режимы

| Режим | Что делает |
|-------|------------|
| Базовый | заголовки, httpx, nmap, чувствительные пути, CORS, whatweb |
| Расширенный | + katana, nuclei, testssl |
| Глубокий | + nikto, расширенные nuclei/nmap, жёсткие лимиты |

## Обновление

```bash
git pull
./install.sh
./start.sh
```

## Остановка

```bash
kill $(cat logs/server.pid) $(cat logs/tunnel.pid)
```

## Оценка безопасности

Итоговая оценка завершённого скана — от 0 до 100. Подробная формула описана в
`backend/app/scoring.py`. Изменение статуса находки пересчитывает оценку.
История оценок сайта: `GET /api/scores/history?host=example.com`.
