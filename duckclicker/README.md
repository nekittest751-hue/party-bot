# Утиный кликер

## Локальный запуск

```bash
python -m pip install -r requirements.txt
uvicorn main:app --reload
```

Откройте http://127.0.0.1:8000

## Render

Blueprint `render.yaml` создаёт Python web service и отдельный persistent disk `duck-clicker-data`, смонтированный в `/var/data` (1 GB). SQLite хранится на диске. Для деплоя через Blueprint подключите GitHub-репозиторий и подтвердите план в Render.

Сессии: HttpOnly cookie на 365 дней; сервер хранит только SHA-256-хеш случайного токена. Пароли хешируются PBKDF2-HMAC-SHA256. `COOKIE_SECURE=1` включён для HTTPS.

«Играть локально» не требует регистрации: прогресс остаётся в localStorage этого браузера. Облачные аккаунты синхронизируют прогресс с сервером.