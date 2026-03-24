# SafeQR backend-прокси (Node)

Функция: принимает URL, делает запросы к Google Safe Browsing и VirusTotal, проверяет OpenPhish по локальному файлу, строит цепочку редиректов (до 30), кеширует ответы в SQLite, режет запросы по таймауту 5 секунд.

## Быстрый старт
```bash
cd backend
npm install
node server.js
```
- `EXPO_PUBLIC_API_BASE_URL` на клиенте должен указывать на `http://localhost:4000` (или твой хост).
- Ключи: `SAFE_BROWSING_API_KEY`, `VIRUSTOTAL_API_KEY`.

## Что делает
- `GET /health` — health-check для облака.
- `POST /scan` body: `{ url, config }`
  - Следует редиректам GET-запросами, максимум 30. Если больше — цепочка обрезается и на клиенте помечается RED.
  - SSRF‑защита: блокируются private/loopback/link‑local адреса и `localhost` (можно отключить через `ALLOW_PRIVATE_NETWORKS=true`).
  - Safe Browsing: `threatMatches:find`.
  - VirusTotal: `POST /api/v3/urls` + `GET /api/v3/analyses/{id}` (fallback: `GET /api/v3/urls/{base64url}`).
  - OpenPhish: использует локальный `openphish-cache.txt`, обновляемый по расписанию.
- `GET /openphish` возвращает локальный кеш (список URL) для оффлайн-режима клиента.
  - Таймаут каждого запроса: 5s (`AbortController`).
  - Кеш SQLite (`proxy-cache.db`) на 30 минут.
  - Опциональная защита API: `REQUIRE_CLIENT_TOKEN=true` + `CLIENT_TOKEN`.
  - Rate limit: `RATE_LIMIT_MAX` запросов за `RATE_LIMIT_WINDOW_MS`.

## Настройки
- Порт: `PORT` (по умолчанию 4000).
- Лимиты: `REDIRECT_LIMIT=30`, `REQUEST_TIMEOUT_MS=5000`, `REDIRECT_WALL_MS=7000` (можно изменить в `server.js`).
- TTL кеша: `CACHE_TTL_MS` в `server.js`.
  - OpenPhish cache: `openphish-cache.txt`, обновление каждый час (или значение `OPENPHISH_REFRESH_MS`).
- `OPENPHISH_REQUEST_TIMEOUT_MS` — таймаут загрузки фида.
- `OPENPHISH_REFRESH_RETRIES` — число попыток обновления.
- `ALLOW_PRIVATE_NETWORKS=true` — отключает блокировку private/loopback адресов (для локальных тестов).
- `REQUIRE_CLIENT_TOKEN=true` — включает обязательный токен.
- `CLIENT_TOKEN=<secret>` — токен, который клиент передаёт в заголовке `X-Client-Token`.
- `RATE_LIMIT_WINDOW_MS` и `RATE_LIMIT_MAX` — параметры ограничения частоты запросов.

## OpenPhish кеш
- При старте сервер загружает `openphish-cache.txt` (если есть).
- В фоне обновляет файл каждый час (или по `OPENPHISH_REFRESH_MS`), чтобы не дергать feed на каждый запрос.
- Если кеш пустой, OpenPhish временно вернёт `error` до первой успешной загрузки.
- Для продакшена рекомендуется HTTPS/Reverse proxy и централизованное логирование.
