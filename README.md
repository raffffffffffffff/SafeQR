# SafeQR (Expo + Router)

Мобильный сканер QR‑кодов с «gatekeeper»-логикой: показывает цепочку редиректов, агрегирует результаты Safe Browsing / VirusTotal / OpenPhish и локальных эвристик, а затем показывает пользователю результат насколько безопасен QR‑код.

## Быстрый запуск проекта
1) npm install (если нужно)
2) cd backend -> node server.js (в одном окне терминале)
3) npm start (в другом окне терминала)

## Принцип работы (коротко)
1) Пользователь сканирует QR, загружает фото с QR или вставляет ссылку.  
2) Клиент нормализует URL и запускает оффлайн‑эвристику.  
3) Клиент обращается к backend‑прокси за внешними проверками и редиректами.  
4) Клиент агрегирует результаты, вычисляет риск‑скор, выставляет флаг.  
5) GREEN → автопереход, YELLOW → подтверждение, RED → блокировка.  

## Функциональность
- QR‑сканирование и ручной ввод URL.
- Загрузка фото с QR‑кодом и проверка по изображению.
- Автопереход по GREEN, подтверждение для YELLOW, блокировка для RED.
- Цепочка редиректов U0→U1→…→Uk с таймаутами и лимитами (показывается до 20 переходов; >10 → RED).
- Риск‑скор и понятные причины для каждого флага.
- Детальные карточки источников (Safe Browsing, VirusTotal, OpenPhish, Offline) с просмотром подробностей.
- Оффлайн‑эвристика:
  - омоглифы (UTS #39), смешанные алфавиты, Punycode;
  - подозрительные TLD и IP‑URL;
  - слишком длинный URL, энтропия домена, подозрительные слова;
  - бренд‑спуфинг и анализ поддоменов;
  - локальная ML‑модель (Logistic Regression), обученная на URL‑признаках;
  - локальный whitelist/blocklist.
- Кеширование:
  - клиент: AsyncStorage (история, OpenPhish‑кеш);
  - сервер: SQLite (proxy‑cache.db, TTL 30 минут).
- Темы: светлая/тёмная.
- Web‑демо с «телефонной» шириной (макс 520px), чтобы удобно показывать с ноутбука.

## Архитектура и поток данных
### Клиент (Expo)
- UI: `app/(tabs)/index.tsx` (сканер, ввод URL, вывод результата).
- Контекст: `providers/scan-context.tsx` (история сканов, настройки провайдеров).
- Логика проверок: `services/check-service.ts` (нормализация URL, вызов backend, агрегация, кеш).
- Оффлайн‑эвристика: `services/offline-heuristics.ts` (омоглифы, IDN, бренд‑спуфинг и др.).
- Локальная ML‑модель: `services/offline-ml.ts` + `data/ml/offline-model.ts`.
- Компоненты: `components/security/*` (карточки флагов, редиректов, провайдеров).

### Сервер (Node)
- `backend/server.js`: прокси для Safe Browsing, VirusTotal, OpenPhish.
- SQLite‑кеш: `backend/proxy-cache.db`, TTL 30 минут.
- OpenPhish‑кеш: `backend/openphish-cache.txt`, обновление каждый час (или по `OPENPHISH_REFRESH_MS`).
- Эндпоинты:
  - `POST /scan` — агрегированный ответ от провайдеров + редиректы.
  - `GET /openphish` — выгрузка OpenPhish‑кеша для оффлайн‑режима клиента.
  - SSRF‑защита: блокировка локальных/приватных адресов (можно отключить через `ALLOW_PRIVATE_NETWORKS=true`).

### Поток данных
1) QR/ввод → `checkUrl()` (клиент).  
2) Оффлайн‑эвристика формирует первичные причины.  
3) Запрос к backend‑прокси: Safe Browsing, VT, OpenPhish, редиректы.  
4) Результаты агрегируются в `RiskAssessment`: flag, score, reasons.  
5) UI показывает флаг/причины и управляет переходом по ссылке.  

## Технологии
- React Native + Expo + Expo Router (TypeScript).
- `expo-camera` для сканирования QR.
- `expo-image-picker` для загрузки фото с QR‑кодом.
- AsyncStorage для клиентского кеша.
- Node.js + Express для прокси‑сервера.
- SQLite (node:sqlite) для кеша на backend.
- Google Safe Browsing API, VirusTotal API, OpenPhish feed.
- Локальная ML‑модель: Logistic Regression (оффлайн‑инференс на клиенте).

## Детальная логика проверки
### 1) Нормализация URL
Если пользователь вводит адрес без схемы, автоматически добавляется `https://`.

### 2) Оффлайн‑эвристика
Срабатывает до сетевых запросов и используется даже без интернета:
- омоглифы, смешанные алфавиты, Punycode;
- подозрительные TLD, IP‑адрес в URL;
- длинные URL, энтропия, подозрительные слова;
- бренд‑спуфинг;
- локальные whitelist/blocklist;
- OpenPhish‑кеш (скачан через backend и сохранён в AsyncStorage).
- ML‑скоринг (локально на устройстве): модель оценивает вероятность фишинга по набору URL‑признаков.

### 2.1) Локальная ML‑модель
- Тип модели: Logistic Regression (выполняется полностью оффлайн на клиенте).
- Где используется:
  - `services/offline-ml.ts` — извлечение признаков + инференс;
  - `data/ml/offline-model.ts` — веса/пороги обученной модели.
- Какие признаки используются:
  - длина URL/хоста/пути, число query‑параметров;
  - энтропия хоста, доля цифр и дефисов;
  - IP вместо домена, Punycode, смешение алфавитов, non‑ASCII;
  - подозрительный TLD, ключевые слова, упоминание брендов;
  - домен из публичного хостинга, сервис сокращения ссылок;
  - web3/crypto‑приманки (`dapp`, `rpc`, `wallet`, `seed`, `mnemonic`);
  - вероятностные паттерны случайных субдоменов и длинных token‑путей.
- Как влияет на итог:
  - высокий `p(phishing)` добавляет отдельную причину и повышает оффлайн‑скор;
  - низкий `p(phishing)` при чистом URL может дать небольшой безопасный бонус.

### 2.2) Датасет для обучения
- Malicious:
  - OpenPhish feed: `https://openphish.com/feed.txt`
  - URLhaus URL feed: `https://urlhaus.abuse.ch/downloads/text/`
- Benign:
  - Cisco Umbrella Top 1M: `https://s3-us-west-1.amazonaws.com/umbrella-static/top-1m.csv.zip`

### 3) Внешние источники (через backend)
- Safe Browsing — проверка по `threatMatches:find`.
- VirusTotal — `POST /urls` + `GET /analyses/{id}` (fallback `GET /urls/{base64}`).
- OpenPhish — проверка по локальному файлу на сервере.

### 4) Редиректы
Backend вручную проходит по редиректам `GET redirect: manual`:
- лимит 30 шагов, стенд‑таймер 7s;
- клиент показывает до 20 шагов;
- если редиректов >10 → RED.

### 5) Система флагов
- GREEN: безопасно, автопереход разрешён.
- YELLOW: риски, нужен диалог подтверждения.
- RED: блокировка перехода.
- Для доверенных доменов снижена чувствительность к единичным срабатываниям VT.

## Backend‑прокси (Node)
Папка `backend/` — Express + SQLite.
- `POST /scan` принимает URL и возвращает:
  - `providerVerdicts` (Safe Browsing / VT / OpenPhish),
  - `redirectChain` (цепочка редиректов),
  - `redirectTotal` и `redirectLimitHit`.
- `GET /openphish` возвращает локальный кеш OpenPhish для оффлайн‑режима клиента.
- Таймауты внешних запросов: 5 секунд.
- Лимит редиректов: до 30 переходов, общий стенд‑таймер 7 секунд.
- OpenPhish хранится локально в `backend/openphish-cache.txt`, обновляется каждый час (или по `OPENPHISH_REFRESH_MS`).
- Кеш результатов: SQLite `proxy-cache.db`, TTL 30 минут (не кеширует при ошибках провайдеров).
- SSRF‑защита: блокировка private/loopback адресов (можно отключить через `ALLOW_PRIVATE_NETWORKS=true`).

## Логика флагов
- GREEN: безопасно, автопереход разрешён.
- YELLOW: есть риски, нужен подтверждающий диалог.
- RED: блокировка перехода (например, редиректов >10 или вредоносный вердикт).
- Для доверенных доменов приоритет выше единичных ложных срабатываний VT.

## Запуск проекта
```bash
npm install
npx expo start
```

Примечания:
- Требования: Android 10+, iOS 14+.
- Для web нужен HTTPS, чтобы браузер разрешил камеру.
- На Android‑эмуляторе `localhost` заменяется на `10.0.2.2`.

## Запуск backend‑прокси
```bash
cd backend
cp ../.env.example .env
npm install
node server.js
```

## Обучение локальной ML‑модели
```bash
npm run ml:train-offline
```

Что делает команда:
- скачивает открытые malicious/benign фиды;
- обучает Logistic Regression;
- обновляет файл модели: `data/ml/offline-model.ts`;
- сохраняет метрики обучения: `data/ml/offline-model-summary.json`.

## Тестирование и бенчмарки
```bash
npm run test:offline-unit
npm run test:offline-benchmark-10k
npm run report:xlsx
```

Что создается:
- `reports/offline-unit-report.json` — unit/smoke проверки оффлайн ядра;
- `reports/offline-benchmark-10k-summary-*.json` — итоговые метрики;
- `reports/offline-benchmark-10k-results-*.csv` — детальные результаты (Excel-ready).
- `reports/SafeQR_Test_Report.xlsx` — презентационный отчет с графиками для жюри.

Опциональные параметры бенчмарка:
- `BENCHMARK_REPORT_TAG=<name>` — суффикс имени отчета;
- `BENCHMARK_MALICIOUS_SOURCE=mixed|openphish|urlhaus`;
- `BENCHMARK_SAMPLE_SIZE=10000`;
- `BENCHMARK_MALICIOUS_RATIO=0.5`;
- `BENCHMARK_USE_OPENPHISH_CACHE=true|false`.

## Переменные окружения
`.env` в корне проекта:
- `EXPO_PUBLIC_API_BASE_URL` — URL backend‑прокси (например, `http://192.168.1.10:4000`).
- `EXPO_PUBLIC_CLIENT_TOKEN` — клиентский токен для backend (если на сервере включен `REQUIRE_CLIENT_TOKEN=true`).
- `SAFE_BROWSING_API_KEY` — ключ Google Safe Browsing.
- `VIRUSTOTAL_API_KEY` — ключ VirusTotal.
- `ALLOW_PRIVATE_NETWORKS` — `true` чтобы разрешить проверку локальных IP/доменов (по умолчанию блокируется для защиты от SSRF).
- `OPENPHISH_REFRESH_MS` — интервал обновления OpenPhish‑кеша (мс).
- `OPENPHISH_REQUEST_TIMEOUT_MS` — таймаут загрузки OpenPhish‑фида (мс).
- `OPENPHISH_REFRESH_RETRIES` — число попыток обновления OpenPhish.
- `REQUIRE_CLIENT_TOKEN` — включает обязательный токен для `POST /scan` и `GET /openphish`.
- `CLIENT_TOKEN` — секретный токен backend.
- `RATE_LIMIT_WINDOW_MS`, `RATE_LIMIT_MAX` — лимит запросов к backend.

## Траблшутинг
- Оффлайн OpenPhish не срабатывает:
  1) Запусти backend с интернетом, чтобы он обновил кеш.
  2) Открой приложение онлайн хотя бы один раз, чтобы скачать кеш.
  3) После этого оффлайн‑проверка работает из AsyncStorage.
- На Android‑эмуляторе не работает `localhost`:
  - используй `10.0.2.2` в `EXPO_PUBLIC_API_BASE_URL`.
