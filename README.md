# Защищённая ИС диагностической лаборатории

Репозиторий: [github.com/Bibz-cyber/DiagnosticLab-IS](https://github.com/Bibz-cyber/DiagnosticLab-IS)

Автор: **Исайчев Даниил Борисович**, группа **ИБ-52Б**.
Руководитель: **Марухленко Анатолий Леонидович**.

Учебный проект (курсовая работа): веб-приложение на Python для диагностической
лаборатории с личным кабинетом пациента, просмотром результатов анализов и
PDF-протоколами. Основные аспекты информационной безопасности — **контроль
целостности PDF-файлов** и **одноразовые ссылки на скачивание**.

```
Пациент ──┐
Врач ─────┼── FastAPI + Jinja2 + SQLAlchemy ── SQLite
Админ ────┘             │
                        ├── PDF (reportlab, DejaVu Sans)
                        ├── SHA-256 + HMAC-подпись (ключ вне БД)
                        └── журнал аудита
```

## Возможности

| Роль | Что доступно |
|------|--------------|
| Пациент | регистрация и вход, личный кабинет, список выпущенных протоколов, карточка результата с показателями и референсными интервалами, проверка целостности PDF, скачивание по одноразовой ссылке |
| Врач | список своих заказов, создание заказа, ввод результатов и заключения, сохранение черновика, выпуск PDF-протокола с фиксацией хеша и подписи |
| Администратор | список пользователей, блокировка с отзывом сессий и ссылок, журнал аудита с фильтром по важности, массовая проверка целостности всех PDF |

Дополнительно: публичная страница проверки подлинности документа по коду из
колонтитула PDF, страница с описанием реализованных мер защиты.

## Технологии

- Python 3.11+ (проверено на 3.15), FastAPI, Starlette
- SQLAlchemy 2.0, SQLite (WAL)
- Jinja2, собственный CSS/JS без внешних библиотек
- reportlab + шрифт DejaVu Sans (кириллица в PDF)
- pytest, ruff

## Быстрый старт

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt

python -m app.cli init-db     # база, каталог отчётов, ключ целостности
python -m app.cli seed        # демонстрационные данные
python run.py                 # http://127.0.0.1:8000
```

Или просто запустите `START.bat` — он создаст окружение, установит зависимости,
инициализирует базу, наполнит её демо-данными и запустит сервер.

Linux/macOS: `source .venv/bin/activate` вместо активации PowerShell.

> Если PowerShell блокирует `Activate.ps1` («выполнение сценариев отключено
> в этой системе»), активация не обязательна: вызывайте интерпретатор venv
> напрямую — `.\.venv\Scripts\python.exe -m pip install -r requirements.txt`,
> `.\.venv\Scripts\python.exe -m app.cli seed`,
> `.\.venv\Scripts\python.exe run.py`. Разрешить активацию можно и точечно:
> `Set-ExecutionPolicy -Scope Process Bypass` (только текущее окно).

### Демонстрационные учётные записи

| Роль | E-mail | Пароль |
|------|--------|--------|
| Пациент | `ivanov@example.com` | `Patient#2026` |
| Пациент | `petrova@example.com` | `Patient#2026` |
| Врач | `doctor@lab.example` | `Doctor#2026` |
| Администратор | `admin@lab.example` | `Admin#2026` |

После `seed` у пациента Иванова уже есть два выпущенных протокола и один
черновик у врача.

## Документация

| Документ | Содержание |
|----------|------------|
| [docs/defense/README.md](docs/defense/README.md) | материалы для защиты: состав, вуз, автор, отличия от примера |
| [docs/defense/Isaychev-IB-52B-report.docx](docs/defense/Isaychev-IB-52B-report.docx) | пояснительная записка (Word, 58 страниц, 10 рисунков, 29 таблиц, 19 листингов, 4 приложения) |
| [docs/defense/Isaychev-IB-52B-report.pdf](docs/defense/Isaychev-IB-52B-report.pdf) | PDF-версия записки для просмотра |
| [docs/defense/Isaychev-IB-52B-presentation.pptx](docs/defense/Isaychev-IB-52B-presentation.pptx) | презентация к защите (12 слайдов, заметки докладчика) |
| [docs/defense/Isaychev-IB-52B-presentation.pdf](docs/defense/Isaychev-IB-52B-presentation.pdf) | PDF-версия презентации |
| [docs/defense/figures](docs/defense/figures) | схемы: архитектура, целостность, жизненный цикл ссылки |
| [docs/screenshots](docs/screenshots) | 11 снимков интерфейса для презентации и папки материалов |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | ER-диаграмма, компоненты, жизненный цикл запроса, матрица доступа |
| [docs/SECURITY.md](docs/SECURITY.md) | модель угроз STRIDE, обоснование HMAC и одноразовых ссылок, остаточные риски |
| [docs/TEST_PLAN.md](docs/TEST_PLAN.md) | план и матрица проверок (A–E) |
| [docs/VALIDATION.md](docs/VALIDATION.md) | фактический прогон: 55 тестов, ruff, CLI, дымовой сервер |
| [docs/SPEECH.md](docs/SPEECH.md) | текст речи на защиту (6–7 минут) |

Зафиксированные версии окружения, на котором проходили проверки, —
в [requirements-tested.txt](requirements-tested.txt).

## Структура проекта

```
app/
├── config.py              настройки из окружения/.env
├── clock.py               UTC-время, форматирование для интерфейса
├── db.py                  движок SQLite, PRAGMA, фабрика сессий
├── models.py              пользователи, заказы, отчёты, токены, аудит, сессии
├── main.py                сборка FastAPI, обработчики ошибок
├── middleware.py          сессии, заголовки безопасности
├── deps.py                зависимости, CSRF, rate limit, cookie
├── templating.py          Jinja2-контекст и фильтры
├── formutils.py           разбор HTML-форм
├── seed.py                демонстрационные данные
├── cli.py                 init-db / seed / verify-integrity / export-audit
├── pdf/report.py          вёрстка PDF-протокола
├── security/
│   ├── passwords.py       PBKDF2-HMAC-SHA256
│   ├── tokens.py          токены, хеши, публичные номера
│   ├── integrity.py       SHA-256, HMAC, проверка файлов
│   ├── csrf.py            проверка CSRF-токена
│   ├── ratelimit.py       скользящее окно (in-memory)
│   └── audit.py           журнал событий безопасности
├── services/
│   ├── auth.py            регистрация, вход, блокировка, смена пароля
│   ├── sessions.py        серверные сессии и flash-сообщения
│   ├── orders.py          заказы, значения, оценка отклонений
│   ├── reports.py         выпуск PDF, проверка целостности
│   └── downloads.py       одноразовые токены
├── routers/               auth, cabinet, doctor, downloads, verify, admin, pages
├── templates/             Jinja2-шаблоны
├── static/                app.css, app.js, favicon.svg
└── assets/fonts/          DejaVu Sans (лицензия Bitstream Vera)
docs/SECURITY.md           модель угроз и обоснование механизмов
docs/ARCHITECTURE.md       ER-диаграмма, компоненты, матрица доступа
docs/TEST_PLAN.md          план тестирования
docs/VALIDATION.md         результаты фактического прогона
docs/SPEECH.md             речь на защиту
docs/defense/              записка, презентация, README и схемы (DOCX/PPTX/PDF)
docs/screenshots/          11 снимков интерфейса
START.bat                  установка и запуск в Windows
tests/                     55 автотестов
instance/                  БД, PDF, ключ (в git не попадает)
```

## Как устроена система

### Сценарий работы

1. Врач создаёт заказ на пациента и выбирает показатели (снимок названия,
   единиц и референсных интервалов сохраняется в заказе).
2. Врач вводит числовые или текстовые результаты; отклонения от интервала
   помечаются автоматически; сохраняет черновик.
3. При утверждении система формирует PDF, считает SHA-256 файла, подписывает
   хеш HMAC-SHA256 и переводит заказ в статус «выпущен». Изменения после
   выпуска запрещены.
4. Пациент видит протокол в кабинете, может проверить целостность и запросить
   одноразовую ссылку на скачивание.
5. При скачивании сервер атомарно «гасит» токен и заново проверяет хеш ровно
   тех байтов, которые отдаёт клиенту.

### Уровни приложения

- **HTTP-слой** — middleware (сессии, заголовки), зависимости FastAPI
  (аутентификация, роли, CSRF, rate limit), маршруты.
- **Сервисы** — бизнес-правила без привязки к HTTP.
- **Доступ к данным** — SQLAlchemy 2.0, только параметризованные запросы.
- **Криптография** — отдельный пакет `app.security`, ключ целостности
  загружается один раз при старте.

### Основные таблицы

`users`, `patient_profiles`, `doctor_profiles`, `test_types`, `orders`,
`order_items`, `reports`, `download_tokens`, `user_sessions`, `audit_events`.

## Информационная безопасность

### 1. Контроль целостности PDF-файлов

Реализация: `app/security/integrity.py`, `app/services/reports.py`.

1. При выпуске отчёта вычисляется `SHA-256` файла.
2. Хеш вместе с `report_id` и временем выпуска подписывается
   `HMAC-SHA256` ключом из `instance/integrity.key` (права `0600`) или
   переменной `LAB_INTEGRITY_KEY_HEX`. **Ключ не хранится в базе данных.**
3. Подпись и хеш сохраняются в таблице `reports`.
4. При каждом скачивании файл читается в память, хеш считается по тем же
   байтам, которые уходят клиенту (исключена гонка между проверкой и
   отдачей), подпись проверяется по сохранённым значениям.
5. При расхождении скачивание блокируется (HTTP 409), событие пишется в аудит
   с уровнем `critical`. Плановая проверка доступна администратору и через
   `python -m app.cli verify-integrity`.

Что обнаруживается:

| Атака | Результат проверки |
|-------|--------------------|
| Изменение файла на диске | `hash_mismatch` (несовпадение SHA-256) |
| Подмена хеша в БД | `signature_invalid` (HMAC не сходится) |
| Удаление файла | `file_missing` |
| Подмена файла другим PDF из этой же системы | хеш не совпадает; подпись привязана к `report_id` |
| Согласованная подмена файла и хеша в БД без ключа | подпись недействительна |

Дополнительно в PDF печатается короткий **код подлинности** — усечённый HMAC
от номера документа и времени выпуска. По нему любой получатель проверяет
документ на странице `/verify`, не раскрывая хеши и персональные данные.

### 2. Одноразовые ссылки на скачивание

Реализация: `app/services/downloads.py`, маршруты `/reports/{id}/link`,
`/download-link`, `/d/{token}`.

1. Пользователь с доступом к результату запрашивает ссылку (POST + CSRF).
2. Генерируется 32 случайных байта (`secrets.token_urlsafe`, 256 бит).
3. В БД сохраняется **только SHA-256 токена**; срок жизни — 10 минут
   (`LAB_DOWNLOAD_TTL_SECONDS`).
4. Ссылка привязана к пользователю, который её запросил
   (`LAB_BIND_DOWNLOAD_TO_SESSION=true`).
5. Погашение выполняется одним атомарным `UPDATE ... WHERE used_at IS NULL
   AND expires_at > now [AND issued_to_user_id = :user]`. Ровно один
   параллельный запрос получает `rowcount = 1`; остальные — 410.
6. При успехе файл проверяется по хешу и отдаётся с
   `Content-Disposition: attachment` и `Cache-Control: no-store`.
7. Повторное использование, истечение срока и чужая сессия фиксируются в
   аудите; при повторном использовании — событие `download.reused`.

Состояния токена: `active → used` либо `active → expired`; переход в `used`
атомарен. Конкурентность проверяется тестом с 12 потоками: ровно одно
скачивание.

### 3. Остальные меры

| Угроза | Мера | Где |
|--------|------|-----|
| Кража паролей из БД | PBKDF2-HMAC-SHA256, 600k итераций, соль 16 байт | `security/passwords.py` |
| Подбор пароля | блокировка на 15 минут после 5 неудач, rate limit по IP, равное время ответа | `services/auth.py`, `deps.py` |
| Session fixation | ротация идентификатора сессии при входе | `services/sessions.py` |
| Кража cookie | HttpOnly, SameSite=Lax, Secure в production, серверные сессии (в БД только хеш токена) | `middleware.py` |
| CSRF | токен, привязанный к сессии; проверка всех POST | `deps.py`, `main.py` |
| XSS | автоэкранирование Jinja2, CSP без inline-скриптов | `templating.py`, `middleware.py` |
| Кликджекинг | `X-Frame-Options: DENY`, `frame-ancestors 'none'` | `middleware.py` |
| IDOR | проверка владельца, 404 вместо 403 для чужих записей | `services/orders.py` |
| Перебор ссылок | 256-битный токен, rate limit | `services/downloads.py` |
| Отсутствие следов | журнал аудита с уровнями важности | `security/audit.py` |
| SQL-инъекции | параметризованные запросы SQLAlchemy | все сервисы |
| Утечка через кэш/историю | `Cache-Control: no-store`, PDF только по ссылке | `templating.py`, роутеры |

Подробная модель угроз — в [docs/SECURITY.md](docs/SECURITY.md).

## Демонстрация контроля целостности

```powershell
# 1. Все документы целы
python -m app.cli verify-integrity

# 2. Испортим файл (имя возьмите из instance/reports)
Add-Content instance\reports\<report_id>.pdf "tamper"

# 3. Проверка покажет нарушение, код возврата 1
python -m app.cli verify-integrity

# 4. В веб-интерфейсе: скачивание вернёт 409,
#    в админке появится критическое событие
```

## CLI

```text
python -m app.cli init-db            создать БД, каталоги и ключ
python -m app.cli seed               демонстрационные данные
python -m app.cli create-user ...    создать пользователя
python -m app.cli reset-password ... сменить пароль
python -m app.cli verify-integrity   проверить все PDF (--json)
python -m app.cli export-audit       выгрузить аудит (json/csv)
python -m app.cli cleanup            удалить просроченные сессии/токены
python -m app.cli list-users         список пользователей
```

## Тесты

```powershell
pip install -r requirements-dev.txt
python -m pytest -q
python -m ruff check app tests run.py
```

55 тестов: аутентификация и блокировка, CSRF для всех POST-маршрутов,
заголовки, IDOR и роли, целостность (подмена файла, подмена хеша, удаление),
одноразовость и конкурентное погашение, привязка ссылки к пользователю,
публичная проверка подлинности, XSS-экранирование, rate limit.

## Конфигурация

Переменные окружения с префиксом `LAB_` (см. `.env.example`): окружение,
таймзоны, пути, TTL ссылок, число итераций PBKDF2, пороги блокировки,
`LAB_COOKIE_SECURE`, `LAB_HSTS_ENABLED`, реквизиты лаборатории.

Для production минимум: `LAB_ENV=production`, `LAB_COOKIE_SECURE=true`,
HTTPS на reverse proxy, `LAB_HSTS_ENABLED=true`, отдельный ключ целостности
в защищённом хранилище, PostgreSQL вместо SQLite при нескольких инстансах.

## Ограничения и направления развития

- SQLite и in-memory rate limiter рассчитаны на один процесс; для кластера —
  PostgreSQL и Redis.
- Нет миграций Alembic (схема создаётся `create_all`).
- PDF защищён контрольной суммой и HMAC, но не квалифицированной электронной
  подписью (PAdES); это следующий шаг.
- Ссылки не отправляются по e-mail/SMS — только показываются в кабинете.
- Нет двухфакторной аутентификации и восстановления пароля по e-mail.
- Ключ целостности и БД должны размещаться на разных хостах/в разных
  доверенных зонах, иначе компрометация сервера затрагивает оба.

## Соответствие требованиям курсовой

| Требование | Реализация | Проверка |
|------------|------------|----------|
| Личный кабинет | `/cabinet`, `/cabinet/orders/{id}` | `test_access.py`, `test_auth.py` |
| Просмотр результатов анализов | карточка с показателями, референсами и оценкой | `test_access.py` |
| PDF-отчёты | `app/pdf/report.py`, выпуск врачом | `test_integrity.py` |
| Контроль целостности PDF | SHA-256 + HMAC, проверка при скачивании и по расписанию | `test_integrity.py` |
| Одноразовые ссылки | 256-битный токен, хеш в БД, TTL, атомарное погашение | `test_downloads.py` |
| Разграничение доступа | роли, проверка владельца | `test_access.py` |
| Защита веб-приложения | CSRF, CSP, заголовки, rate limit, аудит | `test_security.py` |

## Лицензии

Шрифты DejaVu Sans распространяются по лицензии Bitstream Vera
(`app/assets/fonts/LICENSE_DEJAVU.txt`). Код проекта предназначен для
учебных целей.
