# Архитектура системы

Документ фиксирует компоненты, модель данных, сценарии взаимодействия и
границы доверия. Дополняет [пояснительную записку](defense/Isaychev-IB-52B-report.docx)
и [SECURITY.md](SECURITY.md).

## 1. Компоненты

```
┌────────────────────────────────────────────────────────────────────┐
│ Браузер (пациент / врач / администратор)                           │
│  cookie lab_session (HttpOnly, SameSite=Lax)                       │
└───────────────────────────────┬────────────────────────────────────┘
                                │ HTTPS (в production)
┌───────────────────────────────▼────────────────────────────────────┐
│ FastAPI + Starlette                                                │
│  ├─ SecurityMiddleware: сессия, пользователь, заголовки            │
│  ├─ Зависимости: require_user / require_role / csrf_protect /      │
│  │                enforce_rate_limit                               │
│  ├─ Роутеры: auth, cabinet, doctor, downloads, verify, admin       │
│  └─ Обработчики ошибок: HTML-страницы 400/403/404/409/410/429/500  │
├────────────────────────────────────────────────────────────────────┤
│ Сервисы                                                            │
│  auth · sessions · orders · reports · downloads                    │
├────────────────────────────────────────────────────────────────────┤
│ Безопасность                                                       │
│  passwords (PBKDF2) · tokens · integrity (SHA-256 + HMAC)          │
│  csrf · ratelimit · audit                                          │
├────────────────────────────────────────────────────────────────────┤
│ Данные                                                             │
│  SQLAlchemy 2.0 → SQLite (WAL)                                     │
│  PDF-файлы → instance/reports/<uuid>.pdf                           │
│  Ключ HMAC → instance/integrity.key (0600)                         │
└────────────────────────────────────────────────────────────────────┘
```

Границы доверия:

- браузер и сеть — недоверенные;
- приложение, БД и ключ — доверенная зона, но ключ **вынесен из БД**, чтобы
  компрометация дампа не позволяла пересчитать подписи;
- PDF-файлы хранятся вне web-root и не отдаются статикой.

## 2. Модель данных

```mermaid
erDiagram
    users ||--o| patient_profiles : "профиль пациента"
    users ||--o| doctor_profiles : "профиль врача"
    users ||--o{ orders : "пациент"
    users ||--o{ orders : "врач"
    orders ||--|{ order_items : "содержит"
    test_types ||--o{ order_items : "справочник"
    orders ||--o| reports : "PDF"
    reports ||--o{ download_tokens : "ссылки"
    users ||--o{ download_tokens : "выпустил"
    users ||--o{ user_sessions : "сессии"
    users ||--o{ audit_events : "субъект"

    users {
        int id PK
        string email UK
        string password_hash
        string full_name
        enum role
        bool is_active
        datetime locked_until
    }
    orders {
        int id PK
        string public_id UK
        int patient_id FK
        int doctor_id FK
        enum status
        text conclusion
        datetime released_at
    }
    order_items {
        int id PK
        int order_id FK
        string name
        float value_numeric
        string value_text
        string flag
        float ref_low
        float ref_high
    }
    reports {
        string id PK
        int order_id FK
        string stored_name
        string sha256
        string hmac_signature
        int size_bytes
        string verification_code
        datetime created_at
    }
    download_tokens {
        int id PK
        string token_hash UK
        string report_id FK
        int issued_to_user_id FK
        datetime expires_at
        datetime used_at
    }
    user_sessions {
        string id PK
        int user_id FK
        string csrf_token
        datetime expires_at
        datetime last_seen_at
    }
    audit_events {
        int id PK
        datetime created_at
        string action
        enum severity
        string actor_email
        string ip
        string details
    }
```

Особенности:

- `order_items` хранит снимок названия, единиц и референса — отчёт
  воспроизводим даже после изменения справочника;
- `reports.order_id` уникален: один заказ — один PDF;
- `download_tokens.token_hash` уникален и хранит только хеш;
- `user_sessions.id` — SHA-256 cookie-токена;
- `audit_events` не связан жёстко с пользователем (`SET NULL`), чтобы история
  сохранялась после удаления учётной записи.

## 3. Жизненный цикл запроса

```mermaid
sequenceDiagram
    participant B as Браузер
    participant M as SecurityMiddleware
    participant D as csrf_protect
    participant R as Роутер
    participant S as Сервис
    participant DB as SQLite

    B->>M: GET /cabinet + cookie
    M->>DB: SELECT user_sessions WHERE id = sha256(token)
    DB-->>M: сессия + user
    M->>R: запрос (+ request.state)
    R->>S: список заказов
    S->>DB: SELECT orders ...
    DB-->>S: данные
    R-->>B: HTML (CSP, no-store)

    B->>M: POST /doctor/orders/{id}/release + csrf
    M->>DB: сессия, пользователь
    M->>D: проверка CSRF
    D-->>M: ok
    M->>R: запрос
    R->>S: release_order()
    S->>S: PDF → SHA-256 → HMAC
    S->>DB: INSERT reports, UPDATE orders
    R-->>B: 303 + flash
```

Порядок важен: сессия и пользователь определяются до маршрутизации, CSRF
проверяется dependency до входа в обработчик, а проверка ролей — ещё до
обращения к данным.

## 4. Состояния

### Заказ

```mermaid
stateDiagram-v2
    [*] --> draft: create_order
    draft --> draft: save_values
    draft --> released: release_order (PDF + hash + HMAC)
    draft --> cancelled: отмена (не используется в UI)
    released --> [*]
```

После `released` правки запрещены на уровне сервиса (`save_values`,
`can_edit_order`), а не только интерфейса.

### Одноразовая ссылка

```mermaid
stateDiagram-v2
    [*] --> active: issue_download_token
    active --> used: атомарный UPDATE (used_at IS NULL)
    active --> expired: expires_at <= now
    used --> [*]
    expired --> [*]
```

## 5. Матрица доступа

| Действие | Пациент | Врач | Админ |
|----------|---------|------|-------|
| Просмотр своего выпущенного заказа | да | — | да |
| Просмотр любого заказа | нет | только свои | да |
| Создание заказа | нет | да | да |
| Правка черновика | нет | свои | любые |
| Выпуск PDF | нет | свои черновики | любые |
| Проверка целостности | свои | свои | все |
| Создание одноразовой ссылки | свои | свои | все |
| Блокировка пользователя | нет | нет | да (кроме себя) |
| Журнал аудита | нет | нет | да |

Реализация: `services/orders.can_view_order`, `can_edit_order`,
`routers/*` + зависимости `require_role`.

## 6. Файловое хранилище

```
instance/
├── lab.db               SQLite (WAL)
├── integrity.key        HMAC-ключ, 32 байта hex, 0600
└── reports/
    └── <uuid4>.pdf      имя генерируется сервером, связь с заказом — в БД
```

- имя файла не выводится из пользовательских данных;
- путь проверяется через `Path.resolve().is_relative_to(reports_dir)`;
- статика не имеет доступа к каталогу;
- выдача — только через `/d/{token}` с проверкой целостности.

## 7. Конфигурация и окружения

| Параметр | Development | Production |
|----------|-------------|------------|
| `LAB_ENV` | development | production |
| `LAB_COOKIE_SECURE` | false | true |
| `LAB_HSTS_ENABLED` | false | true |
| TLS | не требуется | reverse proxy |
| БД | SQLite | PostgreSQL (рекомендуется) |
| Rate limit | in-memory | Redis (рекомендуется) |

Настройки читаются из переменных окружения и `.env`; секреты в репозиторий не
попадают (`.gitignore`).

## 8. Точки расширения

- **Хранилище файлов** — заменить `_atomic_write`/`report_path` на S3-совместимое
  хранилище с шифрованием.
- **БД** — сменить `LAB_DATABASE_URL`; SQLAlchemy-модели переносимы.
- **Очередь** — вынести генерацию PDF и проверки в Celery/RQ.
- **ЭП** — добавить PAdES-подпись поверх существующего хеша.
- **Уведомления** — отправка ссылок по e-mail/SMS с коротким TTL.
