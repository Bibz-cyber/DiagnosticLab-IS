"""Конфигурация приложения.

Все параметры читаются из переменных окружения с префиксом ``LAB_``.
Значения по умолчанию рассчитаны на локальный запуск; для промышленной
эксплуатации часть из них обязательно переопределяется (см. README).
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
APP_DIR = Path(__file__).resolve().parent

_DOTENV_NAME = ".env"


def _read_dotenv(path: Path) -> dict[str, str]:
    """Минимальный парсер .env (KEY=VALUE, комментарии через #)."""
    values: dict[str, str] = {}
    if not path.is_file():
        return values
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        if key:
            values[key] = value
    return values


def _as_bool(value: str | None, default: bool) -> bool:
    if value is None or value == "":
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _as_int(value: str | None, default: int) -> int:
    if value is None or value == "":
        return default
    try:
        return int(value)
    except ValueError as exc:  # pragma: no cover - защита от опечаток в конфиге
        raise ValueError(f"Ожидалось целое число, получено {value!r}") from exc


@dataclass(frozen=True, slots=True)
class Settings:
    """Неизменяемый набор настроек (удобно подменять в тестах)."""

    base_dir: Path
    instance_dir: Path
    database_url: str
    reports_dir: Path
    fonts_dir: Path
    integrity_key_file: Path

    integrity_key_hex: str | None = None
    environment: str = "development"
    timezone: str = "Europe/Moscow"

    session_cookie_name: str = "lab_session"
    cookie_secure: bool = False
    session_idle_minutes: int = 30
    session_absolute_hours: int = 8

    download_token_ttl_seconds: int = 600
    bind_download_to_session: bool = True

    pbkdf2_iterations: int = 600_000
    login_max_attempts: int = 5
    login_lock_minutes: int = 15

    rate_limit_enabled: bool = True
    hsts_enabled: bool = False

    lab_name: str = "Лаборатория «Здоровье+»"
    lab_address: str = "г. Москва, ул. Лабораторная, д. 12"
    lab_phone: str = "+7 (495) 000-00-00"
    lab_email: str = "info@lab-health.example"
    lab_site: str = "lab-health.example"

    @property
    def is_production(self) -> bool:
        return self.environment.lower() in {"production", "prod"}

    @property
    def templates_dir(self) -> Path:
        return APP_DIR / "templates"

    @property
    def static_dir(self) -> Path:
        return APP_DIR / "static"


def _sqlite_url(path: Path) -> str:
    return f"sqlite:///{path.as_posix()}"


def load_settings(env: Mapping[str, str] | None = None) -> Settings:
    """Собирает настройки из окружения (и .env, если он есть)."""
    if env is None:
        dotenv = _read_dotenv(BASE_DIR / _DOTENV_NAME)
        env = {**dotenv, **os.environ}

    def get(name: str, default: str | None = None) -> str | None:
        value = env.get(name)
        return value if value not in (None, "") else default

    instance_dir = Path(get("LAB_INSTANCE_DIR", str(BASE_DIR / "instance")))
    instance_dir = instance_dir.expanduser().resolve()
    database_url = get("LAB_DATABASE_URL", _sqlite_url(instance_dir / "lab.db"))
    if database_url.startswith("sqlite:///") and ":memory:" not in database_url:
        db_path = Path(database_url.removeprefix("sqlite:///"))
        if not db_path.is_absolute():
            database_url = _sqlite_url((BASE_DIR / db_path).resolve())

    reports_dir = Path(get("LAB_REPORTS_DIR", str(instance_dir / "reports")))
    reports_dir = reports_dir.expanduser().resolve()

    key_file = Path(get("LAB_INTEGRITY_KEY_FILE", str(instance_dir / "integrity.key")))
    key_file = key_file.expanduser().resolve()

    return Settings(
        base_dir=BASE_DIR,
        instance_dir=instance_dir,
        database_url=database_url,
        reports_dir=reports_dir,
        fonts_dir=APP_DIR / "assets" / "fonts",
        integrity_key_file=key_file,
        integrity_key_hex=get("LAB_INTEGRITY_KEY_HEX"),
        environment=get("LAB_ENV", "development") or "development",
        timezone=get("LAB_TIMEZONE", "Europe/Moscow") or "Europe/Moscow",
        session_cookie_name=get("LAB_SESSION_COOKIE", "lab_session") or "lab_session",
        cookie_secure=_as_bool(get("LAB_COOKIE_SECURE"), False),
        session_idle_minutes=_as_int(get("LAB_SESSION_IDLE_MINUTES"), 30),
        session_absolute_hours=_as_int(get("LAB_SESSION_ABSOLUTE_HOURS"), 8),
        download_token_ttl_seconds=_as_int(get("LAB_DOWNLOAD_TTL_SECONDS"), 600),
        bind_download_to_session=_as_bool(get("LAB_BIND_DOWNLOAD_TO_SESSION"), True),
        pbkdf2_iterations=_as_int(get("LAB_PBKDF2_ITERATIONS"), 600_000),
        login_max_attempts=_as_int(get("LAB_LOGIN_MAX_ATTEMPTS"), 5),
        login_lock_minutes=_as_int(get("LAB_LOGIN_LOCK_MINUTES"), 15),
        rate_limit_enabled=_as_bool(get("LAB_RATE_LIMIT_ENABLED"), True),
        hsts_enabled=_as_bool(get("LAB_HSTS_ENABLED"), False),
        lab_name=get("LAB_NAME", "Лаборатория «Здоровье+»") or "",
        lab_address=get("LAB_ADDRESS", "г. Москва, ул. Лабораторная, д. 12") or "",
        lab_phone=get("LAB_PHONE", "+7 (495) 000-00-00") or "",
        lab_email=get("LAB_EMAIL", "info@lab-health.example") or "",
        lab_site=get("LAB_SITE", "lab-health.example") or "",
    )


def ensure_directories(settings: Settings) -> None:
    """Создаёт каталоги данных с ограниченными правами доступа."""
    for directory in (settings.instance_dir, settings.reports_dir):
        directory.mkdir(parents=True, exist_ok=True)
        try:  # на Windows chmod частично игнорируется — это нормально
            directory.chmod(0o700)
        except OSError:  # pragma: no cover
            pass
