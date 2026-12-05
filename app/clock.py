"""Работа со временем.

Внутри приложения все моменты времени хранятся как *наивные* datetime в UTC
(так их удобно сравнивать в SQLite). В интерфейсе они отображаются в часовом
поясе лаборатории.
"""

from __future__ import annotations

from datetime import UTC, date, datetime
from zoneinfo import ZoneInfo

MONTHS_RU = (
    "января",
    "февраля",
    "марта",
    "апреля",
    "мая",
    "июня",
    "июля",
    "августа",
    "сентября",
    "октября",
    "ноября",
    "декабря",
)


def utcnow() -> datetime:
    """Текущее время UTC без tzinfo (единый формат хранения в БД)."""
    return datetime.now(UTC).replace(tzinfo=None)


def iso_utc(value: datetime) -> str:
    """Строгая ISO-запись UTC-времени с секундной точностью.

    Используется при вычислении HMAC-подписи, поэтому формат должен быть
    стабильным: без микросекунд, с суффиксом ``Z``.
    """
    return value.replace(microsecond=0, tzinfo=UTC).isoformat().replace(
        "+00:00", "Z"
    )


def to_zone(value: datetime, tz_name: str) -> datetime:
    return value.replace(tzinfo=UTC).astimezone(ZoneInfo(tz_name))


def format_datetime(value: datetime | None, tz_name: str = "Europe/Moscow") -> str:
    if value is None:
        return "—"
    return to_zone(value, tz_name).strftime("%d.%m.%Y %H:%M")


def format_date(value: date | None) -> str:
    if value is None:
        return "—"
    return f"{value.day} {MONTHS_RU[value.month - 1]} {value.year} г."


def humanize_age(birth_date: date | None, today: date | None = None) -> str:
    if birth_date is None:
        return "—"
    today = today or utcnow().date()
    years = today.year - birth_date.year - (
        (today.month, today.day) < (birth_date.month, birth_date.day)
    )
    return f"{years} лет" if years else "до 1 года"


def days_left(expires_at: datetime, now: datetime | None = None) -> int:
    now = now or utcnow()
    return max(0, (expires_at - now).days)
