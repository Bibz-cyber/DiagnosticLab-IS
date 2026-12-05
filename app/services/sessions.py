"""Серверные сессии пользователей.

В cookie кладётся случайный токен (32 байта), в БД — только его SHA-256.
Это защищает сессии при утечке дампа базы: по хешу нельзя восстановить
cookie. Дополнительно реализованы:

* ротация идентификатора сессии при входе (защита от session fixation);
* абсолютный срок жизни и тайм-аут простоя;
* привязка CSRF-токена к сессии;
* серверные flash-сообщения (в т.ч. одноразовая ссылка на скачивание).
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import timedelta

from sqlalchemy import delete
from sqlalchemy.orm import Session

from app.clock import utcnow
from app.config import Settings
from app.models import User, UserSession
from app.security.tokens import new_csrf_token, new_secret_token, token_hash

# Обновлять last_seen_at не чаще раза в минуту: меньше записи в SQLite.
TOUCH_INTERVAL = timedelta(seconds=60)
USER_AGENT_LIMIT = 255


@dataclass(frozen=True, slots=True)
class FlashMessage:
    kind: str
    message: str | None
    payload: dict


def _ua(user_agent: str | None) -> str | None:
    return (user_agent or "")[:USER_AGENT_LIMIT] or None


def create_session(
    db: Session,
    settings: Settings,
    *,
    user: User | None = None,
    ip: str | None = None,
    user_agent: str | None = None,
) -> tuple[UserSession, str]:
    """Создаёт сессию и возвращает (запись, токен для cookie)."""
    plain_token = new_secret_token()
    now = utcnow()
    row = UserSession(
        id=token_hash(plain_token),
        user_id=user.id if user else None,
        csrf_token=new_csrf_token(),
        created_at=now,
        last_seen_at=now,
        expires_at=now + timedelta(hours=settings.session_absolute_hours),
        ip=ip,
        user_agent=_ua(user_agent),
    )
    db.add(row)
    db.commit()
    return row, plain_token


def resolve_session(
    db: Session, settings: Settings, plain_token: str | None
) -> UserSession | None:
    """Возвращает активную сессию или None, удаляя просроченные."""
    if not plain_token:
        return None
    row = db.get(UserSession, token_hash(plain_token))
    if row is None:
        return None
    now = utcnow()
    idle_limit = timedelta(minutes=settings.session_idle_minutes)
    if row.expires_at <= now or now - row.last_seen_at > idle_limit:
        db.delete(row)
        db.commit()
        return None
    if now - row.last_seen_at > TOUCH_INTERVAL:
        row.last_seen_at = now
        db.commit()
    return row


def rotate_session(
    db: Session,
    settings: Settings,
    old_session: UserSession | None,
    *,
    user: User,
    ip: str | None,
    user_agent: str | None,
) -> tuple[UserSession, str]:
    """Удаляет старую сессию и выпускает новую (защита от session fixation)."""
    if old_session is not None:
        db.delete(old_session)
        db.commit()

    plain_token = new_secret_token()
    now = utcnow()
    row = UserSession(
        id=token_hash(plain_token),
        user_id=user.id,
        csrf_token=new_csrf_token(),
        created_at=now,
        last_seen_at=now,
        expires_at=now + timedelta(hours=settings.session_absolute_hours),
        ip=ip,
        user_agent=_ua(user_agent),
    )
    db.add(row)
    db.commit()
    return row, plain_token


def destroy_session(db: Session, session_id: str | None) -> None:
    if not session_id:
        return
    db.execute(delete(UserSession).where(UserSession.id == session_id))
    db.commit()


def delete_user_sessions(db: Session, user_id: int) -> int:
    result = db.execute(delete(UserSession).where(UserSession.user_id == user_id))
    db.commit()
    return result.rowcount or 0


def set_flash(
    db: Session,
    session_id: str,
    *,
    kind: str = "info",
    message: str | None = None,
    payload: dict | None = None,
) -> None:
    row = db.get(UserSession, session_id)
    if row is None:
        return
    row.flash_kind = kind[:16]
    row.flash_message = (message or "")[:500] or None
    row.flash_payload = (
        json.dumps(payload, ensure_ascii=False, default=str) if payload else None
    )
    db.commit()


def _flash_from_row(row: UserSession) -> FlashMessage:
    payload: dict = {}
    if row.flash_payload:
        try:
            parsed = json.loads(row.flash_payload)
            if isinstance(parsed, dict):
                payload = parsed
        except (ValueError, TypeError):
            payload = {}
    return FlashMessage(row.flash_kind or "info", row.flash_message, payload)


def peek_flash(db: Session, session_id: str | None) -> FlashMessage | None:
    """Читает flash-сообщение, не удаляя его (для страницы одноразовой ссылки)."""
    row = load_session_row(db, session_id)
    if row is None or not row.flash_kind:
        return None
    return _flash_from_row(row)


def pop_flash(db: Session, session_id: str | None) -> FlashMessage | None:
    if not session_id:
        return None
    row = db.get(UserSession, session_id)
    if row is None or not row.flash_kind:
        return None
    flash = _flash_from_row(row)
    row.flash_kind = None
    row.flash_message = None
    row.flash_payload = None
    db.commit()
    return flash


def clear_flash(db: Session, session_id: str | None, *, kind: str | None = None) -> None:
    if not session_id:
        return
    row = db.get(UserSession, session_id)
    if row is None or not row.flash_kind:
        return
    if kind is not None and row.flash_kind != kind:
        return
    row.flash_kind = None
    row.flash_message = None
    row.flash_payload = None
    db.commit()


def load_session_row(db: Session, session_id: str | None) -> UserSession | None:
    if not session_id:
        return None
    return db.get(UserSession, session_id)


def cleanup_expired(db: Session) -> int:
    result = db.execute(delete(UserSession).where(UserSession.expires_at <= utcnow()))
    db.commit()
    return result.rowcount or 0
