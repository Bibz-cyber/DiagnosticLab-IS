"""Журнал событий безопасности.

Записи пишутся в отдельной транзакции, чтобы событие не потерялось, даже
если основной запрос завершился ошибкой (например, неудачный вход).
Ошибка журналирования никогда не ломает пользовательский сценарий.
"""

from __future__ import annotations

import json
import logging
from typing import Any

from sqlalchemy.orm import Session, sessionmaker

from app.models import AuditEvent, Severity, User

logger = logging.getLogger(__name__)


class AuditLogger:
    def __init__(self, session_factory: sessionmaker[Session]) -> None:
        self._session_factory = session_factory

    def record(
        self,
        action: str,
        *,
        severity: Severity = Severity.INFO,
        actor: User | None = None,
        actor_id: int | None = None,
        actor_email: str | None = None,
        ip: str | None = None,
        user_agent: str | None = None,
        object_type: str | None = None,
        object_id: str | int | None = None,
        details: dict[str, Any] | None = None,
    ) -> None:
        payload = {
            "actor_user_id": actor.id if actor is not None else actor_id,
            "actor_email": (actor.email if actor is not None else actor_email),
            "ip": ip,
            "user_agent": (user_agent or "")[:255] or None,
            "action": action,
            "object_type": object_type,
            "object_id": None if object_id is None else str(object_id),
            "severity": severity,
            "details": _dump_details(details),
        }
        try:
            with self._session_factory() as db:
                db.add(AuditEvent(**payload))
                db.commit()
        except Exception:  # pragma: no cover - журнал не должен ронять запрос
            logger.exception("Не удалось записать событие аудита %s", action)


def _dump_details(details: dict[str, Any] | None) -> str | None:
    if not details:
        return None
    try:
        raw = json.dumps(details, ensure_ascii=False, default=str)
    except (TypeError, ValueError):  # pragma: no cover
        raw = str(details)
    return raw[:4000]


# Имена событий собраны в одном месте, чтобы не расползлись опечатки.
class Actions:
    LOGIN_SUCCESS = "auth.login.success"
    LOGIN_FAILED = "auth.login.failed"
    LOGIN_LOCKED = "auth.login.locked"
    LOGOUT = "auth.logout"
    REGISTER = "auth.register"
    ACCESS_DENIED = "access.denied"
    CSRF_FAILED = "security.csrf.failed"
    RATE_LIMITED = "security.rate_limited"
    ORDER_CREATED = "order.created"
    ORDER_UPDATED = "order.updated"
    REPORT_RELEASED = "report.released"
    REPORT_INTEGRITY_OK = "report.integrity.ok"
    REPORT_INTEGRITY_FAILED = "report.integrity.failed"
    DOWNLOAD_LINK_CREATED = "download.link.created"
    DOWNLOAD_LINK_REJECTED = "download.link.rejected"
    DOWNLOAD_SUCCESS = "download.success"
    DOWNLOAD_REUSED = "download.reused"
    ADMIN_USER_UPDATED = "admin.user.updated"
    ADMIN_INTEGRITY_RUN = "admin.integrity.run"
    VERIFY_OK = "verify.document.ok"
    VERIFY_FAILED = "verify.document.failed"
