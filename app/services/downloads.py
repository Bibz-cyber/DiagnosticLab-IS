"""Одноразовые ссылки на скачивание PDF-отчётов.

Свойства механизма:

* ссылка содержит 256-битный случайный токен (capability URL);
* в БД хранится только SHA-256 токена — утечка базы не даёт рабочих ссылок;
* срок жизни ограничен (по умолчанию 10 минут);
* токен одноразовый: «погашение» выполняется атомарным UPDATE с условием
  ``used_at IS NULL``, поэтому параллельные запросы не могут скачать файл
  дважды;
* по умолчанию ссылка привязана к пользователю, который её запросил:
  перехваченная ссылка бесполезна без его сессии;
* все попытки (успешные и неуспешные) попадают в журнал аудита.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.clock import utcnow
from app.config import Settings
from app.models import DownloadToken, Report, User
from app.security.tokens import new_secret_token, token_hash

STATUS_OK = "ok"
STATUS_NOT_FOUND = "not_found"
STATUS_EXPIRED = "expired"
STATUS_USED = "used"
STATUS_FORBIDDEN = "forbidden"


@dataclass(frozen=True, slots=True)
class IssuedLink:
    token: str
    expires_at: datetime
    ttl_seconds: int


@dataclass(frozen=True, slots=True)
class ConsumeResult:
    status: str
    report: Report | None = None
    token_row: DownloadToken | None = None

    @property
    def ok(self) -> bool:
        return self.status == STATUS_OK


class DownloadError(ValueError):
    pass


def issue_download_token(
    db: Session,
    settings: Settings,
    *,
    report: Report,
    user: User,
    ip: str | None = None,
    user_agent: str | None = None,
) -> IssuedLink:
    ttl = max(settings.download_token_ttl_seconds, 30)
    now = utcnow()
    plain_token = new_secret_token()
    row = DownloadToken(
        token_hash=token_hash(plain_token),
        report_id=report.id,
        issued_to_user_id=user.id,
        created_at=now,
        expires_at=now + timedelta(seconds=ttl),
        created_ip=ip,
        user_agent=(user_agent or "")[:255] or None,
    )
    db.add(row)
    db.commit()
    return IssuedLink(plain_token, row.expires_at, ttl)


def consume_download_token(
    db: Session,
    settings: Settings,
    *,
    token: str,
    user: User | None,
    ip: str | None = None,
) -> ConsumeResult:
    """Пытается погасить токен. Успех возможен ровно один раз."""
    if not token or len(token) > 128:
        return ConsumeResult(STATUS_NOT_FOUND)

    digest = token_hash(token)
    now = utcnow()

    conditions = [
        DownloadToken.token_hash == digest,
        DownloadToken.used_at.is_(None),
        DownloadToken.expires_at > now,
    ]
    if settings.bind_download_to_session:
        if user is None:
            return ConsumeResult(STATUS_FORBIDDEN)
        conditions.append(DownloadToken.issued_to_user_id == user.id)

    result = db.execute(
        update(DownloadToken)
        .where(*conditions)
        .values(used_at=now, used_ip=ip)
        .execution_options(synchronize_session=False)
    )
    db.commit()

    row = db.scalar(select(DownloadToken).where(DownloadToken.token_hash == digest))

    if result.rowcount == 1 and row is not None:
        report = db.get(Report, row.report_id)
        return ConsumeResult(STATUS_OK, report=report, token_row=row)

    if row is None:
        return ConsumeResult(STATUS_NOT_FOUND)
    if row.used_at is not None:
        return ConsumeResult(STATUS_USED, token_row=row)
    if row.expires_at <= now:
        return ConsumeResult(STATUS_EXPIRED, token_row=row)
    if settings.bind_download_to_session and (user is None or row.issued_to_user_id != user.id):
        return ConsumeResult(STATUS_FORBIDDEN, token_row=row)
    return ConsumeResult(STATUS_NOT_FOUND, token_row=row)


def revoke_user_tokens(db: Session, user_id: int) -> int:
    """Отзывает все неиспользованные ссылки пользователя (например, при блокировке)."""
    result = db.execute(
        update(DownloadToken)
        .where(
            DownloadToken.issued_to_user_id == user_id,
            DownloadToken.used_at.is_(None),
        )
        .values(used_at=utcnow())
        .execution_options(synchronize_session=False)
    )
    db.commit()
    return result.rowcount or 0


def cleanup_expired(db: Session, *, older_than_days: int = 30) -> int:
    cutoff = utcnow() - timedelta(days=older_than_days)
    result = db.execute(
        DownloadToken.__table__.delete().where(
            DownloadToken.expires_at < cutoff, DownloadToken.used_at.is_not(None)
        )
    )
    db.commit()
    return result.rowcount or 0
