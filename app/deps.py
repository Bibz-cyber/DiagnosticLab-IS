"""Общие зависимости FastAPI и вспомогательные функции веб-слоя."""

from __future__ import annotations

from collections.abc import Iterator
from urllib.parse import urlsplit

from fastapi import Depends, HTTPException, Request
from fastapi.responses import HTMLResponse, Response
from sqlalchemy.orm import Session

from app.config import Settings
from app.models import Role, Severity, User
from app.security.audit import Actions, AuditLogger
from app.security.csrf import CSRF_HEADER_NAME, validate_csrf
from app.security.ratelimit import limiter
from app.services import auth as auth_service

UNSAFE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}


class AuthRequired(Exception):
    """Пользователь не аутентифицирован — нужен редирект на форму входа."""

    def __init__(self, next_url: str = "/") -> None:
        self.next_url = next_url


def get_db(request: Request) -> Iterator[Session]:
    factory = request.app.state.session_factory
    db = factory()
    try:
        yield db
    finally:
        db.close()


def get_settings(request: Request) -> Settings:
    return request.app.state.settings


def get_audit(request: Request) -> AuditLogger:
    return request.app.state.audit


def client_ip(request: Request) -> str | None:
    return request.client.host if request.client else None


def user_agent(request: Request) -> str | None:
    return request.headers.get("user-agent")


def current_user(request: Request) -> User | None:
    return getattr(request.state, "user", None)


def require_user(request: Request) -> User:
    user = current_user(request)
    if user is None:
        next_url = request.url.path
        if request.url.query:
            next_url = f"{next_url}?{request.url.query}"
        raise AuthRequired(next_url)
    return user


def require_role(*roles: Role):
    def dependency(user: User = Depends(require_user)) -> User:
        if user.role not in roles:
            raise HTTPException(status_code=403, detail="Недостаточно прав")
        return user

    return dependency


def safe_next_url(value: str | None, default: str = "/") -> str:
    """Разрешает только локальные пути — защита от open redirect."""
    if not value:
        return default
    if not value.startswith("/") or value.startswith("//"):
        return default
    if "\\" in value or "\r" in value or "\n" in value:
        return default
    parsed = urlsplit(value)
    if parsed.scheme or parsed.netloc:
        return default
    return value


def enforce_rate_limit(
    request: Request, key: str, *, limit: int, window_seconds: int
) -> None:
    settings: Settings = request.app.state.settings
    if not settings.rate_limit_enabled:
        return
    allowed, retry_after = limiter.allow(key, limit=limit, window_seconds=window_seconds)
    if not allowed:
        request.app.state.audit.record(
            "security.rate_limited",
            severity=Severity.WARNING,
            ip=client_ip(request),
            user_agent=user_agent(request),
            details={"key": key},
        )
        raise HTTPException(
            status_code=429,
            detail="Слишком много запросов. Попробуйте позже.",
            headers={"Retry-After": str(retry_after)},
        )


def role_home(user: User) -> str:
    if user.role is Role.ADMIN:
        return "/admin"
    if user.role is Role.DOCTOR:
        return "/doctor"
    return "/cabinet"


def find_user(db: Session, user_id: int | None) -> User | None:
    return auth_service.get_user(db, user_id) if user_id else None


def render(request: Request, template_name: str, **kwargs) -> HTMLResponse:
    return request.app.state.templates.render(request, template_name, **kwargs)


def set_session_cookie(response: Response, settings: Settings, token: str) -> None:
    response.set_cookie(
        key=settings.session_cookie_name,
        value=token,
        max_age=settings.session_absolute_hours * 3600,
        httponly=True,
        secure=settings.cookie_secure,
        samesite="lax",
        path="/",
    )


def clear_session_cookie(response: Response, settings: Settings) -> None:
    response.delete_cookie(
        key=settings.session_cookie_name,
        path="/",
        httponly=True,
        secure=settings.cookie_secure,
        samesite="lax",
    )


async def csrf_protect(request: Request) -> None:
    """Проверка CSRF-токена для небезопасных методов.

    Выполняется как зависимость маршрута: тело формы разбирается тем же
    объектом запроса, что использует обработчик, поэтому повторное чтение
    не требуется. Для JSON-запросов токен передаётся заголовком.
    """
    if request.method not in UNSAFE_METHODS:
        return

    expected = getattr(request.state, "csrf_token", None)
    provided = request.headers.get(CSRF_HEADER_NAME)
    if not provided:
        content_type = request.headers.get("content-type", "")
        if content_type.startswith(
            ("application/x-www-form-urlencoded", "multipart/form-data")
        ):
            form = await request.form()
            value = form.get("csrf_token")
            provided = value if isinstance(value, str) else None

    if validate_csrf(expected, provided):
        return

    request.app.state.audit.record(
        Actions.CSRF_FAILED,
        severity=Severity.WARNING,
        ip=client_ip(request),
        user_agent=user_agent(request),
        object_type="path",
        object_id=request.url.path,
        details={"method": request.method},
    )
    raise HTTPException(
        status_code=403,
        detail=(
            "Не удалось подтвердить безопасность запроса (CSRF). "
            "Обновите страницу и повторите действие."
        ),
    )
