"""Единый слой безопасности HTTP-запросов.

На каждое обращение (кроме статики) middleware:

1. поднимает серверную сессию по cookie или создаёт анонимную;
2. обновляет пользователя и проверяет его активность;
3. добавляет защитные HTTP-заголовки.

Проверка CSRF выполняется зависимостью FastAPI (``app.deps.csrf_protect``):
ей доступен тот же объект запроса, что и обработчику, поэтому тело формы
разбирается один раз.
"""

from __future__ import annotations

from collections.abc import Callable

from fastapi import Request
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import Response
from starlette.types import ASGIApp

from app.config import Settings
from app.deps import client_ip, set_session_cookie, user_agent
from app.models import User
from app.services.sessions import create_session, destroy_session, resolve_session

SKIP_PREFIXES = ("/static/",)
SKIP_PATHS = {"/favicon.ico", "/healthz"}

CSP = (
    "default-src 'self'; "
    "style-src 'self'; "
    "script-src 'self'; "
    "img-src 'self' data:; "
    "font-src 'self'; "
    "connect-src 'self'; "
    "object-src 'none'; "
    "base-uri 'none'; "
    "form-action 'self'; "
    "frame-ancestors 'none'"
)


class SecurityMiddleware(BaseHTTPMiddleware):
    def __init__(
        self,
        app: ASGIApp,
        *,
        settings: Settings,
        session_factory,
    ) -> None:
        super().__init__(app)
        self.settings = settings
        self.session_factory = session_factory

    async def dispatch(
        self, request: Request, call_next: Callable[[Request], Response]
    ) -> Response:
        request.state.settings = self.settings
        request.state.user = None
        request.state.session_id = None
        request.state.csrf_token = None

        path = request.url.path
        skip = path in SKIP_PATHS or path.startswith(SKIP_PREFIXES)

        issued_cookie: str | None = None
        if not skip:
            issued_cookie = self._prepare_session(request)

        response = await call_next(request)
        if issued_cookie and not self._has_session_set_cookie(response):
            set_session_cookie(response, self.settings, issued_cookie)
        self._apply_headers(response, request)
        return response

    def _has_session_set_cookie(self, response: Response) -> bool:
        prefix = f"{self.settings.session_cookie_name}="
        for header in response.headers.getlist("set-cookie"):
            if header.startswith(prefix):
                return True
        return False

    # ------------------------------------------------------------------ сессия
    def _prepare_session(self, request: Request) -> str | None:
        cookie_name = self.settings.session_cookie_name
        plain_token = request.cookies.get(cookie_name)
        ip = client_ip(request)
        ua = user_agent(request)

        db = self.session_factory()
        try:
            row = resolve_session(db, self.settings, plain_token)
            issued: str | None = None
            if row is None:
                row, issued = create_session(
                    db, self.settings, ip=ip, user_agent=ua
                )

            if row.user_id is not None:
                user = db.get(User, row.user_id)
                if user is None or not user.is_active:
                    # Пользователя удалили/заблокировали — сессия аннулируется.
                    destroy_session(db, row.id)
                    row, issued = create_session(
                        db, self.settings, ip=ip, user_agent=ua
                    )
                else:
                    request.state.user = user

            request.state.session_id = row.id
            request.state.csrf_token = row.csrf_token
            request.state.session_ip = row.ip
            return issued
        finally:
            db.close()

    def _apply_headers(self, response: Response, request: Request) -> None:
        headers = response.headers
        if "content-security-policy" not in headers:
            headers["Content-Security-Policy"] = CSP
        headers.setdefault("X-Content-Type-Options", "nosniff")
        headers.setdefault("X-Frame-Options", "DENY")
        headers.setdefault("Referrer-Policy", "no-referrer")
        headers.setdefault(
            "Permissions-Policy", "geolocation=(), microphone=(), camera=()"
        )
        headers.setdefault("Cross-Origin-Opener-Policy", "same-origin")
        headers.setdefault("X-Permitted-Cross-Domain-Policies", "none")
        content_type = headers.get("content-type", "")
        if content_type.startswith("text/html"):
            headers.setdefault("Cache-Control", "no-store")
        if self.settings.hsts_enabled and self.settings.cookie_secure:
            headers.setdefault(
                "Strict-Transport-Security", "max-age=31536000; includeSubDomains"
            )
