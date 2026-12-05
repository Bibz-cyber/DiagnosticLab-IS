"""Рендеринг Jinja2-шаблонов и общий контекст страниц."""

from __future__ import annotations

from typing import Any

from fastapi import Request
from fastapi.responses import HTMLResponse
from starlette.templating import Jinja2Templates

from app.clock import format_date, humanize_age, to_zone
from app.config import Settings
from app.models import Role, Severity
from app.services.sessions import peek_flash, pop_flash

SEVERITY_LABELS = {
    Severity.INFO: "информация",
    Severity.WARNING: "предупреждение",
    Severity.CRITICAL: "критично",
}

ROLE_LABELS = {
    Role.PATIENT: "Пациент",
    Role.DOCTOR: "Врач",
    Role.ADMIN: "Администратор",
}

FLAG_LABELS = {
    "low": "понижен",
    "high": "повышен",
    "normal": "норма",
    "unknown": "—",
}

FLAG_CSS = {
    "low": "flag flag-low",
    "high": "flag flag-high",
    "normal": "flag flag-normal",
    "unknown": "flag flag-muted",
}


class TemplateEngine:
    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.templates = Jinja2Templates(directory=str(settings.templates_dir))
        env = self.templates.env
        env.filters["dt"] = self.format_dt
        env.filters["date_ru"] = format_date
        env.filters["age"] = humanize_age
        env.filters["severity"] = lambda value: SEVERITY_LABELS.get(value, str(value))
        env.filters["role"] = lambda value: ROLE_LABELS.get(value, str(value))
        env.filters["flag"] = lambda value: FLAG_LABELS.get(value, "—")
        env.filters["flag_css"] = lambda value: FLAG_CSS.get(value, "flag flag-muted")
        env.globals["lab"] = settings
        env.globals["roles"] = Role
        env.globals["severities"] = Severity

    def format_dt(self, value, fmt: str = "%d.%m.%Y %H:%M") -> str:
        if value is None:
            return "—"
        return to_zone(value, self.settings.timezone).strftime(fmt)

    def render(
        self,
        request: Request,
        template_name: str,
        *,
        db=None,  # noqa: ANN001 - сессия SQLAlchemy
        status_code: int = 200,
        headers: dict[str, str] | None = None,
        consume_flash: bool = True,
        **context: Any,
    ) -> HTMLResponse:
        user = getattr(request.state, "user", None)
        session_id = getattr(request.state, "session_id", None)
        if db is None:
            flash = None
        elif consume_flash:
            flash = pop_flash(db, session_id)
        else:
            flash = peek_flash(db, session_id)

        base_context: dict[str, Any] = {
            "user": user,
            "csrf_token": getattr(request.state, "csrf_token", None),
            "flash": flash,
            "settings": self.settings,
            "current_path": request.url.path,
        }
        base_context.update(context)
        response = self.templates.TemplateResponse(
            request, template_name, base_context, status_code=status_code
        )
        response.headers.setdefault("Cache-Control", "no-store")
        if headers:
            response.headers.update(headers)
        return response
