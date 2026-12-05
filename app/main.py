"""Сборка FastAPI-приложения."""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from urllib.parse import quote

from fastapi import Depends, FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, RedirectResponse
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.staticfiles import StaticFiles

from app import __version__
from app.config import Settings, ensure_directories, load_settings
from app.db import create_engine_for, init_db, make_session_factory
from app.deps import AuthRequired, csrf_protect, safe_next_url
from app.middleware import SecurityMiddleware
from app.security.audit import AuditLogger
from app.security.integrity import load_key_from_hex, load_or_create_key
from app.security.ratelimit import limiter
from app.templating import TemplateEngine

logger = logging.getLogger(__name__)

ERROR_TITLES = {
    400: "Некорректный запрос",
    403: "Доступ запрещён",
    404: "Страница не найдена",
    405: "Действие не поддерживается",
    409: "Действие невозможно",
    410: "Ссылка больше недействительна",
    413: "Слишком большой запрос",
    422: "Некорректные данные",
    429: "Слишком много запросов",
    500: "Внутренняя ошибка",
}

ERROR_MESSAGES = {
    400: "Сервер не смог обработать запрос. Проверьте введённые данные.",
    403: "У вас нет прав на выполнение этого действия.",
    404: "Запрошенная страница не существует или была перемещена.",
    405: "Этот способ обращения к странице не поддерживается.",
    409: "Действие невозможно в текущем состоянии объекта.",
    410: "Срок действия ссылки истёк или она уже была использована.",
    413: "Размер запроса превышает допустимый.",
    422: "Проверьте корректность заполнения полей.",
    429: "Слишком много запросов. Подождите немного и повторите попытку.",
    500: "Произошла непредвиденная ошибка. Попробуйте позже.",
}


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or load_settings()
    ensure_directories(settings)

    if settings.integrity_key_hex:
        integrity_key = load_key_from_hex(settings.integrity_key_hex)
    else:
        integrity_key = load_or_create_key(settings.integrity_key_file)

    engine = create_engine_for(settings)
    init_db(engine)
    session_factory = make_session_factory(engine)
    audit = AuditLogger(session_factory)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        logger.info(
            "Запуск %s v%s (env=%s)", settings.lab_name, __version__, settings.environment
        )
        yield

    app = FastAPI(
        title="Защищённая ИС диагностической лаборатории",
        version=__version__,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        lifespan=lifespan,
    )

    app.state.settings = settings
    app.state.engine = engine
    app.state.session_factory = session_factory
    app.state.audit = audit
    app.state.integrity_key = integrity_key
    app.state.templates = TemplateEngine(settings)
    limiter.reset()

    app.add_middleware(
        SecurityMiddleware,
        settings=settings,
        session_factory=session_factory,
    )

    app.mount(
        "/static", StaticFiles(directory=str(settings.static_dir)), name="static"
    )

    from app.routers import admin, auth, cabinet, doctor, downloads, pages, verify

    protected = [Depends(csrf_protect)]
    app.include_router(pages.router)
    app.include_router(auth.router, dependencies=protected)
    app.include_router(cabinet.router, dependencies=protected)
    app.include_router(doctor.router, dependencies=protected)
    app.include_router(downloads.router, dependencies=protected)
    app.include_router(verify.router, dependencies=protected)
    app.include_router(admin.router, dependencies=protected)

    _register_exception_handlers(app)
    return app


def _register_exception_handlers(app: FastAPI) -> None:
    @app.exception_handler(AuthRequired)
    async def _auth_required(request: Request, exc: AuthRequired) -> RedirectResponse:
        next_url = safe_next_url(exc.next_url)
        return RedirectResponse(
            f"/auth/login?next={quote(next_url)}", status_code=303
        )

    @app.exception_handler(StarletteHTTPException)
    async def _http_error(request: Request, exc: StarletteHTTPException):
        status_code = exc.status_code
        message = ERROR_MESSAGES.get(status_code, "Запрос не может быть выполнен.")
        if isinstance(exc.detail, str) and exc.detail:
            message = exc.detail
        if status_code == 404:
            message = ERROR_MESSAGES[404]
        response = request.app.state.templates.render(
            request,
            "errors/error.html",
            status_code=status_code,
            page_title=ERROR_TITLES.get(status_code, "Ошибка"),
            error_code=status_code,
            error_message=message,
        )
        if exc.headers:
            for header, value in exc.headers.items():
                response.headers[header] = value
        return response

    @app.exception_handler(RequestValidationError)
    async def _validation_error(request: Request, exc: RequestValidationError):
        return request.app.state.templates.render(
            request,
            "errors/error.html",
            status_code=400,
            page_title="Некорректные данные",
            error_code=400,
            error_message=ERROR_MESSAGES[400],
        )

    @app.exception_handler(Exception)
    async def _unhandled(request: Request, exc: Exception):
        logger.exception("Необработанная ошибка на %s", request.url.path, exc_info=exc)
        if request.url.path.startswith("/healthz"):
            return JSONResponse({"status": "error"}, status_code=500)
        return request.app.state.templates.render(
            request,
            "errors/error.html",
            status_code=500,
            page_title="Внутренняя ошибка",
            error_code=500,
            error_message=ERROR_MESSAGES[500],
        )
