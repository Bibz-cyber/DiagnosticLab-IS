"""Выдача одноразовых ссылок и скачивание PDF-отчётов."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import RedirectResponse, Response
from sqlalchemy.orm import Session

from app.clock import format_datetime, iso_utc
from app.config import Settings
from app.deps import (
    AuthRequired,
    client_ip,
    current_user,
    enforce_rate_limit,
    get_audit,
    get_db,
    get_settings,
    render,
    require_user,
    role_home,
    user_agent,
)
from app.models import OrderStatus, Severity, User
from app.security.audit import Actions, AuditLogger
from app.services.downloads import (
    STATUS_EXPIRED,
    STATUS_FORBIDDEN,
    STATUS_NOT_FOUND,
    STATUS_OK,
    STATUS_USED,
    consume_download_token,
    issue_download_token,
)
from app.services.orders import can_view_order, get_order_by_public_id
from app.services.reports import read_report_bytes
from app.services.sessions import clear_flash, load_session_row, set_flash

router = APIRouter(tags=["downloads"])

LINK_RATE_LIMIT = 10
LINK_RATE_WINDOW = 60
DOWNLOAD_RATE_LIMIT = 60
DOWNLOAD_RATE_WINDOW = 60


@router.post("/reports/{public_id}/link")
def create_download_link(
    public_id: str,
    request: Request,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    audit: AuditLogger = Depends(get_audit),
    user: User = Depends(require_user),
):
    enforce_rate_limit(
        request,
        f"link:{user.id}",
        limit=LINK_RATE_LIMIT,
        window_seconds=LINK_RATE_WINDOW,
    )
    order = get_order_by_public_id(db, public_id)
    if order is None or not can_view_order(user, order):
        raise HTTPException(status_code=404, detail="Результат не найден")
    if order.status is not OrderStatus.RELEASED or order.report is None:
        raise HTTPException(status_code=409, detail="PDF-отчёт ещё не сформирован")

    link = issue_download_token(
        db,
        settings,
        report=order.report,
        user=user,
        ip=client_ip(request),
        user_agent=user_agent(request),
    )
    audit.record(
        Actions.DOWNLOAD_LINK_CREATED,
        actor=user,
        ip=client_ip(request),
        user_agent=user_agent(request),
        object_type="report",
        object_id=order.report.id,
        details={
            "order": order.public_id,
            "expires_at": iso_utc(link.expires_at),
            "ttl_seconds": link.ttl_seconds,
        },
    )
    set_flash(
        db,
        request.state.session_id,
        kind="download_link",
        message="Одноразовая ссылка сформирована",
        payload={
            "url": f"/d/{link.token}",
            "expires_at": iso_utc(link.expires_at),
            "expires_at_display": format_datetime(
                link.expires_at, settings.timezone
            ),
            "ttl_seconds": link.ttl_seconds,
            "ttl_minutes": max(1, link.ttl_seconds // 60),
            "order_public_id": order.public_id,
        },
    )
    return RedirectResponse("/download-link", status_code=303)


@router.get("/download-link")
def download_link_page(
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_user),
):
    row = load_session_row(db, request.state.session_id)
    if row is None or row.flash_kind != "download_link":
        return RedirectResponse(role_home(user), status_code=303)
    return render(
        request, "downloads/link.html", db=db, user=user, consume_flash=False
    )


@router.get("/d/{token}")
def download_by_token(
    token: str,
    request: Request,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    audit: AuditLogger = Depends(get_audit),
):
    user = current_user(request)

    if user is None and settings.bind_download_to_session:
        # Ссылка привязана к сессии: сначала вход, токен при этом не расходуется.
        raise AuthRequired(f"/d/{token}")

    enforce_rate_limit(
        request,
        f"download:{client_ip(request)}",
        limit=DOWNLOAD_RATE_LIMIT,
        window_seconds=DOWNLOAD_RATE_WINDOW,
    )

    result = consume_download_token(
        db, settings, token=token, user=user, ip=client_ip(request)
    )
    actor_id = user.id if user else None
    actor_email = user.email if user else None

    if result.status == STATUS_OK and result.report is not None:
        report = result.report
        data, integrity = read_report_bytes(
            settings, request.app.state.integrity_key, report
        )
        if data is None or not integrity.ok:
            audit.record(
                Actions.REPORT_INTEGRITY_FAILED,
                severity=Severity.CRITICAL,
                actor_id=actor_id,
                actor_email=actor_email,
                ip=client_ip(request),
                user_agent=user_agent(request),
                object_type="report",
                object_id=report.id,
                details={
                    "status": integrity.status,
                    "order": report.order.public_id if report.order else None,
                },
            )
            return render(
                request,
                "errors/error.html",
                db=db,
                status_code=409,
                page_title="Целостность документа нарушена",
                error_code=409,
                error_message=(
                    "Файл отчёта не прошёл проверку целостности, скачивание "
                    "заблокировано. Обратитесь в лабораторию: инцидент "
                    "зафиксирован в журнале безопасности."
                ),
            )

        audit.record(
            Actions.DOWNLOAD_SUCCESS,
            actor_id=actor_id,
            actor_email=actor_email,
            ip=client_ip(request),
            user_agent=user_agent(request),
            object_type="report",
            object_id=report.id,
            details={
                "order": report.order.public_id if report.order else None,
                "bytes": len(data),
                "sha256": integrity.actual_sha256,
            },
        )
        # Ссылка израсходована — убираем её со страницы выдачи.
        clear_flash(db, request.state.session_id, kind="download_link")
        filename = report.filename.replace('"', "").replace("\n", "")
        return Response(
            content=data,
            media_type="application/pdf",
            headers={
                "Content-Disposition": f'attachment; filename="{filename}"',
                "Cache-Control": "no-store, no-cache, must-revalidate, private",
                "Pragma": "no-cache",
                "X-Content-Type-Options": "nosniff",
            },
        )

    messages = {
        STATUS_USED: (
            410,
            "Ссылка уже использована. Одноразовая ссылка действует только один раз — "
            "запросите новую в личном кабинете.",
            Actions.DOWNLOAD_REUSED,
        ),
        STATUS_EXPIRED: (
            410,
            "Срок действия ссылки истёк. Запросите новую ссылку в личном кабинете.",
            Actions.DOWNLOAD_LINK_REJECTED,
        ),
        STATUS_FORBIDDEN: (
            403,
            "Ссылка выпущена для другого пользователя. Войдите под той учётной "
            "записью, которая запрашивала ссылку.",
            Actions.DOWNLOAD_LINK_REJECTED,
        ),
        STATUS_NOT_FOUND: (
            404,
            "Ссылка не найдена или повреждена.",
            Actions.DOWNLOAD_LINK_REJECTED,
        ),
    }
    status_code, message, action = messages.get(
        result.status, (404, "Ссылка недействительна.", Actions.DOWNLOAD_LINK_REJECTED)
    )
    audit.record(
        action,
        severity=Severity.WARNING,
        actor_id=actor_id,
        actor_email=actor_email,
        ip=client_ip(request),
        user_agent=user_agent(request),
        object_type="download_token",
        object_id=result.token_row.id if result.token_row else None,
        details={"status": result.status},
    )
    return render(
        request,
        "errors/error.html",
        db=db,
        status_code=status_code,
        page_title="Ссылка недоступна",
        error_code=status_code,
        error_message=message,
    )
