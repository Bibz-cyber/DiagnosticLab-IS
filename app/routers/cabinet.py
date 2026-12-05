"""Личный кабинет пациента."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import RedirectResponse
from sqlalchemy.orm import Session

from app.deps import (
    client_ip,
    get_audit,
    get_db,
    get_settings,
    render,
    require_user,
    role_home,
    user_agent,
)
from app.models import OrderStatus, Role, Severity, User
from app.security.audit import Actions, AuditLogger
from app.services.orders import can_view_order, get_order_by_public_id, list_orders
from app.services.reports import check_report_file, record_check
from app.services.sessions import set_flash

router = APIRouter(prefix="/cabinet", tags=["cabinet"])


@router.get("")
def cabinet(
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_user),
):
    if user.role is not Role.PATIENT:
        return RedirectResponse(role_home(user), status_code=303)
    orders = list_orders(db, user, statuses=[OrderStatus.RELEASED])
    return render(
        request,
        "cabinet/index.html",
        db=db,
        user=user,
        orders=orders,
        total=len(orders),
    )


def _load_visible_order(db: Session, user: User, public_id: str):
    order = get_order_by_public_id(db, public_id)
    if order is None or not can_view_order(user, order):
        # Не раскрываем существование чужих заказов: отвечаем 404, а не 403.
        raise HTTPException(status_code=404, detail="Результат не найден")
    return order


@router.get("/orders/{public_id}")
def order_detail(
    public_id: str,
    request: Request,
    db: Session = Depends(get_db),
    settings=Depends(get_settings),
    audit: AuditLogger = Depends(get_audit),
    user: User = Depends(require_user),
):
    order = _load_visible_order(db, user, public_id)
    report = order.report
    integrity = None
    if report is not None:
        key = request.app.state.integrity_key
        integrity = check_report_file(settings, key, report)
        record_check(db, report, integrity)
        if not integrity.ok:
            audit.record(
                Actions.REPORT_INTEGRITY_FAILED,
                severity=Severity.CRITICAL,
                actor=user,
                ip=client_ip(request),
                user_agent=user_agent(request),
                object_type="report",
                object_id=report.id,
                details={"status": integrity.status},
            )
    return render(
        request,
        "cabinet/order.html",
        db=db,
        user=user,
        order=order,
        report=report,
        integrity=integrity,
    )


@router.post("/orders/{public_id}/check")
def check_integrity_endpoint(
    public_id: str,
    request: Request,
    db: Session = Depends(get_db),
    settings=Depends(get_settings),
    audit: AuditLogger = Depends(get_audit),
    user: User = Depends(require_user),
):
    order = _load_visible_order(db, user, public_id)
    report = order.report
    if report is None:
        raise HTTPException(status_code=404, detail="PDF-отчёт ещё не сформирован")

    integrity = check_report_file(settings, request.app.state.integrity_key, report)
    record_check(db, report, integrity)
    audit.record(
        Actions.REPORT_INTEGRITY_OK if integrity.ok else Actions.REPORT_INTEGRITY_FAILED,
        severity=Severity.INFO if integrity.ok else Severity.CRITICAL,
        actor=user,
        ip=client_ip(request),
        user_agent=user_agent(request),
        object_type="report",
        object_id=report.id,
        details={"status": integrity.status, "sha256": integrity.stored_sha256},
    )
    set_flash(
        db,
        request.state.session_id,
        kind="success" if integrity.ok else "error",
        message=integrity.message,
    )
    return RedirectResponse(f"/cabinet/orders/{order.public_id}", status_code=303)
