"""Административная панель: пользователи, аудит, контроль целостности."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import RedirectResponse
from sqlalchemy import desc, func, select
from sqlalchemy.orm import Session

from app.deps import (
    client_ip,
    get_audit,
    get_db,
    get_settings,
    render,
    require_role,
    user_agent,
)
from app.models import AuditEvent, Order, OrderStatus, Report, Role, Severity, User
from app.security.audit import Actions, AuditLogger
from app.services import auth as auth_service
from app.services.downloads import revoke_user_tokens
from app.services.reports import check_report_file, list_reports, record_check
from app.services.sessions import delete_user_sessions, set_flash

router = APIRouter(prefix="/admin", tags=["admin"])

admin_required = require_role(Role.ADMIN)

PAGE_SIZE = 50


def _counts(db: Session) -> dict[str, int]:
    users = auth_service.count_users(db)
    orders_total = db.scalar(select(func.count(Order.id))) or 0
    orders_released = (
        db.scalar(
            select(func.count(Order.id)).where(Order.status == OrderStatus.RELEASED)
        )
        or 0
    )
    reports = db.scalar(select(func.count(Report.id))) or 0
    critical = (
        db.scalar(
            select(func.count(AuditEvent.id)).where(
                AuditEvent.severity == Severity.CRITICAL
            )
        )
        or 0
    )
    return {
        **users,
        "orders": orders_total,
        "orders_released": orders_released,
        "reports": reports,
        "critical": critical,
    }


@router.get("")
def dashboard(
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(admin_required),
):
    users = list(
        db.scalars(select(User).order_by(desc(User.created_at)).limit(PAGE_SIZE))
    )
    events = list(
        db.scalars(select(AuditEvent).order_by(desc(AuditEvent.created_at)).limit(20))
    )
    return render(
        request,
        "admin/index.html",
        db=db,
        user=user,
        users=users,
        events=events,
        counts=_counts(db),
    )


@router.post("/users/{user_id}/toggle")
def toggle_user(
    user_id: int,
    request: Request,
    db: Session = Depends(get_db),
    audit: AuditLogger = Depends(get_audit),
    user: User = Depends(admin_required),
):
    target = db.get(User, user_id)
    if target is None:
        raise HTTPException(status_code=404, detail="Пользователь не найден")
    if target.id == user.id:
        set_flash(
            db,
            request.state.session_id,
            kind="error",
            message="Нельзя заблокировать собственную учётную запись.",
        )
        return RedirectResponse("/admin", status_code=303)

    new_state = not target.is_active
    auth_service.set_user_active(db, target, new_state)
    revoked_sessions = 0
    revoked_links = 0
    if not new_state:
        revoked_sessions = delete_user_sessions(db, target.id)
        revoked_links = revoke_user_tokens(db, target.id)

    audit.record(
        Actions.ADMIN_USER_UPDATED,
        severity=Severity.WARNING,
        actor=user,
        ip=client_ip(request),
        user_agent=user_agent(request),
        object_type="user",
        object_id=target.id,
        details={
            "email": target.email,
            "active": new_state,
            "revoked_sessions": revoked_sessions,
            "revoked_links": revoked_links,
        },
    )
    set_flash(
        db,
        request.state.session_id,
        kind="success" if new_state else "warning",
        message=(
            f"Пользователь {target.email} "
            + ("разблокирован." if new_state else "заблокирован, сессии и ссылки отозваны.")
        ),
    )
    return RedirectResponse("/admin", status_code=303)


@router.get("/audit")
def audit_page(
    request: Request,
    page: int = 1,
    severity: str = "",
    db: Session = Depends(get_db),
    user: User = Depends(admin_required),
):
    page = max(1, min(page, 10_000))
    filters = []
    severity_value: Severity | None = None
    for candidate in Severity:
        if candidate.value == severity:
            severity_value = candidate
            filters.append(AuditEvent.severity == candidate)
            break

    total = db.scalar(select(func.count(AuditEvent.id)).where(*filters)) or 0
    events = list(
        db.scalars(
            select(AuditEvent)
            .where(*filters)
            .order_by(desc(AuditEvent.created_at))
            .offset((page - 1) * PAGE_SIZE)
            .limit(PAGE_SIZE)
        )
    )
    pages = max(1, (total + PAGE_SIZE - 1) // PAGE_SIZE)
    return render(
        request,
        "admin/audit.html",
        db=db,
        user=user,
        events=events,
        page=page,
        pages=pages,
        total=total,
        severity=severity_value,
    )


@router.get("/integrity")
def integrity_page(
    request: Request,
    db: Session = Depends(get_db),
    settings=Depends(get_settings),
    user: User = Depends(admin_required),
):
    reports = list_reports(db, limit=PAGE_SIZE)
    key = request.app.state.integrity_key
    checks = [(report, check_report_file(settings, key, report)) for report in reports]
    failed = sum(1 for _report, result in checks if not result.ok)
    return render(
        request,
        "admin/integrity.html",
        db=db,
        user=user,
        checks=checks,
        failed=failed,
        total=len(checks),
    )


@router.post("/integrity/run")
def run_integrity(
    request: Request,
    db: Session = Depends(get_db),
    settings=Depends(get_settings),
    audit: AuditLogger = Depends(get_audit),
    user: User = Depends(admin_required),
):
    reports = list_reports(db, limit=None)
    key = request.app.state.integrity_key
    failed = 0
    checked = 0
    for report in reports:
        result = check_report_file(settings, key, report)
        record_check(db, report, result)
        checked += 1
        if not result.ok:
            failed += 1
            audit.record(
                Actions.REPORT_INTEGRITY_FAILED,
                severity=Severity.CRITICAL,
                actor=user,
                ip=client_ip(request),
                user_agent=user_agent(request),
                object_type="report",
                object_id=report.id,
                details={"status": result.status, "stored": result.stored_sha256},
            )

    audit.record(
        Actions.ADMIN_INTEGRITY_RUN,
        severity=Severity.WARNING if failed else Severity.INFO,
        actor=user,
        ip=client_ip(request),
        user_agent=user_agent(request),
        details={"checked": checked, "failed": failed},
    )
    set_flash(
        db,
        request.state.session_id,
        kind="error" if failed else "success",
        message=(
            f"Проверено документов: {checked}. Нарушений целостности: {failed}."
        ),
    )
    return RedirectResponse("/admin/integrity", status_code=303)
