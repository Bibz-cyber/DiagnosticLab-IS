"""Рабочее место врача: заказы, ввод результатов, выпуск протоколов."""

from __future__ import annotations

from collections import Counter

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import RedirectResponse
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
from app.formutils import form_int, form_int_list, form_raw
from app.models import Role, Severity, User
from app.security.audit import Actions, AuditLogger
from app.services.orders import (
    OrderError,
    can_edit_order,
    can_view_order,
    create_order,
    get_order_by_public_id,
    list_active_tests,
    list_orders,
    list_patients,
    save_values,
)
from app.services.reports import check_report_file, record_check, release_order
from app.services.sessions import set_flash

router = APIRouter(prefix="/doctor", tags=["doctor"])

doctor_required = require_role(Role.DOCTOR, Role.ADMIN)


@router.get("")
def dashboard(
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(doctor_required),
):
    orders = list_orders(db, user)
    counts = Counter(order.status.value for order in orders)
    return render(
        request,
        "doctor/index.html",
        db=db,
        user=user,
        orders=orders,
        counts=counts,
        total=len(orders),
    )


@router.get("/orders/new")
def new_order_form(
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(doctor_required),
):
    return render(
        request,
        "doctor/order_new.html",
        db=db,
        user=user,
        patients=list_patients(db),
        tests=list_active_tests(db),
        error=None,
    )


@router.post("/orders/new")
async def create_order_endpoint(
    request: Request,
    db: Session = Depends(get_db),
    audit: AuditLogger = Depends(get_audit),
    user: User = Depends(doctor_required),
):
    form = await request.form()
    patient_id = form_int(form, "patient_id")
    test_ids = form_int_list(form, "test_ids")
    comment = form_raw(form, "comment", limit=2000)

    patients = list_patients(db)
    tests = list_active_tests(db)
    patient = next((item for item in patients if item.id == patient_id), None)
    selected = [test for test in tests if test.id in set(test_ids)]

    if patient is None:
        return render(
            request,
            "doctor/order_new.html",
            db=db,
            user=user,
            patients=patients,
            tests=tests,
            error="Выберите пациента из списка.",
            status_code=400,
        )
    if not selected:
        return render(
            request,
            "doctor/order_new.html",
            db=db,
            user=user,
            patients=patients,
            tests=tests,
            error="Выберите хотя бы один показатель.",
            status_code=400,
        )

    order = create_order(
        db, patient=patient, doctor=user, test_types=selected, comment=comment
    )
    audit.record(
        Actions.ORDER_CREATED,
        actor=user,
        ip=client_ip(request),
        user_agent=user_agent(request),
        object_type="order",
        object_id=order.public_id,
        details={"patient_id": patient.id, "tests": [test.code for test in selected]},
    )
    set_flash(
        db,
        request.state.session_id,
        kind="success",
        message=f"Заказ {order.public_id} создан. Внесите результаты анализов.",
    )
    return RedirectResponse(f"/doctor/orders/{order.public_id}", status_code=303)


def _editable_order(db: Session, user: User, public_id: str):
    order = get_order_by_public_id(db, public_id)
    if order is None or not can_view_order(user, order):
        raise HTTPException(status_code=404, detail="Заказ не найден")
    return order


@router.get("/orders/{public_id}")
def order_detail(
    public_id: str,
    request: Request,
    db: Session = Depends(get_db),
    settings=Depends(get_settings),
    audit: AuditLogger = Depends(get_audit),
    user: User = Depends(doctor_required),
):
    order = _editable_order(db, user, public_id)
    report = order.report
    integrity = None
    if report is not None:
        integrity = check_report_file(settings, request.app.state.integrity_key, report)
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
        "doctor/order.html",
        db=db,
        user=user,
        order=order,
        report=report,
        integrity=integrity,
        editable=can_edit_order(user, order),
    )


@router.post("/orders/{public_id}/save")
async def save_order(
    public_id: str,
    request: Request,
    db: Session = Depends(get_db),
    audit: AuditLogger = Depends(get_audit),
    user: User = Depends(doctor_required),
):
    order = _editable_order(db, user, public_id)
    if not can_edit_order(user, order):
        raise HTTPException(status_code=409, detail="Заказ нельзя изменить")

    form = await request.form()
    values = {
        item.id: form_raw(form, f"value_{item.id}", limit=64) for item in order.items
    }
    try:
        save_values(
            db,
            order,
            values=values,
            conclusion=form_raw(form, "conclusion", limit=4000),
            comment=form_raw(form, "comment", limit=2000),
        )
    except OrderError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc

    audit.record(
        Actions.ORDER_UPDATED,
        actor=user,
        ip=client_ip(request),
        user_agent=user_agent(request),
        object_type="order",
        object_id=order.public_id,
    )
    set_flash(
        db, request.state.session_id, kind="success", message="Изменения сохранены."
    )
    return RedirectResponse(f"/doctor/orders/{order.public_id}", status_code=303)


@router.post("/orders/{public_id}/release")
async def release_order_endpoint(
    public_id: str,
    request: Request,
    db: Session = Depends(get_db),
    settings=Depends(get_settings),
    audit: AuditLogger = Depends(get_audit),
    user: User = Depends(doctor_required),
):
    order = _editable_order(db, user, public_id)
    if not can_edit_order(user, order):
        raise HTTPException(status_code=409, detail="Протокол уже выпущен")

    form = await request.form()
    values = {
        item.id: form_raw(form, f"value_{item.id}", limit=64) for item in order.items
    }
    try:
        save_values(
            db,
            order,
            values=values,
            conclusion=form_raw(form, "conclusion", limit=4000),
            comment=form_raw(form, "comment", limit=2000),
        )
        report = release_order(
            db,
            settings,
            request.app.state.integrity_key,
            order,
            actor=user,
        )
    except OrderError as exc:
        set_flash(db, request.state.session_id, kind="error", message=str(exc))
        return RedirectResponse(f"/doctor/orders/{order.public_id}", status_code=303)

    audit.record(
        Actions.REPORT_RELEASED,
        actor=user,
        ip=client_ip(request),
        user_agent=user_agent(request),
        object_type="report",
        object_id=report.id,
        details={
            "order": order.public_id,
            "sha256": report.sha256,
            "size": report.size_bytes,
        },
    )
    set_flash(
        db,
        request.state.session_id,
        kind="success",
        message=(
            f"Протокол {order.public_id} сформирован. SHA-256 зафиксирован, "
            "пациент может скачать PDF по одноразовой ссылке."
        ),
    )
    return RedirectResponse(f"/doctor/orders/{order.public_id}", status_code=303)
