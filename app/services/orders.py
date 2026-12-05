"""Заказы (наряды) на лабораторные исследования."""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping

from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from app.clock import utcnow
from app.models import Order, OrderItem, OrderStatus, Role, TestType, User
from app.security.tokens import new_order_public_id

VALUE_MAX_LEN = 64
NUMERIC_RE = re.compile(r"^-?\d+(?:[.,]\d+)?$")


class OrderError(ValueError):
    pass


def get_order_by_public_id(db: Session, public_id: str) -> Order | None:
    return db.scalar(
        select(Order)
        .where(Order.public_id == public_id)
        .options(
            selectinload(Order.items),
            selectinload(Order.patient),
            selectinload(Order.doctor),
            selectinload(Order.report),
        )
    )


def get_order_by_id(db: Session, order_id: int) -> Order | None:
    return db.get(
        Order,
        order_id,
        options=[
            selectinload(Order.items),
            selectinload(Order.patient),
            selectinload(Order.doctor),
            selectinload(Order.report),
        ],
    )


def create_order(
    db: Session,
    *,
    patient: User,
    doctor: User | None,
    test_types: Iterable[TestType],
    comment: str = "",
) -> Order:
    test_list = list(test_types)
    if not test_list:
        raise OrderError("Выберите хотя бы один показатель.")

    year = utcnow().year
    public_id = ""
    for _ in range(8):
        candidate = new_order_public_id(year)
        if db.scalar(select(Order.id).where(Order.public_id == candidate)) is None:
            public_id = candidate
            break
    if not public_id:
        raise OrderError("Не удалось сформировать номер заказа, повторите попытку.")

    order = Order(
        public_id=public_id,
        patient_id=patient.id,
        doctor_id=doctor.id if doctor else None,
        status=OrderStatus.DRAFT,
        doctor_comment=(comment or "").strip()[:2000],
        created_at=utcnow(),
    )
    for position, test in enumerate(test_list):
        order.items.append(
            OrderItem(
                test_type_id=test.id,
                code=test.code,
                name=test.name,
                unit=test.unit,
                ref_low=test.ref_low,
                ref_high=test.ref_high,
                ref_text=test.ref_text,
                position=position,
            )
        )
    db.add(order)
    db.commit()
    return order


def parse_value(raw: str | None) -> tuple[float | None, str | None]:
    """Разбирает введённое значение: число (в т.ч. «5,6») либо текст."""
    text = (raw or "").strip().replace(",", ".")
    if not text:
        return None, None
    if len(text) > VALUE_MAX_LEN:
        text = text[:VALUE_MAX_LEN]
    if NUMERIC_RE.match(text):
        try:
            return float(text), None
        except ValueError:  # pragma: no cover
            return None, text
    return None, text


def compute_flag(item: OrderItem) -> str:
    if item.value_numeric is None:
        return "unknown"
    if item.ref_low is not None and item.value_numeric < item.ref_low:
        return "low"
    if item.ref_high is not None and item.value_numeric > item.ref_high:
        return "high"
    if item.ref_low is None and item.ref_high is None:
        return "unknown"
    return "normal"


def save_values(
    db: Session,
    order: Order,
    *,
    values: Mapping[int, str],
    conclusion: str | None = None,
    comment: str | None = None,
) -> None:
    if order.status is not OrderStatus.DRAFT:
        raise OrderError("Выпущенный протокол нельзя изменить.")
    for item in order.items:
        raw = values.get(item.id, "")
        numeric, text = parse_value(raw)
        item.value_numeric = numeric
        item.value_text = text
        item.flag = compute_flag(item)
    if conclusion is not None:
        order.conclusion = conclusion.strip()[:4000]
    if comment is not None:
        order.doctor_comment = comment.strip()[:2000]
    db.commit()


def validate_for_release(order: Order) -> list[str]:
    errors: list[str] = []
    if not order.items:
        errors.append("В заказе нет показателей.")
    empty = [item.name for item in order.items if item.value_display == "—"]
    if empty:
        errors.append("Не заполнены результаты: " + ", ".join(empty) + ".")
    if not order.conclusion.strip():
        errors.append("Заполните заключение по результатам исследования.")
    return errors


def can_view_order(user: User, order: Order) -> bool:
    if user.role is Role.ADMIN:
        return True
    if user.role is Role.PATIENT:
        return order.patient_id == user.id and order.status is OrderStatus.RELEASED
    if user.role is Role.DOCTOR:
        return order.doctor_id == user.id
    return False


def can_edit_order(user: User, order: Order) -> bool:
    if order.status is not OrderStatus.DRAFT:
        return False
    if user.role is Role.ADMIN:
        return True
    return user.role is Role.DOCTOR and order.doctor_id == user.id


def is_owner_patient(user: User, order: Order) -> bool:
    return user.role is Role.PATIENT and order.patient_id == user.id


def list_orders(
    db: Session, user: User, *, statuses: Iterable[OrderStatus] | None = None
) -> list[Order]:
    stmt = select(Order).options(
        selectinload(Order.items),
        selectinload(Order.patient),
        selectinload(Order.doctor),
        selectinload(Order.report),
    )
    if user.role is Role.PATIENT:
        stmt = stmt.where(Order.patient_id == user.id)
    elif user.role is Role.DOCTOR:
        stmt = stmt.where(Order.doctor_id == user.id)
    if statuses is not None:
        stmt = stmt.where(Order.status.in_(list(statuses)))
    stmt = stmt.order_by(Order.created_at.desc())
    return list(db.scalars(stmt))


def list_active_tests(db: Session) -> list[TestType]:
    return list(
        db.scalars(
            select(TestType)
            .where(TestType.is_active.is_(True))
            .order_by(TestType.category, TestType.name)
        )
    )


def list_patients(db: Session) -> list[User]:
    return list(
        db.scalars(
            select(User)
            .where(User.role == Role.PATIENT, User.is_active.is_(True))
            .order_by(User.full_name)
        )
    )
