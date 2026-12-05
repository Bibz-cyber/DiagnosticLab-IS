"""Демонстрационные данные для учебного стенда."""

from __future__ import annotations

from datetime import date

from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from app.config import Settings
from app.models import Order, Role, TestType, User
from app.services import auth as auth_service
from app.services.downloads import cleanup_expired as cleanup_tokens
from app.services.orders import create_order, save_values
from app.services.reports import release_order
from app.services.sessions import cleanup_expired

DEMO_PASSWORD_PATIENT = "Patient#2026"
DEMO_PASSWORD_DOCTOR = "Doctor#2026"
DEMO_PASSWORD_ADMIN = "Admin#2026"

TEST_CATALOG = [
    {
        "code": "HGB",
        "name": "Гемоглобин",
        "unit": "г/л",
        "ref_low": 130.0,
        "ref_high": 170.0,
        "category": "Общий анализ крови",
    },
    {
        "code": "RBC",
        "name": "Эритроциты",
        "unit": "10¹²/л",
        "ref_low": 4.0,
        "ref_high": 5.0,
        "category": "Общий анализ крови",
    },
    {
        "code": "WBC",
        "name": "Лейкоциты",
        "unit": "10⁹/л",
        "ref_low": 4.0,
        "ref_high": 9.0,
        "category": "Общий анализ крови",
    },
    {
        "code": "GLU",
        "name": "Глюкоза",
        "unit": "ммоль/л",
        "ref_low": 3.9,
        "ref_high": 5.5,
        "category": "Биохимия крови",
    },
    {
        "code": "CHOL",
        "name": "Холестерин общий",
        "unit": "ммоль/л",
        "ref_low": 0.0,
        "ref_high": 5.2,
        "category": "Биохимия крови",
        "ref_text": "≤ 5.2",
    },
    {
        "code": "ALT",
        "name": "АЛТ",
        "unit": "Ед/л",
        "ref_low": 0.0,
        "ref_high": 41.0,
        "category": "Биохимия крови",
        "ref_text": "≤ 41",
    },
    {
        "code": "TSH",
        "name": "ТТГ",
        "unit": "мЕд/л",
        "ref_low": 0.4,
        "ref_high": 4.0,
        "category": "Гормоны",
    },
    {
        "code": "CRP",
        "name": "С-реактивный белок",
        "unit": "мг/л",
        "ref_low": 0.0,
        "ref_high": 5.0,
        "category": "Воспалительные маркеры",
        "ref_text": "≤ 5",
    },
]


def _ensure_user(
    db: Session,
    settings: Settings,
    *,
    email: str,
    password: str,
    full_name: str,
    role: Role,
    **profile,
) -> User:
    existing = auth_service.get_user_by_email(db, email)
    if existing is not None:
        return existing
    return auth_service.create_user(
        db,
        settings,
        email=email,
        password=password,
        full_name=full_name,
        role=role,
        **profile,
    )


def _ensure_tests(db: Session) -> dict[str, TestType]:
    result: dict[str, TestType] = {}
    for item in TEST_CATALOG:
        test = db.scalar(select(TestType).where(TestType.code == item["code"]))
        if test is None:
            test = TestType(**item, is_active=True)
            db.add(test)
            db.flush()
        result[item["code"]] = test
    db.commit()
    return result


def seed(settings: Settings, session_factory: sessionmaker[Session], key: bytes) -> dict:
    created: dict[str, object] = {"users": [], "orders": [], "reports": []}

    with session_factory() as db:
        doctor = _ensure_user(
            db,
            settings,
            email="doctor@lab.example",
            password=DEMO_PASSWORD_DOCTOR,
            full_name="Петрова Анна Сергеевна",
            role=Role.DOCTOR,
            specialization="Врач клинической лабораторной диагностики",
            department="Клинико-диагностическая лаборатория",
        )
        admin = _ensure_user(
            db,
            settings,
            email="admin@lab.example",
            password=DEMO_PASSWORD_ADMIN,
            full_name="Сидоров Пётр Алексеевич",
            role=Role.ADMIN,
        )
        ivanov = _ensure_user(
            db,
            settings,
            email="ivanov@example.com",
            password=DEMO_PASSWORD_PATIENT,
            full_name="Иванов Иван Иванович",
            role=Role.PATIENT,
            birth_date=date(1985, 4, 12),
            sex="m",
            policy_number="1234 5678 9012 3456",
            phone="+7 (916) 000-00-01",
        )
        petrova = _ensure_user(
            db,
            settings,
            email="petrova@example.com",
            password=DEMO_PASSWORD_PATIENT,
            full_name="Петрова Мария Сергеевна",
            role=Role.PATIENT,
            birth_date=date(1992, 9, 3),
            sex="f",
            policy_number="9876 5432 1098 7654",
            phone="+7 (916) 000-00-02",
        )
        created["users"] = [doctor.email, admin.email, ivanov.email, petrova.email]

        tests = _ensure_tests(db)

        if db.scalar(select(Order.id).limit(1)) is None:
            order_one = create_order(
                db,
                patient=ivanov,
                doctor=doctor,
                test_types=[tests["HGB"], tests["GLU"], tests["CHOL"]],
                comment="Плановое обследование, контроль гликемии.",
            )
            save_values(
                db,
                order_one,
                values={
                    order_one.items[0].id: "152",
                    order_one.items[1].id: "7.4",
                    order_one.items[2].id: "5.8",
                },
                conclusion=(
                    "Выявлено повышение глюкозы натощак и уровня общего холестерина. "
                    "Рекомендованы повторная гликемия натощак, HbA1c и консультация "
                    "эндокринолога."
                ),
            )
            report_one = release_order(db, settings, key, order_one, actor=doctor)
            created["orders"].append(order_one.public_id)
            created["reports"].append(report_one.id)

            order_two = create_order(
                db,
                patient=petrova,
                doctor=doctor,
                test_types=[tests["HGB"], tests["TSH"]],
                comment="Обращение с жалобами на слабость.",
            )
            save_values(
                db,
                order_two,
                values={order_two.items[0].id: "118", order_two.items[1].id: "2.1"},
                conclusion=(
                    "Лёгкая анемия (гемоглобин ниже референсного интервала). "
                    "Рекомендованы ферритин, железо сыворотки и консультация терапевта."
                ),
            )
            report_two = release_order(db, settings, key, order_two, actor=doctor)
            created["orders"].append(order_two.public_id)
            created["reports"].append(report_two.id)

            order_three = create_order(
                db,
                patient=ivanov,
                doctor=doctor,
                test_types=[tests["CRP"], tests["ALT"]],
                comment="Контроль после перенесённой инфекции.",
            )
            created["orders"].append(order_three.public_id + " (черновик)")

        cleanup_expired(db)
        cleanup_tokens(db)

    return created
