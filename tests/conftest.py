"""Общие фикстуры и утилиты тестов."""

from __future__ import annotations

import re
from dataclasses import replace
from datetime import date
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from app.config import Settings, load_settings
from app.db import make_session_factory
from app.main import create_app
from app.models import Order, Role, TestType, User
from app.services import auth as auth_service
from app.services.orders import create_order, save_values
from app.services.reports import release_order

PATIENT_PASSWORD = "Patient#2026"
DOCTOR_PASSWORD = "Doctor#2026"
ADMIN_PASSWORD = "Admin#2026"

CSRF_RE = re.compile(r'name="csrf_token" value="([^"]+)"')


def _make_settings(tmp_path: Path, index: int, **overrides: Any) -> Settings:
    base = load_settings({})
    data = {
        "instance_dir": tmp_path / f"instance{index}",
        "database_url": f"sqlite:///{(tmp_path / f'test{index}.db').as_posix()}",
        "reports_dir": tmp_path / f"reports{index}",
        "integrity_key_file": tmp_path / f"integrity{index}.key",
        "integrity_key_hex": None,
        "pbkdf2_iterations": 10_000,
        "rate_limit_enabled": False,
        "cookie_secure": False,
        "environment": "test",
        "download_token_ttl_seconds": 600,
    }
    data.update(overrides)
    return replace(base, **data)


@pytest.fixture()
def app_factory(tmp_path: Path):
    created: list = []

    def _factory(**overrides: Any):
        index = len(created)
        settings = _make_settings(tmp_path, index, **overrides)
        application = create_app(settings)
        created.append(application)
        return application, settings

    yield _factory

    for application in created:
        application.state.engine.dispose()


@pytest.fixture()
def app(app_factory):
    application, _settings = app_factory()
    return application


@pytest.fixture()
def settings(app) -> Settings:
    return app.state.settings


@pytest.fixture()
def client(app):
    with TestClient(app, follow_redirects=False) as test_client:
        yield test_client


@pytest.fixture()
def session_factory(app):
    return make_session_factory(app.state.engine)


def csrf_of(html: str) -> str:
    match = CSRF_RE.search(html)
    if match is None:
        raise AssertionError("На странице нет CSRF-токена")
    return match.group(1)


def get_csrf(client: TestClient, path: str = "/auth/login") -> str:
    response = client.get(path)
    assert response.status_code == 200, response.text
    return csrf_of(response.text)


def login(client: TestClient, email: str, password: str, next_url: str = "/"):
    page = client.get("/auth/login")
    if page.status_code == 303:
        # Уже есть активная сессия другого пользователя — выходим.
        current = client.get(page.headers["location"])
        client.post("/auth/logout", data={"csrf_token": csrf_of(current.text)})
        page = client.get("/auth/login")
    token = csrf_of(page.text)
    return client.post(
        "/auth/login",
        data={
            "email": email,
            "password": password,
            "csrf_token": token,
            "next": next_url,
        },
    )


@pytest.fixture()
def user_factory(app, settings, session_factory):
    def _create(
        email: str,
        *,
        password: str = PATIENT_PASSWORD,
        role: Role = Role.PATIENT,
        full_name: str = "Тестовый Пользователь",
        **profile: Any,
    ) -> int:
        kwargs: dict[str, Any] = {}
        if role is Role.PATIENT:
            kwargs.update(
                birth_date=profile.pop("birth_date", date(1985, 4, 12)),
                sex=profile.pop("sex", "m"),
                policy_number=profile.pop("policy_number", "1234 5678 9012 3456"),
            )
        elif role is Role.DOCTOR:
            kwargs.update(
                specialization=profile.pop("specialization", "Врач КЛД"),
                department=profile.pop("department", "Лаборатория"),
            )
        with session_factory() as db:
            user = auth_service.create_user(
                db,
                settings,
                email=email,
                password=password,
                full_name=full_name,
                role=role,
                **kwargs,
                **profile,
            )
            return user.id

    return _create


@pytest.fixture()
def patient_id(user_factory) -> int:
    return user_factory(
        "patient@example.com",
        full_name="Иванов Иван Иванович",
        birth_date=date(1985, 4, 12),
    )


@pytest.fixture()
def doctor_id(user_factory) -> int:
    return user_factory(
        "doctor@example.com",
        role=Role.DOCTOR,
        full_name="Петрова Анна Сергеевна",
        password=DOCTOR_PASSWORD,
        specialization="Врач клинической лабораторной диагностики",
    )


@pytest.fixture()
def admin_id(user_factory) -> int:
    return user_factory(
        "admin@example.com",
        role=Role.ADMIN,
        full_name="Сидоров Пётр Алексеевич",
        password=ADMIN_PASSWORD,
    )


@pytest.fixture()
def catalog(app, session_factory) -> list[int]:
    with session_factory() as db:
        tests = [
            TestType(
                code="HGB",
                name="Гемоглобин",
                unit="г/л",
                ref_low=130.0,
                ref_high=170.0,
                category="Общий анализ крови",
            ),
            TestType(
                code="GLU",
                name="Глюкоза",
                unit="ммоль/л",
                ref_low=3.9,
                ref_high=5.5,
                category="Биохимия крови",
            ),
        ]
        db.add_all(tests)
        db.commit()
        return [test.id for test in tests]


def create_released_report(
    app,
    settings: Settings,
    *,
    patient_id: int,
    doctor_id: int | None,
    test_ids: list[int],
    values: list[str] | None = None,
    conclusion: str = "Показатели в пределах нормы.",
) -> tuple[str, str]:
    """Создаёт выпущенный заказ и возвращает (public_id, report_id)."""
    factory = make_session_factory(app.state.engine)
    with factory() as db:
        patient = db.get(User, patient_id)
        doctor = db.get(User, doctor_id) if doctor_id else None
        tests = [db.get(TestType, test_id) for test_id in test_ids]
        order = create_order(
            db, patient=patient, doctor=doctor, test_types=tests, comment=""
        )
        payload = {
            item.id: (values[index] if values and index < len(values) else "5.0")
            for index, item in enumerate(order.items)
        }
        save_values(db, order, values=payload, conclusion=conclusion)
        report = release_order(
            db, settings, app.state.integrity_key, order, actor=doctor
        )
        return order.public_id, report.id


@pytest.fixture()
def released_order(app, settings, patient_id, doctor_id, catalog):
    return create_released_report(
        app,
        settings,
        patient_id=patient_id,
        doctor_id=doctor_id,
        test_ids=catalog,
        values=["152", "4.2"],
    )


def find_order(session_factory, public_id: str) -> Order:
    from sqlalchemy import select

    with session_factory() as db:
        order = db.scalar(select(Order).where(Order.public_id == public_id))
        assert order is not None
        return order
