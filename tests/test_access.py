"""Тесты разграничения доступа и проверки владельца данных."""

from __future__ import annotations

from fastapi.testclient import TestClient
from sqlalchemy import select

from app.models import Role, User
from app.services.orders import create_order
from tests.conftest import (
    ADMIN_PASSWORD,
    DOCTOR_PASSWORD,
    PATIENT_PASSWORD,
    create_released_report,
    csrf_of,
    login,
)


def test_anonymous_is_redirected_to_login(client):
    response = client.get("/cabinet")
    assert response.status_code == 303
    assert response.headers["location"].startswith("/auth/login?next=")


def test_patient_sees_only_own_released_results(
    client, patient_id, doctor_id, catalog, released_order
):
    public_id, _report_id = released_order
    login(client, "patient@example.com", PATIENT_PASSWORD)

    cabinet = client.get("/cabinet")
    assert cabinet.status_code == 200
    assert public_id in cabinet.text

    detail = client.get(f"/cabinet/orders/{public_id}")
    assert detail.status_code == 200
    assert "Гемоглобин" in detail.text
    assert "152" in detail.text


def test_foreign_order_returns_404(client, user_factory, doctor_id, catalog, patient_id):
    other_patient = user_factory("other@example.com", full_name="Другой Пациент")
    public_id, _ = create_released_report(
        client.app,
        client.app.state.settings,
        patient_id=other_patient,
        doctor_id=doctor_id,
        test_ids=catalog,
    )
    login(client, "patient@example.com", PATIENT_PASSWORD)
    response = client.get(f"/cabinet/orders/{public_id}")
    assert response.status_code == 404
    assert response.status_code != 403  # не раскрываем существование записи


def test_draft_order_is_hidden_from_patient(
    client, patient_id, doctor_id, catalog, session_factory
):
    with session_factory() as db:
        patient = db.get(User, patient_id)
        doctor = db.get(User, doctor_id)
        from app.models import TestType

        tests = list(db.scalars(select(TestType)))
        order = create_order(db, patient=patient, doctor=doctor, test_types=tests)
        public_id = order.public_id

    login(client, "patient@example.com", PATIENT_PASSWORD)
    assert client.get(f"/cabinet/orders/{public_id}").status_code == 404
    assert public_id not in client.get("/cabinet").text


def test_doctor_can_view_own_order_only(client, doctor_id, patient_id, catalog, released_order):
    public_id, _ = released_order
    login(client, "doctor@example.com", DOCTOR_PASSWORD)
    assert client.get(f"/doctor/orders/{public_id}").status_code == 200

    other_doctor = None
    # Второй врач создаёт свой заказ.
    import app.services.auth as auth_service
    from app.db import make_session_factory

    factory = make_session_factory(client.app.state.engine)
    with factory() as db:
        other_doctor = auth_service.create_user(
            db,
            client.app.state.settings,
            email="doctor2@example.com",
            password=DOCTOR_PASSWORD,
            full_name="Второй Врач",
            role=Role.DOCTOR,
        )
        patient = db.get(User, patient_id)
        from app.models import TestType

        tests = list(db.scalars(select(TestType)))
        foreign_order = create_order(db, patient=patient, doctor=other_doctor, test_types=tests)
        foreign_public_id = foreign_order.public_id

    assert client.get(f"/doctor/orders/{foreign_public_id}").status_code == 404


def test_admin_can_view_any_order(client, admin_id, released_order):
    public_id, _ = released_order
    login(client, "admin@example.com", ADMIN_PASSWORD)
    assert client.get(f"/doctor/orders/{public_id}").status_code == 200


def test_patient_cannot_access_doctor_area(client, patient_id):
    login(client, "patient@example.com", PATIENT_PASSWORD)
    assert client.get("/doctor").status_code == 403
    assert client.get("/doctor/orders/new").status_code == 403


def test_doctor_cannot_access_admin_area(client, doctor_id):
    login(client, "doctor@example.com", DOCTOR_PASSWORD)
    assert client.get("/admin").status_code == 403
    assert client.get("/admin/audit").status_code == 403


def test_patient_cannot_create_orders(client, patient_id, catalog):
    login(client, "patient@example.com", PATIENT_PASSWORD)
    token = csrf_of(client.get("/cabinet").text)
    response = client.post(
        "/doctor/orders/new",
        data={"patient_id": patient_id, "test_ids": catalog, "csrf_token": token},
    )
    assert response.status_code == 403


def test_admin_blocks_user_and_revokes_sessions(
    app, client, admin_id, user_factory
):
    victim_id = user_factory("victim@example.com", full_name="Жертва Блокировки")
    victim = TestClient(app, follow_redirects=False)
    login(victim, "victim@example.com", PATIENT_PASSWORD)
    assert victim.get("/cabinet").status_code == 200

    login(client, "admin@example.com", ADMIN_PASSWORD)
    admin_page = client.get("/admin")
    token = csrf_of(admin_page.text)
    response = client.post(
        f"/admin/users/{victim_id}/toggle", data={"csrf_token": token}
    )
    assert response.status_code == 303

    with client.app.state.session_factory() as db:
        assert db.get(User, victim_id).is_active is False

    assert victim.get("/cabinet").status_code == 303
    victim.close()


def test_admin_cannot_block_self(client, admin_id):
    login(client, "admin@example.com", ADMIN_PASSWORD)
    token = csrf_of(client.get("/admin").text)
    response = client.post(
        f"/admin/users/{admin_id}/toggle", data={"csrf_token": token}
    )
    assert response.status_code == 303
    with client.app.state.session_factory() as db:
        assert db.get(User, admin_id).is_active is True
