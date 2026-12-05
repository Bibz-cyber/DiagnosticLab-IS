"""Тесты аутентификации, паролей и сессий."""

from __future__ import annotations

from sqlalchemy import select

from app.models import AuditEvent, Role, User, UserSession
from app.security.audit import Actions
from app.security.passwords import verify_password
from tests.conftest import (
    ADMIN_PASSWORD,
    DOCTOR_PASSWORD,
    PATIENT_PASSWORD,
    csrf_of,
    get_csrf,
    login,
)


def test_register_creates_patient_and_logs_in(client, session_factory):
    token = get_csrf(client, "/auth/register")
    response = client.post(
        "/auth/register",
        data={
            "full_name": "Смирнова Ольга Игоревна",
            "email": "smirnova@example.com",
            "password": "StrongPass#1",
            "password_confirm": "StrongPass#1",
            "birth_date": "1990-05-17",
            "sex": "f",
            "policy_number": "1111 2222 3333 4444",
            "phone": "+7 900 000-00-00",
            "csrf_token": token,
        },
    )
    assert response.status_code == 303
    assert response.headers["location"] == "/cabinet"

    cabinet = client.get("/cabinet")
    assert cabinet.status_code == 200
    assert "Смирнова Ольга Игоревна" in cabinet.text

    with session_factory() as db:
        user = db.scalar(select(User).where(User.email == "smirnova@example.com"))
        assert user is not None
        assert user.role is Role.PATIENT
        assert user.patient_profile is not None
        assert user.patient_profile.sex == "f"
        assert "StrongPass#1" not in user.password_hash


def test_register_rejects_weak_password(client, session_factory):
    token = get_csrf(client, "/auth/register")
    response = client.post(
        "/auth/register",
        data={
            "full_name": "Слабый Пароль",
            "email": "weak@example.com",
            "password": "password12",
            "password_confirm": "password12",
            "csrf_token": token,
        },
    )
    assert response.status_code == 400
    assert "заглавную букву" in response.text
    with session_factory() as db:
        assert db.scalar(select(User).where(User.email == "weak@example.com")) is None


def test_duplicate_email_rejected(client, patient_id):
    token = get_csrf(client, "/auth/register")
    response = client.post(
        "/auth/register",
        data={
            "full_name": "Дубль Пользователь",
            "email": "patient@example.com",
            "password": "StrongPass#1",
            "password_confirm": "StrongPass#1",
            "csrf_token": token,
        },
    )
    assert response.status_code == 400
    assert "уже зарегистрирован" in response.text


def test_passwords_use_salted_pbkdf2(user_factory, session_factory):
    first = user_factory("one@example.com", password="StrongPass#1")
    second = user_factory("two@example.com", password="StrongPass#1")
    with session_factory() as db:
        hashes = [db.get(User, first).password_hash, db.get(User, second).password_hash]
    assert hashes[0] != hashes[1]
    assert hashes[0].startswith("pbkdf2_sha256$")
    assert verify_password("StrongPass#1", hashes[0])
    assert not verify_password("wrong", hashes[0])


def test_login_wrong_password_logs_failure(client, patient_id, session_factory):
    response = login(client, "patient@example.com", "WrongPass#1")
    assert response.status_code == 401
    assert "Неверный" in response.text

    with session_factory() as db:
        actions = list(db.scalars(select(AuditEvent.action)))
    assert Actions.LOGIN_FAILED in actions
    assert Actions.LOGIN_SUCCESS not in actions


def test_login_lockout_after_max_attempts(app_factory):
    from fastapi.testclient import TestClient

    from app.db import make_session_factory
    from app.services import auth as auth_service

    application, new_settings = app_factory(login_max_attempts=3)
    factory = make_session_factory(application.state.engine)
    with factory() as db:
        auth_service.create_user(
            db,
            new_settings,
            email="lock@example.com",
            password="StrongPass#1",
            full_name="Лок Тестов",
        )

    with TestClient(application, follow_redirects=False) as client:
        for _ in range(3):
            assert login(client, "lock@example.com", "WrongPass#1").status_code == 401
        locked = login(client, "lock@example.com", "StrongPass#1")
        assert locked.status_code == 401
        assert "заблокирована" in locked.text


def test_successful_login_rotates_session(client, patient_id):
    client.get("/auth/login")
    old_cookie = client.cookies.get("lab_session")
    assert old_cookie

    response = login(client, "patient@example.com", PATIENT_PASSWORD)
    assert response.status_code == 303
    new_cookie = client.cookies.get("lab_session")
    assert new_cookie and new_cookie != old_cookie

    # Старый идентификатор больше не действует.
    client.cookies.set("lab_session", old_cookie)
    assert client.get("/cabinet").status_code == 303


def test_logout_destroys_session(client, patient_id, session_factory):
    login(client, "patient@example.com", PATIENT_PASSWORD)
    cabinet = client.get("/cabinet")
    assert cabinet.status_code == 200
    token = csrf_of(cabinet.text)
    cookie = client.cookies.get("lab_session")

    response = client.post("/auth/logout", data={"csrf_token": token})
    assert response.status_code == 303
    assert client.get("/cabinet").status_code == 303
    with session_factory() as db:
        from app.security.tokens import token_hash

        assert db.get(UserSession, token_hash(cookie)) is None


def test_inactive_user_cannot_login(client, user_factory, session_factory):
    user_id = user_factory("blocked@example.com")
    with session_factory() as db:
        db.get(User, user_id).is_active = False
        db.commit()

    response = login(client, "blocked@example.com", PATIENT_PASSWORD)
    assert response.status_code == 401
    assert "заблокирована администратором" in response.text


def test_open_redirect_is_blocked(client, patient_id):
    response = login(
        client,
        "patient@example.com",
        PATIENT_PASSWORD,
        next_url="//evil.example/steal",
    )
    assert response.status_code == 303
    assert response.headers["location"] == "/cabinet"


def test_registration_name_is_escaped(client):
    token = get_csrf(client, "/auth/register")
    response = client.post(
        "/auth/register",
        data={
            "full_name": "<script>alert(1)</script>Иван",
            "email": "xss@example.com",
            "password": "StrongPass#1",
            "password_confirm": "StrongPass#1",
            "csrf_token": token,
        },
    )
    assert response.status_code == 303
    page = client.get("/cabinet")
    assert "<script>alert(1)</script>" not in page.text
    assert "&lt;script&gt;" in page.text


def test_doctor_and_admin_accounts_can_login(client, doctor_id, admin_id):
    response = login(client, "doctor@example.com", DOCTOR_PASSWORD)
    assert response.status_code == 303
    assert client.get("/doctor").status_code == 200

    client.post("/auth/logout", data={"csrf_token": csrf_of(client.get("/doctor").text)})
    response = login(client, "admin@example.com", ADMIN_PASSWORD)
    assert response.status_code == 303
    assert client.get("/admin").status_code == 200


def test_login_requires_csrf(client, patient_id):
    response = client.post(
        "/auth/login",
        data={"email": "patient@example.com", "password": PATIENT_PASSWORD},
    )
    assert response.status_code == 403


def test_doctor_cannot_open_patient_cabinet(client, doctor_id):
    login(client, "doctor@example.com", DOCTOR_PASSWORD)
    response = client.get("/cabinet")
    assert response.status_code == 303
    assert response.headers["location"] == "/doctor"
