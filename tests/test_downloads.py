"""Тесты одноразовых ссылок на скачивание PDF."""

from __future__ import annotations

import re
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta

from sqlalchemy import select

from app.clock import utcnow
from app.db import make_session_factory
from app.models import AuditEvent, DownloadToken, Report, User
from app.security.tokens import sha256_hex
from app.services.downloads import consume_download_token, issue_download_token
from tests.conftest import PATIENT_PASSWORD, csrf_of, login


def _issue_link(client, public_id: str) -> str:
    page = client.get(f"/cabinet/orders/{public_id}")
    token = csrf_of(page.text)
    response = client.post(f"/reports/{public_id}/link", data={"csrf_token": token})
    assert response.status_code == 303
    assert response.headers["location"] == "/download-link"

    link_page = client.get("/download-link")
    assert link_page.status_code == 200
    assert "Одноразовая ссылка готова" in link_page.text
    match = re.search(r'href="(/d/[^"]+)"', link_page.text)
    assert match is not None
    return match.group(1)


def test_one_time_link_downloads_once(client, released_order, session_factory):
    public_id, report_id = released_order
    login(client, "patient@example.com", PATIENT_PASSWORD)
    link = _issue_link(client, public_id)

    response = client.get(link)
    assert response.status_code == 200
    assert response.headers["content-type"] == "application/pdf"
    assert "attachment" in response.headers["content-disposition"]
    assert response.headers["cache-control"].startswith("no-store")
    assert response.content.startswith(b"%PDF-")

    second = client.get(link)
    assert second.status_code == 410
    assert "уже использована" in second.text

    token_value = link.rsplit("/", 1)[-1]
    with session_factory() as db:
        row = db.scalar(
            select(DownloadToken).where(DownloadToken.token_hash == sha256_hex(token_value))
        )
        assert row is not None
        assert row.used_at is not None
        assert row.used_ip is not None
        actions = list(db.scalars(select(AuditEvent.action)))
    assert "download.success" in actions
    assert "download.reused" in actions


def test_token_is_stored_only_as_hash(client, released_order, session_factory):
    public_id, report_id = released_order
    login(client, "patient@example.com", PATIENT_PASSWORD)
    link = _issue_link(client, public_id)
    token_value = link.rsplit("/", 1)[-1]

    with session_factory() as db:
        rows = list(db.scalars(select(DownloadToken)))
    assert rows
    assert all(row.token_hash != token_value for row in rows)
    assert any(row.token_hash == sha256_hex(token_value) for row in rows)
    # Токен не хранится ни в открытом виде, ни в кэше сессии.
    assert not any(token_value in (row.user_agent or "") for row in rows)


def test_expired_link_is_rejected(client, app, settings, released_order, patient_id, session_factory):
    public_id, report_id = released_order
    login(client, "patient@example.com", PATIENT_PASSWORD)
    link = _issue_link(client, public_id)

    with session_factory() as db:
        row = db.scalar(
            select(DownloadToken).where(
                DownloadToken.token_hash == sha256_hex(link.rsplit("/", 1)[-1])
            )
        )
        row.expires_at = utcnow() - timedelta(seconds=1)
        db.commit()

    response = client.get(link)
    assert response.status_code == 410
    assert "истёк" in response.text


def test_link_is_bound_to_issuing_user(client, app, released_order, user_factory):
    public_id, report_id = released_order
    login(client, "patient@example.com", PATIENT_PASSWORD)
    link = _issue_link(client, public_id)

    user_factory("intruder@example.com", full_name="Посторонний Пользователь")
    login(client, "intruder@example.com", PATIENT_PASSWORD)
    forbidden = client.get(link)
    assert forbidden.status_code == 403
    assert "другого пользователя" in forbidden.text

    # Токен не был израсходован чужой попыткой.
    login(client, "patient@example.com", PATIENT_PASSWORD)
    assert client.get(link).status_code == 200


def test_anonymous_link_visit_redirects_without_consuming(
    client, released_order
):
    public_id, _report_id = released_order
    login(client, "patient@example.com", PATIENT_PASSWORD)
    link = _issue_link(client, public_id)
    client.post(
        "/auth/logout", data={"csrf_token": csrf_of(client.get("/cabinet").text)}
    )

    redirect = client.get(link)
    assert redirect.status_code == 303
    assert redirect.headers["location"].startswith("/auth/login")

    login(client, "patient@example.com", PATIENT_PASSWORD)
    assert client.get(link).status_code == 200


def test_concurrent_consumption_allows_exactly_one(app, settings, patient_id, released_order):
    _public_id, report_id = released_order
    factory = make_session_factory(app.state.engine)

    with factory() as db:
        report = db.get(Report, report_id)
        user = db.get(User, patient_id)
        issued = issue_download_token(db, settings, report=report, user=user)

    token = issued.token

    def _consume(_index: int) -> str:
        with factory() as db:
            user = db.get(User, patient_id)
            return consume_download_token(db, settings, token=token, user=user).status

    with ThreadPoolExecutor(max_workers=12) as pool:
        statuses = list(pool.map(_consume, range(12)))

    assert statuses.count("ok") == 1
    assert statuses.count("used") == 11
    with factory() as db:
        row = db.scalar(
            select(DownloadToken).where(DownloadToken.token_hash == sha256_hex(token))
        )
        assert row.used_at is not None


def test_cannot_create_link_for_foreign_order(client, user_factory, doctor_id, catalog, patient_id):
    other_patient = user_factory("stranger@example.com", full_name="Чужой Пациент")
    from tests.conftest import create_released_report

    public_id, _ = create_released_report(
        client.app,
        client.app.state.settings,
        patient_id=other_patient,
        doctor_id=doctor_id,
        test_ids=catalog,
    )
    login(client, "patient@example.com", PATIENT_PASSWORD)
    token = csrf_of(client.get("/cabinet").text)
    response = client.post(f"/reports/{public_id}/link", data={"csrf_token": token})
    assert response.status_code == 404


def test_link_page_disappears_after_download(client, released_order):
    public_id, _report_id = released_order
    login(client, "patient@example.com", PATIENT_PASSWORD)
    link = _issue_link(client, public_id)
    assert client.get(link).status_code == 200

    page = client.get("/download-link")
    assert page.status_code == 303
    assert page.headers["location"] == "/cabinet"
