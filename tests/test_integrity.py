"""Тесты контроля целостности PDF и проверки подлинности."""

from __future__ import annotations

import hashlib
from io import BytesIO

from pypdf import PdfReader
from sqlalchemy import select

from app.models import AuditEvent, Report
from app.security import integrity
from app.services.reports import check_report_file, read_report_bytes
from tests.conftest import PATIENT_PASSWORD, csrf_of, login


def _report(app, report_id: str) -> Report:
    with app.state.session_factory() as db:
        report = db.get(Report, report_id)
        assert report is not None
        return report


def test_released_pdf_has_valid_hash_and_signature(app, settings, released_order):
    _public_id, report_id = released_order
    report = _report(app, report_id)
    path = settings.reports_dir / report.stored_name

    assert path.is_file()
    data = path.read_bytes()
    assert data.startswith(b"%PDF-")
    assert hashlib.sha256(data).hexdigest() == report.sha256
    assert len(data) == report.size_bytes
    assert report.hmac_signature

    result = check_report_file(settings, app.state.integrity_key, report)
    assert result.ok, result.message
    assert result.signature_ok is True
    assert result.actual_sha256 == report.sha256


def test_pdf_contains_patient_and_results(app, settings, released_order):
    _public_id, report_id = released_order
    report = _report(app, report_id)
    data = (settings.reports_dir / report.stored_name).read_bytes()

    reader = PdfReader(BytesIO(data))
    text = "\n".join(page.extract_text() or "" for page in reader.pages)
    assert "Иванов Иван Иванович" in text
    assert "Гемоглобин" in text
    assert "Глюкоза" in text
    assert "Показатели в пределах нормы" in text
    assert report.verification_code in text
    assert report.id in text


def test_tampered_file_is_detected(app, settings, released_order):
    _public_id, report_id = released_order
    report = _report(app, report_id)
    path = settings.reports_dir / report.stored_name
    path.write_bytes(path.read_bytes() + b"\n% malicious payload\n")

    result = check_report_file(settings, app.state.integrity_key, report)
    assert result.status == integrity.STATUS_HASH_MISMATCH
    assert not result.ok
    assert result.actual_sha256 != report.sha256


def test_tampered_database_hash_breaks_signature(app, settings, released_order, session_factory):
    _public_id, report_id = released_order
    with session_factory() as db:
        report = db.get(Report, report_id)
        report.sha256 = "0" * 64
        db.commit()

    report = _report(app, report_id)
    result = check_report_file(settings, app.state.integrity_key, report)
    assert result.status == integrity.STATUS_SIGNATURE_INVALID


def test_missing_file_is_detected(app, settings, released_order):
    _public_id, report_id = released_order
    report = _report(app, report_id)
    (settings.reports_dir / report.stored_name).unlink()

    result = check_report_file(settings, app.state.integrity_key, report)
    assert result.status == integrity.STATUS_FILE_MISSING


def test_tampered_pdf_is_not_served(client, app, settings, released_order):
    public_id, report_id = released_order
    report = _report(app, report_id)
    path = settings.reports_dir / report.stored_name
    path.write_bytes(path.read_bytes().replace(b"%PDF-1.4", b"%PDF-1.7", 1))

    login(client, "patient@example.com", PATIENT_PASSWORD)
    token = csrf_of(client.get(f"/cabinet/orders/{public_id}").text)
    client.post(f"/reports/{public_id}/link", data={"csrf_token": token})
    page = client.get("/download-link")
    import re

    link = re.search(r'href="(/d/[^"]+)"', page.text).group(1)

    response = client.get(link)
    assert response.status_code == 409
    assert "Целостность документа нарушена" in response.text

    with app.state.session_factory() as db:
        actions = list(db.scalars(select(AuditEvent.action)))
    assert "report.integrity.failed" in actions


def test_read_report_bytes_returns_verified_content(app, settings, released_order):
    _public_id, report_id = released_order
    report = _report(app, report_id)
    data, result = read_report_bytes(settings, app.state.integrity_key, report)
    assert result.ok
    assert data == (settings.reports_dir / report.stored_name).read_bytes()


def test_verification_code_roundtrip(app, settings, released_order):
    _public_id, report_id = released_order
    report = _report(app, report_id)
    key = app.state.integrity_key

    from app.clock import iso_utc

    created = iso_utc(report.created_at)
    code = integrity.make_verification_code(key, report_id=report.id, created_at=created)
    assert code == report.verification_code
    assert integrity.verify_document_code(
        key, report_id=report.id, created_at=created, code=code.lower()
    )
    assert not integrity.verify_document_code(
        key, report_id=report.id, created_at=created, code="AAAA-BBBB-CCCCC"
    )


def test_public_verification_page(client, app, released_order):
    _public_id, report_id = released_order
    report = _report(app, report_id)

    page = client.get("/verify")
    token = csrf_of(page.text)
    response = client.post(
        "/verify",
        data={
            "document_id": report.id,
            "code": report.verification_code,
            "csrf_token": token,
        },
    )
    assert response.status_code == 200
    assert "Документ подлинный" in response.text
    assert "Номер заказа" in response.text
    assert "Иванов" not in response.text  # персональные данные не раскрываются

    bad = client.post(
        "/verify",
        data={
            "document_id": report.id,
            "code": "AAAA-BBBB-CCCCC",
            "csrf_token": token,
        },
    )
    assert bad.status_code == 400
    assert "не пройдена" in bad.text

    unknown = client.post(
        "/verify",
        data={
            "document_id": "f" * 32,
            "code": report.verification_code,
            "csrf_token": token,
        },
    )
    assert unknown.status_code == 400


def test_pdf_is_paginated_with_footer(app, settings):
    from datetime import date, datetime

    from app.pdf.report import PdfReportData, PdfTestRow, render_report_pdf

    rows = tuple(
        PdfTestRow(
            name=f"Показатель {index}",
            value="5.0",
            unit="ммоль/л",
            reference="3.9 – 5.5",
            flag="normal",
        )
        for index in range(1, 41)
    )
    data = PdfReportData(
        report_id="b" * 32,
        order_public_id="ORD-2026-BBBBBBBB",
        issued_at=datetime(2026, 1, 15, 9, 0),
        patient_name="Тестов Тест Тестович",
        patient_birth=date(1980, 1, 1),
        patient_sex="m",
        policy_number=None,
        doctor_name="Врач Врачович",
        doctor_specialization="Врач КЛД",
        tests=rows,
        conclusion="Длинное заключение. " * 40,
        verification_code="ABCD-EFGH-JKLMN",
        lab_name=settings.lab_name,
        lab_address=settings.lab_address,
        lab_phone=settings.lab_phone,
        lab_email=settings.lab_email,
    )
    pdf = render_report_pdf(data, settings.fonts_dir)
    reader = PdfReader(BytesIO(pdf))
    assert len(reader.pages) >= 2
    for page in reader.pages:
        text = page.extract_text() or ""
        assert "ABCD-EFGH-JKLMN" in text
        assert "стр." in text


def test_admin_integrity_page_shows_violation(client, app, settings, released_order, admin_id):
    _public_id, report_id = released_order
    report = _report(app, report_id)
    path = settings.reports_dir / report.stored_name
    path.write_bytes(path.read_bytes() + b"tamper")

    login(client, "admin@example.com", "Admin#2026")
    response = client.get("/admin/integrity")
    assert response.status_code == 200
    assert "нарушение" in response.text

    token = csrf_of(response.text)
    run = client.post("/admin/integrity/run", data={"csrf_token": token})
    assert run.status_code == 303
    with app.state.session_factory() as db:
        assert any(
            event.severity.value == "critical"
            for event in db.scalars(select(AuditEvent))
        )
