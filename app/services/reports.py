"""Выпуск PDF-отчётов, контроль их целостности и проверка подлинности."""

from __future__ import annotations

import hashlib
import os
import secrets
import uuid
from datetime import datetime
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from app.clock import iso_utc, utcnow
from app.config import Settings
from app.models import Order, OrderStatus, Report, User
from app.pdf.report import PdfReportData, PdfTestRow, render_report_pdf
from app.security import integrity
from app.security.integrity import IntegrityResult
from app.services.orders import OrderError, validate_for_release


def _path_for_stored_name(settings: Settings, stored_name: str) -> Path:
    root = settings.reports_dir.resolve()
    path = (root / stored_name).resolve()
    if not path.is_relative_to(root):
        raise ValueError("Некорректный путь к файлу отчёта")
    return path


def report_path(settings: Settings, report: Report) -> Path:
    """Путь к файлу отчёта с защитой от выхода за каталог хранения."""
    return _path_for_stored_name(settings, report.stored_name)


def build_pdf_data(
    order: Order,
    *,
    report_id: str,
    issued_at: datetime,
    verification_code: str,
    settings: Settings,
) -> PdfReportData:
    patient = order.patient
    profile = patient.patient_profile if patient else None
    doctor = order.doctor
    doctor_profile = doctor.doctor_profile if doctor else None
    tests = tuple(
        PdfTestRow(
            name=item.name,
            value=item.value_display,
            unit=item.unit or "",
            reference=item.reference_display,
            flag=item.flag,
        )
        for item in order.items
    )
    return PdfReportData(
        report_id=report_id,
        order_public_id=order.public_id,
        issued_at=issued_at,
        patient_name=patient.full_name if patient else "—",
        patient_birth=profile.birth_date if profile else None,
        patient_sex=profile.sex if profile else None,
        policy_number=profile.policy_number if profile else None,
        doctor_name=doctor.full_name if doctor else "—",
        doctor_specialization=(
            doctor_profile.specialization if doctor_profile else ""
        ),
        tests=tests,
        conclusion=order.conclusion,
        verification_code=verification_code,
        lab_name=settings.lab_name,
        lab_address=settings.lab_address,
        lab_phone=settings.lab_phone,
        lab_email=settings.lab_email,
    )


def _atomic_write(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_name(f".{path.name}.{secrets.token_hex(6)}.tmp")
    try:
        with temp.open("wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp, path)
    finally:
        if temp.exists():
            temp.unlink(missing_ok=True)


def release_order(
    db: Session,
    settings: Settings,
    key: bytes,
    order: Order,
    *,
    actor: User | None,
) -> Report:
    """Формирует PDF, фиксирует хеш и HMAC-подпись, переводит заказ в released."""
    if order.status is OrderStatus.RELEASED or order.report is not None:
        raise OrderError("Протокол по этому заказу уже выпущен.")
    if order.status is OrderStatus.CANCELLED:
        raise OrderError("Заказ отменён.")
    errors = validate_for_release(order)
    if errors:
        raise OrderError(" ".join(errors))

    report_id = uuid.uuid4().hex
    issued_at = utcnow()
    created_iso = iso_utc(issued_at)
    verification_code = integrity.make_verification_code(
        key, report_id=report_id, created_at=created_iso
    )

    data = build_pdf_data(
        order,
        report_id=report_id,
        issued_at=issued_at,
        verification_code=verification_code,
        settings=settings,
    )
    pdf_bytes = render_report_pdf(data, settings.fonts_dir)

    stored_name = f"{report_id}.pdf"
    path = _path_for_stored_name(settings, stored_name)
    _atomic_write(path, pdf_bytes)

    sha256_actual, size = integrity.compute_sha256_file(path)
    # Дополнительный контроль: то, что записалось на диск, совпадает
    # с тем, что мы отдали в подпись.
    if hashlib.sha256(pdf_bytes).hexdigest() != sha256_actual:
        path.unlink(missing_ok=True)
        raise OrderError("Ошибка записи PDF-файла, повторите выпуск протокола.")

    signature = integrity.sign_report(
        key, report_id=report_id, sha256=sha256_actual, created_at=created_iso
    )

    report = Report(
        id=report_id,
        order_id=order.id,
        filename=f"Protocol_{order.public_id}.pdf",
        stored_name=stored_name,
        sha256=sha256_actual,
        hmac_signature=signature,
        size_bytes=size,
        verification_code=verification_code,
        created_at=issued_at,
        created_by=actor.id if actor else None,
        last_checked_at=issued_at,
        last_check_ok=True,
    )
    order.status = OrderStatus.RELEASED
    order.released_at = issued_at
    db.add(report)
    try:
        db.commit()
    except Exception:
        db.rollback()
        path.unlink(missing_ok=True)
        raise
    return report


def read_report_bytes(
    settings: Settings, key: bytes, report: Report
) -> tuple[bytes | None, IntegrityResult]:
    """Читает файл и проверяет ровно те байты, которые будут отданы клиенту.

    Проверка «на лету» исключает гонку между проверкой и скачиванием.
    """
    created_iso = iso_utc(report.created_at)
    signature_ok = integrity.verify_report_signature(
        key,
        report_id=report.id,
        sha256=report.sha256,
        created_at=created_iso,
        signature=report.hmac_signature,
    )
    try:
        data = report_path(settings, report).read_bytes()
    except FileNotFoundError:
        return None, IntegrityResult(
            integrity.STATUS_FILE_MISSING,
            stored_sha256=report.sha256,
            signature_ok=signature_ok,
        )
    except OSError:
        return None, IntegrityResult(
            integrity.STATUS_READ_ERROR,
            stored_sha256=report.sha256,
            signature_ok=signature_ok,
        )

    actual = hashlib.sha256(data).hexdigest()
    if not signature_ok:
        status = integrity.STATUS_SIGNATURE_INVALID
    elif actual != report.sha256:
        status = integrity.STATUS_HASH_MISMATCH
    elif report.size_bytes != len(data):
        status = integrity.STATUS_SIZE_MISMATCH
    else:
        status = integrity.STATUS_OK

    return data, IntegrityResult(
        status,
        stored_sha256=report.sha256,
        actual_sha256=actual,
        actual_size=len(data),
        signature_ok=signature_ok,
        size_ok=report.size_bytes == len(data),
    )


def check_report_file(
    settings: Settings, key: bytes, report: Report
) -> IntegrityResult:
    return integrity.check_integrity(
        key,
        report_id=report.id,
        stored_sha256=report.sha256,
        signature=report.hmac_signature,
        created_at=report.created_at,
        path=report_path(settings, report),
        expected_size=report.size_bytes,
    )


def record_check(db: Session, report: Report, result: IntegrityResult) -> None:
    report.last_checked_at = utcnow()
    report.last_check_ok = result.ok
    db.commit()


def get_report_by_id(db: Session, report_id: str) -> Report | None:
    return db.scalar(
        select(Report)
        .where(Report.id == report_id)
        .options(selectinload(Report.order).selectinload(Order.patient))
    )


def get_report_by_order(db: Session, order: Order) -> Report | None:
    return db.scalar(select(Report).where(Report.order_id == order.id))


def list_reports(db: Session, *, limit: int | None = 500) -> list[Report]:
    stmt = (
        select(Report)
        .options(selectinload(Report.order).selectinload(Order.patient))
        .order_by(Report.created_at.desc())
    )
    if limit:
        stmt = stmt.limit(limit)
    return list(db.scalars(stmt))


def verify_document_code(
    db: Session, key: bytes, *, document_id: str, code: str
) -> tuple[str, Report | None]:
    """Проверка подлинности по номеру документа и коду из PDF.

    Возвращает статус: ok | not_found | invalid_code.
    """
    document_id = (document_id or "").strip().lower()
    if len(document_id) != 32 or any(ch not in "0123456789abcdef" for ch in document_id):
        return "not_found", None
    report = db.get(Report, document_id)
    if report is None:
        return "not_found", None
    if not integrity.verify_document_code(
        key,
        report_id=report.id,
        created_at=iso_utc(report.created_at),
        code=code,
    ):
        return "invalid_code", None
    return "ok", report
