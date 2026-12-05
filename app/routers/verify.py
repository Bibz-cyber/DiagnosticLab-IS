"""Публичная проверка подлинности PDF-документа по коду из колонтитула."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Request
from sqlalchemy.orm import Session

from app.deps import (
    client_ip,
    enforce_rate_limit,
    get_audit,
    get_db,
    render,
    user_agent,
)
from app.formutils import form_text
from app.models import Severity
from app.security.audit import Actions, AuditLogger
from app.services.reports import verify_document_code

router = APIRouter(tags=["verify"])

VERIFY_RATE_LIMIT = 10
VERIFY_RATE_WINDOW = 60


@router.get("/verify")
def verify_form(request: Request, db: Session = Depends(get_db)):
    return render(
        request,
        "verify.html",
        db=db,
        result=None,
        document_id="",
        code="",
    )


@router.post("/verify")
async def verify_submit(
    request: Request,
    db: Session = Depends(get_db),
    audit: AuditLogger = Depends(get_audit),
):
    enforce_rate_limit(
        request,
        f"verify:{client_ip(request)}",
        limit=VERIFY_RATE_LIMIT,
        window_seconds=VERIFY_RATE_WINDOW,
    )
    form = await request.form()
    document_id = form_text(form, "document_id", limit=64)
    code = form_text(form, "code", limit=32)

    status, report = verify_document_code(
        db, request.app.state.integrity_key, document_id=document_id, code=code
    )
    audit.record(
        Actions.VERIFY_OK if status == "ok" else Actions.VERIFY_FAILED,
        severity=Severity.INFO if status == "ok" else Severity.WARNING,
        ip=client_ip(request),
        user_agent=user_agent(request),
        object_type="report",
        object_id=document_id.lower(),
        details={"status": status},
    )
    return render(
        request,
        "verify.html",
        db=db,
        result=status,
        report=report,
        document_id=document_id,
        code=code,
        status_code=200 if status == "ok" else 400,
    )
