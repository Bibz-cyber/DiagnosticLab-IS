"""Публичные страницы: главная, описание мер безопасности, health-check."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse, RedirectResponse
from sqlalchemy.orm import Session

from app.deps import current_user, get_db, render, role_home

router = APIRouter(tags=["pages"])


@router.get("/")
def index(request: Request, db: Session = Depends(get_db)):
    user = current_user(request)
    if user is not None:
        return RedirectResponse(role_home(user), status_code=303)
    return render(request, "index.html", db=db)


@router.get("/security")
def security_overview(request: Request, db: Session = Depends(get_db)):
    return render(request, "security.html", db=db)


@router.get("/healthz")
def healthz() -> JSONResponse:
    return JSONResponse({"status": "ok"})
