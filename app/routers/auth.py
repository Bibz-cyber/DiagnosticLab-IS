"""Маршруты входа, регистрации и выхода."""

from __future__ import annotations

from datetime import date, timedelta

from fastapi import APIRouter, Depends, Request
from fastapi.responses import RedirectResponse
from sqlalchemy.orm import Session

from app.clock import utcnow
from app.config import Settings
from app.deps import (
    clear_session_cookie,
    client_ip,
    current_user,
    get_audit,
    get_db,
    get_settings,
    render,
    require_user,
    role_home,
    safe_next_url,
    set_session_cookie,
    user_agent,
)
from app.formutils import form_text
from app.models import Severity
from app.security.audit import Actions, AuditLogger
from app.services import auth as auth_service
from app.services.sessions import (
    destroy_session,
    load_session_row,
    rotate_session,
    set_flash,
)

router = APIRouter(prefix="/auth", tags=["auth"])

LOGIN_WINDOW_SECONDS = 60
LOGIN_LIMIT = 10
REGISTER_WINDOW_SECONDS = 600
REGISTER_LIMIT = 5


def _short_name(full_name: str) -> str:
    parts = full_name.split()
    if len(parts) >= 2:
        return f"{parts[1]} {parts[0][:1]}."
    return full_name


def _login_page(
    request: Request,
    db: Session,
    *,
    email: str = "",
    next_url: str = "/",
    error: str | None = None,
    notice: str | None = None,
    status_code: int = 200,
):
    return render(
        request,
        "auth/login.html",
        db=db,
        email=email,
        next_url=next_url,
        error=error,
        notice=notice,
        status_code=status_code,
    )


@router.get("/login")
def login_form(
    request: Request,
    next: str = "/",
    logged_out: int = 0,
    db: Session = Depends(get_db),
):
    user = current_user(request)
    if user is not None:
        return RedirectResponse(role_home(user), status_code=303)
    notice = "Вы вышли из системы." if logged_out else None
    return _login_page(
        request, db, next_url=safe_next_url(next), notice=notice, status_code=200
    )


@router.post("/login")
async def login_submit(
    request: Request,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    audit: AuditLogger = Depends(get_audit),
):
    from app.deps import enforce_rate_limit

    form = await request.form()
    email = form_text(form, "email", limit=255)
    password = form_text(form, "password", limit=256)
    next_url = safe_next_url(form_text(form, "next", limit=500) or "/")

    enforce_rate_limit(
        request,
        f"login:{client_ip(request)}",
        limit=LOGIN_LIMIT,
        window_seconds=LOGIN_WINDOW_SECONDS,
    )

    result = auth_service.authenticate(db, settings, email=email, password=password)

    if result.reason == "ok" and result.user is not None:
        old_session = load_session_row(db, request.state.session_id)
        session, token = rotate_session(
            db,
            settings,
            old_session,
            user=result.user,
            ip=client_ip(request),
            user_agent=user_agent(request),
        )
        audit.record(
            Actions.LOGIN_SUCCESS,
            actor=result.user,
            ip=client_ip(request),
            user_agent=user_agent(request),
        )
        set_flash(
            db,
            session.id,
            kind="success",
            message=f"Здравствуйте, {_short_name(result.user.full_name)}!",
        )
        response = RedirectResponse(
            next_url if next_url not in {"", "/"} else role_home(result.user),
            status_code=303,
        )
        set_session_cookie(response, settings, token)
        return response

    audit.record(
        Actions.LOGIN_FAILED,
        severity=Severity.WARNING,
        actor_email=email,
        ip=client_ip(request),
        user_agent=user_agent(request),
        details={
            "reason": result.reason,
            "locked_until": result.locked_until,
        },
    )

    if result.reason == "locked":
        until = ""
        if result.locked_until is not None:
            from app.clock import format_datetime

            until = " Повторите попытку после " + format_datetime(
                result.locked_until, settings.timezone
            )
        error = (
            "Слишком много неудачных попыток входа. Учётная запись временно "
            "заблокирована." + until
        )
    elif result.reason == "inactive":
        error = "Учётная запись заблокирована администратором."
    else:
        error = "Неверный e-mail или пароль."

    return _login_page(
        request,
        db,
        email=email,
        next_url=next_url,
        error=error,
        status_code=401,
    )


def _register_values(form) -> dict[str, str]:
    return {
        "full_name": form_text(form, "full_name", limit=120),
        "email": form_text(form, "email", limit=255),
        "birth_date": form_text(form, "birth_date", limit=10),
        "sex": form_text(form, "sex", limit=1),
        "policy_number": form_text(form, "policy_number", limit=32),
        "phone": form_text(form, "phone", limit=32),
    }


@router.get("/register")
def register_form(request: Request, db: Session = Depends(get_db)):
    if current_user(request) is not None:
        return RedirectResponse(role_home(current_user(request)), status_code=303)
    return render(
        request,
        "auth/register.html",
        db=db,
        values={},
        errors=[],
        status_code=200,
    )


@router.post("/register")
async def register_submit(
    request: Request,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    audit: AuditLogger = Depends(get_audit),
):
    from app.deps import enforce_rate_limit

    form = await request.form()
    values = _register_values(form)
    password = form_text(form, "password", limit=256)
    password_confirm = form_text(form, "password_confirm", limit=256)

    enforce_rate_limit(
        request,
        f"register:{client_ip(request)}",
        limit=REGISTER_LIMIT,
        window_seconds=REGISTER_WINDOW_SECONDS,
    )

    errors = auth_service.validate_registration(
        email=values["email"],
        password=password,
        full_name=values["full_name"],
        policy_number=values["policy_number"] or None,
    )
    if password != password_confirm:
        errors.append("Пароли не совпадают.")

    birth_date: date | None = None
    if values["birth_date"]:
        try:
            birth_date = date.fromisoformat(values["birth_date"])
        except ValueError:
            errors.append("Укажите дату рождения в формате ГГГГ-ММ-ДД.")
        else:
            today = utcnow().date()
            if birth_date >= today:
                errors.append("Дата рождения должна быть в прошлом.")
            elif birth_date < today - timedelta(days=120 * 365):
                errors.append("Проверьте дату рождения.")

    sex = values["sex"] if values["sex"] in {"m", "f"} else None

    if errors:
        return render(
            request,
            "auth/register.html",
            db=db,
            values=values,
            errors=errors,
            status_code=400,
        )

    try:
        user = auth_service.create_user(
            db,
            settings,
            email=values["email"],
            password=password,
            full_name=values["full_name"],
            birth_date=birth_date,
            sex=sex,
            policy_number=values["policy_number"] or None,
            phone=values["phone"] or None,
        )
    except auth_service.AuthError as exc:
        return render(
            request,
            "auth/register.html",
            db=db,
            values=values,
            errors=[str(exc)],
            status_code=400,
        )

    old_session = load_session_row(db, request.state.session_id)
    session, token = rotate_session(
        db,
        settings,
        old_session,
        user=user,
        ip=client_ip(request),
        user_agent=user_agent(request),
    )
    audit.record(
        Actions.REGISTER,
        actor=user,
        ip=client_ip(request),
        user_agent=user_agent(request),
    )
    set_flash(
        db,
        session.id,
        kind="success",
        message="Регистрация завершена. Добро пожаловать в личный кабинет!",
    )
    response = RedirectResponse("/cabinet", status_code=303)
    set_session_cookie(response, settings, token)
    return response


@router.post("/logout")
def logout(
    request: Request,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    audit: AuditLogger = Depends(get_audit),
):
    user = require_user(request)
    audit.record(
        Actions.LOGOUT,
        actor=user,
        ip=client_ip(request),
        user_agent=user_agent(request),
    )
    destroy_session(db, request.state.session_id)
    response = RedirectResponse("/auth/login?logged_out=1", status_code=303)
    clear_session_cookie(response, settings)
    return response
