"""Регистрация, аутентификация и управление пользователями."""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timedelta

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.clock import utcnow
from app.config import Settings
from app.models import DoctorProfile, PatientProfile, Role, User
from app.security.passwords import (
    dummy_verify,
    hash_password,
    needs_rehash,
    validate_password_strength,
    verify_password,
)

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[A-Za-z]{2,}$")
NAME_MIN, NAME_MAX = 2, 120


class AuthError(ValueError):
    """Ошибка бизнес-правил аутентификации (сообщение показывается пользователю)."""


@dataclass(frozen=True, slots=True)
class AuthResult:
    user: User | None
    reason: str  # ok | invalid | locked | inactive
    locked_until: datetime | None = None


def normalize_email(email: str | None) -> str:
    return (email or "").strip().lower()


def get_user_by_email(db: Session, email: str) -> User | None:
    return db.scalar(select(User).where(User.email == normalize_email(email)))


def get_user(db: Session, user_id: int) -> User | None:
    return db.get(User, user_id)


def validate_registration(
    *, email: str, password: str, full_name: str, policy_number: str | None = None
) -> list[str]:
    errors: list[str] = []
    if not EMAIL_RE.match(normalize_email(email)):
        errors.append("Укажите корректный адрес электронной почты.")
    if not (NAME_MIN <= len(full_name.strip()) <= NAME_MAX):
        errors.append("ФИО должно содержать от 2 до 120 символов.")
    errors.extend(validate_password_strength(password))
    if policy_number and not re.fullmatch(r"[0-9\s-]{6,32}", policy_number.strip()):
        errors.append("Номер полиса может содержать цифры, пробелы и дефисы.")
    return errors


def create_user(
    db: Session,
    settings: Settings,
    *,
    email: str,
    password: str,
    full_name: str,
    role: Role = Role.PATIENT,
    birth_date=None,
    sex: str | None = None,
    policy_number: str | None = None,
    phone: str | None = None,
    specialization: str | None = None,
    department: str | None = None,
) -> User:
    """Создаёт пользователя с профилем. Пароль проверяется по политике."""
    email_normalized = normalize_email(email)
    if not EMAIL_RE.match(email_normalized):
        raise AuthError("Укажите корректный адрес электронной почты.")
    if not (NAME_MIN <= len(full_name.strip()) <= NAME_MAX):
        raise AuthError("ФИО должно содержать от 2 до 120 символов.")
    password_errors = validate_password_strength(password)
    if password_errors:
        raise AuthError(" ".join(password_errors))
    if get_user_by_email(db, email_normalized) is not None:
        raise AuthError("Пользователь с таким e-mail уже зарегистрирован.")

    user = User(
        email=email_normalized,
        password_hash=hash_password(password, iterations=settings.pbkdf2_iterations),
        full_name=full_name.strip(),
        role=role,
        is_active=True,
    )
    db.add(user)
    db.flush()

    if role is Role.PATIENT:
        user.patient_profile = PatientProfile(
            birth_date=birth_date,
            sex=sex,
            policy_number=(policy_number or "").strip() or None,
            phone=(phone or "").strip() or None,
        )
    elif role is Role.DOCTOR:
        user.doctor_profile = DoctorProfile(
            specialization=(specialization or "").strip(),
            department=(department or "").strip(),
        )

    db.commit()
    return user


def authenticate(
    db: Session, settings: Settings, *, email: str, password: str
) -> AuthResult:
    """Проверяет учётные данные с блокировкой после серии неудач."""
    email_normalized = normalize_email(email)
    user = db.scalar(select(User).where(User.email == email_normalized))
    now = utcnow()

    if user is None:
        # Тратим столько же времени, сколько на реальную проверку.
        dummy_verify(password, iterations=settings.pbkdf2_iterations)
        return AuthResult(None, "invalid")

    if user.locked_until is not None and user.locked_until > now:
        return AuthResult(None, "locked", user.locked_until)

    lock_window = timedelta(minutes=settings.login_lock_minutes)
    if user.last_failed_at is not None and now - user.last_failed_at > lock_window:
        user.failed_attempts = 0

    if not verify_password(password, user.password_hash):
        user.failed_attempts += 1
        user.last_failed_at = now
        locked_until = None
        if user.failed_attempts >= settings.login_max_attempts:
            locked_until = now + lock_window
            user.locked_until = locked_until
            user.failed_attempts = 0
        db.commit()
        return AuthResult(None, "locked" if locked_until else "invalid", locked_until)

    if not user.is_active:
        return AuthResult(None, "inactive")

    if needs_rehash(user.password_hash, iterations=settings.pbkdf2_iterations):
        user.password_hash = hash_password(
            password, iterations=settings.pbkdf2_iterations
        )

    user.failed_attempts = 0
    user.last_failed_at = None
    user.locked_until = None
    user.last_login_at = now
    db.commit()
    return AuthResult(user, "ok")


def set_password(
    db: Session, settings: Settings, user: User, new_password: str
) -> None:
    errors = validate_password_strength(new_password)
    if errors:
        raise AuthError(" ".join(errors))
    user.password_hash = hash_password(
        new_password, iterations=settings.pbkdf2_iterations
    )
    db.commit()


def set_user_active(db: Session, user: User, active: bool) -> None:
    user.is_active = active
    db.commit()


def count_users(db: Session) -> dict[str, int]:
    rows = db.execute(select(User.role, func.count(User.id)).group_by(User.role))
    counts = {role.value: 0 for role in Role}
    for role, count in rows:
        counts[role.value if hasattr(role, "value") else str(role)] = count
    counts["total"] = sum(counts[role.value] for role in Role)
    return counts
