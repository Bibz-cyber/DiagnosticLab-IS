"""Хеширование паролей.

Используется PBKDF2-HMAC-SHA256 с индивидуальной солью и большим числом
итераций (OWASP Password Storage Cheat Sheet). Формат хранения:

    pbkdf2_sha256$<iterations>$<base64(salt)>$<base64(digest)>

Параметры хранятся вместе с хешем, что позволяет со временем увеличивать
число итераций и прозрачно перехешировать пароль при успешном входе.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets

ALGORITHM = "pbkdf2_sha256"
DEFAULT_ITERATIONS = 600_000
SALT_BYTES = 16
MIN_ITERATIONS = 10_000

# Небольшой список самых распространённых паролей: полноценные проверки
# делаются по словарю (например, SecLists), здесь — демонстрация подхода.
COMMON_PASSWORDS = {
    "password",
    "password1",
    "password123",
    "qwerty123",
    "1234567890",
    "123456789",
    "admin12345",
    "letmein123",
    "welcome123",
    "iloveyou1",
    "qwertyuiop",
    "superpass",
}


def _b64encode(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


def _b64decode(value: str) -> bytes:
    return base64.b64decode(value.encode("ascii"), validate=True)


def hash_password(password: str, *, iterations: int = DEFAULT_ITERATIONS) -> str:
    if not password:
        raise ValueError("Пустой пароль не допускается")
    if iterations < MIN_ITERATIONS:  # защита от случайного «ускорения» в проде
        iterations = MIN_ITERATIONS
    salt = secrets.token_bytes(SALT_BYTES)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return f"{ALGORITHM}${iterations}${_b64encode(salt)}${_b64encode(digest)}"


def verify_password(password: str, encoded: str | None) -> bool:
    """Проверка пароля в постоянном времени (сравнение через compare_digest)."""
    if not password or not encoded:
        return False
    try:
        algorithm, iterations_raw, salt_raw, digest_raw = encoded.split("$", 3)
        if algorithm != ALGORITHM:
            return False
        iterations = int(iterations_raw)
        salt = _b64decode(salt_raw)
        expected = _b64decode(digest_raw)
    except (ValueError, TypeError):
        return False
    if iterations < 1 or len(expected) == 0:
        return False
    actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return hmac.compare_digest(actual, expected)


def needs_rehash(encoded: str | None, *, iterations: int = DEFAULT_ITERATIONS) -> bool:
    if not encoded:
        return True
    try:
        algorithm, iterations_raw, _salt, _digest = encoded.split("$", 3)
    except ValueError:
        return True
    return algorithm != ALGORITHM or int(iterations_raw) < iterations


def dummy_verify(password: str, *, iterations: int = DEFAULT_ITERATIONS) -> None:
    """Выполняет столько же работы, сколько реальная проверка.

    Нужно, чтобы вход с несуществующим e-mail не отличался по времени от
    входа с неверным паролем (защита от перечисления пользователей).
    """
    salt = b"\x00" * SALT_BYTES
    hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, max(iterations, 1))


def validate_password_strength(password: str) -> list[str]:
    errors: list[str] = []
    if len(password) < 10:
        errors.append("Пароль должен содержать не менее 10 символов.")
    if len(password) > 128:
        errors.append("Пароль не должен превышать 128 символов.")
    if not any(ch.islower() for ch in password):
        errors.append("Добавьте хотя бы одну строчную букву.")
    if not any(ch.isupper() for ch in password):
        errors.append("Добавьте хотя бы одну заглавную букву.")
    if not any(ch.isdigit() for ch in password):
        errors.append("Добавьте хотя бы одну цифру.")
    if password.strip().lower() in COMMON_PASSWORDS:
        errors.append("Пароль слишком распространён — выберите другой.")
    return errors
