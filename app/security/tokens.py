"""Генерация и сравнение секретных значений."""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets

TOKEN_BYTES = 32


def sha256_hex(value: str | bytes) -> str:
    if isinstance(value, str):
        value = value.encode("utf-8")
    return hashlib.sha256(value).hexdigest()


def new_secret_token(nbytes: int = TOKEN_BYTES) -> str:
    """URL-безопасный token: 32 случайных байта ≈ 256 бит энтропии."""
    return secrets.token_urlsafe(nbytes)


def token_hash(token: str) -> str:
    """В БД хранится только хеш токена, а не сам токен."""
    return sha256_hex(token)


def new_csrf_token() -> str:
    return secrets.token_urlsafe(32)


def constant_time_equals(left: str | None, right: str | None) -> bool:
    if left is None or right is None:
        return False
    return hmac.compare_digest(left.encode("utf-8"), right.encode("utf-8"))


_PUBLIC_ID_RE = re.compile(r"^ORD-\d{4}-[A-F0-9]{8}$")


def new_order_public_id(year: int) -> str:
    """Публичный номер заказа: ORD-2026-1A2B3C4D (без внутреннего id)."""
    return f"ORD-{year}-{secrets.token_hex(4).upper()}"


def is_valid_order_public_id(value: str) -> bool:
    return bool(_PUBLIC_ID_RE.match(value or ""))
