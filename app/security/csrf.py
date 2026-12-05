"""Защита от CSRF."""

from __future__ import annotations

from starlette.requests import Request

from app.security.tokens import constant_time_equals

CSRF_FIELD_NAME = "csrf_token"
CSRF_HEADER_NAME = "X-CSRF-Token"


def csrf_from_request(request: Request, form_token: str | None = None) -> str | None:
    token = request.headers.get(CSRF_HEADER_NAME)
    if token:
        return token
    return form_token


def validate_csrf(expected: str | None, provided: str | None) -> bool:
    if not expected or not provided:
        return False
    return constant_time_equals(expected, provided)
