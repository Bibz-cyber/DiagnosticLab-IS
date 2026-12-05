"""Утилиты разбора HTML-форм."""

from __future__ import annotations

from starlette.datastructures import FormData


def form_text(form: FormData, name: str, *, limit: int = 255) -> str:
    value = form.get(name)
    if not isinstance(value, str):
        return ""
    return value.strip()[:limit]


def form_raw(form: FormData, name: str, *, limit: int = 4000) -> str:
    value = form.get(name)
    if not isinstance(value, str):
        return ""
    return value[:limit]


def form_int(form: FormData, name: str) -> int | None:
    value = form.get(name)
    if not isinstance(value, str):
        return None
    try:
        return int(value)
    except ValueError:
        return None


def form_int_list(form: FormData, name: str) -> list[int]:
    values = form.getlist(name)
    result: list[int] = []
    for value in values:
        if not isinstance(value, str):
            continue
        try:
            result.append(int(value))
        except ValueError:
            continue
    return result
