"""Тесты защитных заголовков, CSRF и ограничения частоты."""

from __future__ import annotations

from fastapi.routing import APIRoute
from fastapi.testclient import TestClient

try:  # FastAPI 0.162+ оборачивает включённые роутеры в _IncludedRouter
    from fastapi.routing import _IncludedRouter
except ImportError:  # pragma: no cover - старые версии FastAPI
    _IncludedRouter = None  # type: ignore[assignment]

from tests.conftest import csrf_of, get_csrf


def _all_api_routes(app) -> list[APIRoute]:
    routes: list[APIRoute] = []
    for route in app.routes:
        if _IncludedRouter is not None and isinstance(route, _IncludedRouter):
            routes.extend(
                item
                for item in route.original_router.routes
                if isinstance(item, APIRoute)
            )
        elif isinstance(route, APIRoute):
            routes.append(route)
    return routes


def _concrete_path(path: str) -> str:
    if "{public_id}" in path:
        return path.replace("{public_id}", "ORD-2026-00000000")
    if "{user_id}" in path:
        return path.replace("{user_id}", "1")
    return path


def test_all_post_routes_are_csrf_protected(app, client):
    post_routes = [
        route for route in _all_api_routes(app) if "POST" in route.methods
    ]
    assert post_routes, "Не найдено ни одного POST-маршрута"

    unprotected = []
    for route in post_routes:
        path = _concrete_path(route.path)
        response = client.post(path, data={})
        if response.status_code != 403:
            unprotected.append((route.path, response.status_code))
    assert unprotected == []


def test_security_headers(client):
    response = client.get("/")
    assert response.status_code == 200
    csp = response.headers["content-security-policy"]
    assert "default-src 'self'" in csp
    assert "frame-ancestors 'none'" in csp
    assert "object-src 'none'" in csp
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["x-frame-options"] == "DENY"
    assert response.headers["referrer-policy"] == "no-referrer"
    assert "Permissions-Policy" in response.headers
    assert response.headers["cache-control"] == "no-store"


def test_static_files_get_headers_but_no_session(client):
    response = client.get("/static/app.css")
    assert response.status_code == 200
    assert response.headers["x-content-type-options"] == "nosniff"
    assert "set-cookie" not in response.headers


def test_openapi_and_docs_disabled(client):
    assert client.get("/docs").status_code == 404
    assert client.get("/openapi.json").status_code == 404
    assert client.get("/redoc").status_code == 404


def test_session_cookie_flags(client):
    response = client.get("/auth/login")
    cookie = response.headers["set-cookie"]
    assert "HttpOnly" in cookie
    assert "SameSite=lax" in cookie
    assert "Path=/" in cookie
    assert "Secure" not in cookie


def test_secure_cookie_flag(app_factory):
    application, _settings = app_factory(cookie_secure=True)
    with TestClient(application) as client:
        response = client.get("/auth/login")
        assert "Secure" in response.headers["set-cookie"]


def test_healthz_skips_session(client):
    response = client.get("/healthz")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}
    assert "set-cookie" not in response.headers


def test_post_without_csrf_rejected(client):
    paths = [
        "/auth/login",
        "/auth/register",
        "/auth/logout",
        "/verify",
        "/admin/users/1/toggle",
        "/reports/ORD-2026-00000000/link",
        "/doctor/orders/new",
        "/doctor/orders/ORD-2026-00000000/release",
        "/cabinet/orders/ORD-2026-00000000/check",
    ]
    for path in paths:
        response = client.post(path, data={})
        assert response.status_code == 403, path


def test_post_with_wrong_csrf_rejected(client):
    client.get("/auth/login")
    response = client.post(
        "/auth/login",
        data={
            "email": "patient@example.com",
            "password": "Patient#2026",
            "csrf_token": "wrong-token",
        },
    )
    assert response.status_code == 403


def test_csrf_header_is_accepted(client, patient_id):
    client.get("/auth/login")
    token = csrf_of(client.get("/auth/login").text)
    response = client.post(
        "/auth/login",
        data={"email": "patient@example.com", "password": "Patient#2026"},
        headers={"X-CSRF-Token": token},
    )
    assert response.status_code == 303


def test_login_rate_limit(app_factory):
    application, _settings = app_factory(rate_limit_enabled=True)
    with TestClient(application, follow_redirects=False) as client:
        token = get_csrf(client, "/auth/login")
        responses = [
            client.post(
                "/auth/login",
                data={
                    "email": f"nobody{index}@example.com",
                    "password": "WrongPass#1",
                    "csrf_token": token,
                },
            )
            for index in range(12)
        ]
    statuses = [response.status_code for response in responses]
    assert 429 in statuses
    limited = responses[statuses.index(429)]
    assert "Подождите" in limited.text or "Слишком много" in limited.text
    assert int(limited.headers["retry-after"]) > 0
