"""Командная строка: инициализация, наполнение, проверки, обслуживание.

Примеры:

    python -m app.cli init-db
    python -m app.cli seed
    python -m app.cli create-user --email doctor2@lab.example --role doctor ...
    python -m app.cli verify-integrity --json
    python -m app.cli export-audit --format csv --output audit.csv
"""

from __future__ import annotations

import argparse
import csv
import getpass
import json
import sys
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from app.config import Settings, ensure_directories, load_settings
from app.db import create_engine_for, init_db, make_session_factory
from app.models import AuditEvent, Role, User
from app.security.integrity import load_key_from_hex, load_or_create_key
from app.services import auth as auth_service
from app.services.downloads import cleanup_expired as cleanup_download_tokens
from app.services.reports import check_report_file, list_reports, record_check
from app.services.sessions import cleanup_expired as cleanup_sessions
from app.services.sessions import delete_user_sessions


def _prepare(settings: Settings) -> tuple[bytes, sessionmaker[Session]]:
    ensure_directories(settings)
    if settings.integrity_key_hex:
        key = load_key_from_hex(settings.integrity_key_hex)
    else:
        key = load_or_create_key(settings.integrity_key_file)
    engine = create_engine_for(settings)
    init_db(engine)
    return key, make_session_factory(engine)


def cmd_init_db(settings: Settings, args: argparse.Namespace) -> int:
    key, _factory = _prepare(settings)
    print(f"База данных готова: {settings.database_url}")
    print(f"Каталог отчётов:    {settings.reports_dir}")
    print(f"Ключ целостности:   {settings.integrity_key_file} ({len(key) * 8} бит)")
    return 0


def cmd_seed(settings: Settings, args: argparse.Namespace) -> int:
    from app.seed import seed

    key, factory = _prepare(settings)
    created = seed(settings, factory, key)
    print("Демонстрационные данные созданы.")
    for email in created["users"]:
        print(f"  пользователь: {email}")
    for order in created["orders"]:
        print(f"  заказ:        {order}")
    print("Пароли: Patient#2026 (пациенты), Doctor#2026 (врач), Admin#2026 (админ).")
    return 0


def cmd_create_user(settings: Settings, args: argparse.Namespace) -> int:
    _key, factory = _prepare(settings)
    try:
        role = Role(args.role)
    except ValueError:
        print(f"Неизвестная роль: {args.role}", file=sys.stderr)
        return 2

    password = args.password or getpass.getpass("Пароль: ")
    with factory() as db:
        try:
            user = auth_service.create_user(
                db,
                settings,
                email=args.email,
                password=password,
                full_name=args.name,
                role=role,
                specialization=args.specialization,
                department=args.department,
            )
        except auth_service.AuthError as exc:
            print(f"Ошибка: {exc}", file=sys.stderr)
            return 2
    print(f"Создан пользователь {user.email} ({role.value}), id={user.id}")
    return 0


def cmd_reset_password(settings: Settings, args: argparse.Namespace) -> int:
    _key, factory = _prepare(settings)
    with factory() as db:
        user = auth_service.get_user_by_email(db, args.email)
        if user is None:
            print("Пользователь не найден", file=sys.stderr)
            return 2
        password = args.password or getpass.getpass("Новый пароль: ")
        try:
            auth_service.set_password(db, settings, user, password)
        except auth_service.AuthError as exc:
            print(f"Ошибка: {exc}", file=sys.stderr)
            return 2
        revoked = delete_user_sessions(db, user.id)
    print(f"Пароль пользователя {args.email} обновлён, активных сессий отозвано: {revoked}.")
    return 0


def cmd_verify_integrity(settings: Settings, args: argparse.Namespace) -> int:
    key, factory = _prepare(settings)
    rows = []
    failed = 0
    with factory() as db:
        for report in list_reports(db, limit=None):
            result = check_report_file(settings, key, report)
            record_check(db, report, result)
            failed += 0 if result.ok else 1
            rows.append(
                {
                    "report_id": report.id,
                    "order": report.order.public_id if report.order else None,
                    "created_at": report.created_at.isoformat(timespec="seconds"),
                    "size_bytes": report.size_bytes,
                    "status": result.status,
                    "message": result.message,
                    "stored_sha256": result.stored_sha256,
                    "actual_sha256": result.actual_sha256,
                }
            )

    if args.json:
        print(json.dumps({"checked": len(rows), "failed": failed, "reports": rows},
                         ensure_ascii=False, indent=2))
    else:
        print(f"Проверено документов: {len(rows)}, нарушений: {failed}")
        for row in rows:
            mark = "OK " if row["status"] == "ok" else "FAIL"
            print(f"[{mark}] {row['report_id'][:12]}…  {row['order']}  {row['message']}")
    return 1 if failed else 0


def cmd_export_audit(settings: Settings, args: argparse.Namespace) -> int:
    _key, factory = _prepare(settings)
    with factory() as db:
        events = list(
            db.scalars(select(AuditEvent).order_by(AuditEvent.created_at.desc()))
        )
    target = Path(args.output) if args.output else None
    if args.format == "csv":
        stream = target.open("w", encoding="utf-8", newline="") if target else sys.stdout
        try:
            writer = csv.writer(stream)
            writer.writerow(
                ["created_at", "severity", "action", "actor_email", "ip",
                 "object_type", "object_id", "details"]
            )
            for event in events:
                writer.writerow(
                    [
                        event.created_at.isoformat(timespec="seconds"),
                        event.severity.value,
                        event.action,
                        event.actor_email or "",
                        event.ip or "",
                        event.object_type or "",
                        event.object_id or "",
                        event.details or "",
                    ]
                )
        finally:
            if target:
                stream.close()
    else:
        payload = [
            {
                "created_at": event.created_at.isoformat(timespec="seconds"),
                "severity": event.severity.value,
                "action": event.action,
                "actor_email": event.actor_email,
                "ip": event.ip,
                "object_type": event.object_type,
                "object_id": event.object_id,
                "details": event.details,
            }
            for event in events
        ]
        text = json.dumps(payload, ensure_ascii=False, indent=2)
        if target:
            target.write_text(text, encoding="utf-8")
        else:
            print(text)
    print(f"Экспортировано событий: {len(events)}", file=sys.stderr)
    return 0


def cmd_cleanup(settings: Settings, args: argparse.Namespace) -> int:
    _key, factory = _prepare(settings)
    with factory() as db:
        sessions = cleanup_sessions(db)
        tokens = cleanup_download_tokens(db)
    print(f"Удалено просроченных сессий: {sessions}, токенов: {tokens}")
    return 0


def cmd_list_users(settings: Settings, args: argparse.Namespace) -> int:
    _key, factory = _prepare(settings)
    with factory() as db:
        users = list(db.scalars(select(User).order_by(User.id)))
    for user in users:
        state = "active" if user.is_active else "blocked"
        print(f"{user.id:>3}  {user.email:<30} {user.role.value:<8} {state:<8} {user.full_name}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m app.cli",
        description="Служебные команды ИС диагностической лаборатории",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("init-db", help="создать базу, каталоги и ключ целостности")

    sub.add_parser("seed", help="создать демонстрационные данные")

    create = sub.add_parser("create-user", help="создать пользователя")
    create.add_argument("--email", required=True)
    create.add_argument("--name", required=True)
    create.add_argument("--role", choices=[role.value for role in Role], default="patient")
    create.add_argument("--password", help="если не указан — запросить интерактивно")
    create.add_argument("--specialization", default="")
    create.add_argument("--department", default="")

    reset = sub.add_parser("reset-password", help="сменить пароль пользователя")
    reset.add_argument("--email", required=True)
    reset.add_argument("--password", help="если не указан — запросить интерактивно")

    verify = sub.add_parser("verify-integrity", help="проверить все PDF-отчёты")
    verify.add_argument("--json", action="store_true", help="вывести JSON")

    export = sub.add_parser("export-audit", help="выгрузить журнал аудита")
    export.add_argument("--format", choices=["json", "csv"], default="json")
    export.add_argument("--output", help="файл назначения (по умолчанию stdout)")

    sub.add_parser("cleanup", help="удалить просроченные сессии и токены")
    sub.add_parser("list-users", help="список пользователей")

    return parser


COMMANDS = {
    "init-db": cmd_init_db,
    "seed": cmd_seed,
    "create-user": cmd_create_user,
    "reset-password": cmd_reset_password,
    "verify-integrity": cmd_verify_integrity,
    "export-audit": cmd_export_audit,
    "cleanup": cmd_cleanup,
    "list-users": cmd_list_users,
}


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    settings = load_settings()
    handler = COMMANDS[args.command]
    return handler(settings, args)


if __name__ == "__main__":
    raise SystemExit(main())
