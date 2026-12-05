"""Контроль целостности PDF-отчётов.

Модель защиты
-------------
1. При формировании PDF вычисляется SHA-256 файла.
2. Хеш подписывается HMAC-SHA256 ключом, который хранится *вне* базы данных
   (файл ``instance/integrity.key`` с правами 0600 или переменная окружения).
   Поэтому злоумышленник, получивший запись в БД, не сможет согласованно
   подменить и файл, и сохранённый хеш.
3. Подпись покрывает идентификатор отчёта, хеш и время выпуска — файл нельзя
   переставить на другой отчёт или «передатировать».
4. При каждом скачивании и при плановой проверке (CLI/админка) хеш
   пересчитывается и сравнивается с сохранённым; расхождение фиксируется
   в журнале аудита как критическое событие.

Дополнительно в PDF печатается код подлинности — усечённый HMAC от
идентификатора документа и времени выпуска. По нему любой получатель может
проверить документ на публичной странице /verify, не раскрывая хеши.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import secrets
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from app.clock import iso_utc

KEY_BYTES = 32
CHUNK_SIZE = 64 * 1024

STATUS_OK = "ok"
STATUS_FILE_MISSING = "file_missing"
STATUS_READ_ERROR = "read_error"
STATUS_SIZE_MISMATCH = "size_mismatch"
STATUS_HASH_MISMATCH = "hash_mismatch"
STATUS_SIGNATURE_INVALID = "signature_invalid"

STATUS_LABELS = {
    STATUS_OK: "Целостность подтверждена",
    STATUS_FILE_MISSING: "Файл отчёта отсутствует",
    STATUS_READ_ERROR: "Файл отчёта недоступен для чтения",
    STATUS_SIZE_MISMATCH: "Размер файла не совпадает с учётным",
    STATUS_HASH_MISMATCH: "Контрольная сумма файла не совпадает",
    STATUS_SIGNATURE_INVALID: "Подпись контрольной суммы недействительна",
}


class IntegrityKeyError(RuntimeError):
    """Ключ HMAC отсутствует или повреждён."""


def load_key_from_hex(raw: str) -> bytes:
    try:
        key = bytes.fromhex(raw.strip())
    except ValueError as exc:
        raise IntegrityKeyError("Ключ целостности должен быть hex-строкой") from exc
    if len(key) != KEY_BYTES:
        raise IntegrityKeyError(
            f"Ключ целостности должен быть длиной {KEY_BYTES} байт (получено {len(key)})"
        )
    return key


def load_or_create_key(path: Path) -> bytes:
    """Читает ключ или создаёт новый с эксклюзивной записью (0600)."""
    try:
        raw = path.read_text(encoding="ascii").strip()
    except FileNotFoundError:
        path.parent.mkdir(parents=True, exist_ok=True)
        key = secrets.token_bytes(KEY_BYTES)
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        try:
            fd = os.open(path, flags, 0o600)
        except FileExistsError:  # параллельный запуск успел создать файл
            return load_or_create_key(path)
        try:
            with os.fdopen(fd, "w", encoding="ascii") as handle:
                handle.write(key.hex() + "\n")
        finally:
            try:
                path.chmod(0o600)
            except OSError:  # pragma: no cover - Windows
                pass
        return key
    except UnicodeDecodeError as exc:
        raise IntegrityKeyError("Файл ключа целостности повреждён") from exc

    return load_key_from_hex(raw)


def compute_sha256_file(path: Path) -> tuple[str, int]:
    """Потоково считает SHA-256 и размер файла (без загрузки в память)."""
    digest = hashlib.sha256()
    size = 0
    with path.open("rb") as handle:
        while chunk := handle.read(CHUNK_SIZE):
            digest.update(chunk)
            size += len(chunk)
    return digest.hexdigest(), size


def sign_report(key: bytes, *, report_id: str, sha256: str, created_at: str) -> str:
    message = f"report|{report_id}|{sha256}|{created_at}".encode()
    return hmac.new(key, message, hashlib.sha256).hexdigest()


def verify_report_signature(
    key: bytes, *, report_id: str, sha256: str, created_at: str, signature: str
) -> bool:
    expected = sign_report(key, report_id=report_id, sha256=sha256, created_at=created_at)
    return hmac.compare_digest(expected, (signature or "").lower())


def make_verification_code(key: bytes, *, report_id: str, created_at: str) -> str:
    """Короткий код подлинности для печати в PDF (13 символов base32)."""
    message = f"verify|{report_id}|{created_at}".encode()
    raw = base64.b32encode(hmac.new(key, message, hashlib.sha256).digest()[:8]).decode(
        "ascii"
    )
    raw = raw.rstrip("=")
    return f"{raw[:4]}-{raw[4:8]}-{raw[8:]}"


def normalize_verification_code(code: str) -> str:
    cleaned = "".join(ch for ch in (code or "").upper() if ch.isalnum())
    if len(cleaned) != 13:
        return ""
    return f"{cleaned[:4]}-{cleaned[4:8]}-{cleaned[8:]}"


def verify_document_code(key: bytes, *, report_id: str, created_at: str, code: str) -> bool:
    expected = make_verification_code(key, report_id=report_id, created_at=created_at)
    return hmac.compare_digest(expected, normalize_verification_code(code))


@dataclass(frozen=True, slots=True)
class IntegrityResult:
    status: str
    stored_sha256: str | None = None
    actual_sha256: str | None = None
    actual_size: int | None = None
    signature_ok: bool = False
    size_ok: bool | None = None

    @property
    def ok(self) -> bool:
        return self.status == STATUS_OK

    @property
    def message(self) -> str:
        return STATUS_LABELS.get(self.status, "Неизвестное состояние")


def check_integrity(
    key: bytes,
    *,
    report_id: str,
    stored_sha256: str,
    signature: str,
    created_at: datetime,
    path: Path,
    expected_size: int | None = None,
) -> IntegrityResult:
    """Полная проверка: файл → хеш → HMAC-подпись."""
    created_iso = iso_utc(created_at)
    signature_ok = verify_report_signature(
        key,
        report_id=report_id,
        sha256=stored_sha256,
        created_at=created_iso,
        signature=signature,
    )

    if not path.is_file():
        return IntegrityResult(
            STATUS_FILE_MISSING,
            stored_sha256=stored_sha256,
            signature_ok=signature_ok,
        )

    try:
        actual_sha256, actual_size = compute_sha256_file(path)
    except OSError:
        return IntegrityResult(
            STATUS_READ_ERROR,
            stored_sha256=stored_sha256,
            signature_ok=signature_ok,
        )

    size_ok = expected_size is None or expected_size == actual_size
    if not signature_ok:
        status = STATUS_SIGNATURE_INVALID
    elif not hmac.compare_digest(stored_sha256, actual_sha256):
        status = STATUS_HASH_MISMATCH
    elif not size_ok:
        status = STATUS_SIZE_MISMATCH
    else:
        status = STATUS_OK

    return IntegrityResult(
        status,
        stored_sha256=stored_sha256,
        actual_sha256=actual_sha256,
        actual_size=actual_size,
        signature_ok=signature_ok,
        size_ok=size_ok,
    )


def generate_key_hex() -> str:
    return secrets.token_bytes(KEY_BYTES).hex()
