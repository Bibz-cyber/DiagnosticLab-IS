"""Ограничение частоты запросов (rate limiting).

Реализация in-memory (sliding window) — достаточна для одного процесса
uvicorn и наглядно показывает механизм. В промышленной эксплуатации
счётчики выносят в Redis, чтобы они были общими для всех воркеров.
"""

from __future__ import annotations

import threading
import time
from collections import deque


class RateLimiter:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._buckets: dict[str, deque[float]] = {}
        self._last_cleanup = time.monotonic()

    def allow(self, key: str, *, limit: int, window_seconds: int) -> tuple[bool, int]:
        """Возвращает (разрешено, сколько секунд ждать при отказе)."""
        if limit <= 0:
            return False, window_seconds
        now = time.monotonic()
        with self._lock:
            bucket = self._buckets.setdefault(key, deque())
            while bucket and now - bucket[0] > window_seconds:
                bucket.popleft()
            if len(bucket) >= limit:
                retry_after = int(window_seconds - (now - bucket[0])) + 1
                return False, max(retry_after, 1)
            bucket.append(now)
            self._cleanup(now)
            return True, 0

    def _cleanup(self, now: float) -> None:
        if now - self._last_cleanup < 300:
            return
        self._last_cleanup = now
        stale = [key for key, bucket in self._buckets.items() if not bucket]
        for key in stale:
            self._buckets.pop(key, None)

    def reset(self) -> None:
        with self._lock:
            self._buckets.clear()
            self._last_cleanup = time.monotonic()


# Единый экземпляр на процесс; ключи включают область применения.
limiter = RateLimiter()
