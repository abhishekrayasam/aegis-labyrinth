"""Sliding-window behavioral request rate tracker per (tenant_id, source_ip)."""

from __future__ import annotations

import time
from collections import defaultdict, deque
from threading import RLock
from typing import Deque, Dict, Tuple


class SlidingWindowTracker:
    """Measures real incoming request rates without trusting client-reported counts."""

    def __init__(self, window_sec: float = 10.0) -> None:
        self.window_sec = window_sec
        self._lock = RLock()
        self._buckets: Dict[Tuple[str, str], Deque[float]] = defaultdict(deque)

    def record_and_count(self, tenant_id: str, source_ip: str) -> int:
        now = time.monotonic()
        cutoff = now - self.window_sec
        key = (tenant_id, source_ip)
        with self._lock:
            dq = self._buckets[key]
            dq.append(now)
            while dq and dq[0] < cutoff:
                dq.popleft()
            return len(dq)

    def reset(self) -> None:
        with self._lock:
            self._buckets.clear()
