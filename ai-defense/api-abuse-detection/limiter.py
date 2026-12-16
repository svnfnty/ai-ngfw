"""AIDRE API Abuse Detection: sliding-window rate limiting and caller access tracking."""

from __future__ import annotations

import time
from collections import defaultdict, deque


class SlidingWindowRateLimiter:
    """Thread-safe-friendly single-process sliding-window rate limiter per caller ID."""

    def __init__(self, max_requests: int = 60, window_seconds: float = 60.0) -> None:
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._buckets: dict[str, deque[float]] = defaultdict(deque)
        self.blocked_count: int = 0

    def allow(self, caller_id: str, now: float | None = None) -> bool:
        ts = time.monotonic() if now is None else now
        bucket = self._buckets[caller_id]
        cutoff = ts - self.window_seconds
        while bucket and bucket[0] <= cutoff:
            bucket.popleft()
        if len(bucket) >= self.max_requests:
            self.blocked_count += 1
            return False
        bucket.append(ts)
        return True

