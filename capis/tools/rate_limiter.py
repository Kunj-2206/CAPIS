"""tools/rate_limiter.py — token-bucket pacing for tool calls.

Keeps the platform from hammering a target: each key (by default per target) gets a token
bucket of ``capacity`` that refills at ``refill_per_sec``. ``allow(key)`` spends a token when
one is available and returns True, else returns False without spending. Deterministic against
an injectable clock, so tests pace exactly.

This paces; it does not authorize. The policy gateway still owns every decision — a call the
limiter would allow is only run if the gateway authorized it, and a call the limiter defers
was never a licence to skip governance.
"""
from __future__ import annotations

import time
from typing import Callable

_GLOBAL = "global"


class RateLimiter:
    """A per-key token bucket."""

    def __init__(self, capacity: float, refill_per_sec: float,
                 clock: Callable[[], float] = time.monotonic):
        if capacity <= 0 or refill_per_sec < 0:
            raise ValueError("capacity must be > 0 and refill_per_sec >= 0")
        self._cap = float(capacity)
        self._rate = float(refill_per_sec)
        self._clock = clock
        self._buckets: dict[str, tuple] = {}     # key -> (tokens, last_timestamp)

    def allow(self, key: str = _GLOBAL) -> bool:
        """Spend one token for ``key`` if available; return whether the call may proceed."""
        now = self._clock()
        tokens, last = self._buckets.get(key, (self._cap, now))
        tokens = min(self._cap, tokens + (now - last) * self._rate)   # refill since last check
        if tokens >= 1.0:
            self._buckets[key] = (tokens - 1.0, now)
            return True
        self._buckets[key] = (tokens, now)
        return False

    def tokens(self, key: str = _GLOBAL) -> float:
        """Current token count for a key (refilled to now); for diagnostics/tests."""
        now = self._clock()
        tokens, last = self._buckets.get(key, (self._cap, now))
        return min(self._cap, tokens + (now - last) * self._rate)
