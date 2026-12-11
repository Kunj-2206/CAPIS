"""tools/cache.py — recon-only result cache.

Recon and enumeration are read-only and idempotent: scanning the same host twice teaches
nothing new, so their results can be memoized to save calls and budget. Exploit and
post-exploitation are NOT cacheable — they have side effects and each one needs a fresh
gateway decision, so a cached result must never stand in for running one again.

That rule is structural here: ``put`` silently refuses a non-cacheable risk class, and
``get`` returns ``None`` for one, so an exploit result can never enter or leave the cache.
Keys are built from the action (tool, target, port, arguments); an optional TTL expires
entries against an injectable clock.
"""
from __future__ import annotations

import time
from typing import Callable, Optional

from capis.common.types import RiskClass

_DEFAULT_CACHEABLE = frozenset({RiskClass.RECON, RiskClass.ENUMERATION})


class ToolCache:
    """Memoizes results of read-only (recon/enumeration) tool calls only."""

    def __init__(self, cacheable=None, ttl_s: Optional[float] = None,
                 clock: Callable[[], float] = time.monotonic):
        self._cacheable = frozenset(cacheable) if cacheable is not None else _DEFAULT_CACHEABLE
        self._ttl = ttl_s
        self._clock = clock
        self._store: dict[tuple, tuple] = {}     # key -> (timestamp, value)

    def cacheable(self, risk_class: RiskClass) -> bool:
        return risk_class in self._cacheable

    def get(self, action, risk_class: RiskClass):
        """Return a cached value for this action, or None (miss, expired, or not cacheable)."""
        if not self.cacheable(risk_class):
            return None
        key = self._key(action)
        entry = self._store.get(key)
        if entry is None:
            return None
        ts, value = entry
        if self._ttl is not None and (self._clock() - ts) > self._ttl:
            del self._store[key]                 # expired
            return None
        return value

    def put(self, action, risk_class: RiskClass, value) -> bool:
        """Cache a result. Returns False (and stores nothing) for a non-cacheable risk class."""
        if not self.cacheable(risk_class):
            return False
        self._store[self._key(action)] = (self._clock(), value)
        return True

    def __len__(self) -> int:
        return len(self._store)

    @staticmethod
    def _key(action) -> tuple:
        args = getattr(action, "arguments", None) or {}
        arg_key = tuple(sorted((k, repr(v)) for k, v in args.items()))   # hashable, stable
        return (getattr(action, "tool_id", None), getattr(action, "target", None),
                getattr(action, "port", None), arg_key)
