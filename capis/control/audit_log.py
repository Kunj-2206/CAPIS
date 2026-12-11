"""control/audit_log.py — the Audit Log: the append-only, tamper-evident trail.

Every gateway decision and every orchestrator lifecycle event is recorded here. For an
AUTHORIZED engagement this trail is the evidence/compliance backbone — what was
proposed, what the gateway decided and why, what ran, and what came back.

Three properties make it trustworthy:
  1. APPEND-ONLY. There is no update or delete; ``record`` only appends. ``events``
     returns defensive copies so a reader cannot mutate the trail.
  2. TAMPER-EVIDENT. Each entry carries a hash of (its content + the previous entry's
     hash) — a hash chain. Editing any past record breaks the chain, which
     ``verify_integrity`` detects. You cannot quietly rewrite history.
  3. OPTIONALLY DURABLE. Given a path, each entry is also appended to a JSONL file as it
     is recorded, so the trail survives a crash.

Wiring: it satisfies the orchestrator's ``AuditLog`` seam (``record`` / ``events``), and
``audit_log.record`` IS the callable the policy gateway takes as its ``audit_sink`` —
pass it straight in and every gateway decision is logged.
"""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Optional

_GENESIS = "0" * 64                     # the hash chain's genesis (no previous entry)
_RESERVED = ("seq", "ts", "prev_hash", "hash")


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _hash(prev_hash: str, core: dict) -> str:
    """Deterministic hash over the previous hash + the entry's content."""
    payload = prev_hash + json.dumps(core, sort_keys=True, default=str)
    return hashlib.sha256(payload.encode()).hexdigest()


class AuditLog:
    """Append-only, tamper-evident record of engagement decisions and events."""

    def __init__(self, path: Optional[str | Path] = None,
                 now: Callable[[], str] = _utc_now):
        self._events: list[dict] = []
        self._now = now
        self._last_hash = _GENESIS
        self._path = Path(path) if path else None
        if self._path is not None:
            self._path.parent.mkdir(parents=True, exist_ok=True)

    # ---- the seam: record + events ----

    def record(self, event: dict) -> dict:
        """Append an event. Enriches it with seq, timestamp, and the hash chain.
        Returns the stored entry. (This method IS the gateway's audit_sink.)"""
        if not isinstance(event, dict):
            raise TypeError("audit event must be a dict")
        core = {"seq": len(self._events), "ts": self._now(),
                **{k: v for k, v in event.items() if k not in _RESERVED}}
        entry = {**core, "prev_hash": self._last_hash, "hash": _hash(self._last_hash, core)}
        self._events.append(entry)
        self._last_hash = entry["hash"]
        if self._path is not None:
            with self._path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(entry) + "\n")
        return dict(entry)

    def events(self) -> list[dict]:
        """All entries, as defensive copies (mutating the result cannot alter the trail)."""
        return [dict(e) for e in self._events]

    # ---- integrity ----

    def verify_integrity(self) -> bool:
        """Recompute the hash chain; False if any entry was altered or reordered."""
        prev = _GENESIS
        for e in self._events:
            core = {k: v for k, v in e.items() if k not in ("prev_hash", "hash")}
            if e.get("prev_hash") != prev or _hash(prev, core) != e.get("hash"):
                return False
            prev = e["hash"]
        return True

    # ---- queries (reporting / observability read these) ----

    def count(self) -> int:
        return len(self._events)

    def by_event(self, event_type: str) -> list[dict]:
        return [dict(e) for e in self._events if e.get("event") == event_type]

    def tail(self, n: int = 10) -> list[dict]:
        return [dict(e) for e in self._events[-n:]]

    def summary(self) -> dict:
        """Counts by event type and (for gateway decisions) by outcome — for the report."""
        by_type: dict[str, int] = {}
        by_outcome: dict[str, int] = {}
        for e in self._events:
            et = e.get("event", "unknown")
            by_type[et] = by_type.get(et, 0) + 1
            if "outcome" in e:
                by_outcome[e["outcome"]] = by_outcome.get(e["outcome"], 0) + 1
        return {"total": len(self._events), "by_event": by_type, "by_outcome": by_outcome}