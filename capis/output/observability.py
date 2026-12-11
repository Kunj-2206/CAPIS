"""output/observability.py — the Observability feed: the operator console's live view.

Where the audit log is the durable, tamper-evident record for *after* the engagement,
this is the *live* view during it: a feed the operator console subscribes to, running
metrics, and the surface on which pending approvals appear for the human to act.

It reads events from the gateway (decisions) and the executor (results). It is a pure
read-model — it observes, it never governs. Nothing here can authorize, deny, or change
an engagement; the gateway owns every decision.

  * ``emit(event)`` ingests one event. Wire it as a second gateway ``audit_sink`` (a tee
    alongside the audit log), and have the executor emit a result event per run.
  * ``subscribe(cb)`` pushes each new event to a console callback and returns an
    unsubscribe handle. A crashing subscriber is isolated — it can never derail the feed.
  * ``metrics()`` returns cumulative counters (decisions by outcome, results by status),
    independent of the bounded buffer so they never under-count on a long engagement.
  * ``pending_approvals()`` is the approval surface: actions the gateway reported as
    PENDING_APPROVAL that a later decision for the same action has not yet resolved.
  * ``recent(n)`` returns the last ``n`` events as defensive copies.

Defensive redaction: although upstream events are already secret-free (gateway records
carry no secret; vault records carry only reference ids), ``emit`` strips any obviously
secret-bearing key as a backstop, so a mis-wired producer can never leak one to a console.
"""
from __future__ import annotations

from collections import deque
from datetime import datetime, timezone
from typing import Callable, Optional

Subscriber = Callable[[dict], None]

# backstop: keys that must never reach a console even if a producer is mis-wired
_REDACT_KEYS = frozenset({"secret", "password", "passwd", "plaintext", "private_key", "token"})


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _approval_key(event: dict) -> tuple:
    """Identity of the action an approval refers to."""
    return (event.get("tool_id"), event.get("target"), event.get("port"))


class Observability:
    """Live operator feed + running metrics + the pending-approval surface."""

    def __init__(self, buffer_size: int = 1000, now: Callable[[], str] = _utc_now):
        self._buffer: deque[dict] = deque(maxlen=buffer_size)
        self._subscribers: list[Subscriber] = []
        self._now = now
        self._total = 0
        self._by_outcome: dict[str, int] = {}     # gateway decisions
        self._by_status: dict[str, int] = {}       # executor results
        self._pending: dict[tuple, dict] = {}      # approval_key -> the pending event
        self._subscriber_errors = 0

    # ---- ingest ----

    def emit(self, event: dict) -> dict:
        """Ingest one live event. Returns the stored (timestamped, redacted) copy."""
        if not isinstance(event, dict):
            raise TypeError("observability event must be a dict")
        stored = {k: v for k, v in event.items() if k.lower() not in _REDACT_KEYS}
        stored.setdefault("ts", self._now())

        self._total += 1
        self._track(stored)
        self._buffer.append(stored)
        self._fan_out(stored)
        return dict(stored)

    # ---- subscribe ----

    def subscribe(self, callback: Subscriber) -> Callable[[], None]:
        """Register a console callback for each new event. Returns an unsubscribe fn."""
        self._subscribers.append(callback)

        def _unsubscribe() -> None:
            try:
                self._subscribers.remove(callback)
            except ValueError:
                pass
        return _unsubscribe

    # ---- read model ----

    def recent(self, n: int = 50) -> list[dict]:
        if n <= 0:
            return []
        return [dict(e) for e in list(self._buffer)[-n:]]

    def pending_approvals(self) -> list[dict]:
        """Actions awaiting a human decision — the console's action queue."""
        return [dict(e) for e in self._pending.values()]

    def metrics(self) -> dict:
        return {
            "total_events": self._total,
            "decisions_by_outcome": dict(self._by_outcome),
            "results_by_status": dict(self._by_status),
            "pending_approvals": len(self._pending),
            "subscribers": len(self._subscribers),
            "subscriber_errors": self._subscriber_errors,
            "buffered": len(self._buffer),
        }

    # ---- internals ----

    def _track(self, event: dict) -> None:
        etype = event.get("event")
        if etype == "gateway_decision":
            outcome = str(event.get("outcome", "unknown"))
            self._by_outcome[outcome] = self._by_outcome.get(outcome, 0) + 1
            key = _approval_key(event)
            if outcome == "pending_approval":
                self._pending[key] = event              # surfaces for the operator
            else:
                self._pending.pop(key, None)            # resolved by a later decision
        elif etype == "execution":
            status = str(event.get("status", "unknown"))
            self._by_status[status] = self._by_status.get(status, 0) + 1

    def _fan_out(self, event: dict) -> None:
        for cb in list(self._subscribers):
            try:
                cb(dict(event))
            except Exception:         # a bad console must never derail the feed
                self._subscriber_errors += 1
