"""Kill switch / circuit breaker.

Halts in-flight execution and signals the orchestrator to wrap up — which
still produces a report. Tripping it is a one-way latch: once set it stays
set for the rest of the engagement.

Two consumers, per the component contract:
  * the executor checks ``is_tripped`` before launching the real tool
    subprocess, so the longest an action can outlive a trip is one already
    in-flight call;
  * the orchestrator checks it at the top of every loop iteration and
    before every execute, and on a trip it stops scheduling new work,
    drains cleanly, and triggers the report (an engagement that dies with
    no report leaves the operator blind to what was already done).

Thread-safe, so an out-of-band source — a SIGINT handler, an operator
console endpoint, a watchdog thread, a deadline file — can trip it while
the loop runs. Register those via ``add_trip_condition``.

This is governance-/simulation-side. It carries no tool logic.
"""
from __future__ import annotations

import threading
import time
from dataclasses import dataclass
from typing import Callable, Optional


@dataclass(frozen=True)
class KillSignal:
    """Immutable record of why/when/by-whom the switch was tripped."""
    reason: str
    source: str
    at: float  # wall-clock epoch seconds, for the report

    def to_audit_record(self) -> dict:
        return {
            "event": "kill_switch_tripped",
            "reason": self.reason,
            "source": self.source,
            "at": self.at,
        }


class KillSwitch:
    def __init__(self) -> None:
        self._event = threading.Event()
        self._lock = threading.Lock()
        self._signal: Optional[KillSignal] = None
        self._conditions: list[Callable[[], Optional[str]]] = []

    # ---- tripping ----

    def trip(self, reason: str = "operator", source: str = "manual") -> None:
        """Latch the switch. Idempotent — the first trip wins and is kept."""
        with self._lock:
            if self._signal is None:
                self._signal = KillSignal(reason=reason, source=source, at=time.time())
            self._event.set()

    def add_trip_condition(self, condition: Callable[[], Optional[str]]) -> None:
        """Register a predicate consulted on every ``is_tripped`` read.

        ``condition()`` returns a reason string to trip, or ``None`` to do
        nothing. Lets a deadline, a cloud flag, or a signal handler fold in
        without coupling it into this class.
        """
        self._conditions.append(condition)

    # ---- reading ----

    @property
    def is_tripped(self) -> bool:
        if not self._event.is_set():
            for condition in self._conditions:
                reason = condition()
                if reason:
                    self.trip(reason=reason, source="condition")
                    break
        return self._event.is_set()

    @property
    def signal(self) -> Optional[KillSignal]:
        return self._signal

    def wait(self, timeout: Optional[float] = None) -> bool:
        """Block until tripped (or timeout). For a watchdog thread."""
        return self._event.wait(timeout)
