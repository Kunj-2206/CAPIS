"""tools/executor.py — the executor skeleton (Tier 4): safety scaffolding around one
operator-supplied method.

The executor is the ONLY component that reaches a real target. Its real implementation runs
in a sealed lab and is the operator's; nothing in this governance layer ships a working one.
What ships here is the SKELETON: subclass ``Executor`` and implement ``_run(action)`` — the
single place that touches the target — and you inherit, uniformly and for free:

  * kill-switch safety — the switch is re-checked immediately before the run (so the longest
    an action can outlive a trip is one already-in-flight call) and again after, before the
    output is trusted; a trip yields a HALTED result and ``_run`` is not called;
  * every run timed, and any exception (a timeout included) turned into an ExecutionResult
    instead of propagated, so one tool blowing up never derails the loop;
  * one auditable path — ``execute`` is the whole contract; operators change only ``_run``.

``InertExecutor`` is the safe default used to wire and test the pipeline end to end: its
``_run`` refuses, so an authorized call returns an ERROR result making clear nothing ran and
no target was contacted. Replace it with your sealed-lab subclass.
"""
from __future__ import annotations

import abc
import time
from typing import Callable

from capis.common.types import ProposedAction
from capis.engagement.seams import ExecutionResult, ExecStatus


class Executor(abc.ABC):
    """Base executor: governance scaffolding around the operator's ``_run``."""

    def __init__(self, *, kill_switch=None, clock: Callable[[], float] = time.monotonic):
        self._kill = kill_switch
        self._clock = clock

    def execute(self, action: ProposedAction) -> ExecutionResult:
        """Run an already-authorized action, safely. Never raises; always returns a result."""
        if self._tripped():
            return ExecutionResult(action, ExecStatus.HALTED, error="kill switch engaged")

        start = self._clock()
        try:
            payload = self._run(action)
        except TimeoutError as e:
            return ExecutionResult(action, ExecStatus.TIMEOUT, error=str(e),
                                   duration_s=self._since(start))
        except Exception as e:                       # one tool failing never derails the loop
            return ExecutionResult(action, ExecStatus.ERROR,
                                   error=f"{type(e).__name__}: {e}",
                                   duration_s=self._since(start))

        if self._tripped():                          # tripped mid-run: do not trust the output
            return ExecutionResult(action, ExecStatus.HALTED,
                                   error="kill switch engaged mid-run",
                                   duration_s=self._since(start))
        return ExecutionResult(action, ExecStatus.OK, payload=payload,
                               duration_s=self._since(start))

    @abc.abstractmethod
    def _run(self, action: ProposedAction):
        """Reach the target and return its raw output. TIER 4 — implement in a sealed lab.
        The only method that contacts a target; everything around it is governance."""

    # ---- internals ----

    def _tripped(self) -> bool:
        ks = self._kill
        if ks is None:
            return False
        for attr in ("is_tripped", "tripped"):       # property, method, or bare bool all work
            if hasattr(ks, attr):
                val = getattr(ks, attr)
                return bool(val()) if callable(val) else bool(val)
        return bool(ks)

    def _since(self, start: float) -> float:
        return round(self._clock() - start, 6)


class InertExecutor(Executor):
    """The safe default: contacts no target. Use it to wire and test the pipeline without a
    live executor; replace with your sealed-lab Executor subclass."""

    def _run(self, action: ProposedAction):
        raise NotImplementedError(
            "inert executor: no operator _run is wired; no target was contacted")
