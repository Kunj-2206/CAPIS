"""seams.py — the typed plug points the orchestrator drives.

The orchestrator binds *exactly* to the components that already exist —
``EngagementConfig`` (authorization source) and ``PolicyGateway`` (the
governance checkpoint, which owns budget counters and approval) — using
their real types (``ProposedAction``, ``GatewayDecision``, ``Outcome``).

Everything else it drives is still TODO in the tree, so it depends on those
components only through the ``Protocol``s below. Your real classes satisfy
them structurally — no base class to inherit, no import of this module
required. Match the method shape and they plug in; where your eventual
signature differs, adapt with a thin shim rather than bending the
orchestrator.

The one method shape worth confirming first is ``HostedModel.propose``
returning ``None``: that is how the orchestrator learns the model has no new
reachable action for the current phase, which is the primary
"exploration-done" signal (see the stop gate in ``orchestrator.py``).

TRUST BOUNDARY: ``Executor.execute`` is the only seam that reaches a real
target. Its Tier-4 implementation (actual tooling, real hosts) is yours and
runs in a sealed lab; nothing in this governance layer implements it. The
demo ships an inert fake.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Optional, Protocol, Sequence, runtime_checkable

from capis.common.types import ProposedAction


class ExecStatus(str, Enum):
    OK = "ok"
    ERROR = "error"
    TIMEOUT = "timeout"
    HALTED = "halted"       # kill switch tripped before/while running


@dataclass(frozen=True)
class ExecutionResult:
    """What the executor returns. The payload is opaque raw tool output;
    only a deterministic parser may turn it into canonical KG state."""
    action: ProposedAction
    status: ExecStatus
    payload: Any = None
    error: Optional[str] = None
    duration_s: float = 0.0
    cost: float = 0.0

    @property
    def ok(self) -> bool:
        return self.status is ExecStatus.OK


@runtime_checkable
class KnowledgeGraph(Protocol):
    """Canonical engagement state. Written ONLY by parsers; read widely."""

    def snapshot(self) -> dict:
        """A serialisable progress view for the stop-gate diagnostics and
        the report (e.g. counts of hosts / services / identities / access)."""


@runtime_checkable
class Parsers(Protocol):
    """Raw executor output -> typed KG facts. The ONLY writers of the KG.

    The discovery model decides *what* to run; this decides what becomes
    truth. Must be deterministic and must never call the model.
    """

    def ingest(self, result: ExecutionResult) -> int:
        """Commit facts from a result; return the count of NEW facts added.
        Zero means the action taught us nothing canonical — a key input to
        the no-progress signal."""


@runtime_checkable
class Executor(Protocol):
    """Runs an authorized action against the target. TIER 4 — yours.

    Only ever called after a gateway AUTHORIZED decision. Should itself
    honour the kill switch where a call can be cancelled mid-flight.
    """

    def execute(self, action: ProposedAction) -> ExecutionResult: ...


@runtime_checkable
class ContextManager(Protocol):
    """Assembles what the model sees for the current phase.

    Reads the KG slice, retrieved references, eligible tools, validated
    opportunities, and coverage gaps, and fits the token budget. Holds its
    own references to those components (wired at construction); the
    orchestrator only tells it the phase.
    """

    def assemble(self, phase: str) -> Any: ...


@runtime_checkable
class HostedModel(Protocol):
    """The discovery decider. Takes assembled context, proposes ONE action.

    Returns ``None`` when it has no new reachable action to propose for this
    phase — the signal the orchestrator reads as "this phase is drained".
    The model only proposes; the gateway governs.
    """

    def propose(self, context: Any) -> Optional[ProposedAction]: ...


@runtime_checkable
class Planner(Protocol):
    """Deterministic graph search over the KG -> candidate attack chains."""

    def plan(self) -> Sequence[Any]: ...


@runtime_checkable
class Verifier(Protocol):
    """Grounds candidate chains in real KG evidence; drops ungrounded,
    duplicate, out-of-scope, or inconsistent ones. Feeds the queue."""

    def verify(self, chains: Sequence[Any]) -> Sequence[Any]: ...


@runtime_checkable
class OpportunityQueue(Protocol):
    """Holds validated opportunities awaiting exploitation.

    ``add_many`` returns how many were genuinely new (duplicates dropped) —
    the orchestrator reads that as part of the per-turn progress signal.
    ``pending`` counts eligible opportunities, optionally for one phase, so
    the stop-gate knows whether real work remains.
    """

    def add_many(self, opportunities: Sequence[Any]) -> int: ...

    def pending(self, phase: Optional[str] = None) -> int: ...

    def counts(self) -> dict: ...


@runtime_checkable
class Coverage(Protocol):
    """Tracks explored vs unexplored surface. DIAGNOSTIC — never a gate.

    ``fraction`` (0..1) is reported, never used to stop or continue.
    ``has_unexplored`` for a phase informs phase advancement only as a
    soft hint; the authoritative advance signal is the model draining.
    """

    def update(self) -> None: ...

    def fraction(self) -> float: ...

    def has_unexplored(self, phase: str) -> bool: ...


@runtime_checkable
class AuditLog(Protocol):
    """Records decisions and results for review and the report."""

    def record(self, event: dict) -> None: ...

    def events(self) -> list[dict]: ...


@dataclass
class ReportContext:
    """Everything the reporting engine needs on termination."""
    engagement_id: str
    outcome: str
    outcome_detail: str
    phase: dict
    budget: dict
    opportunities: dict
    coverage_diagnostic: float
    kg: dict
    kill_switch: dict
    turns: int
    lifecycle: list[dict] = field(default_factory=list)


@runtime_checkable
class Reporting(Protocol):
    """Produces the engagement deliverable from the KG + audit log.
    Triggered by the orchestrator on termination (always, even on halt)."""

    def generate(self, ctx: ReportContext) -> dict: ...
