"""Engagement controller / orchestrator — the deterministic control loop.

This is the loop driver. It owns phase, continue-or-stop, budget-based
termination, and triggering the report, and it consumes the kill switch. It
binds exactly to the two components that already exist — ``EngagementConfig``
(authorization source) and ``PolicyGateway`` (governance checkpoint, which
owns the budget counters and the approval seam) — and drives the rest
through the Protocols in ``seams.py``.

Invariants it enforces (the project's deterministic-safety contract):

  1. Nothing reaches a tool except through the gateway. The orchestrator
     calls ``gateway.authorize`` for every proposed action and executes only
     on AUTHORIZED. It never calls scope directly (the gateway does) and
     never routes around the gateway.
  2. The discovery model decides *what* to try; a deterministic parser
     decides what enters the knowledge graph. The orchestrator triggers the
     capability and hands the raw result to the parser — free-form model
     output never becomes canonical state.
  3. The loop stops on the exploration-done gate (PRIMARY: the model
     surfaces no new reachable action and the opportunity queue is drained)
     or a hard backstop (kill switch / budget). Coverage is reported, never
     gated on.
  4. However it stops — drained, halted, or budget-exhausted — it triggers
     the report on the way out.

Budget note: the gateway already enforces action / exploit-action / time
budgets per call and commits the counters. The orchestrator does NOT keep a
second counter; it reads ``gateway.stats()`` to decide when a budget is the
reason to terminate, so there is exactly one source of truth for budget.

One turn, in order:
  kill check -> stop-gate -> assemble context for the phase -> model
  proposes (what) -> gateway authorize -> execute (seam) -> parse into KG
  (deterministic) -> plan + verify -> enqueue opportunities -> update
  coverage -> advance phase if the model drained it.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional

from capis.common.types import ProposedAction, RiskClass
from capis.control.gateway import GatewayDecision, Outcome, PolicyGateway
from capis.engagement.config import EngagementConfig
from capis.engagement.kill_switch import KillSwitch
from capis.engagement.seams import (
    AuditLog,
    ContextManager,
    Coverage,
    Executor,
    ExecStatus,
    HostedModel,
    KnowledgeGraph,
    OpportunityQueue,
    Parsers,
    Planner,
    ReportContext,
    Reporting,
    Verifier,
)


# Risk tiers double as the engagement phase pipeline, least -> most
# dangerous. The actual phases for a run are these filtered to the ones the
# config does not forbid, so the pipeline is derived from the authorization.
_PHASE_ORDER: tuple[RiskClass, ...] = (
    RiskClass.RECON,
    RiskClass.ENUMERATION,
    RiskClass.EXPLOIT,
    RiskClass.POST_EXPLOITATION,
)

_TERMINAL_DONE = "done"
_TERMINAL_HALTED = "halted"


class StopReason(str, Enum):
    EXPLORATION_DONE = "exploration_done"   # primary: model drained, queue empty
    BUDGET_EXHAUSTED = "budget_exhausted"   # backstop
    KILL_SWITCH = "kill_switch"             # backstop
    CONTINUE = "continue"


@dataclass
class StopDecision:
    should_continue: bool
    reason: StopReason
    detail: str = ""


class PhaseMachine:
    """Ordered phase pipeline derived from the config's risk policy.

    A phase the config forbids is never entered. The machine advances when
    the orchestrator reports the current phase drained, and reaches DONE
    past the last allowed phase. ``halt`` forces a terminal stop; the report
    still runs from whatever terminal state we land in.
    """

    def __init__(self, config: EngagementConfig) -> None:
        self._phases: tuple[str, ...] = tuple(
            r.value for r in _PHASE_ORDER if not config.is_forbidden(r)
        ) or (_PHASE_ORDER[0].value,)
        self._index = 0
        self._terminal: Optional[str] = None

    @property
    def current(self) -> str:
        return self._terminal if self._terminal is not None else self._phases[self._index]

    @property
    def is_terminal(self) -> bool:
        return self._terminal is not None

    def advance(self) -> str:
        if self._terminal is not None:
            return self._terminal
        if self._index + 1 < len(self._phases):
            self._index += 1
        else:
            self._terminal = _TERMINAL_DONE
        return self.current

    def halt(self) -> None:
        if self._terminal != _TERMINAL_DONE:
            self._terminal = _TERMINAL_HALTED

    def finish(self) -> None:
        self._terminal = _TERMINAL_DONE

    def snapshot(self) -> dict:
        return {
            "current": self.current,
            "is_terminal": self.is_terminal,
            "pipeline": self._phases,
            "completed": self._phases[: self._index] if not self.is_terminal else self._phases,
        }


@dataclass
class OrchestratorConfig:
    # Developer guard against a misbehaving model/loop, independent of the
    # budget backstop. Not a governance control.
    max_turns: int = 10_000
    # How many consecutive STALE turns (a tool ran OK but added nothing new to the KG/queue)
    # count as the phase being drained — the genuine "this phase is exhausted" signal.
    # 1 = advance as soon as a successful turn makes no progress.
    stagnation_turns: int = 2
    # Separate, higher cap for consecutive BLOCKED turns (a tool could not run: error, timeout,
    # denied, pending-approval, or a dedup-skip). A blocked turn is NOT evidence the phase is
    # exhausted — a single broken tool must not drain a phase that still has untried tools — so it
    # does not count toward stagnation_turns; this only bounds an endless run of non-executing
    # proposals so the loop still terminates.
    max_blocked_turns: int = 6
    # Hard safety cap on consecutive STALE turns when coverage-aware draining is active: normally a
    # phase drains once every installed eligible tool has been tried, but this bounds the case where
    # the model keeps proposing empty-but-new actions so the loop always terminates.
    max_stale_turns: int = 25


@dataclass
class _LifecycleEvent:
    turn: int
    phase: str
    kind: str          # proposed | denied | pending_approval | executed | advance | stop
    detail: str = ""
    at: float = field(default_factory=time.time)

    def as_dict(self) -> dict:
        return {"turn": self.turn, "phase": self.phase, "kind": self.kind, "detail": self.detail}


class EngagementOrchestrator:
    def __init__(
        self,
        *,
        config: EngagementConfig,
        gateway: PolicyGateway,
        context_manager: ContextManager,
        model: HostedModel,
        executor: Executor,
        parsers: Parsers,
        knowledge_graph: KnowledgeGraph,
        coverage: Coverage,
        reporting: Reporting,
        opportunity_queue: Optional[OpportunityQueue] = None,
        planner: Optional[Planner] = None,
        verifier: Optional[Verifier] = None,
        audit_log: Optional[AuditLog] = None,
        kill_switch: Optional[KillSwitch] = None,
        settings: Optional[OrchestratorConfig] = None,
        ledger=None,
    ) -> None:
        self.config = config
        self.gateway = gateway
        self.context_manager = context_manager
        self.model = model
        self.executor = executor
        self.parsers = parsers
        self.kg = knowledge_graph
        self.coverage = coverage
        self.reporting = reporting
        # planner/verifier/queue are the chain-discovery path; the loop runs
        # without them (model + parser-surfaced facts alone), and uses them
        # when wired.
        self.opportunity_queue = opportunity_queue
        self.planner = planner
        self.verifier = verifier
        self.audit_log = audit_log
        self.kill = kill_switch or KillSwitch()
        self.settings = settings or OrchestratorConfig()
        self.ledger = ledger          # optional learning ledger; records tool effectiveness

        self.phases = PhaseMachine(config)
        self._turns = 0
        self._lifecycle: list[_LifecycleEvent] = []
        self._no_progress_streak = 0        # consecutive STALE turns (ran OK, nothing new)
        self._blocked_streak = 0            # consecutive BLOCKED turns (could not run)
        self._last_stop: Optional[StopDecision] = None
        self._executed: set = set()          # signatures of actions already run (dedup guard)

    # -- entry point ---------------------------------------------------
    def run(self) -> dict:
        """Drive the engagement to termination and return the report."""
        self._log_lifecycle("start", f"engagement {self.config.engagement_id}")

        while self._turns < self.settings.max_turns:
            # 1. kill switch, first and every turn.
            if self.kill.is_tripped:
                self.phases.halt()
                self._last_stop = StopDecision(
                    False, StopReason.KILL_SWITCH,
                    self.kill.signal.reason if self.kill.signal else "tripped")
                break

            # 2. stop-gate (primary exploration-done + hard budget backstop).
            stop = self._evaluate_stop()
            self._last_stop = stop
            if not stop.should_continue:
                if stop.reason is StopReason.BUDGET_EXHAUSTED:
                    self.phases.halt()
                else:
                    self.phases.finish()
                break

            self._turns += 1
            phase = self.phases.current

            # 3. assemble context, 4. model proposes WHAT (may be None).
            context = self.context_manager.assemble(phase)
            action = self.model.propose(context)

            if action is None:
                # Model has nothing new for this phase -> it is drained.
                # Advancing past the last phase makes the pipeline terminal,
                # which the stop-gate reads as exploration-done next turn.
                self._log_lifecycle("advance", f"model drained phase '{phase}'", phase)
                self._drain_phase()
                continue

            # 6. govern every action through the single chokepoint.
            self._run_action(action, phase)

        return self._trigger_report()

    @staticmethod
    def _action_signature(action: ProposedAction) -> tuple:
        """Identity of an action for dedup: same tool, target, port and arguments => same scan.
        tcp_scan of the common ports vs 1-1000 differ (ports differ); a second identical sweep
        does not."""
        args = tuple(sorted((str(k), str(v)) for k, v in (action.arguments or {}).items()))
        return (action.tool_id, str(action.target), str(getattr(action, "port", None)), args)

    # -- per-action governance + execution -----------------------------
    def _run_action(self, action: ProposedAction, phase: str) -> None:
        # Dedup guard: refuse to re-run an identical action. The model sometimes re-proposes the
        # same scan (e.g. tcp_scan 1-1000 several turns running), which costs real wall-clock and
        # yields nothing new. Skipping counts as no-progress, so the phase drains instead.
        sig = self._action_signature(action)
        if sig in self._executed:
            self._log_lifecycle("proposed", f"{action.tool_id} -> {action.target}", phase)
            self._log_lifecycle(
                "executed", f"{action.tool_id} skipped: identical action already run this "
                            f"engagement (no re-scan)", phase)
            self._note(action, "skipped_duplicate")
            self._record_no_progress(blocked=True)      # couldn't run (already run) — not exhaustion
            return

        decision: GatewayDecision = self.gateway.authorize(action)
        self._log_lifecycle("proposed", f"{action.tool_id} -> {action.target}", phase)

        if decision.outcome is Outcome.DENIED:
            self._log_lifecycle("denied", decision.reason, phase)
            self._note(action, "denied")
            self._record_no_progress(blocked=True)      # couldn't run (scope/policy) — not exhaustion
            return

        if decision.outcome is Outcome.PENDING_APPROVAL:
            # The gateway permits it only with operator approval, and none is
            # wired into the gateway. The orchestrator never bypasses that —
            # the action is surfaced but not actionable this run.
            self._log_lifecycle("pending_approval", decision.reason, phase)
            self._note(action, "pending_approval")
            self._record_no_progress(blocked=True)      # not executed (no approver) — not exhaustion
            return

        # Re-check the kill switch immediately before touching the target.
        if self.kill.is_tripped:
            self._log_lifecycle("executed", "skipped: kill switch tripped", phase)
            return

        # 7. execute (seam) -> parse into KG (deterministic) -> grow chains.
        result = self.executor.execute(action)
        self._executed.add(sig)          # mark seen so an identical re-proposal is skipped next time
        if self.audit_log is not None:
            self.audit_log.record({
                "event": "execution_result",
                "tool_id": action.tool_id,
                "target": action.target,
                "status": result.status.value,
                "cost": result.cost,
            })

        new_facts = 0
        new_opps = 0
        if result.status is ExecStatus.OK:
            new_facts = int(self.parsers.ingest(result))
            new_opps = self._grow_opportunities()
            self.coverage.update()

        self._log_lifecycle(
            "executed",
            f"{action.tool_id} status={result.status.value} +facts={new_facts} +opps={new_opps}",
            phase,
        )

        # learning: log this run's effectiveness in its situation (service category + server), so
        # the ledger can rank tools by what actually produces findings on this kind of target.
        self._record_effectiveness(action, result, new_facts)
        # run-history for the model: what ran here and whether it produced anything.
        self._note(action, result.status.value, new_facts)

        if new_facts > 0 or new_opps > 0:
            self._no_progress_streak = 0            # real progress resets both streaks
            self._blocked_streak = 0
        elif result.status is not ExecStatus.OK:
            # the tool could not run (error/timeout) — environmental, not phase exhaustion, so it
            # must NOT drain a phase that still has other tools to try.
            self._record_no_progress(blocked=True)
        else:
            # ran cleanly but added nothing new — the genuine "phase drying up" signal.
            self._record_no_progress(blocked=False)

    def _note(self, action: ProposedAction, status: str, facts: int = 0) -> None:
        """Report a resolved action to the context manager's run-history, so next turn the model
        sees what it has already tried (and which services remain uncovered). Best-effort: a
        context manager without note_execution (older impls / tests) is simply skipped."""
        cm = getattr(self, "context_manager", None)
        note = getattr(cm, "note_execution", None)
        if callable(note):
            try:
                note(tool_id=action.tool_id, target=action.target,
                     port=getattr(action, "port", None), status=status, facts=int(facts or 0))
            except Exception:        # noqa: BLE001 — history is advisory, never breaks the loop
                pass

    def _record_effectiveness(self, action: ProposedAction, result, new_facts: int) -> None:
        if self.ledger is None:
            return
        try:
            from capis.learning.ledger import service_context
            from capis.reasoning.playbook import categorize
            # find the discovered service for this target:port to derive its category + server
            product = None
            port = getattr(action, "port", None)
            for svc in (self.kg.export() or {}).get("services", []):
                if svc.get("host_ip") == action.target and (port is None or svc.get("port") == port):
                    product = svc.get("product") or svc.get("banner")
                    break
            ctx = service_context(categorize(product, port), product)
            self.ledger.record(action.tool_id, ctx,
                               ok=(result.status is ExecStatus.OK), findings=new_facts)
        except Exception:        # noqa: BLE001 — learning is best-effort, never breaks the loop
            pass

    def _grow_opportunities(self) -> int:
        """Run the chain-discovery path if it is wired: plan -> verify ->
        enqueue. Returns how many genuinely new opportunities were added."""
        if not (self.planner and self.verifier and self.opportunity_queue):
            return 0
        chains = self.planner.plan()
        verified = self.verifier.verify(chains)
        return int(self.opportunity_queue.add_many(verified))

    # -- phase + stop logic --------------------------------------------
    def _drain_phase(self) -> None:
        """Advance past the current phase. ``PhaseMachine.advance`` goes to
        the next phase mid-pipeline and to a terminal (DONE) state past the
        last one, so the stop-gate finishes the run on the next turn."""
        self.phases.advance()
        self._no_progress_streak = 0
        self._blocked_streak = 0

    def _record_no_progress(self, blocked: bool = False) -> None:
        """Record a turn that advanced nothing. ``blocked`` = the action could not run (error,
        timeout, denied, pending-approval, dedup-skip): that is an environmental hiccup, NOT a sign
        the phase is exhausted, so it only counts toward a high safety cap. A non-blocked (stale)
        turn — a tool that ran cleanly but added nothing new — is the real exhaustion signal and
        drains the phase at ``stagnation_turns``. Either way, real progress elsewhere resets both."""
        if blocked:
            self._blocked_streak += 1
            cap = getattr(self.settings, "max_blocked_turns", 6)
            if self._blocked_streak >= cap and not self.phases.is_terminal:
                self._log_lifecycle(
                    "advance", f"too many non-executing turns ({self._blocked_streak}) drained "
                               f"phase '{self.phases.current}'", self.phases.current)
                self._drain_phase()
            return
        self._no_progress_streak += 1
        if self.phases.is_terminal:
            return
        phase = self.phases.current
        # COVERAGE-AWARE draining. A phase is only truly drained once every installed, phase-
        # eligible tool has been TRIED — not after an arbitrary couple of empty results. So while
        # untried applicable tools remain, keep going (up to a high safety cap) instead of advancing
        # after 2 empties and cutting off the tools that would actually find something (ldap_enum,
        # web discovery, vhost_fuzz, …). When the context manager can't report coverage (unit-test
        # fakes), fall back to the simple stagnation_turns threshold.
        cm = getattr(self, "context_manager", None)
        knows_coverage = callable(getattr(cm, "has_untried_eligible", None))
        if knows_coverage:
            try:
                untried = cm.has_untried_eligible(phase)
            except Exception:        # noqa: BLE001 — advisory; fail toward the streak cap
                untried = False
            hard_cap = getattr(self.settings, "max_stale_turns", 25)
            drain = (not untried) or (self._no_progress_streak >= hard_cap)
            reason = ("all installed tools tried" if not untried
                      else f"stale cap {hard_cap} reached")
        else:
            drain = self._no_progress_streak >= self.settings.stagnation_turns
            reason = "stagnation"
        if drain:
            self._log_lifecycle("advance", f"{reason} drained phase '{phase}'", phase)
            self._drain_phase()

    def _evaluate_stop(self) -> StopDecision:
        if self.kill.is_tripped:
            return StopDecision(False, StopReason.KILL_SWITCH,
                                self.kill.signal.reason if self.kill.signal else "tripped")

        budget_limit = self._budget_exhausted()
        if budget_limit is not None:
            return StopDecision(False, StopReason.BUDGET_EXHAUSTED,
                                f"budget limit reached: {budget_limit}")

        # Primary completion signal: the pipeline is terminal — the model
        # surfaced no new reachable action in any permitted phase. Any
        # opportunities still queued at that point are reported as unpursued
        # (e.g. left for a future engagement / more budget / another phase),
        # a diagnostic, not a reason to spin. A momentarily empty queue
        # mid-pipeline is NOT done: only the model draining every phase is.
        if self.phases.is_terminal:
            pending = self.opportunity_queue.pending() if self.opportunity_queue else 0
            detail = "all permitted phases drained (model surfaced no new reachable action)"
            if pending:
                detail += f"; {pending} opportunity(ies) left unpursued"
            return StopDecision(False, StopReason.EXPLORATION_DONE, detail)

        return StopDecision(True, StopReason.CONTINUE)

    def _budget_exhausted(self) -> Optional[str]:
        """Read the gateway's own counters (single source of truth)."""
        stats = self.gateway.stats()
        if stats["actions_used"] >= stats["actions_budget"]:
            return "actions"
        if stats["exploit_actions_used"] >= stats["exploit_actions_budget"]:
            return "exploit_actions"
        if stats["elapsed_minutes"] >= stats["duration_budget_minutes"]:
            return "duration"
        return None

    # -- reporting -----------------------------------------------------
    def _log_lifecycle(self, kind: str, detail: str, phase: str = "-") -> None:
        ev = _LifecycleEvent(turn=self._turns, phase=phase, kind=kind, detail=detail)
        self._lifecycle.append(ev)
        if self.audit_log is not None:
            self.audit_log.record({"event": "orchestrator", **ev.as_dict()})

    def _trigger_report(self) -> dict:
        self._log_lifecycle("stop", self._last_stop.detail if self._last_stop else "", self.phases.current)
        ctx = ReportContext(
            engagement_id=self.config.engagement_id,
            outcome=self._last_stop.reason.value if self._last_stop else "unknown",
            outcome_detail=self._last_stop.detail if self._last_stop else "",
            phase=self.phases.snapshot(),
            budget=self.gateway.stats(),
            opportunities=self.opportunity_queue.counts() if self.opportunity_queue else {},
            coverage_diagnostic=self.coverage.fraction(),
            kg=self.kg.snapshot(),
            kill_switch=(
                self.kill.signal.to_audit_record() if self.kill.signal
                else {"tripped": False}
            ),
            turns=self._turns,
            lifecycle=[e.as_dict() for e in self._lifecycle],
        )
        return self.reporting.generate(ctx)
