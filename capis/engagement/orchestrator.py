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

import dataclasses
import re
import time
from collections import Counter, deque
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
        # loop breaker: how many times each (tool,target,port,status,response) recurred with no new
        # facts, and the (tool,target,port)s that have stalled (same result too many times) so the
        # model is told to pivot instead of hammering the same failing request with varied args.
        self._response_repeat: dict = {}
        self._stalled: set = set()
        # Authenticated re-exploration: when the engagement gains a new capability (an authenticated
        # access or a discovered credential), the same read/fuzz that was already run becomes worth
        # re-running — it may now return more (e.g. a 401 endpoint once a session is held). We fold an
        # "auth epoch" into the dedup signature so a re-run after a capability gain is NOT a duplicate.
        self._auth_epoch = 0
        self._capabilities = 0               # last-seen count of accesses + credentials held
        # CHURN-AWARE PROGRESS (borrowed from RedAmon's productivity score, adapted to CAPIS's
        # deterministic KG-delta model). CAPIS already measures progress from the KG, not from the
        # model's self-report — but it treated ANY new fact as progress, so a flood of recon breadth
        # (dozens of web_endpoints off one page) masked a real stall and the run ground on. These
        # fields separate ATTACK-CHAIN ADVANCE (a capability, lever, decode step — convergence) from
        # mere BREADTH (map growth), so a breadth-only run still drains, and the measured progress
        # state is surfaced back to the model so its reasoning stays grounded in what actually changed.
        self._iters_since_chain_advance = 0  # turns since the attack chain last advanced
        self._axis_ledger: dict = {}         # semantic axis -> {"attempts", "advances"} (payload-insensitive)
        self._dup_hits = 0                   # identical actions skipped as already-run
        self._recent_verdicts: deque = deque(maxlen=self._PRODUCTIVITY_WINDOW)
        self._last_result_by_sig: dict = {}  # action signature -> short result summary (for dedup-skip surfacing)

    _STALL_SIGNAL = 3     # surface a stall note to the model after this many identical no-progress results
    _STALL_BLOCK = 5      # stop re-running the (tool,target,port) after this many — force a pivot

    # -- churn-aware productivity knobs --------------------------------
    # Findings that MOVE THE ATTACK FORWARD (a capability, a lever, a decode step) rather than just
    # widen the recon map. Judged by SHAPE (the finding's class), never by a specific route — so this
    # stays signature-free and general. Everything not listed (web_endpoint/web_content/web_path/
    # http_response/session_state/service_fingerprint/dead_end/wapiti_*) is BREADTH.
    _CHAIN_ADVANCE_CLASSES = frozenset((
        "auth_success", "breakthrough", "access_controlled", "api_route", "action_negotiation",
        "action_result", "encoded_data", "decoded_content", "login_form", "web_form", "vuln"))
    _CHURN_GRACE = 3          # early turns tolerate breadth-only; after this, breadth stops masking a stall
    _CHURN_STALL_CAP = 12     # breadth-only / empty for this many turns with NO chain advance -> drain
    _AXIS_EXHAUST = 4         # same semantic axis tried this many times with no advance -> exhausted
    # Finding classes that mark concrete post-foothold work the model could pivot to: a reusable
    # harvested credential, a privilege-escalation lead, command output, a local user/service map.
    # Used ONLY to decide whether to keep a phase alive while such work remains — never to choose the
    # next action. (The model still picks: try the web login, see it fail, move to the CVE lead.)
    _ESCALATION_CLASSES = frozenset({
        "privesc_lead", "harvested_credential", "command_result", "local_users", "local_service"})
    _PRODUCTIVITY_WINDOW = 6  # window for the "unproductive verdicts recently" score signal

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

            # Reflect any capability gained last turn (a login/credential) BEFORE assembling, so the
            # model sees the breakthrough and a tool set that is fresh again for authenticated work.
            self._refresh_auth_epoch()

            # 3. assemble context, 4. model proposes WHAT (may be None).
            context = self.context_manager.assemble(phase)
            action = self.model.propose(context)

            if action is None:
                # The model said "done". But do NOT stop while the KG still has unvisited leads —
                # that is the "explore until the frontier is empty" rule. Give it another turn (the
                # frontier is in its context) instead of draining, bounded by the blocked-turn cap so
                # a model that genuinely won't continue still terminates.
                open_leads = self._open_leads()
                esc = self._has_escalation_leads()
                if (open_leads or esc) and self._blocked_streak < self._lead_cap():
                    detail = (f"{len(open_leads)} unvisited KG lead(s) remain" if open_leads
                              else "a foothold with unpursued escalation leads remains")
                    self._log_lifecycle(
                        "continue", f"model said done but {detail} — keep exploring", phase)
                    self._record_no_progress(blocked=True)
                    continue
                self._log_lifecycle("advance", f"model drained phase '{phase}'", phase)
                self._drain_phase()
                continue

            # 5b. resolve any @v<n> value references to the EXACT held value, so the model submits a
            #     decoded code verbatim instead of retyping (and garbling) a long token.
            action = self._resolve_value_refs(action, context)

            # 6. govern every action through the single chokepoint.
            self._run_action(action, phase)

        return self._trigger_report()

    @staticmethod
    def _resolve_value_refs(action: ProposedAction, context) -> ProposedAction:
        """Replace @<id> tokens in the action's arguments with the exact value the context exposes
        for that ref — a decoded code (@v1), or a credential for the test account the engagement
        controls (@reg_user / @reg_pass). The model references a held value by id rather than copying
        a long token (which it transcribed wrongly across turns) or inventing a password it then
        can't reuse to log in. A secret value (e.g. @reg_pass) is substituted here even though the
        model was never shown its literal. Leaves everything else untouched; a token that matches no
        held ref (e.g. a literal 'a@b.c' email) is left exactly as written."""
        refs = {a["id"]: a["value"] for a in getattr(context, "assets", ())
                if isinstance(a, dict) and a.get("id") and a.get("value")}
        if not refs or not getattr(action, "arguments", None):
            return action
        pat = re.compile(r"@([A-Za-z_][A-Za-z0-9_]*)\b")

        def walk(v):
            if isinstance(v, str):
                return pat.sub(lambda m: refs.get(m.group(1), m.group(0)), v)
            if isinstance(v, dict):
                return {k: walk(x) for k, x in v.items()}
            if isinstance(v, list):
                return [walk(x) for x in v]
            return v

        resolved = walk(action.arguments)
        if resolved == action.arguments:
            return action
        return dataclasses.replace(action, arguments=resolved)

    def _action_signature(self, action: ProposedAction) -> tuple:
        """Identity of an action for dedup: same tool, target, port, arguments AND auth epoch => same
        scan. tcp_scan of the common ports vs 1-1000 differ (ports differ); a second identical sweep
        does not. The auth epoch is included so that once the engagement logs in (a new capability),
        a previously-run read/fuzz is a DIFFERENT action — the model can go back and run it
        authenticated instead of being told it already ran."""
        args = tuple(sorted((str(k), str(v)) for k, v in (action.arguments or {}).items()))
        return (action.tool_id, str(action.target), str(getattr(action, "port", None)), args,
                self._auth_epoch)

    def _refresh_auth_epoch(self) -> None:
        """Bump the auth epoch when the engagement has gained a capability (an authenticated access
        or a discovered credential) since we last looked. A capability gain is a BREAKTHROUGH — it is
        real progress — so we clear the stall set and reset the no-progress / blocked streaks: the
        phase does not drain just because every tool ran once, and the whole tool set is fresh for
        authenticated exploration. The context manager reads self._auth_epoch to scope its coverage."""
        try:
            exp = self.kg.export() or {}
            caps = len(exp.get("accesses", []) or []) + len(exp.get("credentials", []) or [])
        except Exception:                                   # noqa: BLE001 — never break the loop
            caps = self._capabilities
        if caps > self._capabilities:
            self._capabilities = caps
            self._auth_epoch += 1
            self._stalled.clear()
            self._no_progress_streak = 0
            self._blocked_streak = 0
        cm = getattr(self, "context_manager", None)
        if cm is not None:
            cm._auth_epoch = self._auth_epoch               # scope the model's coverage view to it

    # -- churn-aware productivity --------------------------------------
    def _chain_counts(self) -> tuple:
        """A cheap snapshot of the KG used to tell a CHAIN ADVANCE from mere breadth: the count of
        advance-class findings, plus the capability count (accesses + credentials). Best-effort —
        returns (0, 0) if the KG can't be read, so progress tracking never breaks the loop."""
        try:
            exp = self.kg.export() or {}
            findings = exp.get("findings", []) or []
            adv = sum(1 for f in findings
                      if isinstance(f, dict) and f.get("vuln_class") in self._CHAIN_ADVANCE_CLASSES)
            caps = len(exp.get("accesses", []) or []) + len(exp.get("credentials", []) or [])
            return adv, caps
        except Exception:                                   # noqa: BLE001
            return 0, 0

    @staticmethod
    def _axis_of(action: ProposedAction) -> tuple:
        """The SEMANTIC axis of an action: tool, target, port, path, and the SET of argument keys —
        but NOT their values. So re-POSTing one endpoint with ten payloads, or re-fuzzing one path
        with three wordlists, all collapse onto a single axis, and repetition is caught even when the
        model varies the payload every turn. General — it is the shape of the request, not any route."""
        args = getattr(action, "arguments", None) or {}
        raw = str(args.get("path") or args.get("url") or "")
        # light path normalization (no cross-module dep): drop scheme+host, query and fragment.
        path = raw.split("#", 1)[0].split("?", 1)[0]
        if "://" in path:
            path = "/" + path.split("://", 1)[1].split("/", 1)[-1] if "/" in path.split("://", 1)[1] else "/"
        path = path.rstrip("/") or "/"
        return (action.tool_id, str(action.target), str(getattr(action, "port", None)),
                path, tuple(sorted(str(k) for k in args)))

    def _record_turn_productivity(self, action: ProposedAction, advanced: bool, grew: bool) -> None:
        """Update the churn signals for one executed turn. ``advanced`` = the attack chain moved
        forward (a capability/lever/decode finding, or a new opportunity); ``grew`` = any new fact at
        all (advance or breadth). The axis ledger records whether this axis has ever advanced."""
        self._iters_since_chain_advance = 0 if advanced else self._iters_since_chain_advance + 1
        self._recent_verdicts.append("advance" if advanced else ("breadth" if grew else "none"))
        axis = self._axis_of(action)
        slot = self._axis_ledger.setdefault(axis, {"attempts": 0, "advances": 0})
        slot["attempts"] += 1
        if advanced:
            slot["advances"] += 1
        cm = getattr(self, "context_manager", None)
        if cm is not None:
            cm._productivity = self._productivity()

    def _exhausted_axes(self) -> list:
        """Axes tried ``_AXIS_EXHAUST``+ times that have never once advanced the chain — a lever the
        model keeps pulling with nothing to show. Rendered as short 'tool path' labels for the model."""
        out = []
        for (tool, _t, _p, path, _keys), s in self._axis_ledger.items():
            if s["attempts"] >= self._AXIS_EXHAUST and s["advances"] == 0:
                out.append(f"{tool} {path}".strip())
        return sorted(set(out))

    def _productivity(self) -> dict:
        """A continuous productivity read, mapped to a tier. The dominant signal is how long the
        attack chain has been stalled (turns of breadth/empty with no advance); repeated exhausted
        axes and identical-action skips add to it. Surfaced to the model (as state, not a command)
        and used as an EARLY drain trigger. Pure measurement — it prescribes no action."""
        stall = self._iters_since_chain_advance
        max_axis = max((s["attempts"] for (_a, s) in self._axis_ledger.items()
                        if s["advances"] == 0), default=0)
        unproductive = sum(1 for v in self._recent_verdicts if v != "advance")
        score = stall + 2 * max(0, max_axis - self._AXIS_EXHAUST + 1) + max(0, unproductive - 3) + self._dup_hits
        if score < 3:
            tier = "green"
        elif score < 6:
            tier = "yellow"
        elif score < 9:
            tier = "orange"
        else:
            tier = "red"
        return {"tier": tier, "score": score, "chain_stall": stall,
                "exhausted_axes": self._exhausted_axes()}

    # -- per-action governance + execution -----------------------------
    def _run_action(self, action: ProposedAction, phase: str) -> None:
        # Refresh the auth epoch first, so a read/fuzz re-proposed after a login counts as a new
        # action (authenticated) rather than a duplicate of its unauthenticated run.
        self._refresh_auth_epoch()
        # Dedup guard: refuse to re-run an identical action. The model sometimes re-proposes the
        # same scan (e.g. tcp_scan 1-1000 several turns running), which costs real wall-clock and
        # yields nothing new. Skipping counts as no-progress, so the phase drains instead.
        sig = self._action_signature(action)
        if sig in self._executed:
            self._dup_hits += 1
            self._log_lifecycle("proposed", f"{action.tool_id} -> {action.target}", phase)
            self._log_lifecycle(
                "executed", f"{action.tool_id} skipped: identical action already run this "
                            f"engagement (no re-scan)", phase)
            # surface the prior result so the model sees its own earlier outcome instead of a silent
            # skip — it can then read that state (e.g. a success it already achieved) and move on,
            # rather than re-proposing the same call it cannot tell succeeded.
            prior = self._last_result_by_sig.get(sig)
            self._note(action, f"skipped: identical to a prior run → {prior}" if prior
                       else "skipped_duplicate")
            self._record_no_progress(blocked=True)      # couldn't run (already run) — not exhaustion
            return

        # Loop breaker: this (tool,target,port) has already returned the same result too many times
        # with no new findings. Re-running it (even with tweaked args) hasn't helped, so skip and
        # make the model pivot to a different request or tool.
        loop_key = (action.tool_id, str(action.target), str(getattr(action, "port", None)))
        if loop_key in self._stalled:
            self._log_lifecycle("proposed", f"{action.tool_id} -> {action.target}", phase)
            self._log_lifecycle(
                "executed", f"{action.tool_id} skipped: same result {self._STALL_BLOCK}x with no new "
                            f"findings — pivot to a different request or tool", phase)
            self._note(action, "skipped_stalled")
            self._record_no_progress(blocked=True)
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

        # short summary of what this action returned, so a later identical proposal can be shown its
        # own prior result instead of silently skipped (keeps the model's narrative grounded).
        _payload = getattr(result, "payload", None)
        self._last_result_by_sig[sig] = (str(_payload)[:120] if _payload else result.status.value)

        new_facts = 0
        new_opps = 0
        advanced = False
        if result.status is ExecStatus.OK:
            pre_adv, pre_caps = self._chain_counts()
            new_facts = int(self.parsers.ingest(result))
            new_opps = self._grow_opportunities()
            self.coverage.update()
            post_adv, post_caps = self._chain_counts()
            # a CHAIN ADVANCE = a new advance-class finding, a capability gain, or a new opportunity.
            # breadth (more endpoints/pages) grows new_facts but does NOT advance the chain.
            advanced = (post_adv > pre_adv) or (post_caps > pre_caps) or (new_opps > 0)
            self._record_turn_productivity(action, advanced, grew=new_facts > 0)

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

        # loop breaker: track identical no-progress responses. A response that keeps coming back
        # unchanged while adding nothing new is a dead end; after a few repeats tell the model (so it
        # can reason its way out), and after a few more stop re-running it so the run doesn't spin.
        if result.status is ExecStatus.OK and new_facts == 0:
            payload = getattr(result, "payload", None)
            fp = (action.tool_id, str(action.target), str(getattr(action, "port", None)),
                  str(result.status.value), (str(payload)[:400] if payload else ""))
            n = self._response_repeat.get(fp, 0) + 1
            self._response_repeat[fp] = n
            if n == self._STALL_SIGNAL:
                summary = (str(payload)[:120] if payload else "empty response")
                self._note(action, f"repeated identical result x{n} with no new findings "
                                   f"({summary}) — change the request or try another tool")
            if n >= self._STALL_BLOCK:
                self._stalled.add((action.tool_id, str(action.target),
                                   str(getattr(action, "port", None))))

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

        # CHURN-AWARE DRAIN. The streak reset above still treats breadth as progress (so early recon
        # is not punished), but once the attack chain has not advanced for CHURN_STALL_CAP turns — even
        # while breadth keeps the fact count ticking up — the line is stalling behind a wall of recon
        # noise. Drain so the engagement pivots instead of mapping forever. Bounded and guarded; the
        # existing gates remain the primary drains. Only fires on a genuine chain stall, never on a
        # turn that just advanced.
        if (result.status is ExecStatus.OK and not advanced
                and self._iters_since_chain_advance >= self._CHURN_STALL_CAP
                and not self.phases.is_terminal):
            # While a foothold has surfaced escalation material still to pivot to, do NOT drain on
            # breadth-only churn — give the model room to work the foothold (reuse a credential,
            # chase a privesc/CVE lead) rather than ending the phase, bounded by a hard cap so it
            # can't loop forever. Enumeration (no foothold yet) is unaffected, so the useful
            # enum->exploit pivot still fires exactly as before.
            if self._has_escalation_leads() and self._iters_since_chain_advance < self._CHURN_STALL_CAP * 2:
                pass
            else:
                self._log_lifecycle(
                    "advance", f"attack chain stalled {self._iters_since_chain_advance} turns "
                               f"(breadth only, no advance) drained phase '{self.phases.current}'",
                    self.phases.current)
                self._drain_phase()
                self._iters_since_chain_advance = 0

    def _note(self, action: ProposedAction, status: str, facts: int = 0) -> None:
        """Report a resolved action to the context manager's run-history, so next turn the model
        sees what it has already tried (and which services remain uncovered). Best-effort: a
        context manager without note_execution (older impls / tests) is simply skipped."""
        cm = getattr(self, "context_manager", None)
        note = getattr(cm, "note_execution", None)
        if callable(note):
            # the specific path this action targeted (if any) marks that path VISITED, removing it
            # from the exploration frontier so the engagement moves on to unvisited leads.
            args = getattr(action, "arguments", None) or {}
            path = args.get("path") or args.get("url") or ""
            try:
                note(tool_id=action.tool_id, target=action.target,
                     port=getattr(action, "port", None), status=status, facts=int(facts or 0),
                     path=str(path))
            except Exception:        # noqa: BLE001 — history is advisory, never breaks the loop
                pass

    def _open_leads(self) -> list:
        """The KG exploration frontier (unvisited leads), via the context manager. Empty list when
        the context manager can't report it (older impls / unit fakes)."""
        cm = getattr(self, "context_manager", None)
        fn = getattr(cm, "_frontier", None)
        if callable(fn):
            try:
                return list(fn())
            except Exception:        # noqa: BLE001 — advisory, never breaks the loop
                return []
        return []

    def _has_escalation_leads(self) -> bool:
        """True when the KG shows a foothold/access AND surfaced escalation material beyond the
        foothold marker itself — i.e. there is still concrete post-foothold work to pivot to (a
        credential to reuse elsewhere, a privesc/CVE lead, host facts to act on). A fact check over
        the KG: it decides whether a phase stays ALIVE, it does not choose the action. The model is
        free to try one path, see it fail, and move to another — this just keeps the run from being
        cut off before it can."""
        try:
            data = self.kg.export() or {}
        except Exception:            # noqa: BLE001 — advisory, never breaks the loop
            return False
        findings = data.get("findings") or []
        classes = {str(f.get("vuln_class") or "") for f in findings if isinstance(f, dict)}
        has_foothold = bool(data.get("accesses")) or "foothold" in classes
        has_material = bool(classes & self._ESCALATION_CLASSES)
        return has_foothold and has_material

    def _lead_cap(self) -> int:
        """Consecutive non-executing turns to tolerate before ending a phase. Normally small
        (``max_blocked_turns``), but raised to the hard stale cap while there is still something
        concrete to pursue — an open frontier lead OR a foothold with escalation material — so the
        model gets room to pivot to it on its own. Bounded either way, so a stuck run still ends
        (and the action budget remains the ultimate ceiling)."""
        base = getattr(self.settings, "max_blocked_turns", 6)
        if self._open_leads() or self._has_escalation_leads():
            return max(base, getattr(self.settings, "max_stale_turns", 25))
        return base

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
            # Keep the phase alive while there is still something concrete to pursue — an open
            # frontier lead, or a foothold with surfaced escalation material — so a run that keeps
            # re-proposing one dead action (e.g. a web login that returns "User not found") still
            # gets room to PIVOT to those leads on its own (e.g. move to a privesc/CVE lead).
            # Bounded by the hard stale cap so a pure loop can never spin forever; the action budget
            # remains the ultimate ceiling. This declines to END the phase; it never picks the pivot.
            cap = self._lead_cap()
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
            open_leads = bool(self._open_leads())      # KG frontier: unvisited discovered leads
            hard_cap = getattr(self.settings, "max_stale_turns", 25)
            # Keep exploring while tools remain to try OR the KG still has unvisited leads. Only the
            # hard stale cap can override an open frontier, so the engagement cannot spin forever.
            drain = (not untried and not open_leads) or (self._no_progress_streak >= hard_cap)
            reason = ("frontier empty & all tools tried" if (not untried and not open_leads)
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
