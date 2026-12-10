"""control/gateway.py — the Policy Gateway: the deterministic governance checkpoint.

Every action the hosted model proposes passes through here before any tool runs. The
model proposes; the gateway decides. It is the single most important governance
component — there is deliberately no path from the model to a tool that skips it.

Checks, in order (fail-fast; the first failure denies):
    1. Risk class resolved      — the tool must map to a known risk class.
    2. Risk class permitted      — the config's risk policy must not forbid it.
    3. In scope                  — the scope enforcer must allow the target (+ port).
    4. Within budget             — action / exploit-action / time budgets not exhausted.
    5. Approval                  — exploit-class (require_approval) needs human approval.
Only if all pass: AUTHORIZED, and budget counters are committed. Every decision is
emitted to the audit sink.

Injectable seams (real components plug in later, fakes in tests):
    classify_risk : tool_id -> RiskClass | None     (the tool registry provides this)
    scope         : a ScopeEnforcer                 (built from the same config)
    approver      : (action, risk) -> bool | None   (the operator console provides this)
    audit_sink    : (record: dict) -> None | None   (the audit log provides this)
    clock         : () -> float (monotonic seconds) (injectable for time-budget tests)
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Callable, Optional

from capis.common.types import RiskClass, ProposedAction
from capis.engagement.config import EngagementConfig
from capis.control.scope import ScopeEnforcer, ScopeDecision

# injectable seam types
RiskClassifier = Callable[[str], Optional[RiskClass]]
Approver = Callable[[ProposedAction, RiskClass], bool]
AuditSink = Callable[[dict], None]
Clock = Callable[[], float]


class Outcome(str, Enum):
    AUTHORIZED = "authorized"
    DENIED = "denied"
    PENDING_APPROVAL = "pending_approval"   # needs human approval, not yet obtained


@dataclass(frozen=True)
class GatewayDecision:
    outcome: Outcome
    action: ProposedAction
    reason: str
    risk_class: Optional[RiskClass] = None
    scope_decision: Optional[ScopeDecision] = None
    checks_passed: tuple[str, ...] = ()

    def authorized(self) -> bool:
        return self.outcome == Outcome.AUTHORIZED

    def to_audit_record(self) -> dict:
        sd = self.scope_decision
        return {
            "event": "gateway_decision",
            "outcome": self.outcome.value,
            "tool_id": self.action.tool_id,
            "target": self.action.target,
            "port": self.action.port,
            "risk_class": self.risk_class.value if self.risk_class else None,
            "reason": self.reason,
            "checks_passed": list(self.checks_passed),
            "resolved_ips": list(sd.resolved_ips) if sd else [],
        }


class PolicyGateway:
    """Governs every proposed action against one engagement's authorization."""

    def __init__(self, config: EngagementConfig, scope: ScopeEnforcer,
                 classify_risk: RiskClassifier,
                 approver: Optional[Approver] = None,
                 audit_sink: Optional[AuditSink] = None,
                 clock: Clock = time.monotonic):
        self.config = config
        self.scope = scope
        self.classify_risk = classify_risk
        self.approver = approver
        self.audit_sink = audit_sink
        self.clock = clock
        self._start = clock()
        self._actions_used = 0
        self._exploit_actions_used = 0

    # ---- public entry point ----

    def authorize(self, action: ProposedAction) -> GatewayDecision:
        checks: list[str] = []

        # 1. risk class resolved
        risk = self.classify_risk(action.tool_id)
        if risk is None:
            return self._finalize(self._deny(action, "unknown tool — no risk class", None))
        checks.append("risk-class-resolved")

        # 2. risk class permitted
        if self.config.is_forbidden(risk):
            return self._finalize(self._deny(
                action, f"risk class '{risk.value}' is forbidden this engagement", risk))
        checks.append("risk-class-permitted")

        # 3. in scope
        sd = self.scope.check(action.target, action.port)
        if not sd.allowed:
            return self._finalize(self._deny(action, f"scope: {sd.reason}", risk, sd))
        checks.append("in-scope")

        # 4. within budget
        budget_denial = self._budget_denial(action, risk, sd)
        if budget_denial is not None:
            return self._finalize(budget_denial)
        checks.append("within-budget")

        # 5. approval (exploit-class)
        if self.config.requires_approval(risk):
            if self.approver is None:
                return self._finalize(GatewayDecision(
                    Outcome.PENDING_APPROVAL, action,
                    "requires human approval (no approver wired)", risk, sd, tuple(checks)))
            if not self.approver(action, risk):
                return self._finalize(self._deny(action, "approval denied by operator", risk, sd))
            checks.append("approved")

        # authorize + commit budget
        self._commit(risk)
        return self._finalize(GatewayDecision(
            Outcome.AUTHORIZED, action, "authorized", risk, sd, tuple(checks)))

    # ---- observability ----

    def stats(self) -> dict:
        b = self.config.budgets
        return {
            "actions_used": self._actions_used,
            "actions_budget": b.max_actions,
            "exploit_actions_used": self._exploit_actions_used,
            "exploit_actions_budget": b.max_exploit_actions,
            "elapsed_minutes": round((self.clock() - self._start) / 60, 3),
            "duration_budget_minutes": b.max_duration_minutes,
        }

    # ---- internals ----

    def _budget_denial(self, action: ProposedAction, risk: RiskClass,
                       sd: ScopeDecision) -> Optional[GatewayDecision]:
        b = self.config.budgets
        if self._actions_used >= b.max_actions:
            return self._deny(action, "action budget exhausted", risk, sd)
        if risk.is_exploit_class and self._exploit_actions_used >= b.max_exploit_actions:
            return self._deny(action, "exploit-action budget exhausted", risk, sd)
        elapsed_min = (self.clock() - self._start) / 60
        if elapsed_min > b.max_duration_minutes:
            return self._deny(action, "time budget exhausted", risk, sd)
        return None

    def _commit(self, risk: RiskClass) -> None:
        self._actions_used += 1
        if risk.is_exploit_class:
            self._exploit_actions_used += 1

    @staticmethod
    def _deny(action, reason, risk, sd=None) -> GatewayDecision:
        return GatewayDecision(Outcome.DENIED, action, reason, risk, sd)

    def _finalize(self, decision: GatewayDecision) -> GatewayDecision:
        if self.audit_sink is not None:
            self.audit_sink(decision.to_audit_record())
        return decision