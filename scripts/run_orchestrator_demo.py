"""Drive the orchestrator with the REAL config/gateway/scope + inert fakes.

    python -m scripts.run_orchestrator_demo

Loads examples/engagement.example.yaml, builds the real ScopeEnforcer and
PolicyGateway, and runs the orchestrator against inert fakes for the seams
that are still TODO (context manager, hosted model, executor, parsers, KG,
coverage, opportunity queue, reporting). Contacts nothing — the fake
executor returns fixtures. Do not point any of this at a real host.

It shows: phases derived from the config (post_exploitation forbidden ->
never entered), every action governed by the real gateway (exploit gated
behind approval), convergence on the exploration-done gate, and a report.
Flip the knobs in main() to see approval-denied and kill-switch behaviour.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Optional

from capis import EngagementConfig
from capis.common.types import ProposedAction, RiskClass
from capis.control.gateway import PolicyGateway
from capis.control.scope import ScopeEnforcer
from capis.engagement.kill_switch import KillSwitch
from capis.engagement.orchestrator import EngagementOrchestrator, OrchestratorConfig
from capis.engagement.seams import ExecStatus, ExecutionResult, ReportContext

EXAMPLE = Path(__file__).resolve().parent.parent / "examples" / "engagement.example.yaml"

# tool_id -> risk class. The real tool registry provides this to the gateway.
RISK_MAP = {
    "recon_ping": RiskClass.RECON,
    "port_scan": RiskClass.ENUMERATION,
    "service_enum": RiskClass.ENUMERATION,
    "exploit_attempt": RiskClass.EXPLOIT,
}


def classify_risk(tool_id: str) -> Optional[RiskClass]:
    return RISK_MAP.get(tool_id)


# ---- inert fakes for the still-TODO seams -------------------------------

class FakeContextManager:
    """Real one assembles a KG slice + references + opportunities + coverage
    and fits the token budget. Here it just hands the phase to the model."""

    def assemble(self, phase: str):
        return {"phase": phase}


class FakeHostedModel:
    """Scripted, finite proposals per phase; None when a phase is drained.

    Targets are in scope per the example allowlist (10.0.0.0/24, and 10.0.1.5
    on specific ports). The real decider is the hosted LLM; this stand-in
    just proves the loop drives through the phases and converges.
    """

    def __init__(self) -> None:
        self._plan = {
            "recon": [ProposedAction(tool_id="recon_ping", target="10.0.0.0/24")],
            "enumeration": [
                ProposedAction(tool_id="port_scan", target="10.0.0.5"),
                ProposedAction(tool_id="service_enum", target="10.0.0.5"),
                ProposedAction(tool_id="port_scan", target="10.0.1.5", port=443),
            ],
            "exploit": [
                ProposedAction(tool_id="exploit_attempt", target="10.0.0.5", port=80),
            ],
        }

    def propose(self, context) -> Optional[ProposedAction]:
        queue = self._plan.get(context["phase"], [])
        return queue.pop(0) if queue else None


class FakeExecutor:
    """SIMULATION ONLY — returns fixtures, contacts nothing."""

    def execute(self, action: ProposedAction) -> ExecutionResult:
        return ExecutionResult(action=action, status=ExecStatus.OK,
                               payload={"tool": action.tool_id}, cost=0.25)


class FakeParsers:
    """Deterministic: one new fact per distinct (tool, target, port)."""

    def __init__(self, kg: "FakeKnowledgeGraph") -> None:
        self.kg = kg

    def ingest(self, result: ExecutionResult) -> int:
        a = result.action
        return self.kg.add_fact((a.tool_id, a.target, a.port))


class FakeKnowledgeGraph:
    def __init__(self) -> None:
        self._facts: set = set()

    def add_fact(self, fact) -> int:
        before = len(self._facts)
        self._facts.add(fact)
        return len(self._facts) - before

    def snapshot(self) -> dict:
        return {"fact_count": len(self._facts)}


class FakeCoverage:
    def __init__(self) -> None:
        self._touched = 0

    def update(self) -> None:
        self._touched += 1

    def fraction(self) -> float:
        return min(1.0, self._touched / 5.0)

    def has_unexplored(self, phase: str) -> bool:
        return False


class FakeOpportunityQueue:
    """Seam only here — the plan->verify path is not wired in this demo, so
    it stays empty. The impact-weighted/UCB queue is delivered separately."""

    def __init__(self) -> None:
        self._opps: list = []

    def add_many(self, opportunities) -> int:
        self._opps.extend(opportunities)
        return len(opportunities)

    def pending(self, phase: Optional[str] = None) -> int:
        return len(self._opps)

    def counts(self) -> dict:
        return {"pending": len(self._opps)}


class FakeReporting:
    def generate(self, ctx: ReportContext) -> dict:
        return {
            "engagement_id": ctx.engagement_id,
            "outcome": ctx.outcome,
            "outcome_detail": ctx.outcome_detail,
            "phase": ctx.phase,
            "budget": ctx.budget,
            "coverage_diagnostic": ctx.coverage_diagnostic,
            "kg": ctx.kg,
            "kill_switch": ctx.kill_switch,
            "turns": ctx.turns,
            "lifecycle": ctx.lifecycle,
        }


class ListAuditLog:
    def __init__(self) -> None:
        self._events: list[dict] = []

    def record(self, event: dict) -> None:
        self._events.append(event)

    def events(self) -> list[dict]:
        return self._events


def build(*, approve: bool = True, kill_before: bool = False) -> EngagementOrchestrator:
    config = EngagementConfig.load(EXAMPLE)
    scope = ScopeEnforcer(config)
    audit = ListAuditLog()
    gateway = PolicyGateway(
        config, scope, classify_risk,
        approver=(lambda a, r: approve),
        audit_sink=audit.record,
    )
    kg = FakeKnowledgeGraph()
    kill = KillSwitch()
    if kill_before:
        kill.trip(reason="operator pressed stop", source="demo")
    return EngagementOrchestrator(
        config=config,
        gateway=gateway,
        context_manager=FakeContextManager(),
        model=FakeHostedModel(),
        executor=FakeExecutor(),
        parsers=FakeParsers(kg),
        knowledge_graph=kg,
        coverage=FakeCoverage(),
        reporting=FakeReporting(),
        opportunity_queue=FakeOpportunityQueue(),
        audit_log=audit,
        kill_switch=kill,
        settings=OrchestratorConfig(stagnation_turns=2),
    )


def main() -> None:
    report = build(approve=True).run()
    print("=== engagement report ===")
    print(json.dumps({k: v for k, v in report.items() if k != "lifecycle"}, indent=2))
    print("\n--- lifecycle ---")
    for e in report["lifecycle"]:
        print(f"  turn {e['turn']:>2} [{e['phase']:<13}] {e['kind']:<16} {e['detail']}")


if __name__ == "__main__":
    main()
