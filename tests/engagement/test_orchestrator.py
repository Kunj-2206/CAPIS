"""Tests for the engagement orchestrator.

Engagement values (targets, budgets, forbidden phases) are derived from the
example config via the `scenario` fixture, matching the gateway/scope tests.
The orchestrator runs against the REAL ScopeEnforcer and PolicyGateway; only
the still-TODO seams (context, model, executor, parsers, KG, coverage,
opportunity queue, reporting) are inline fakes.
"""
from __future__ import annotations

from typing import Optional

import pytest

from capis.common.types import ProposedAction, RiskClass
from capis.control.gateway import PolicyGateway
from capis.control.scope import ScopeEnforcer
from capis.engagement.kill_switch import KillSwitch
from capis.engagement.orchestrator import EngagementOrchestrator, OrchestratorConfig
from capis.engagement.seams import ExecStatus, ExecutionResult, ReportContext

RISK_MAP = {
    "recon_tool": RiskClass.RECON,
    "enum_tool": RiskClass.ENUMERATION,
    "exploit_tool": RiskClass.EXPLOIT,
}


def classify(tool_id: str) -> Optional[RiskClass]:
    return RISK_MAP.get(tool_id)


class Ctx:
    def assemble(self, phase: str):
        return phase


class Model:
    """Scripted finite proposals per phase; None when the phase is drained."""
    def __init__(self, plan: dict[str, list[ProposedAction]]):
        self._plan = {k: list(v) for k, v in plan.items()}

    def propose(self, context) -> Optional[ProposedAction]:
        q = self._plan.get(context, [])
        return q.pop(0) if q else None


class KG:
    def __init__(self):
        self.facts: set = set()

    def add(self, fact) -> int:
        n = len(self.facts)
        self.facts.add(fact)
        return len(self.facts) - n

    def snapshot(self) -> dict:
        return {"fact_count": len(self.facts)}


class Parsers:
    def __init__(self, kg: KG):
        self.kg = kg
        self.ingested = 0

    def ingest(self, result: ExecutionResult) -> int:
        self.ingested += 1
        a = result.action
        return self.kg.add((a.tool_id, a.target, a.port))


class Executor:
    def __init__(self):
        self.calls: list = []

    def execute(self, action: ProposedAction) -> ExecutionResult:
        self.calls.append(action)
        return ExecutionResult(action=action, status=ExecStatus.OK, payload={}, cost=0.1)


class Coverage:
    def __init__(self): self.n = 0
    def update(self): self.n += 1
    def fraction(self) -> float: return min(1.0, self.n / 3)
    def has_unexplored(self, phase: str) -> bool: return False


class Queue:
    def __init__(self): self.items = []
    def add_many(self, opps): self.items.extend(opps); return len(opps)
    def pending(self, phase=None): return len(self.items)
    def counts(self): return {"pending": len(self.items)}


class Reporting:
    def generate(self, ctx: ReportContext) -> dict:
        return {
            "outcome": ctx.outcome, "detail": ctx.outcome_detail,
            "phase": ctx.phase, "budget": ctx.budget, "kg": ctx.kg,
            "kill_switch": ctx.kill_switch, "turns": ctx.turns,
            "lifecycle": ctx.lifecycle,
        }


def build(scenario, *, plan=None, approve=True, kill=None, budget_actions=None):
    cfg = scenario.config
    if budget_actions is not None:
        cfg = cfg.model_copy(update={"budgets": cfg.budgets.model_copy(
            update={"max_actions": budget_actions})})
    scope = ScopeEnforcer(cfg, resolver=lambda h: [scenario.in_scope_ip])
    gw = PolicyGateway(cfg, scope, classify, approver=lambda a, r: approve)
    kg = KG()
    ex = Executor()
    parsers = Parsers(kg)
    if plan is None:
        plan = {
            "recon": [ProposedAction(tool_id="recon_tool", target=scenario.in_scope_ip)],
            "enumeration": [ProposedAction(tool_id="enum_tool", target=scenario.in_scope_ip)],
            "exploit": [ProposedAction(tool_id="exploit_tool", target=scenario.in_scope_ip)],
        }
    orch = EngagementOrchestrator(
        config=cfg, gateway=gw, context_manager=Ctx(), model=Model(plan),
        executor=ex, parsers=parsers, knowledge_graph=kg, coverage=Coverage(),
        reporting=Reporting(), opportunity_queue=Queue(),
        kill_switch=kill, settings=OrchestratorConfig(stagnation_turns=2),
    )
    return orch, ex, parsers, kg


# ---- convergence ----

def test_converges_on_exploration_done(scenario):
    orch, ex, parsers, kg = build(scenario)
    rep = orch.run()
    assert rep["outcome"] == "exploration_done"
    assert rep["phase"]["current"] == "done"
    assert len(ex.calls) == 3                       # recon + enum + exploit each ran once
    assert kg.facts                                  # parser committed facts


def test_forbidden_phase_excluded_from_pipeline(scenario):
    # post_exploitation is forbidden by default in the example config
    orch, *_ = build(scenario)
    rep = orch.run()
    assert "post_exploitation" not in rep["phase"]["pipeline"]
    assert rep["phase"]["pipeline"][0] == "recon"


# ---- kill switch ----

def test_kill_switch_before_start_halts_and_reports(scenario):
    ks = KillSwitch(); ks.trip(reason="stop", source="test")
    orch, ex, *_ = build(scenario, kill=ks)
    rep = orch.run()
    assert rep["outcome"] == "kill_switch"
    assert rep["phase"]["current"] == "halted"
    assert rep["turns"] == 0 and ex.calls == []     # nothing executed
    assert rep["kill_switch"]["event"] == "kill_switch_tripped"


def test_kill_switch_condition_mid_run(scenario):
    ks = KillSwitch()
    state = {"turn": 0}
    # trip once a couple of actions have run
    ks.add_trip_condition(lambda: "mid-run halt" if state["turn"] >= 2 else None)
    orch, ex, *_ = build(scenario, kill=ks)
    # advance the condition's view of progress as the executor is called
    orig = orch.executor.execute
    def wrapped(a):
        state["turn"] += 1
        return orig(a)
    orch.executor.execute = wrapped
    rep = orch.run()
    assert rep["outcome"] == "kill_switch"
    assert rep["phase"]["current"] == "halted"


# ---- budget backstop ----

def test_budget_backstop_halts(scenario):
    orch, ex, *_ = build(scenario, budget_actions=2)
    rep = orch.run()
    assert rep["outcome"] == "budget_exhausted"
    assert rep["budget"]["actions_used"] == 2
    assert len(ex.calls) == 2


# ---- governance: every action is gatewayed ----

def test_approval_denied_blocks_exploit_but_run_completes(scenario):
    orch, ex, *_ = build(scenario, approve=False)
    rep = orch.run()
    assert rep["outcome"] == "exploration_done"      # still converges
    assert rep["budget"]["exploit_actions_used"] == 0  # exploit never committed
    executed_tools = {a.tool_id for a in ex.calls}
    assert "exploit_tool" not in executed_tools      # denied before execution


def test_out_of_scope_action_denied_never_executed(scenario):
    plan = {
        "recon": [ProposedAction(tool_id="recon_tool", target=scenario.out_of_scope_ip)],
        "enumeration": [],
        "exploit": [],
    }
    orch, ex, parsers, kg = build(scenario, plan=plan)
    rep = orch.run()
    assert ex.calls == []                            # gateway denied -> no execution
    assert parsers.ingested == 0                     # parser (sole KG writer) never ran
    assert kg.facts == set()
    assert rep["outcome"] == "exploration_done"


def test_unknown_tool_denied_never_executed(scenario):
    plan = {"recon": [ProposedAction(tool_id="mystery_tool", target=scenario.in_scope_ip)],
            "enumeration": [], "exploit": []}
    orch, ex, parsers, kg = build(scenario, plan=plan)
    orch.run()
    assert ex.calls == [] and parsers.ingested == 0  # unknown risk class -> denied
