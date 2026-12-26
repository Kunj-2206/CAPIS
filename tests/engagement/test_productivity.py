"""Churn-aware productivity (borrowed from RedAmon, adapted to CAPIS's deterministic KG-delta model).

Progress is measured from the KG, not the model's self-report; the new piece is telling an ATTACK-
CHAIN ADVANCE (a capability / lever / decode step) from mere recon BREADTH (more endpoints/pages), so
a breadth-only run still drains instead of mapping forever, repeated same-shape requests are caught
even when the payload varies, and the measured progress state is surfaced back to the model.
"""
from __future__ import annotations

from capis.common.types import ProposedAction, RiskClass
from capis.control.gateway import PolicyGateway
from capis.control.scope import ScopeEnforcer
from capis.engagement.orchestrator import EngagementOrchestrator, OrchestratorConfig
from capis.engagement.seams import ExecStatus, ExecutionResult
from tests.engagement.test_orchestrator import Ctx, Model, Coverage, Queue, Reporting


def _classify(tool_id):
    if tool_id.startswith("recon"):
        return RiskClass.RECON
    if tool_id.startswith("enum"):
        return RiskClass.ENUMERATION
    return None


class ExportKG:
    """A KG whose export() reports findings + capability nodes, so the orchestrator can tell a chain
    advance from breadth. Parsers append to .findings / .accesses to drive the two cases."""
    def __init__(self):
        self.findings: list = []
        self.accesses: list = []
        self.credentials: list = []

    def snapshot(self) -> dict:
        return {"fact_count": len(self.findings)}

    def export(self) -> dict:
        return {"findings": list(self.findings), "accesses": list(self.accesses),
                "credentials": list(self.credentials)}


class ClassParsers:
    """Each ingest appends ONE finding of a chosen vuln_class to the KG and reports +1 fact."""
    def __init__(self, kg: ExportKG, vuln_class: str):
        self.kg, self.vuln_class = kg, vuln_class

    def ingest(self, result) -> int:
        self.kg.findings.append({"vuln_class": self.vuln_class})
        return 1


class OkExecutor:
    def __init__(self): self.calls: list = []
    def execute(self, action):
        self.calls.append(action)
        return ExecutionResult(action=action, status=ExecStatus.OK, payload="{}", cost=0.1)


def _orch(scenario, plan, executor, parsers, kg, **cfg):
    scope = ScopeEnforcer(scenario.config, resolver=lambda h: [scenario.in_scope_ip])
    gw = PolicyGateway(scenario.config, scope, _classify, approver=lambda a, r: True)
    return EngagementOrchestrator(
        config=scenario.config, gateway=gw, context_manager=Ctx(), model=Model(plan),
        executor=executor, parsers=parsers, knowledge_graph=kg, coverage=Coverage(),
        reporting=Reporting(), opportunity_queue=Queue(),
        settings=OrchestratorConfig(stagnation_turns=99, max_blocked_turns=99, max_stale_turns=99, **cfg))


def test_breadth_only_run_drains_on_chain_stall(scenario):
    # every turn adds a BREADTH finding (web_endpoint): new_facts>0 each time, so the legacy streak
    # never fires — but the attack chain never advances, so the churn gate drains the phase.
    ip = scenario.in_scope_ip
    kg = ExportKG(); ex = OkExecutor()
    plan = {"enumeration": [ProposedAction("enum_tool", ip, port=80, arguments={"path": f"/p{i}"})
                            for i in range(20)]}
    orch = _orch(scenario, plan, ex, ClassParsers(kg, "web_endpoint"), kg)
    orch.run()
    n = len([c for c in ex.calls if c.tool_id == "enum_tool"])
    assert n == EngagementOrchestrator._CHURN_STALL_CAP     # drained exactly at the chain-stall cap
    assert n < 20                                           # did NOT map all 20 leads


def test_chain_advance_keeps_the_run_going(scenario):
    # every turn adds an ADVANCE-class finding (api_route): the chain advances each turn, so churn
    # never trips and all leads are worked.
    ip = scenario.in_scope_ip
    kg = ExportKG(); ex = OkExecutor()
    plan = {"enumeration": [ProposedAction("enum_tool", ip, port=80, arguments={"path": f"/p{i}"})
                            for i in range(20)]}
    orch = _orch(scenario, plan, ex, ClassParsers(kg, "api_route"), kg)
    orch.run()
    assert len([c for c in ex.calls if c.tool_id == "enum_tool"]) == 20
    assert orch._iters_since_chain_advance == 0


def test_capability_gain_counts_as_advance(scenario):
    # a turn that yields no advance-class finding but GROWS capabilities (an access) is still an
    # advance — the privilege/state-change signal the post-admin loophole needed.
    ip = scenario.in_scope_ip
    kg = ExportKG(); ex = OkExecutor()

    class CapParsers:
        def ingest(self, result):
            kg.accesses.append("user")          # capability gain, not a finding
            return 1

    plan = {"enumeration": [ProposedAction("enum_tool", ip, port=80, arguments={"path": "/x"})]}
    orch = _orch(scenario, plan, ex, CapParsers(), kg)
    orch.run()
    assert orch._iters_since_chain_advance == 0             # the access reset the stall


def test_semantic_axis_collapses_payload_variation(scenario):
    ip = scenario.in_scope_ip
    kg = ExportKG(); ex = OkExecutor()
    # same endpoint + same arg-key set, different VALUES every turn: one semantic axis, not six.
    plan = {"enumeration": [ProposedAction("enum_tool", ip, port=80,
                                           arguments={"path": "/login", "payload": f"try{i}"})
                            for i in range(6)]}
    orch = _orch(scenario, plan, ex, ClassParsers(kg, "web_endpoint"), kg)
    orch.run()
    axes = [a for a in orch._axis_ledger if a[0] == "enum_tool"]
    assert len(axes) == 1 and orch._axis_ledger[axes[0]]["attempts"] == 6
    assert "enum_tool /login" in orch._exhausted_axes()     # 6 tries, 0 advances -> exhausted


def test_productivity_tiers(scenario):
    orch = _orch(scenario, {}, OkExecutor(), ClassParsers(ExportKG(), "web_endpoint"), ExportKG())
    assert orch._productivity()["tier"] == "green"          # fresh
    orch._iters_since_chain_advance = 10
    p = orch._productivity()
    assert p["tier"] == "red" and p["chain_stall"] == 10


def test_duplicate_skip_records_prior_result(scenario):
    ip = scenario.in_scope_ip
    kg = ExportKG(); ex = OkExecutor()
    same = ProposedAction("enum_tool", ip, port=80, arguments={"path": "/x"})
    plan = {"enumeration": [same, ProposedAction("enum_tool", ip, port=80, arguments={"path": "/x"})]}
    orch = _orch(scenario, plan, ex, ClassParsers(kg, "web_endpoint"), kg)
    orch.run()
    assert len([c for c in ex.calls if c.tool_id == "enum_tool"]) == 1   # 2nd identical was skipped
    assert orch._dup_hits == 1
