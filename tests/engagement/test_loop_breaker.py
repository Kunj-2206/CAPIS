"""Loop breaker (#3): when the same (tool, target, port) returns the same result with no new facts
too many times, the orchestrator stops re-running it — even if the model keeps re-proposing it with
tweaked arguments — so the run pivots instead of spinning (the 15x register retry seen live)."""
from __future__ import annotations

from capis.common.types import ProposedAction, RiskClass
from capis.control.gateway import PolicyGateway
from capis.control.scope import ScopeEnforcer
from capis.engagement.orchestrator import EngagementOrchestrator, OrchestratorConfig
from capis.engagement.seams import ExecStatus, ExecutionResult
from tests.engagement.test_orchestrator import Ctx, KG, Model, Coverage, Queue, Reporting


def _classify(tool_id):
    if tool_id.startswith("recon"):
        return RiskClass.RECON
    if tool_id.startswith("enum"):
        return RiskClass.ENUMERATION
    if tool_id.startswith("exploit"):
        return RiskClass.EXPLOIT
    return None


class SameResponseExecutor:
    """Returns a byte-identical payload every call (like /register -> 'fill in all fields')."""
    def __init__(self):
        self.calls = []

    def execute(self, action):
        self.calls.append(action)
        return ExecutionResult(action=action, status=ExecStatus.OK,
                               payload='{"error":"Please fill in all fields"}', cost=0.1)


class NoFactParsers:
    def ingest(self, result):
        return 0


def _orch(scenario, plan, executor, **cfg):
    scope = ScopeEnforcer(scenario.config, resolver=lambda h: [scenario.in_scope_ip])
    gw = PolicyGateway(scenario.config, scope, _classify, approver=lambda a, r: True)
    return EngagementOrchestrator(
        config=scenario.config, gateway=gw, context_manager=Ctx(), model=Model(plan),
        executor=executor, parsers=NoFactParsers(), knowledge_graph=KG(), coverage=Coverage(),
        reporting=Reporting(), opportunity_queue=Queue(), settings=OrchestratorConfig(**cfg))


def test_identical_no_progress_results_stop_re_running(scenario):
    ip = scenario.in_scope_ip
    ex = SameResponseExecutor()
    # the model hammers the SAME tool/target/port 8 times with DIFFERENT args (so the existing
    # argument-dedup does NOT catch it) — exactly the live register loop.
    plan = {
        "recon": [ProposedAction("recon_tool", ip)],
        "enumeration": [ProposedAction("enum_tool", ip, port=80, arguments={"try": i})
                        for i in range(8)],
    }
    # high caps so the loop breaker — not stagnation/blocked drain — is what limits it
    orch = _orch(scenario, plan, ex, stagnation_turns=30, max_blocked_turns=30)
    orch.run()
    enum_calls = [c for c in ex.calls if c.tool_id == "enum_tool"]
    # capped at the stall-block threshold; the remaining proposals are skipped, not executed
    assert len(enum_calls) == EngagementOrchestrator._STALL_BLOCK
    assert "enum_tool" in {t for (t, _h, _p) in orch._stalled}


def test_distinct_responses_are_not_stalled(scenario):
    # a tool whose result CHANGES each call (new facts) must never be stalled
    ip = scenario.in_scope_ip

    class ProgressExecutor:
        def __init__(self): self.calls = []
        def execute(self, action):
            self.calls.append(action)
            return ExecutionResult(action=action, status=ExecStatus.OK,
                                   payload=f'{{"n":{len(self.calls)}}}', cost=0.1)

    class FactParsers:
        def __init__(self): self.n = 0
        def ingest(self, result):
            self.n += 1
            return 1            # every run adds a new fact -> real progress, never a stall

    ex = ProgressExecutor()
    scope = ScopeEnforcer(scenario.config, resolver=lambda h: [ip])
    gw = PolicyGateway(scenario.config, scope, _classify, approver=lambda a, r: True)
    plan = {"recon": [ProposedAction("recon_tool", ip)],
            "enumeration": [ProposedAction("enum_tool", ip, port=80, arguments={"try": i})
                            for i in range(6)]}
    orch = EngagementOrchestrator(
        config=scenario.config, gateway=gw, context_manager=Ctx(), model=Model(plan),
        executor=ex, parsers=FactParsers(), knowledge_graph=KG(), coverage=Coverage(),
        reporting=Reporting(), opportunity_queue=Queue(),
        settings=OrchestratorConfig(stagnation_turns=30, max_blocked_turns=30))
    orch.run()
    assert len([c for c in ex.calls if c.tool_id == "enum_tool"]) == 6   # all ran; none stalled
    assert not orch._stalled
