"""Tests for the blocked-vs-stale stagnation fix (#1).

The bug: an enumeration phase drained after a single broken tool (ldap_enum erroring) + one empty
scan, so the SMB/web enumeration never ran. The fix: a turn that COULD NOT RUN (error/timeout/
denied/pending/dedup = "blocked") must not count toward the stagnation drain — only a turn that ran
cleanly and added nothing new ("stale") does. A high safety cap still bounds endless blocked turns.
"""
from __future__ import annotations

from capis.common.types import ProposedAction, RiskClass
from capis.control.gateway import PolicyGateway
from capis.control.scope import ScopeEnforcer
from capis.engagement.orchestrator import EngagementOrchestrator, OrchestratorConfig
from capis.engagement.seams import ExecStatus, ExecutionResult
from tests.engagement.test_orchestrator import Ctx, KG, Model, Parsers, Coverage, Queue, Reporting


def _classify(tool_id):
    if tool_id.startswith("recon"):
        return RiskClass.RECON
    if tool_id.startswith("enum"):
        return RiskClass.ENUMERATION
    if tool_id.startswith("exploit"):
        return RiskClass.EXPLOIT
    return None


class ScriptedExecutor:
    """OK for every tool, except tool_ids in ``errors`` which return ExecStatus.ERROR ('could not run')."""
    def __init__(self, errors=frozenset()):
        self.calls = []
        self.errors = set(errors)

    def execute(self, action):
        self.calls.append(action)
        st = ExecStatus.ERROR if action.tool_id in self.errors else ExecStatus.OK
        return ExecutionResult(action=action, status=st,
                               payload=("" if st is ExecStatus.ERROR else {}), cost=0.1)


class NoFactParsers:
    def ingest(self, result):
        return 0            # every successful run is "stale" (ran OK, nothing new)


def _orch(scenario, plan, executor, parsers, **cfg):
    scope = ScopeEnforcer(scenario.config, resolver=lambda h: [scenario.in_scope_ip])
    gw = PolicyGateway(scenario.config, scope, _classify, approver=lambda a, r: True)
    return EngagementOrchestrator(
        config=scenario.config, gateway=gw, context_manager=Ctx(), model=Model(plan),
        executor=executor, parsers=parsers, knowledge_graph=KG(), coverage=Coverage(),
        reporting=Reporting(), opportunity_queue=Queue(),
        settings=OrchestratorConfig(**cfg))


def test_errored_tool_does_not_drain_the_phase(scenario):
    # the darkness.htb bug: a broken tool must not kill enumeration before the good tools run
    ip = scenario.in_scope_ip
    ex = ScriptedExecutor(errors={"enum_broken"})
    plan = {
        "recon": [ProposedAction("recon_tool", ip)],
        "enumeration": [
            ProposedAction("enum_broken", ip, port=389),     # errors (like ldap_enum did)
            ProposedAction("enum_smb", ip, port=445),         # must still get to run
            ProposedAction("enum_web", ip, port=80),          # and this
        ],
    }
    orch = _orch(scenario, plan, ex, Parsers(KG()), stagnation_turns=2)
    orch.run()
    ran = [c.tool_id for c in ex.calls]
    assert "enum_smb" in ran and "enum_web" in ran            # error did NOT drain the phase early


def test_two_stale_runs_still_drain(scenario):
    # a tool that RUNS fine but adds nothing new twice in a row is genuine exhaustion -> drain at 2
    ip = scenario.in_scope_ip
    ex = ScriptedExecutor()
    plan = {"recon": [ProposedAction("recon_tool", ip)],
            "enumeration": [ProposedAction(f"enum_{i}", ip, port=80 + i) for i in range(5)]}
    orch = _orch(scenario, plan, ex, NoFactParsers(), stagnation_turns=2)
    orch.run()
    enum_ran = [c.tool_id for c in ex.calls if c.tool_id.startswith("enum")]
    assert len(enum_ran) == 2                                 # drained after 2 stale runs, not all 5


class _CoverageCtx(Ctx):
    """Fake context manager that reports untried-tool coverage, to exercise coverage-aware drain:
    it says 'untried tools remain' for the first `untried_for` stale checks, then 'exhausted'."""
    def __init__(self, untried_for):
        self._checks = 0
        self._untried_for = untried_for

    def has_untried_eligible(self, phase):
        self._checks += 1
        return self._checks < self._untried_for

    def note_execution(self, **kw):
        pass


def test_phase_keeps_going_while_untried_tools_remain(scenario):
    # the darkness bug: don't drain after 2 empties when installed tools remain untried.
    ip = scenario.in_scope_ip
    ex = ScriptedExecutor()
    plan = {"recon": [ProposedAction("recon_tool", ip)],
            "enumeration": [ProposedAction(f"enum_{i}", ip, port=80 + i) for i in range(6)]}
    orch = EngagementOrchestrator(
        config=scenario.config, gateway=PolicyGateway(scenario.config,
            ScopeEnforcer(scenario.config, resolver=lambda h: [ip]), _classify, approver=lambda a, r: True),
        context_manager=_CoverageCtx(untried_for=5), model=Model(plan),
        executor=ex, parsers=NoFactParsers(), knowledge_graph=KG(), coverage=Coverage(),
        reporting=Reporting(), opportunity_queue=Queue(),
        settings=OrchestratorConfig(stagnation_turns=2))   # would have drained at 2 before
    orch.run()
    enum_ran = [c.tool_id for c in ex.calls if c.tool_id.startswith("enum")]
    # old behavior drained at 2 empties; coverage-aware draining keeps going while tools are untried
    assert 4 <= len(enum_ran) <= 5


def test_blocked_safety_cap_bounds_the_loop(scenario):
    # all enum tools error -> phase must still drain, at the higher blocked cap (here 3)
    ip = scenario.in_scope_ip
    ex = ScriptedExecutor(errors={f"enum_{i}" for i in range(6)})
    plan = {"recon": [ProposedAction("recon_tool", ip)],
            "enumeration": [ProposedAction(f"enum_{i}", ip, port=80 + i) for i in range(6)]}
    orch = _orch(scenario, plan, ex, Parsers(KG()), stagnation_turns=2, max_blocked_turns=3)
    orch.run()
    enum_ran = [c.tool_id for c in ex.calls if c.tool_id.startswith("enum")]
    assert len(enum_ran) == 3                                 # bounded by max_blocked_turns, then drained
