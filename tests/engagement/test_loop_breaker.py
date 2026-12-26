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


# ---- lead-aware draining: keep the phase alive while there's unpursued escalation work ----------
# Run cf9b1c23 drained the exploit phase on "too many non-executing turns (6)" while it held an SSH
# admin foothold AND a privesc/CVE lead (the OverlayFS mail) — cutting it off before it could pivot
# from the dead web-login loop to the escalation lead. The stop decision must stay alive while such
# leads remain (bounded by the hard cap), WITHOUT choosing the pivot.
from capis.state.knowledge_graph import KnowledgeGraph as _RealKG


class _Settings:
    max_blocked_turns = 6
    max_stale_turns = 25


def _probe():
    o = EngagementOrchestrator.__new__(EngagementOrchestrator)
    o.context_manager = None            # no frontier source -> _open_leads() == []
    o.settings = _Settings()
    return o


def test_foothold_plus_escalation_material_keeps_phase_alive():
    kg = _RealKG(); kg.observe_service("10.0.0.9", 80, product="nginx")
    sid = kg.service_node_id("10.0.0.9", 80)
    kg.observe_access("10.0.0.9", level="user")                    # a foothold
    kg.observe_finding(sid, vuln_class="harvested_credential", detail="admin cred from .env", severity="info")
    kg.observe_finding(sid, vuln_class="privesc_lead", detail="mail: OverlayFS/FUSE kernel CVE", severity="info")
    o = _probe(); o.kg = kg
    assert o._has_escalation_leads() is True
    assert o._lead_cap() == 25            # raised from 6 -> room to pivot before the phase ends


def test_routine_enum_findings_are_not_escalation_leads():
    kg = _RealKG(); kg.observe_service("10.0.0.9", 80, product="nginx")
    sid = kg.service_node_id("10.0.0.9", 80)
    kg.observe_finding(sid, vuln_class="web_endpoint", detail="/login", severity="info")
    o = _probe(); o.kg = kg
    assert o._has_escalation_leads() is False
    assert o._lead_cap() == 6             # no leads -> drains promptly, unchanged behaviour


def test_bare_foothold_without_escalation_material_does_not_hold_phase():
    kg = _RealKG(); kg.observe_service("10.0.0.9", 80, product="nginx")
    sid = kg.service_node_id("10.0.0.9", 80)
    kg.observe_finding(sid, vuln_class="foothold", detail="www-data", severity="info")
    o = _probe(); o.kg = kg
    assert o._has_escalation_leads() is False   # foothold marker alone is not "work remaining"
