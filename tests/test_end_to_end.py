"""End-to-end integration: the real orchestrator loop wired with every built component.

Proves each component satisfies the orchestrator's seams and that the governed loop runs to
a report. Uses a ScriptedModel and a SimulatedExecutor (canned output, no target contacted).
Also covers the ParserService bridge (the Parsers seam) directly.
"""
from __future__ import annotations

from capis.common.types import ProposedAction
from capis.control.audit_log import AuditLog
from capis.control.gateway import PolicyGateway
from capis.control.scope import ScopeEnforcer
from capis.engagement.config import EngagementConfig
from capis.engagement.kill_switch import KillSwitch
from capis.engagement.orchestrator import EngagementOrchestrator
from capis.engagement.seams import ExecutionResult, ExecStatus
from capis.reasoning.context_manager import ContextManager
from capis.reasoning.hosted_model import ScriptedModel
from capis.reasoning.reference_store import ReferenceStore
from capis.state.coverage import Coverage
from capis.state.knowledge_graph import KnowledgeGraph
from capis.state.opportunity_queue import OpportunityQueue
from capis.state.planner import Planner
from capis.state.verifier import Verifier
from capis.output.reporting import ReportingEngine
from capis.tools.executor import Executor
from capis.tools.parser_service import ParserService
from capis.tools.parsers import ParserRegistry
from capis.tools.registry import ToolRegistry

TARGET = "10.0.0.50"

_NMAP_TCP = ('<nmaprun><host><address addr="10.0.0.50" addrtype="ipv4"/><ports>'
             '<port protocol="tcp" portid="445"><state state="open"/>'
             '<service name="microsoft-ds" product="Samba"/></port></ports></host></nmaprun>')
_NMAP_SVC = ('<nmaprun><host><address addr="10.0.0.50" addrtype="ipv4"/><ports>'
             '<port protocol="tcp" portid="445"><state state="open"/>'
             '<service name="microsoft-ds" product="Samba"/></port>'
             '<port protocol="tcp" portid="389"><state state="open"/>'
             '<service name="ldap" product="OpenLDAP"/></port></ports></host></nmaprun>')


class SimulatedExecutor(Executor):
    """Canned output per tool; contacts no target."""
    def __init__(self, outputs, **kw):
        super().__init__(**kw)
        self._outputs = outputs

    def _run(self, action):
        return self._outputs.get(action.tool_id, "")


def _build(scenario):
    cfg = scenario.config
    kg = KnowledgeGraph()
    audit = AuditLog()
    registry = ToolRegistry.default()
    ks = KillSwitch()
    gateway = PolicyGateway(cfg, ScopeEnforcer(cfg), classify_risk=registry.risk_of,
                            audit_sink=audit.record)
    queue = OpportunityQueue()
    coverage = Coverage(kg)
    context = ContextManager(registry, kg, ReferenceStore(), queue, coverage=coverage)
    model = ScriptedModel([
        ProposedAction(tool_id="tcp_scan", target=TARGET, arguments={"ports": "1-1000"}),
        None,
        ProposedAction(tool_id="service_scan", target=TARGET, arguments={"ports": "389,445"}),
        None,
        ProposedAction(tool_id="pw_spray", target=TARGET),
        None,
    ])
    executor = SimulatedExecutor({"tcp_scan": _NMAP_TCP, "service_scan": _NMAP_SVC},
                                 kill_switch=ks)
    orch = EngagementOrchestrator(
        config=cfg, gateway=gateway, context_manager=context, model=model, executor=executor,
        parsers=ParserService(registry, ParserRegistry.default(), kg),
        knowledge_graph=kg, coverage=coverage,
        reporting=ReportingEngine(knowledge_graph=kg, audit_log=audit),
        opportunity_queue=queue, planner=Planner(kg, registry), verifier=Verifier(kg, registry),
        audit_log=audit, kill_switch=ks)
    return orch, kg, queue


def test_full_loop_runs_to_a_report(scenario):
    orch, kg, queue = _build(scenario)
    report = orch.run()
    assert report["termination"]["outcome"] == "exploration_done"   # drained, not budget/kill
    assert 0 < report["termination"]["turns"] < 50                   # terminated promptly


def test_loop_populates_the_knowledge_graph(scenario):
    orch, kg, queue = _build(scenario)
    orch.run()
    snap = kg.snapshot()
    assert snap["hosts"] == 1
    assert snap["services"] == 2          # 445 from recon, 389 added during enumeration


def test_loop_discovers_opportunities_and_audits_cleanly(scenario):
    orch, kg, queue = _build(scenario)
    report = orch.run()
    assert report["opportunities"]["pending"] > 0                   # planner/verifier produced some
    assert report["decision_trail"]["integrity_ok"] is True         # audit chain intact


def test_every_decision_passed_through_the_gateway(scenario):
    orch, kg, queue = _build(scenario)
    report = orch.run()
    # exploit tool (pw_spray) must have been gated, never auto-run
    kinds = [e["kind"] for e in report["evidence"]["lifecycle"]]
    assert "pending_approval" in kinds


# ---- the ParserService bridge (Parsers seam) ----

def test_parser_service_routes_output_to_the_kg():
    registry = ToolRegistry.default()
    kg = KnowledgeGraph()
    svc = ParserService(registry, ParserRegistry.default(), kg)
    action = ProposedAction(tool_id="tcp_scan", target=TARGET)
    result = ExecutionResult(action=action, status=ExecStatus.OK, payload=_NMAP_TCP)
    assert svc.ingest(result) > 0
    assert kg.snapshot()["services"] == 1


def test_parser_service_unknown_tool_falls_back_to_raw():
    kg = KnowledgeGraph()
    svc = ParserService(ToolRegistry.default(), ParserRegistry.default(), kg)
    action = ProposedAction(tool_id="not_a_tool", target=TARGET)
    result = ExecutionResult(action=action, status=ExecStatus.OK, payload="whatever")
    assert svc.ingest(result) == 0
    assert kg.snapshot()["nodes"] == 0
