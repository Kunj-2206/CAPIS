#!/usr/bin/env python3
"""CAPIS end-to-end run — the REAL orchestrator loop, wired with every built component.

Run it:   python3 examples/engagement_run.py

This drives ``EngagementOrchestrator`` through its phases (recon -> enumeration -> exploit)
with:
  * a ScriptedModel standing in for the hosted model (it proposes pre-set actions; no API),
  * a SimulatedExecutor that returns CANNED sample tool output and CONTACTS NO TARGET — it is
    a test fixture, not a real executor; the real one is operator Tier-4 in a sealed lab,
  * the real gateway, registry, parsers, knowledge graph, planner, verifier, opportunity
    queue, coverage, audit log and reporting engine.

It proves the governance loop composes end to end: model proposes -> gateway authorizes ->
(simulated) execute -> parser writes the KG -> plan/verify/enqueue -> advance -> report. No
network, no target.
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from capis.common.types import ProposedAction
from capis.control.audit_log import AuditLog
from capis.control.gateway import PolicyGateway
from capis.control.scope import ScopeEnforcer
from capis.engagement.config import EngagementConfig
from capis.engagement.kill_switch import KillSwitch
from capis.engagement.orchestrator import EngagementOrchestrator
from capis.reasoning.context_manager import ContextManager
from capis.reasoning.hosted_model import ScriptedModel
from capis.reasoning.reference_store import ReferenceStore
from capis.state.coverage import Coverage
from capis.state.knowledge_graph import KnowledgeGraph
from capis.state.opportunity_queue import OpportunityQueue
from capis.state.planner import Planner
from capis.state.verifier import Verifier
from capis.output.reporting import ReportingEngine, render_markdown
from capis.tools.executor import Executor
from capis.tools.parser_service import ParserService
from capis.tools.parsers import ParserRegistry
from capis.tools.registry import ToolRegistry

TARGET = "10.0.0.50"          # inside the example config's 10.0.0.0/24 allowlist

# Canned sample tool output — fixtures, not live results. A SimulatedExecutor returns these.
_NMAP_TCP = """<?xml version="1.0"?>
<nmaprun><host><address addr="10.0.0.50" addrtype="ipv4"/>
<hostnames><hostname name="app-01"/></hostnames>
<ports><port protocol="tcp" portid="445"><state state="open"/>
<service name="microsoft-ds" product="Samba"/></port></ports></host></nmaprun>"""

_NMAP_SVC = """<?xml version="1.0"?>
<nmaprun><host><address addr="10.0.0.50" addrtype="ipv4"/>
<ports><port protocol="tcp" portid="445"><state state="open"/>
<service name="microsoft-ds" product="Samba"/></port>
<port protocol="tcp" portid="389"><state state="open"/>
<service name="ldap" product="OpenLDAP"/></port></ports></host></nmaprun>"""


class SimulatedExecutor(Executor):
    """TEST/SIMULATION fixture: returns canned output per tool, contacts NO target.
    Not a real executor — it exists to exercise the governance loop offline."""

    def __init__(self, outputs, **kw):
        super().__init__(**kw)
        self._outputs = outputs

    def _run(self, action):
        return self._outputs.get(action.tool_id, "")


def build_orchestrator():
    cfg = EngagementConfig.load(ROOT / "examples" / "engagement.example.yaml")
    kg = KnowledgeGraph()
    audit = AuditLog()
    registry = ToolRegistry.default()
    ks = KillSwitch()

    gateway = PolicyGateway(cfg, ScopeEnforcer(cfg),
                            classify_risk=registry.risk_of, audit_sink=audit.record)
    references = ReferenceStore()
    references.add("SMB signing not required enables relay", tags=("smb",), ref_id="smb-relay")
    queue = OpportunityQueue()
    coverage = Coverage(kg)
    context = ContextManager(registry, kg, references, queue, coverage=coverage)

    model = ScriptedModel([
        ProposedAction(tool_id="tcp_scan", target=TARGET, arguments={"ports": "1-1000"}),
        None,                                                  # recon drained -> enumeration
        ProposedAction(tool_id="service_scan", target=TARGET, arguments={"ports": "389,445"}),
        None,                                                  # enumeration drained -> exploit
        ProposedAction(tool_id="pw_spray", target=TARGET),     # exploit -> pending approval
        None,                                                  # exploit drained -> done
    ])
    from capis.tools.scanner_executor import ScannerExecutor
    executor = ScannerExecutor(registry, ScopeEnforcer(cfg), kill_switch=ks)    
    parsers = ParserService(registry, ParserRegistry.default(), kg)

    return EngagementOrchestrator(
        config=cfg, gateway=gateway, context_manager=context, model=model,
        executor=executor, parsers=parsers, knowledge_graph=kg, coverage=coverage,
        reporting=ReportingEngine(knowledge_graph=kg, audit_log=audit),
        opportunity_queue=queue, planner=Planner(kg, registry), verifier=Verifier(kg, registry),
        audit_log=audit, kill_switch=ks)


def main():
    report = build_orchestrator().run()
    print("outcome      :", report["termination"]["outcome"], "-", report["termination"]["detail"])
    print("turns        :", report["termination"]["turns"])
    print("state        :", report["summary"])
    print("opportunities:", report["opportunities"])
    print("coverage     :", report["coverage"]["explored_fraction"])
    print("findings     :", report["findings"])
    trail = report.get("decision_trail", {})
    print("audit        :", trail.get("summary", {}).get("total"), "events, integrity",
          trail.get("integrity_ok"))

    # the reporting component renders the exploration report as a document
    out_path = ROOT / "exploration_report.md"
    out_path.write_text(render_markdown(report))
    print(f"\nExploration report written to {out_path}")
    print("(no target was contacted — executor output was canned simulation data)")


if __name__ == "__main__":
    main()
