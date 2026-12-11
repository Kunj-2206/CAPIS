"""Tests for the markdown exploration-report renderer."""
from __future__ import annotations

from capis.engagement.seams import ReportContext
from capis.output.reporting import ReportingEngine, render_markdown
from capis.state.knowledge_graph import KnowledgeGraph

HOST = "10.0.0.50"


def _report():
    kg = KnowledgeGraph()
    kg.observe_service(HOST, 445, product="smb")
    kg.observe_finding(KnowledgeGraph.host_node_id(HOST), vuln_class="weak_smb_signing",
                       severity="high", detail="SMB signing not required")
    ctx = ReportContext(engagement_id="ENG-TEST", outcome="exploration_done", outcome_detail="drained",
                        phase={"current": "done"}, budget={"actions_used": 2, "actions_budget": 50},
                        opportunities={"pending": 3}, coverage_diagnostic=0.5, kg=kg.snapshot(),
                        kill_switch={"tripped": False}, turns=4, lifecycle=[
                            {"turn": 1, "phase": "recon", "kind": "executed", "detail": "tcp_scan"}])
    return ReportingEngine(knowledge_graph=kg).generate(ctx)


def test_render_includes_core_sections():
    md = render_markdown(_report())
    for heading in ("# Exploration Report", "## Discovered state", "## Findings",
                    "## Impact", "## Remediation", "## Timeline"):
        assert heading in md


def test_render_surfaces_a_finding_and_outcome():
    md = render_markdown(_report())
    assert "weak_smb_signing" in md
    assert "exploration_done" in md
    assert "50%" in md                      # coverage rendered as a percentage


def test_render_method_on_engine_matches_function():
    kg = KnowledgeGraph()
    ctx = ReportContext(engagement_id="E", outcome="done", outcome_detail="", phase={},
                        budget={}, opportunities={}, coverage_diagnostic=0.0, kg=kg.snapshot(),
                        kill_switch={"tripped": False}, turns=0, lifecycle=[])
    engine = ReportingEngine(knowledge_graph=kg)
    assert engine.render(ctx) == render_markdown(engine.generate(ctx))
