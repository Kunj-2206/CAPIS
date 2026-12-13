"""Tests for the zap_baseline enumeration tool: URL built from the scope-validated target,
and passive alerts parsed into behavioural findings."""
from __future__ import annotations

from capis.common.types import ProposedAction
from capis.control.scope import ScopeEnforcer
from capis.engagement.config import EngagementConfig
from capis.state.knowledge_graph import KnowledgeGraph
from capis.tools.parsers import ParserRegistry
from capis.tools.registry import ToolRegistry
from capis.tools.scanner_executor import ScannerExecutor

_ZAP_OUT = """
Using the Automation Framework
WARN-NEW: X-Frame-Options Header Not Set [10020] x 2
WARN-NEW: Cookie No HttpOnly Flag [10010] x 1
FAIL-NEW: 0  WARN-NEW: 2  INFO: 0
"""


def test_zap_baseline_is_enumeration_and_uses_derived_url():
    cfg = EngagementConfig.load("examples/engagement.example.yaml")
    reg = ToolRegistry.default()
    tool = reg.get("zap_baseline")
    assert tool is not None and tool.risk_class.value == "enumeration"   # no approval gate

    ex = ScannerExecutor(reg, ScopeEnforcer(cfg))
    action = ProposedAction("zap_baseline", "10.0.0.139", port=55000)
    argv = ex._build_argv(tool.backend, action, "10.0.0.139")
    # the URL is derived from the scope-validated target + port — never model-supplied
    assert argv == ["-t", "http://10.0.0.139:55000", "-I"]


def test_zap_passive_alerts_become_findings():
    kg = KnowledgeGraph()
    delta = ParserRegistry.default().parse("zap_baseline", _ZAP_OUT, target="10.0.0.139", kg=kg)
    assert delta > 0
    snap = kg.snapshot()
    assert snap["hosts"] == 1
    assert snap["findings"] == 2                           # the two WARN-NEW alerts
    classes = {f["vuln_class"] for f in kg.export()["findings"]}
    assert "zap_x_frame_options_header_not_set" in classes
