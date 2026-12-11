"""Tests for the MCP import adapter — third-party tools in as GOVERNED, quarantined artifacts.

Domain inputs: MCP ``tools/list`` advertisements (including a Burp-shaped one). The two
gateway-governance tests use the ``scenario`` fixture to show an imported tool run against the
REAL policy gateway — demonstrating that an imported exploit tool is never auto-run, and that
the quarantine default is forbidden outright.
"""
from __future__ import annotations

import pytest

from capis.common.types import RiskClass, ProposedAction
from capis.control.gateway import PolicyGateway, Outcome
from capis.control.scope import ScopeEnforcer
from capis.tools.artifact import McpBackend
from capis.tools.mcp_import import McpToolImporter, ImportedTool

# a Burp Suite bridge might advertise these via tools/list
_BURP_ACTIVE_SCAN = {
    "name": "active_scan",
    "description": "Launch a Burp Suite active scan against a target URL.",
    "inputSchema": {
        "type": "object",
        "properties": {
            "url": {"type": "string", "description": "target URL"},
            "scan_config": {"type": "string", "enum": ["lightweight", "deep"],
                            "default": "lightweight"},
        },
        "required": ["url"],
    },
}
_BURP_PASSIVE = {
    "name": "passive issues",          # deliberately messy name — exercises the slug
    "description": "Fetch passively-identified issues.",
    "inputSchema": {"type": "object", "properties": {}},
}


def test_import_produces_quarantined_tools_with_namespaced_ids():
    imported = McpToolImporter().import_tools("burp", [_BURP_ACTIVE_SCAN, _BURP_PASSIVE])
    assert [t.tool_id for t in imported] == ["burp.active_scan", "burp.passive_issues"]
    assert all(t.quarantined and not t.reviewed for t in imported)


def test_quarantine_default_is_the_most_dangerous_class():
    [active] = McpToolImporter().import_tools("burp", [_BURP_ACTIVE_SCAN])
    assert active.suggested_risk is RiskClass.POST_EXPLOITATION
    assert active.assigned_risk is None


def test_to_definition_refuses_while_quarantined():
    importer = McpToolImporter()
    [active] = importer.import_tools("burp", [_BURP_ACTIVE_SCAN])
    with pytest.raises(PermissionError):
        importer.to_definition(active)


def test_review_then_emit_mcp_backed_definition():
    importer = McpToolImporter()
    [active] = importer.import_tools("burp", [_BURP_ACTIVE_SCAN])
    reviewed = importer.review(active, RiskClass.EXPLOIT, reviewed_by="op@example")
    assert reviewed.reviewed and reviewed.assigned_risk is RiskClass.EXPLOIT
    assert active.quarantined                       # original untouched (immutable copy)

    defn = importer.to_definition(reviewed, requires=["service"], produces=["finding"],
                                  guidance="run after a web service is found")
    assert defn.tool_id == "burp.active_scan"
    assert defn.risk_class is RiskClass.EXPLOIT
    assert isinstance(defn.backend, McpBackend)
    assert defn.backend.server == "burp" and defn.backend.tool == "active_scan"
    assert defn.requires == ["service"] and defn.produces == ["finding"]


def test_arguments_are_mapped_conservatively():
    [active] = McpToolImporter().import_tools("burp", [_BURP_ACTIVE_SCAN])
    url = active.arguments["url"]
    cfg = active.arguments["scan_config"]
    assert url.type == "string_safe" and url.required is True          # never inferred as a target
    assert cfg.required is False
    assert cfg.choices == ["lightweight", "deep"]                      # enum preserved
    assert cfg.default == "lightweight"                               # default preserved
    assert active.arg_map == {"url": "url", "scan_config": "scan_config"}


def test_uncertainty_is_recorded_in_notes():
    [active] = McpToolImporter().import_tools("burp", [_BURP_ACTIVE_SCAN])
    assert any("string_safe" in n for n in active.notes)


def test_tool_with_no_properties_imports_with_no_arguments():
    [passive] = McpToolImporter().import_tools("burp", [_BURP_PASSIVE])
    assert passive.arguments == {}
    assert any("no declared arguments" in n for n in passive.notes)


def test_review_requires_who_approved_it():
    importer = McpToolImporter()
    [active] = importer.import_tools("burp", [_BURP_ACTIVE_SCAN])
    with pytest.raises(ValueError):
        importer.review(active, RiskClass.EXPLOIT, reviewed_by="")


def test_advertisement_without_name_is_rejected():
    with pytest.raises(ValueError):
        McpToolImporter().import_tools("burp", [{"description": "no name here"}])


def test_import_requires_a_source_server():
    with pytest.raises(ValueError):
        McpToolImporter().import_tools("", [_BURP_ACTIVE_SCAN])


# ---- governance: the imported tool run against the REAL gateway ----

def _reviewed_defn(risk: RiskClass):
    importer = McpToolImporter()
    [active] = importer.import_tools("burp", [_BURP_ACTIVE_SCAN])
    reviewed = importer.review(active, risk, reviewed_by="op@example")
    return importer.to_definition(reviewed, requires=["service"], produces=["finding"])


def test_imported_exploit_tool_is_approval_gated_not_auto_run(scenario):
    defn = _reviewed_defn(RiskClass.EXPLOIT)
    cfg = scenario.config
    gw = PolicyGateway(cfg, ScopeEnforcer(cfg),
                       classify_risk=lambda tid: defn.risk_class if tid == defn.tool_id else None,
                       approver=None)
    decision = gw.authorize(ProposedAction(tool_id=defn.tool_id, target=scenario.in_scope_ip))
    assert decision.outcome is Outcome.PENDING_APPROVAL     # exploit + no approver -> human needed


def test_quarantine_default_would_be_forbidden_by_the_gateway(scenario):
    # an operator who registered the tool at its SUGGESTED (quarantine) risk gets a hard deny
    defn = _reviewed_defn(RiskClass.POST_EXPLOITATION)
    cfg = scenario.config
    gw = PolicyGateway(cfg, ScopeEnforcer(cfg),
                       classify_risk=lambda tid: defn.risk_class if tid == defn.tool_id else None)
    decision = gw.authorize(ProposedAction(tool_id=defn.tool_id, target=scenario.in_scope_ip))
    assert decision.outcome is Outcome.DENIED               # post_exploitation is forbidden
