"""Tests for the tool registry — the production ToolCatalog over tool artifacts.

The shipped catalog (capis/tools/catalog/) is the primary domain input; a couple of tests
write tiny artifacts to a tmp dir to exercise load/validate errors. Two integration tests
prove the registry drops into the gateway (classify_risk) and the export server (ToolCatalog)
with no adapter — using the ``scenario`` fixture for an in-scope target.
"""
from __future__ import annotations

import pytest

from capis.common.types import RiskClass, ProposedAction
from capis.control.gateway import PolicyGateway, Outcome
from capis.control.scope import ScopeEnforcer
from capis.tools.artifact import SubprocessBackend, McpBackend
from capis.tools.registry import ToolRegistry
from capis.tools.mcp_server import McpToolServer


# ---- the shipped catalog ----

def test_default_catalog_loads_and_indexes():
    reg = ToolRegistry.default()
    ids = set(reg.tool_ids())
    assert {"tcp_scan", "service_scan", "ldap_enum", "pw_spray", "burp_active_scan"} <= ids
    assert len(reg) == len(ids)


def test_risk_of_is_the_gateway_classify_seam():
    reg = ToolRegistry.default()
    assert reg.risk_of("tcp_scan") is RiskClass.RECON
    assert reg.risk_of("service_scan") is RiskClass.ENUMERATION
    assert reg.risk_of("pw_spray") is RiskClass.EXPLOIT
    assert reg.risk_of("burp_active_scan") is RiskClass.EXPLOIT
    assert reg.risk_of("not_a_tool") is None             # unknown -> None (gateway denies)


def test_by_risk_filters():
    reg = ToolRegistry.default()
    recon = {t.tool_id for t in reg.by_risk({RiskClass.RECON})}
    assert recon == {"tcp_scan"}
    exploit = {t.tool_id for t in reg.by_risk({RiskClass.EXPLOIT})}
    assert {"pw_spray", "burp_active_scan"} <= exploit


def test_catalog_carries_both_backends():
    reg = ToolRegistry.default()
    assert isinstance(reg.get("tcp_scan").backend, SubprocessBackend)
    assert isinstance(reg.get("burp_active_scan").backend, McpBackend)
    assert reg.get("burp_active_scan").backend.server == "burp"   # names a server, not an endpoint


# ---- building / loading errors ----

def test_register_rejects_duplicate_tool_id():
    reg = ToolRegistry.default()
    with pytest.raises(ValueError):
        reg.register(reg.get("tcp_scan"))               # already present


def test_load_dir_names_the_failing_artifact(tmp_path):
    good = tmp_path / "good.yaml"
    good.write_text("tool_id: t\nrisk_class: recon\n"
                    "backend: {kind: subprocess, binary: nmap}\n")
    bad = tmp_path / "bad.yaml"
    bad.write_text("tool_id: b\nrisk_class: recon\nrequires: ['widget']\n"
                   "backend: {kind: subprocess, binary: nmap}\n")   # unknown fact kind
    with pytest.raises(ValueError) as ei:
        ToolRegistry.load_dir(tmp_path)
    assert "bad.yaml" in str(ei.value)                  # error names the offending file


def test_load_dir_missing_directory_raises():
    with pytest.raises(FileNotFoundError):
        ToolRegistry.load_dir("/no/such/catalog/dir")


# ---- drop-in integrations (no adapter) ----

def test_registry_is_the_gateways_classifier(scenario):
    reg = ToolRegistry.default()
    cfg = scenario.config
    gw = PolicyGateway(cfg, ScopeEnforcer(cfg), classify_risk=reg.risk_of)
    decision = gw.authorize(ProposedAction(tool_id="tcp_scan", target=scenario.in_scope_ip))
    assert decision.outcome is Outcome.AUTHORIZED        # recon + in scope -> auto
    # an exploit tool from the same catalog is not auto-authorized
    pending = gw.authorize(ProposedAction(tool_id="burp_active_scan", target=scenario.in_scope_ip))
    assert pending.outcome is Outcome.PENDING_APPROVAL


def test_registry_drops_into_the_export_server(scenario):
    reg = ToolRegistry.default()
    cfg = scenario.config
    gw = PolicyGateway(cfg, ScopeEnforcer(cfg), classify_risk=reg.risk_of)
    server = McpToolServer(reg, gateway=gw)               # ToolCatalog Protocol, no adapter
    advertised = {t["name"] for t in server.list_tools()}
    assert {"tcp_scan", "burp_active_scan"} <= advertised
