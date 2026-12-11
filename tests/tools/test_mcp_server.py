"""Tests for the export MCP server — CAPIS's governed tools, published.

The catalog is built from tool artifacts (domain inputs). The gateway is the REAL
PolicyGateway, so these tests show governance end-to-end: every call goes through the
gateway first, and the executor (a spy) is reached ONLY on an authorized decision. In/out-
of-scope targets come from the ``scenario`` fixture.
"""
from __future__ import annotations

import pytest

from capis.common.types import RiskClass
from capis.control.gateway import PolicyGateway
from capis.control.scope import ScopeEnforcer
from capis.tools.artifact import ToolDefinition, SubprocessBackend, McpBackend, ArgSpec
from capis.tools.mcp_server import McpToolServer, InMemoryCatalog


class SpyExecutor:
    """Records every action it is asked to run — so a test can prove it was NOT reached."""
    def __init__(self):
        self.calls = []

    def execute(self, action):
        self.calls.append(action)
        from capis.engagement.seams import ExecutionResult, ExecStatus
        return ExecutionResult(action=action, status=ExecStatus.OK, payload="fake-output")


def _catalog() -> InMemoryCatalog:
    scan = ToolDefinition(
        tool_id="tcp_scan", risk_class=RiskClass.RECON, produces=["host", "service"],
        description="TCP connect scan",
        backend=SubprocessBackend(
            binary="nmap", argv_template=["-sT", "-p", "{ports}", "{target}"],
            arguments={"target": ArgSpec(type="target", required=True),
                       "ports": ArgSpec(type="port_spec", default="1-1000")}))
    spray = ToolDefinition(
        tool_id="pw_spray", risk_class=RiskClass.EXPLOIT,
        requires=["identity"], produces=["credential", "access"],
        description="auth weakness check",
        backend=McpBackend(server="burp", tool="spray",
                           arguments={"target": ArgSpec(type="target", required=True)},
                           arg_map={"target": "target"}))
    return InMemoryCatalog([scan, spray])


def _gateway(scenario, approver=None) -> PolicyGateway:
    cfg = scenario.config
    cat = _catalog()
    return PolicyGateway(cfg, ScopeEnforcer(cfg), classify_risk=cat.risk_of, approver=approver)


# ---- advertise ----

def test_list_tools_advertises_catalog_with_inputschema_and_meta():
    server = McpToolServer(_catalog(), gateway=None)
    tools = {t["name"]: t for t in server.list_tools()}
    assert set(tools) == {"tcp_scan", "pw_spray"}
    scan = tools["tcp_scan"]
    assert scan["inputSchema"]["required"] == ["target"]            # required reflected
    assert scan["inputSchema"]["properties"]["ports"]["default"] == "1-1000"
    assert scan["inputSchema"]["properties"]["target"]["x-capis-type"] == "target"
    assert scan["_meta"]["capis"]["risk_class"] == "recon"


def test_risk_class_split_hides_other_tools():
    recon_server = McpToolServer(_catalog(), gateway=None, risk_classes={RiskClass.RECON})
    names = [t["name"] for t in recon_server.list_tools()]
    assert names == ["tcp_scan"]                                   # exploit tool not advertised


# ---- govern-and-route ----

def test_authorized_recon_call_reaches_the_executor(scenario):
    spy = SpyExecutor()
    server = McpToolServer(_catalog(), gateway=_gateway(scenario), executor=spy)
    res = server.call_tool("tcp_scan", {"target": scenario.in_scope_ip, "ports": "1-100"})
    assert res["status"] == "authorized" and res["executed"] is True
    assert res["execution"]["ok"] is True
    assert len(spy.calls) == 1 and spy.calls[0].target == scenario.in_scope_ip


def test_out_of_scope_call_is_denied_and_never_reaches_the_executor(scenario):
    spy = SpyExecutor()
    server = McpToolServer(_catalog(), gateway=_gateway(scenario), executor=spy)
    res = server.call_tool("tcp_scan", {"target": scenario.out_of_scope_ip})
    assert res["status"] == "denied" and res["executed"] is False
    assert spy.calls == []                                         # executor never touched


def test_exploit_call_without_approver_is_pending_and_never_executes(scenario):
    spy = SpyExecutor()
    server = McpToolServer(_catalog(), gateway=_gateway(scenario, approver=None), executor=spy)
    res = server.call_tool("pw_spray", {"target": scenario.in_scope_ip})
    assert res["status"] == "pending_approval" and res["executed"] is False
    assert spy.calls == []


def test_authorized_but_no_executor_wired_does_not_contact_target(scenario):
    server = McpToolServer(_catalog(), gateway=_gateway(scenario))   # executor=None (inert)
    res = server.call_tool("tcp_scan", {"target": scenario.in_scope_ip})
    assert res["status"] == "authorized" and res["executed"] is False
    assert "no executor" in res["reason"]


def test_unknown_tool_is_an_error_and_does_not_execute(scenario):
    spy = SpyExecutor()
    server = McpToolServer(_catalog(), gateway=_gateway(scenario), executor=spy)
    res = server.call_tool("does_not_exist", {"target": scenario.in_scope_ip})
    assert res["status"] == "error"
    assert spy.calls == []


def test_calling_a_tool_outside_servers_risk_scope_is_rejected(scenario):
    spy = SpyExecutor()
    server = McpToolServer(_catalog(), gateway=_gateway(scenario), executor=spy,
                           risk_classes={RiskClass.RECON})       # exploit not served here
    res = server.call_tool("pw_spray", {"target": scenario.in_scope_ip})
    assert res["status"] == "error"                             # not advertised on this server
    assert spy.calls == []


def test_server_emits_an_audit_event_per_call(scenario):
    events = []
    server = McpToolServer(_catalog(), gateway=_gateway(scenario), audit_sink=events.append)
    server.call_tool("tcp_scan", {"target": scenario.in_scope_ip})
    assert events and events[-1]["event"] == "tool_call"
    assert events[-1]["tool_id"] == "tcp_scan" and events[-1]["status"] == "authorized"
