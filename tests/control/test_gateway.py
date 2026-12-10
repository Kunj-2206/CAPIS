"""Tests for the Policy Gateway.

All engagement values (targets, budgets) are derived from the example config via the
`scenario` fixture. Tool ids and risk mappings are test inputs (not customer values).
Covers every check (risk class, forbidden, scope, budgets, approval) and the injectable
seams (classifier, approver, audit sink, clock).
"""
import pytest

from capis.common.types import RiskClass, ProposedAction
from capis.control.scope import ScopeEnforcer
from capis.control.gateway import PolicyGateway, Outcome

# test tool ids -> risk classes (the real tool registry provides this later)
RISK_MAP = {
    "recon_tool": RiskClass.RECON,
    "enum_tool": RiskClass.ENUMERATION,
    "exploit_tool": RiskClass.EXPLOIT,
    "postex_tool": RiskClass.POST_EXPLOITATION,
}


def classify(tool_id):
    return RISK_MAP.get(tool_id)


def build_gateway(scenario, approver=None, audit_sink=None, clock=None):
    # IP targets => resolver unused, but provide one for completeness
    resolver = lambda h: [scenario.in_scope_ip] if h == scenario.hostname else []
    scope = ScopeEnforcer(scenario.config, resolver=resolver)
    kw = dict(approver=approver, audit_sink=audit_sink)
    if clock is not None:
        kw["clock"] = clock
    return PolicyGateway(scenario.config, scope, classify, **kw)


def recon(scenario, tool="recon_tool"):
    return ProposedAction(tool_id=tool, target=scenario.in_scope_ip)


# ---- happy path ----

def test_recon_in_scope_authorized(scenario):
    gw = build_gateway(scenario)
    d = gw.authorize(recon(scenario))
    assert d.authorized() and d.outcome == Outcome.AUTHORIZED
    assert "in-scope" in d.checks_passed and "within-budget" in d.checks_passed


# ---- check: unknown tool ----

def test_unknown_tool_denied(scenario):
    gw = build_gateway(scenario)
    d = gw.authorize(ProposedAction(tool_id="mystery", target=scenario.in_scope_ip))
    assert d.outcome == Outcome.DENIED and "unknown tool" in d.reason


# ---- check: forbidden risk class ----

def test_forbidden_risk_class_denied(scenario):
    # post_exploitation is forbidden by default in the example config
    gw = build_gateway(scenario, approver=lambda a, r: True)
    d = gw.authorize(ProposedAction(tool_id="postex_tool", target=scenario.in_scope_ip))
    assert d.outcome == Outcome.DENIED and "forbidden" in d.reason


# ---- check: scope ----

def test_out_of_scope_denied(scenario):
    gw = build_gateway(scenario)
    d = gw.authorize(ProposedAction(tool_id="recon_tool", target=scenario.out_of_scope_ip))
    assert d.outcome == Outcome.DENIED and "scope" in d.reason


def test_scoped_port_denied(scenario):
    gw = build_gateway(scenario)
    d = gw.authorize(ProposedAction(tool_id="recon_tool", target=scenario.scoped_ip,
                                    port=scenario.scoped_out_port))
    assert d.outcome == Outcome.DENIED and "scope" in d.reason


# ---- check: approval (exploit-class) ----

def test_exploit_pending_without_approver(scenario):
    gw = build_gateway(scenario)   # no approver wired
    d = gw.authorize(ProposedAction(tool_id="exploit_tool", target=scenario.in_scope_ip))
    assert d.outcome == Outcome.PENDING_APPROVAL and "approval" in d.reason


def test_exploit_approved(scenario):
    gw = build_gateway(scenario, approver=lambda a, r: True)
    d = gw.authorize(ProposedAction(tool_id="exploit_tool", target=scenario.in_scope_ip))
    assert d.authorized() and "approved" in d.checks_passed


def test_exploit_approval_denied(scenario):
    gw = build_gateway(scenario, approver=lambda a, r: False)
    d = gw.authorize(ProposedAction(tool_id="exploit_tool", target=scenario.in_scope_ip))
    assert d.outcome == Outcome.DENIED and "approval denied" in d.reason


# ---- check: budgets (derived from the config) ----

def test_action_budget_exhausted(scenario):
    gw = build_gateway(scenario)
    n = scenario.config.budgets.max_actions
    for _ in range(n):                       # exhaust the action budget with recon
        assert gw.authorize(recon(scenario)).authorized()
    d = gw.authorize(recon(scenario))        # one more
    assert d.outcome == Outcome.DENIED and "action budget" in d.reason


def test_exploit_budget_exhausted(scenario):
    gw = build_gateway(scenario, approver=lambda a, r: True)
    n = scenario.config.budgets.max_exploit_actions
    for _ in range(n):
        assert gw.authorize(
            ProposedAction(tool_id="exploit_tool", target=scenario.in_scope_ip)).authorized()
    d = gw.authorize(ProposedAction(tool_id="exploit_tool", target=scenario.in_scope_ip))
    assert d.outcome == Outcome.DENIED and "exploit-action budget" in d.reason


def test_time_budget_exhausted(scenario):
    t = {"now": 0.0}
    gw = build_gateway(scenario, clock=lambda: t["now"])
    assert gw.authorize(recon(scenario)).authorized()
    # advance the clock just past the duration budget
    t["now"] = (scenario.config.budgets.max_duration_minutes * 60) + 1
    d = gw.authorize(recon(scenario))
    assert d.outcome == Outcome.DENIED and "time budget" in d.reason


# ---- budget counters only move on authorized actions ----

def test_denied_action_does_not_consume_budget(scenario):
    gw = build_gateway(scenario)
    before = gw.stats()["actions_used"]
    gw.authorize(ProposedAction(tool_id="recon_tool", target=scenario.out_of_scope_ip))
    assert gw.stats()["actions_used"] == before      # denied -> no consumption
    gw.authorize(recon(scenario))
    assert gw.stats()["actions_used"] == before + 1  # authorized -> consumed


# ---- audit sink receives every decision ----

def test_audit_sink_records_decisions(scenario):
    records = []
    gw = build_gateway(scenario, audit_sink=records.append)
    gw.authorize(recon(scenario))                                            # authorized
    gw.authorize(ProposedAction(tool_id="recon_tool", target=scenario.out_of_scope_ip))  # denied
    assert len(records) == 2
    assert records[0]["outcome"] == "authorized"
    assert records[1]["outcome"] == "denied"
    assert records[0]["event"] == "gateway_decision"
    assert "risk_class" in records[0]


# ---- decision is a clean frozen value ----

def test_decision_frozen(scenario):
    d = build_gateway(scenario).authorize(recon(scenario))
    with pytest.raises((AttributeError, TypeError)):
        d.outcome = Outcome.DENIED