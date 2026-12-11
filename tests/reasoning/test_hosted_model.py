"""Tests for the hosted-model decider. The model call is injected (`complete`); no live API
is used. Asserts proposal building, the drained signal, and the eligibility guard.
"""
from __future__ import annotations

import json

from capis.common.types import ProposedAction
from capis.reasoning.context_manager import AssembledContext
from capis.reasoning.hosted_model import HostedModelDecider, ScriptedModel


def _ctx(tool_ids=("tcp_scan",)):
    tools = tuple({"tool_id": t} for t in tool_ids)
    return AssembledContext(phase="recon", eligible_tools=tools, state={}, references=(),
                            opportunities=(), coverage=None, truncated=False)


def test_proposes_an_eligible_action():
    reply = {"tool_id": "tcp_scan", "target": "10.0.0.50", "arguments": {"ports": "1-100"}}
    act = HostedModelDecider(complete=lambda req: reply).propose(_ctx())
    assert isinstance(act, ProposedAction)
    assert act.tool_id == "tcp_scan" and act.target == "10.0.0.50"
    assert act.arguments == {"ports": "1-100"}


def test_done_signal_returns_none():
    assert HostedModelDecider(complete=lambda req: None).propose(_ctx()) is None
    assert HostedModelDecider(complete=lambda req: "done").propose(_ctx()) is None


def test_ineligible_tool_is_refused():
    reply = {"tool_id": "pw_spray", "target": "10.0.0.50"}      # not surfaced in a recon ctx
    assert HostedModelDecider(complete=lambda req: reply).propose(_ctx()) is None


def test_json_string_reply_is_parsed():
    reply = json.dumps({"tool_id": "tcp_scan", "target": "10.0.0.50", "port": "445"})
    act = HostedModelDecider(complete=lambda req: reply).propose(_ctx())
    assert act and act.tool_id == "tcp_scan" and act.port == 445   # coerced to int


def test_request_carries_the_assembled_context():
    seen = {}

    def complete(req):
        seen.update(req)
        return None
    HostedModelDecider(complete=complete).propose(_ctx(("tcp_scan", "service_scan")))
    assert seen["phase"] == "recon" and len(seen["eligible_tools"]) == 2


def test_scripted_model_proposes_then_drains():
    a = ProposedAction(tool_id="tcp_scan", target="10.0.0.50")
    model = ScriptedModel([a])
    assert model.propose(_ctx()) is a
    assert model.propose(_ctx()) is None
