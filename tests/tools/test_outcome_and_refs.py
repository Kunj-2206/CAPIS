"""Tests for #1 (launch our python scripts under the running interpreter), #2 (recognise a
register/login success and record it), and #3 (submit a held value by @ref instead of retyping it)."""
from __future__ import annotations

import json
import subprocess
import sys

from capis.common.types import ProposedAction
from capis.engagement.orchestrator import EngagementOrchestrator
from capis.reasoning.context_manager import ContextManager
from capis.state.knowledge_graph import KnowledgeGraph
from capis.tools.parsers import ParserRegistry, _classify_outcome
from capis.tools.registry import ToolRegistry
from capis.tools.scanner_executor import effective_binary


# ------------------------------------------------------------------- #1

def test_python_scripts_run_under_the_current_interpreter():
    assert effective_binary("python") == sys.executable
    assert effective_binary("python3") == sys.executable
    assert effective_binary("nmap") == "nmap"             # other binaries unchanged (PATH)


# ------------------------------------------------------------------- #2

def test_classify_outcome_general_heuristics():
    assert _classify_outcome(302, "/login", "", "http://h/api/v1/user/register") == "success"
    assert _classify_outcome(302, "/register?error=Code+is+invalid!", "", "http://h/api/v1/user/register") == "error"
    assert _classify_outcome(200, "", '{"success":1,"message":"welcome"}', "http://h/api/v1/user/login") == "success"
    assert _classify_outcome(302, "/register", "", "http://h/register") == "unknown"   # back to same form


def _parse_action(doc, port=80, host="2million.htb"):
    kg = KnowledgeGraph()
    kg.observe_service(host, port)
    ParserRegistry.default().parse("http_action_json", json.dumps(doc), target=host, port=port, kg=kg)
    return kg.export()


def test_registration_success_is_recognised_without_claiming_access():
    exp = _parse_action({"url": "http://h/api/v1/user/register", "method": "POST", "status": 302,
                         "location": "/login", "body_excerpt": ""})
    assert any(f["vuln_class"] == "auth_success" for f in exp["findings"])
    assert not exp.get("accesses")        # account created, but not logged in -> no access claimed


def test_failed_registration_is_not_a_success():
    exp = _parse_action({"url": "http://h/api/v1/user/register", "method": "POST", "status": 302,
                         "location": "/register?error=Code+is+invalid!", "body_excerpt": ""})
    assert not any(f["vuln_class"] == "auth_success" for f in exp["findings"])


def test_login_success_records_authenticated_access():
    exp = _parse_action({"url": "http://h/api/v1/user/login", "method": "POST", "status": 200,
                         "content_type": "application/json",
                         "body_excerpt": '{"0":200,"success":1,"message":"welcome"}'})
    assert any(f["vuln_class"] == "auth_success" for f in exp["findings"])
    assert exp.get("accesses") and exp["accesses"][0]["level"] == "user"


def test_non_auth_response_is_not_marked_auth_success():
    exp = _parse_action({"url": "http://h/api/stats/global", "method": "GET", "status": 200,
                         "body_excerpt": '{"users":1}'})
    assert not any(f["vuln_class"] == "auth_success" for f in exp["findings"])


# ------------------------------------------------------------------- #3

def _decoded_ctx():
    kg = KnowledgeGraph()
    kg.observe_service("2million.htb", 80)
    p = subprocess.run([sys.executable, "capis/tools/transform.py", "--op", "base64",
                        "--data", "TUdZNEktRlNGOVctVDY3RzItVVhZU0M="], capture_output=True, text=True)
    ParserRegistry.default().parse("transform_json", p.stdout, target="2million.htb", port=80, kg=kg)
    return ContextManager(ToolRegistry.default(), kg, None, None,
                          seed_targets=["2million.htb"]).assemble("exploit")


def test_decoded_value_is_exposed_as_a_reference():
    refs = [a for a in _decoded_ctx().assets if a.get("id")]
    assert refs and refs[0]["id"] == "v1"
    assert refs[0]["value"] == "MGY4I-FSF9W-T67G2-UXYSC"
    assert "[@v1]" in refs[0]["summary"]


def test_orchestrator_substitutes_value_refs_exactly():
    ctx = _decoded_ctx()
    act = ProposedAction(tool_id="http_request", target="2million.htb", port=80,
                         arguments={"form": {"code": "@v1", "username": "tester"}})
    out = EngagementOrchestrator._resolve_value_refs(act, ctx)
    assert out.arguments["form"]["code"] == "MGY4I-FSF9W-T67G2-UXYSC"   # exact, not retyped
    assert out.arguments["form"]["username"] == "tester"


def test_action_without_refs_is_returned_unchanged():
    ctx = _decoded_ctx()
    act = ProposedAction(tool_id="x", target="h", port=80, arguments={"a": "b"})
    assert EngagementOrchestrator._resolve_value_refs(act, ctx) is act
