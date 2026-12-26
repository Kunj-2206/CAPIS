"""Tests for the KG-reasoning upgrade: de-noising the finding stream, the relational assets/sinks
state view, and the forced per-turn assessment. These put the decision in the model's reasoning
over a clean, relational state — they add no attack-step cues and encode no specific path."""
from __future__ import annotations

import json

from capis.reasoning.api_model import _SYSTEM, _render_user
from capis.reasoning.context_manager import AssembledContext, ContextManager, _is_notable
from capis.reasoning.hosted_model import HostedModelDecider
from capis.state.knowledge_graph import KnowledgeGraph
from capis.tools.parsers import ParserRegistry, _is_noise_endpoint
from capis.tools.registry import ToolRegistry


# ------------------------------------------------------------------ de-noise

def test_noise_endpoints_are_dropped_real_routes_kept():
    for junk in ("/body", "/div", "/form", "/html", "/title", "/head", "/script",
                 "/i.exec", "/.76", "/1.52", "/gi", "/2-i/2", "/60", "/c.duration"):
        assert _is_noise_endpoint(junk), junk
    for real in ("/api/v1/invite/generate", "/register", "/api/v1/user/register",
                 "/admin", "/api", "/login", "/dashboard"):
        assert not _is_noise_endpoint(real), real


def test_web_endpoint_is_not_blanket_notable():
    # an ordinary path is no longer auto-notable (it used to bury the real signal) ...
    assert _is_notable("web_endpoint", "info", "referenced in x: /somepage") is False
    # ... but an endpoint whose content is interesting still is
    assert _is_notable("web_endpoint", "info", "referenced in x: /api/v1/invite/generate") is True


def test_parser_filters_junk_endpoints():
    kg = KnowledgeGraph()
    kg.observe_service("h", 80)
    doc = json.dumps({"url": "http://h/", "status": 200, "kind": "html", "body_excerpt": "x",
                      "endpoints": ["/div", "/form", "/api/v1/user/register", "/login", "/i.exec"]})
    ParserRegistry.default().parse("content_json", doc, target="h", port=80, kg=kg)
    eps = [f["detail"] for f in kg.export()["findings"] if f["vuln_class"] == "web_endpoint"]
    assert any("/api/v1/user/register" in e for e in eps) and any("/login" in e for e in eps)
    assert not any("/div" in e or "/form" in e or "/i.exec" in e for e in eps)


# ------------------------------------------------------------------ assets / sinks

def _cm(kg):
    return ContextManager(ToolRegistry.default(), kg, None, None, seed_targets=["h"])


def test_assets_and_sinks_expose_the_value_to_field_relationship():
    kg = KnowledgeGraph()
    kg.observe_service("h", 80)
    # held: an encoded code returned by an action; and a session
    ParserRegistry.default().parse("http_action_json", json.dumps({
        "url": "http://h/api/v1/invite/generate", "method": "POST", "status": 200,
        "session_cookies": ["PHPSESSID"],
        "body_excerpt": '{"data":{"code":"WENVSUQtRkcyNDAtN05NOVU=","format":"encoded"}}'}),
        target="h", port=80, kg=kg)
    # a form that consumes a value (read via http_fetch, forms now extracted)
    ParserRegistry.default().parse("content_json", json.dumps({
        "url": "http://h/register", "status": 200, "kind": "html", "body_excerpt": "<form></form>",
        "forms": [{"action": "/api/v1/user/register", "method": "POST",
                   "fields": ["code", "email", "password"]}], "endpoints": []}),
        target="h", port=80, kg=kg)
    ctx = _cm(kg).assemble("exploit")
    assert any("encoded" in a["kind"] for a in ctx.assets)          # the code is held, flagged encoded
    assert any("session" in a["kind"] for a in ctx.assets)
    assert any("code" in s["summary"] and "register" in s["summary"].lower() for s in ctx.sinks)


def test_assets_sinks_empty_when_nothing_held():
    kg = KnowledgeGraph()
    kg.observe_service("h", 80)
    ctx = _cm(kg).assemble("recon")
    assert ctx.assets == () and ctx.sinks == ()


# ------------------------------------------------------------------ forced assessment

def test_decider_tolerates_the_assessment_block():
    reply = ('{"assessment":{"hold":"h","objective":"o","gap":"g","next":"n"},'
             '"tool_id":"transform","target":"h","port":80,"arguments":{"op":"base64"}}')
    ctx = AssembledContext(phase="exploit", eligible_tools=({"tool_id": "transform"},),
                           state={}, references=(), opportunities=(), coverage=None, truncated=False)
    action = HostedModelDecider(complete=lambda req: reply).propose(ctx)
    assert action and action.tool_id == "transform" and action.arguments["op"] == "base64"


def test_system_prompt_requires_reasoning_and_brief_carries_state():
    assert "assessment" in _SYSTEM and "CONSUMES" in _SYSTEM
    brief = _render_user({"phase": "exploit", "eligible_tools": [{"tool_id": "transform"}],
                          "assets": [{"kind": "encoded value", "summary": "base64 X"}],
                          "sinks": [{"kind": "form", "summary": "POST /api/v1/user/register"}]})
    assert "assets_you_hold" in brief and "value_sinks" in brief and "REASON OVER STATE" in brief
