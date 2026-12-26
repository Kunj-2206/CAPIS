"""Tests for the engagement-controlled test identity (register-then-login credential carry) and the
encoded-data @ref lift. All GENERAL behaviour — nothing box-specific:

  * When the app exposes an auth sink (a register/login form), the engagement surfaces a test account
    it CONTROLS as held credentials with stable @refs (@reg_user / @reg_email / @reg_pass), so the
    model can register it and then authenticate with the SAME values instead of inventing a password
    it forgets a turn later.
  * The password is secret: stripped from the model's prompt but substituted by the orchestrator at
    execution.
  * No auth sink -> no identity surfaced (it is not noise on a pure-recon run).
  * The minted identity never enters the knowledge graph.
  * An encoded_data finding exposes the EXACT blob via an @ref (not the guidance sentence), so the
    model transforms the blob by reference rather than decoding the hint text.
"""
from __future__ import annotations

import json

from capis.common.types import ProposedAction
from capis.engagement.orchestrator import EngagementOrchestrator
from capis.reasoning.context_manager import ContextManager
from capis.reasoning.hosted_model import HostedModelDecider
from capis.state.knowledge_graph import KnowledgeGraph
from capis.tools.registry import ToolRegistry


def _cm_with_login_form():
    kg = KnowledgeGraph()
    kg.observe_service("2million.htb", 80)
    sid = KnowledgeGraph.service_node_id("2million.htb", 80)
    kg.observe_finding(sid, vuln_class="login_form",
                       detail="POST /api/v1/user/login fields=[email,password]")
    cm = ContextManager(ToolRegistry.default(), kg, None, None, seed_targets=["2million.htb"])
    return cm, kg


def test_identity_surfaced_when_auth_sink_present():
    cm, _ = _cm_with_login_form()
    ids = {a["id"]: a for a in cm.assemble("exploit").assets if a.get("id")}
    assert {"reg_user", "reg_email", "reg_pass"} <= set(ids)
    assert ids["reg_user"]["value"].startswith("capis_")
    assert ids["reg_email"]["value"].endswith("@test.local")
    assert ids["reg_pass"].get("secret") is True             # the password is a secret asset


def test_no_identity_without_auth_sink():
    kg = KnowledgeGraph()
    kg.observe_service("10.10.10.10", 22)                     # SSH only — no auth sink
    ctx = ContextManager(ToolRegistry.default(), kg, None, None,
                         seed_targets=["10.10.10.10"]).assemble("recon")
    assert not ({"reg_user", "reg_email", "reg_pass"} & {a.get("id") for a in ctx.assets})


def test_password_hidden_from_model_but_substituted_by_orchestrator():
    cm, _ = _cm_with_login_form()
    ctx = cm.assemble("exploit")
    # what the model is shown must NOT carry the password literal...
    req = HostedModelDecider(complete=lambda r: None)._build_request(ctx)
    pw = [a for a in req["assets"] if a.get("id") == "reg_pass"]
    assert pw and "value" not in pw[0]                       # secret literal stripped from the prompt
    assert any(a.get("id") == "reg_user" and a.get("value") for a in req["assets"])  # user kept
    # ...but the orchestrator substitutes the real password at execution, by reference.
    act = ProposedAction(tool_id="http_request", target="2million.htb", port=80,
                         arguments={"form": {"email": "@reg_email", "password": "@reg_pass"}})
    out = EngagementOrchestrator._resolve_value_refs(act, ctx)
    real_pw = next(a["value"] for a in ctx.assets if a.get("id") == "reg_pass")
    assert out.arguments["form"]["password"] == real_pw
    assert out.arguments["form"]["email"].endswith("@test.local")


def test_identity_is_stable_across_turns():
    cm, _ = _cm_with_login_form()
    a1 = {x["id"]: x["value"] for x in cm.assemble("exploit").assets if x.get("id")}
    a2 = {x["id"]: x["value"] for x in cm.assemble("exploit").assets if x.get("id")}
    assert a1["reg_pass"] == a2["reg_pass"] and a1["reg_user"] == a2["reg_user"]


def test_identity_never_enters_the_knowledge_graph():
    cm, kg = _cm_with_login_form()
    ctx = cm.assemble("exploit")
    user = next(a["value"] for a in ctx.assets if a.get("id") == "reg_user")
    assert user not in json.dumps(kg.export(), default=str)  # engagement state, not a KG fact


def test_literal_email_without_a_matching_ref_is_left_untouched():
    cm, _ = _cm_with_login_form()
    ctx = cm.assemble("exploit")
    act = ProposedAction(tool_id="http_request", target="2million.htb", port=80,
                         arguments={"form": {"email": "someone@real.example"}})
    out = EngagementOrchestrator._resolve_value_refs(act, ctx)
    assert out.arguments["form"]["email"] == "someone@real.example"   # '@real' matches no ref


def test_encoded_data_exposes_exact_blob_as_reference():
    kg = KnowledgeGraph()
    kg.observe_service("h", 80)
    sid = KnowledgeGraph.service_node_id("h", 80)
    blob = "Nkw0R1AtN1oyUVMtUVdUMFgtMU1XUFk="
    kg.observe_finding(
        sid, vuln_class="encoded_data",
        detail=(f"value={blob} || opaque base64/hex-looking blob. DECODE this with the transform "
                f"tool (arguments.data = its @ref, op=auto)."))
    ctx = ContextManager(ToolRegistry.default(), kg, None, None, seed_targets=["h"]).assemble("exploit")
    enc = [a for a in ctx.assets if a.get("value") == blob]
    assert enc, "the exact encoded blob must be surfaced as a referenceable value"
    assert "DECODE this" not in enc[0]["summary"]            # not the guidance sentence
    # and it is resolvable by its @ref
    act = ProposedAction(tool_id="transform", target="h", port=80,
                         arguments={"data": f"@{enc[0]['id']}", "op": "auto"})
    out = EngagementOrchestrator._resolve_value_refs(act, ctx)
    assert out.arguments["data"] == blob
