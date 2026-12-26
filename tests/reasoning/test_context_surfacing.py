"""Tests for the KG-content + history + per-service-coverage feed to the model.

These prove the context the model receives now contains WHAT was found (findings with detail and a
notable flag), WHAT was already tried (action history), and which tools have run per service — the
inputs that let it drill into a finding and work through every service instead of repeating one tool.
"""
from __future__ import annotations

from capis.reasoning.context_manager import ContextManager, _is_notable
from capis.state.knowledge_graph import KnowledgeGraph
from capis.tools.registry import ToolRegistry


def _cm(kg):
    # reference_store / opportunity_queue None -> those sections empty; registry real for eligibility
    return ContextManager(ToolRegistry.default(), kg, None, None, seed_targets=["10.0.0.139"])


def test_notability_heuristic():
    assert _is_notable("nuclei_swagger_api", "info", "Public Swagger API at /api-docs") is True  # keyword
    assert _is_notable("service_fingerprint", "high", "anything") is True                          # severity
    assert _is_notable("service_fingerprint", "low", "TLS1.2 cipher list") is False                # neither


def test_findings_surface_with_content_and_notable_flag():
    kg = KnowledgeGraph()
    kg.observe_service("10.0.0.139", 80, product="http")
    sid = kg.service_node_id("10.0.0.139", 80)
    kg.observe_finding(sid, vuln_class="nuclei_swagger_api", severity="info",
                       detail="Public Swagger API [nuclei:swagger-api] at "
                              "http://10.0.0.139:80/api-docs/swagger.yaml (severity info)")
    ctx = _cm(kg).assemble("exploit")
    swagger = [f for f in ctx.findings if f["vuln_class"] == "nuclei_swagger_api"]
    assert swagger, "the swagger finding must be surfaced to the model"
    assert swagger[0]["notable"] is True
    assert "swagger.yaml" in swagger[0]["detail"]          # the actionable URL reaches the model


def test_history_and_service_coverage_track_what_ran_where():
    kg = KnowledgeGraph()
    kg.observe_service("10.0.0.139", 80, product="http")
    kg.observe_service("10.0.0.139", 445, product="microsoft-ds")
    cm = _cm(kg)
    cm.note_execution(tool_id="tcp_scan", target="10.0.0.139", port=None, status="ok", facts=11)
    cm.note_execution(tool_id="http_enum", target="10.0.0.139", port=80, status="ok", facts=2)
    ctx = cm.assemble("enumeration")

    assert any(h["tool_id"] == "http_enum" and h["port"] == 80 for h in ctx.history)
    cov = {(c["host"], c["port"]): set(c["tools_run"]) for c in ctx.service_coverage}
    # host-level tcp_scan counts for every service; http_enum only on :80
    assert cov[("10.0.0.139", 80)] == {"tcp_scan", "http_enum"}
    assert cov[("10.0.0.139", 445)] == {"tcp_scan"}        # SMB still unexplored beyond the sweep


def test_history_is_bounded():
    cm = _cm(KnowledgeGraph())
    for i in range(200):
        cm.note_execution(tool_id=f"t{i}", target="10.0.0.139", port=80, status="ok", facts=0)
    ctx = cm.assemble("enumeration")
    assert len(ctx.history) <= 60                           # capped, newest kept
    assert ctx.history[-1]["tool_id"] == "t199"


def test_recent_strong_signals_survive_the_cap_over_stale_noise():
    # Reproduces run 4c136195: a long engagement piles up 100+ notable enumeration findings, and the
    # LATE-breaking escalation + the actual command output land last. Under the old oldest-first
    # truncate they were culled out of the model's window; the model then "saw no command execution"
    # while holding uid=www-data one finding away. Ranking by signal + recency must keep them.
    kg = KnowledgeGraph(); kg.observe_service("10.0.0.139", 80, product="nginx")
    sid = kg.service_node_id("10.0.0.139", 80)
    for i in range(120):                                   # oldest-first enumeration noise (all notable: 'admin')
        kg.observe_finding(sid, vuln_class="web_endpoint", severity="info",
                           detail=f"referenced in GET /api/v1 response: /api/v1/admin/thing{i}",
                           title=f"Endpoint lead {i}")
    kg.observe_finding(sid, vuln_class="breakthrough", severity="info",
                       detail="PUT settings echoed is_admin=1", title="breakthrough")
    kg.observe_finding(sid, vuln_class="response_variance", severity="info",
                       detail="POST /api/v1/admin/vpn/generate returned a DIFFERENT-sized response "
                              "(54 bytes) than earlier calls ([8001] bytes). Its output changed with your input",
                       title="response variance")
    kg.observe_finding(sid, vuln_class="http_response", severity="info",
                       detail="POST http://10.0.0.139:80/api/v1/admin/vpn/generate -> 200 | len 54 | "
                              "sent POST json fields=['username'] || body: uid=33(www-data) gid=33(www-data) groups=33(www-data)",
                       title="POST /admin/vpn/generate [200]")
    view = _cm(kg).assemble("exploit").findings
    assert len(view) == 30                                 # still capped
    uid = [f for f in view if "uid=33(www-data)" in f["detail"]]
    assert uid, "the just-returned command output must survive the cap (the whole bug)"
    assert any(f["vuln_class"] == "response_variance" for f in view)
    assert any(f["vuln_class"] == "breakthrough" for f in view)
    # the capability signals outrank stale endpoint noise, not the other way round
    classes = [f["vuln_class"] for f in view[:3]]
    assert "web_endpoint" not in classes


def test_duplicate_findings_are_collapsed_keeping_one():
    kg = KnowledgeGraph(); kg.observe_service("10.0.0.139", 80, product="nginx")
    sid = kg.service_node_id("10.0.0.139", 80)
    for _ in range(3):                                     # three identical command-output responses
        kg.observe_finding(sid, vuln_class="http_response", severity="info",
                           detail="POST /x -> 200 | len 54 || body: uid=33(www-data)", title="POST /x [200]")
    view = _cm(kg).assemble("exploit").findings
    dupes = [f for f in view if "uid=33(www-data)" in f["detail"]]
    assert len(dupes) == 1                                 # collapsed to one, not three slots
