"""Tests for authenticated re-exploration — the 'decode -> register -> login -> go back with the
session' capability. All GENERAL (no box-specific logic):

  * Extractor: a response that DECLARES its encoding (enctype:ROT13) surfaces ONLY the encoded value
    with op=rot13 — not the plaintext hint beside it, and not a plain URL path.
  * http_fetch carries the shared per-host session jar, so a READ can run authenticated.
  * A web fuzzer (ffuf/gobuster) carries the host's session cookie once one exists -> authenticated
    re-fuzz; with no session, no cookie flag is added.
  * A 401/403 becomes an 'access_controlled' fact, surfaced as a sink ('needs a session').
  * The dedup auth-epoch bumps on a capability gain (login) so a prior read/fuzz is re-runnable.
"""
from __future__ import annotations

import json
import os
from http.cookiejar import Cookie, MozillaCookieJar

from capis.common.types import ProposedAction
from capis.engagement.orchestrator import EngagementOrchestrator
from capis.reasoning.context_manager import ContextManager
from capis.state.knowledge_graph import KnowledgeGraph
from capis.tools.registry import ToolRegistry
from capis.tools.scanner_executor import (ScannerExecutor, _session_cookie_string, _session_jar_path)
from capis.tools.parsers import ParserRegistry


# ----------------------------------------------------------------- extractor: declared scheme

def _http_action_doc(body: str) -> str:
    return json.dumps({"url": "http://10.0.0.1:80/api/v1/invite/how/to/generate", "method": "POST",
                       "status": 200, "content_type": "application/json", "location": "",
                       "set_cookie": ["PHPSESSID"], "session_cookies": ["PHPSESSID"],
                       "body_excerpt": body,
                       "sent": {"method": "POST", "content_type": "", "body_fields": [], "body_bytes": 0}})


def test_declared_scheme_flags_only_the_ciphertext_with_its_op():
    kg = KnowledgeGraph(); kg.observe_service("h", 80)
    body = ('{"0":200,"data":{"data":"Va beqre gb trarengr gur vaivgr pbqr, znxr n CBFG erdhrfg gb '
            '/ncv/i1/vaivgr/trarengr","enctype":"ROT13"},'
            '"hint":"Data is encrypted ... We should probbably check the encryption type in order '
            'to decrypt it..."}')
    ParserRegistry.default().parse("http_action_json", _http_action_doc(body), target="h", port=80, kg=kg)
    enc = [f for f in kg.export()["findings"] if f["vuln_class"] == "encoded_data"]
    assert len(enc) == 1                                     # the hint (plaintext) is NOT flagged
    d = enc[0]["detail"]
    assert d.startswith("value=Va beqre")                   # the real ROT13 data
    assert "op=rot13" in d                                   # the declared scheme, not a guess


def test_plain_path_is_not_flagged_as_encoded():
    kg = KnowledgeGraph(); kg.observe_service("h", 80)
    # a bare page whose only 'blob' is a slash-path (slashes are base64 chars -> false positive before)
    body = json.dumps({"url": "http://h/invite", "kind": "html", "status": 200,
                       "body_excerpt": "see /api/v1/invite/verify for details", "endpoints": []})
    ParserRegistry.default().parse("content_json", body, target="h", port=80, kg=kg)
    assert not [f for f in kg.export()["findings"] if f["vuln_class"] == "encoded_data"]


# ----------------------------------------------------------------- session carried by http_fetch

def test_http_fetch_argv_carries_the_session_file():
    reg = ToolRegistry.default()
    ex = ScannerExecutor.__new__(ScannerExecutor)
    act = ProposedAction(tool_id="http_fetch", target="h", port=80, arguments={})
    argv = ex._build_argv(reg.get("http_fetch").backend, act, "10.0.0.1")
    assert "--session-file" in argv
    # and it is the SAME per-host jar http_request uses
    assert argv[argv.index("--session-file") + 1] == _session_jar_path("10.0.0.1")


# ----------------------------------------------------------------- authenticated re-fuzz (cookie)

def _write_session(target, name="PHPSESSID", value="abc123"):
    path = _session_jar_path(target)
    jar = MozillaCookieJar(path)
    jar.set_cookie(Cookie(0, name, value, None, False, target, False, False, "/", True,
                          False, None, False, None, None, {}))
    jar.save(ignore_discard=True, ignore_expires=True)
    return path


def test_fuzzer_carries_cookie_only_once_a_session_exists():
    reg = ToolRegistry.default()
    ex = ScannerExecutor.__new__(ScannerExecutor)
    act = ProposedAction(tool_id="ffuf", target="2million.htb", port=80, arguments={})
    target = "10.9.9.9"
    jar = _session_jar_path(target)
    if os.path.exists(jar):
        os.remove(jar)
    try:
        argv_no = ex._build_argv(reg.get("ffuf").backend, act, target)
        assert "-b" not in argv_no                           # no session -> no cookie flag
        _write_session(target)
        assert _session_cookie_string(target) == "PHPSESSID=abc123"
        argv_yes = ex._build_argv(reg.get("ffuf").backend, act, target)
        assert "-b" in argv_yes and argv_yes[argv_yes.index("-b") + 1] == "PHPSESSID=abc123"
    finally:
        if os.path.exists(jar):
            os.remove(jar)


# ----------------------------------------------------------------- 401/403 -> access_controlled sink

def test_401_becomes_access_controlled_sink():
    kg = KnowledgeGraph(); kg.observe_service("h", 80)
    body = json.dumps({"url": "http://h/api", "kind": "json", "status": 401, "body_excerpt": ""})
    ParserRegistry.default().parse("content_json", body, target="h", port=80, kg=kg)
    assert any(f["vuln_class"] == "access_controlled" for f in kg.export()["findings"])
    ctx = ContextManager(ToolRegistry.default(), kg, None, None, seed_targets=["h"]).assemble("exploit")
    assert any("access-controlled" in (s.get("summary") or "").lower() for s in ctx.sinks)


# ----------------------------------------------------------------- dedup auth-epoch

def test_auth_epoch_makes_a_prior_action_re_eligible_after_login():
    kg = KnowledgeGraph(); kg.observe_service("h", 80)
    orch = EngagementOrchestrator.__new__(EngagementOrchestrator)
    orch.kg = kg
    orch._auth_epoch = 0
    orch._capabilities = 0
    orch._stalled = {("ffuf", "h", "80")}
    act = ProposedAction(tool_id="http_fetch", target="h", port=80, arguments={"path": "/api"})
    sig_before = orch._action_signature(act)
    orch._refresh_auth_epoch()                               # no capability yet -> no bump
    assert orch._auth_epoch == 0 and orch._action_signature(act) == sig_before
    kg.observe_access("h", level="user")                     # a login succeeds -> capability gained
    orch._refresh_auth_epoch()
    assert orch._auth_epoch == 1
    assert orch._action_signature(act) != sig_before         # same read is now a NEW (authed) action
    assert orch._stalled == set()                            # stalls cleared so tools retry authed


# ----------------------------------------------------------------- breakthrough re-opens exploration

def test_capability_gain_reopens_the_tool_set():
    kg = KnowledgeGraph(); kg.observe_service("h", 80)
    cm = ContextManager(ToolRegistry.default(), kg, None, None, seed_targets=["h"])
    untried0 = cm.untried_eligible_tools("enumeration")
    assert untried0, "there should be eligible enumeration tools to begin with"
    tool = untried0[0]
    cm.note_execution(tool_id=tool, target="h", port=80, status="ok", facts=1)
    assert tool not in cm.untried_eligible_tools("enumeration")      # tried at the current epoch
    cm._auth_epoch = 1                                               # a breakthrough bumps the epoch
    assert tool in cm.untried_eligible_tools("enumeration")          # fresh again (authenticated)


def test_service_coverage_is_scoped_to_the_current_epoch():
    kg = KnowledgeGraph(); kg.observe_service("h", 80)
    cm = ContextManager(ToolRegistry.default(), kg, None, None, seed_targets=["h"])
    cm.note_execution(tool_id="http_fetch", target="h", port=80, status="ok", facts=1)
    assert any("http_fetch" in c["tools_run"] for c in cm._service_coverage())
    cm._auth_epoch = 1
    assert not any(c["tools_run"] for c in cm._service_coverage())   # reads as uncovered again


def test_authenticated_access_surfaces_a_breakthrough_asset():
    kg = KnowledgeGraph(); kg.observe_service("h", 80); kg.observe_access("h", level="user")
    ctx = ContextManager(ToolRegistry.default(), kg, None, None, seed_targets=["h"]).assemble("exploit")
    assert any("breakthrough" in (a.get("kind") or "").lower() for a in ctx.assets)


def test_login_success_tags_a_breakthrough_in_the_kg():
    kg = KnowledgeGraph(); kg.observe_service("h", 80)
    doc = json.dumps({"url": "http://h/api/v1/user/login", "method": "POST", "status": 302,
                      "location": "/home", "content_type": "text/html", "set_cookie": [],
                      "session_cookies": ["PHPSESSID"], "body_excerpt": "",
                      "sent": {"method": "POST", "content_type": "application/x-www-form-urlencoded",
                               "body_kind": "form", "body_fields": ["email", "password"], "body_bytes": 40}})
    ParserRegistry.default().parse("http_action_json", doc, target="h", port=80, kg=kg)
    classes = {f["vuln_class"] for f in kg.export()["findings"]}
    assert "breakthrough" in classes and "auth_success" in classes


def test_refresh_auth_epoch_resets_streaks_on_capability_gain():
    kg = KnowledgeGraph(); kg.observe_service("h", 80)
    orch = EngagementOrchestrator.__new__(EngagementOrchestrator)
    orch.kg = kg
    orch._auth_epoch = 0
    orch._capabilities = 0
    orch._stalled = {("ffuf", "h", "80")}
    orch._no_progress_streak = 4
    orch._blocked_streak = 2
    orch.context_manager = None
    orch._refresh_auth_epoch()                                       # no capability yet
    assert orch._auth_epoch == 0 and orch._no_progress_streak == 4
    kg.observe_access("h", level="user")                             # breakthrough
    orch._refresh_auth_epoch()
    assert orch._auth_epoch == 1                                     # re-opens the tool set
    assert orch._no_progress_streak == 0 and orch._blocked_streak == 0   # breakthrough = progress
    assert orch._stalled == set()


# ----------------------------------------------------------------- KG exploration frontier

def _cm_with_endpoints():
    kg = KnowledgeGraph(); kg.observe_service("h", 80)
    sid = KnowledgeGraph.service_node_id("h", 80)
    kg.observe_finding(sid, vuln_class="web_path", detail="gobuster: /register (Status 200)")
    kg.observe_finding(sid, vuln_class="web_path", detail="gobuster: /api (Status 401)")
    kg.observe_finding(sid, vuln_class="access_controlled",
                       detail="GET /api/v1/admin -> 403: access-controlled", title="Access-controlled (403)")
    kg.observe_finding(sid, vuln_class="web_endpoint", detail="/div", title="")       # noise
    kg.observe_finding(sid, vuln_class="web_endpoint", detail="/css/app.css", title="")  # static
    return ContextManager(ToolRegistry.default(), kg, None, None, seed_targets=["h"])


def test_frontier_lists_unvisited_endpoints_ranked_and_denoised():
    cm = _cm_with_endpoints()
    paths = [f["path"] for f in cm._frontier()]
    assert "/div" not in paths and "/css/app.css" not in paths     # noise + static filtered
    assert paths[0] == "/api/v1/admin"                             # access-controlled ranks first
    assert "/api" in paths and "/register" in paths
    assert cm.has_open_leads() is True


def test_visiting_a_path_removes_it_from_the_frontier():
    cm = _cm_with_endpoints()
    cm.note_execution(tool_id="http_fetch", target="h", port=80, status="ok", facts=1, path="/register")
    cm.note_execution(tool_id="http_request", target="h", port=80, status="ok", facts=1, path="http://h/api")
    paths = [f["path"] for f in cm._frontier()]
    assert "/register" not in paths and "/api" not in paths        # visited
    assert "/api/v1/admin" in paths                                # still open


def test_breakthrough_reopens_the_whole_frontier():
    cm = _cm_with_endpoints()
    for p in ("/register", "/api", "/api/v1/admin"):
        cm.note_execution(tool_id="http_fetch", target="h", port=80, status="ok", facts=1, path=p)
    assert cm._frontier() == []                                    # all visited at epoch 0
    cm._auth_epoch = 1                                             # a login bumps the epoch
    assert len(cm._frontier()) == 3                                # re-walk authenticated


def test_orchestrator_open_leads_delegates_to_frontier():
    cm = _cm_with_endpoints()
    orch = EngagementOrchestrator.__new__(EngagementOrchestrator)
    orch.context_manager = cm
    assert orch._open_leads()                                      # non-empty frontier -> open leads
    for p in ("/register", "/api", "/api/v1/admin"):
        cm.note_execution(tool_id="http_fetch", target="h", port=80, status="ok", facts=1, path=p)
    assert orch._open_leads() == []


# ----------------------------------------------------------------- frontier noise hardening (#1-#4)

from capis.tools.parsers import _is_noise_endpoint, _is_soft_404, _is_binary_body


def test_js_mime_tokens_are_noise_but_real_routes_kept():
    for junk in ("/json", "/png", "/show", "/top", "/queueHooks", "/x-www-form-urlencoded", "/xml"):
        assert _is_noise_endpoint(junk), junk
    for real in ("/admin", "/home", "/api/v1/invite/generate", "/api/v1/admin/settings/update"):
        assert not _is_noise_endpoint(real), real


def test_soft_404_detection():
    assert _is_soft_404(301, "http://2million.htb/404")
    assert _is_soft_404(404, "")
    assert not _is_soft_404(302, "/home")       # login redirect is NOT dead
    assert not _is_soft_404(405, "")            # method-not-allowed is informative, not dead


def test_binary_and_pem_bodies_are_not_mined():
    assert _is_binary_body("application/octet-stream", "application/octet-stream", "client\ndev tun")
    assert _is_binary_body("text/plain", "html", "x\n-----BEGIN CERTIFICATE-----\nMII...")
    assert not _is_binary_body("application/json", "json", '{"ok":1}')


def _parse(name, doc, kg):
    ParserRegistry.default().parse(name, json.dumps(doc), target="h", port=80, kg=kg)


def test_cert_body_yields_no_endpoint_noise():
    kg = KnowledgeGraph(); kg.observe_service("h", 80)
    _parse("content_json", {"url": "http://h/api/v1/user/vpn/download", "status": 200,
                            "content_type": "application/octet-stream", "kind": "application/octet-stream",
                            "location": "", "body_excerpt": "client\n-----BEGIN CERTIFICATE-----\nMIIG",
                            "endpoints": ["/n5aDQqJbwG", "/RqKA7t3PJSkmdSr", "/ca", "/cert"]}, kg)
    assert not [f for f in kg.export()["findings"] if f["vuln_class"] == "web_endpoint"]


def test_soft_404_fetch_adds_no_facts_but_records_dead_end_state():
    kg = KnowledgeGraph(); kg.observe_service("h", 80)
    reg = ParserRegistry.default()
    d = reg.parse("content_json", json.dumps(
        {"url": "http://h/json", "status": 301, "content_type": "text/html", "kind": "html",
         "location": "http://2million.htb/404", "body_excerpt": "<html>301</html>",
         "endpoints": ["/center", "/body"]}), target="h", port=80, kg=kg)
    classes = [f["vuln_class"] for f in kg.export()["findings"]]
    # the dead fetch reports NO progress (so a grind of them stalls) and mines NO endpoint noise,
    # but the app's catch-all-404 STATE is recorded once for the frontier to use.
    assert d == 0
    assert "web_endpoint" not in classes and "web_content" not in classes
    assert classes.count("dead_end") == 1
    # a second soft-404 (different path) is still 0 facts and does NOT duplicate the state
    reg.parse("content_json", json.dumps(
        {"url": "http://h/png", "status": 301, "content_type": "text/html", "kind": "html",
         "location": "http://2million.htb/404", "body_excerpt": "x", "endpoints": []}),
        target="h", port=80, kg=kg)
    assert [f["vuln_class"] for f in kg.export()["findings"]].count("dead_end") == 1


# ----------------------------------------------------------------- A: host / CSS / url noise filters

def test_flattened_urls_and_css_tokens_are_noise_but_routes_kept():
    hosts = {"2million.htb", "10.129.4.185"}
    for junk in ("/www.hackthebox.eu/profile/128", "/forum.hackthebox.eu", "/twitter.com/htb",
                 "/www.facebook.com/x", "/.container-fluid", "/.navbar-collapse"):
        assert _is_noise_endpoint(junk, hosts), junk
    # a host-prefixed path (absolute URL flattened) needs the KG host set (lab TLD isn't a public one)
    assert not _is_noise_endpoint("/2million.htb/home")            # structural alone: not flagged
    assert _is_noise_endpoint("/2million.htb/home", hosts)         # known-host: flagged
    for real in ("/api/v1/invite/generate", "/api/v1/admin/settings/update", "/home/access",
                 "/admin", "/register"):
        assert not _is_noise_endpoint(real, hosts), real


# ----------------------------------------------------------------- B: dead-end frontier deprioritisation

def test_catch_all_404_caps_bare_guesses_but_keeps_confirmed():
    kg = KnowledgeGraph(); kg.observe_service("h", 80)
    sid = KnowledgeGraph.service_node_id("h", 80)
    kg.observe_finding(sid, vuln_class="access_controlled", detail="/api -> 401", title="/api")
    for i in range(8):
        kg.observe_finding(sid, vuln_class="web_endpoint", detail=f"lead /guess{i}", title=f"/guess{i}")
    cm = ContextManager(ToolRegistry.default(), kg, None, None, seed_targets=["h"])
    assert sum("guess" in x["path"] for x in cm._frontier()) == 8   # before: all guesses shown
    kg.observe_finding(sid, vuln_class="dead_end", detail="catch-all", title="Catch-all 404")
    fr = cm._frontier()
    assert sum("guess" in x["path"] for x in fr) <= 4               # after: capped
    assert any(x["path"] == "/api" for x in fr)                     # confirmed lead still present


# ----------------------------------------------------------------- C: action route mid-negotiation

def test_corrective_rejection_becomes_hot_negotiation_sink():
    kg = KnowledgeGraph(); kg.observe_service("h", 80)
    reg = ParserRegistry.default()
    reg.parse("http_action_json", json.dumps(
        {"url": "http://h/api/v1/admin/settings/update", "method": "PUT", "status": 200,
         "content_type": "application/json", "location": "", "session_cookies": ["PHPSESSID"],
         "body_excerpt": '{"status":"danger","message":"Missing parameter: email"}', "sent": {}}),
        target="h", port=80, kg=kg)
    neg = [f for f in kg.export()["findings"] if f["vuln_class"] == "action_negotiation"]
    assert len(neg) == 1 and "Missing parameter: email" in neg[0]["detail"]
    # surfaced as the FIRST (hot) sink the model sees
    ctx = ContextManager(ToolRegistry.default(), kg, None, None, seed_targets=["h"]).assemble("exploit")
    assert ctx.sinks and "mid-negotiation" in ctx.sinks[0]["kind"]


def test_successful_action_is_not_a_negotiation_sink():
    kg = KnowledgeGraph(); kg.observe_service("h", 80)
    ParserRegistry.default().parse("http_action_json", json.dumps(
        {"url": "http://h/api/v1/admin/settings/update", "method": "PUT", "status": 200,
         "content_type": "application/json", "location": "", "session_cookies": ["PHPSESSID"],
         "body_excerpt": '{"id":16,"username":"x","is_admin":1}', "sent": {}}),
        target="h", port=80, kg=kg)
    assert not [f for f in kg.export()["findings"] if f["vuln_class"] == "action_negotiation"]


def test_api_route_map_becomes_method_aware_sinks():
    kg = KnowledgeGraph(); kg.observe_service("h", 80)
    body = ('{"v1":{"user":{"GET":{"/api/v1":"Route List"},'
            '"POST":{"/api/v1/user/register":"Register a new user"}},'
            '"admin":{"PUT":{"/api/v1/admin/settings/update":"Update user settings"}}}}')
    _parse("http_action_json", {"url": "http://h/api/v1", "method": "GET", "status": 200,
                                "content_type": "application/json", "kind": "json", "location": "",
                                "session_cookies": ["PHPSESSID"], "body_excerpt": body,
                                "endpoints": ["/admin", "/settings", "/update"], "sent": {}}, kg)
    routes = [f for f in kg.export()["findings"] if f["vuln_class"] == "api_route"]
    details = " ".join(f["detail"] for f in routes)
    assert "PUT /api/v1/admin/settings/update" in details and "action route" in details
    # the route-map's bare segments were NOT also mined as endpoint noise
    assert not [f for f in kg.export()["findings"] if f["vuln_class"] == "web_endpoint"]
    # and it surfaces as a sink the model can act on
    ctx = ContextManager(ToolRegistry.default(), kg, None, None, seed_targets=["h"]).assemble("exploit")
    assert any("api route" in (s.get("kind") or "").lower() for s in ctx.sinks)


# ----------------------------------------------------- state-change breakthrough + sink retire (Fix 1/2/4)

def _put(url, body, fields):
    return json.dumps({"url": url, "method": "PUT", "status": 200, "content_type": "application/json",
                       "location": "", "session_cookies": ["PHPSESSID"], "body_excerpt": body,
                       "sent": {"method": "PUT", "body_kind": "json", "body_fields": fields, "body_bytes": 53}})


def test_privilege_state_change_emits_breakthrough_and_elevated_access():
    kg = KnowledgeGraph(); kg.observe_service("h", 80); kg.observe_access("h", level="user")
    caps0 = len(kg.export()["accesses"])
    ParserRegistry.default().parse("http_action_json", _put(
        "http://h/api/v1/admin/settings/update", '{"id":13,"username":"u","is_admin":1}',
        ["email", "is_admin"]), target="h", port=80, kg=kg)
    classes = [f["vuln_class"] for f in kg.export()["findings"]]
    assert "action_result" in classes and "breakthrough" in classes
    # a NEW (elevated) access node -> capability count rises -> _refresh_auth_epoch will bump the epoch
    assert len(kg.export()["accesses"]) > caps0
    assert any(a.get("level") == "admin" for a in kg.export()["accesses"])


def test_corrective_rejection_is_negotiation_not_result():
    kg = KnowledgeGraph(); kg.observe_service("h", 80)
    ParserRegistry.default().parse("http_action_json", _put(
        "http://h/api/v1/admin/settings/update", '{"status":"danger","message":"needs to be 0 or 1"}',
        ["email", "is_admin"]), target="h", port=80, kg=kg)
    classes = [f["vuln_class"] for f in kg.export()["findings"]]
    assert "action_negotiation" in classes and "action_result" not in classes


def test_nonprivilege_success_is_result_without_breakthrough():
    kg = KnowledgeGraph(); kg.observe_service("h", 80)
    ParserRegistry.default().parse("http_action_json", json.dumps(
        {"url": "http://h/api/v1/invite/generate", "method": "POST", "status": 200,
         "content_type": "application/json", "location": "", "session_cookies": ["PHPSESSID"],
         "body_excerpt": '{"0":200,"success":1,"data":{"code":"X"}}',
         "sent": {"method": "POST", "body_fields": [], "body_bytes": 0}}), target="h", port=80, kg=kg)
    classes = [f["vuln_class"] for f in kg.export()["findings"]]
    assert "action_result" in classes and "breakthrough" not in classes


def test_success_retires_the_negotiation_sink():
    kg = KnowledgeGraph(); kg.observe_service("h", 80)
    reg = ParserRegistry.default()
    url = "http://h/api/v1/admin/settings/update"
    reg.parse("http_action_json", _put(url, '{"status":"danger","message":"Missing parameter: email"}',
                                        ["is_admin"]), target="h", port=80, kg=kg)
    reg.parse("http_action_json", _put(url, '{"id":13,"username":"u","is_admin":1}',
                                        ["email", "is_admin"]), target="h", port=80, kg=kg)
    ctx = ContextManager(ToolRegistry.default(), kg, None, None, seed_targets=["h"]).assemble("exploit")
    assert not [s for s in ctx.sinks if "mid-negotiation" in s["kind"]]          # retired on success
    assert any("lever pulled" in a.get("kind", "") for a in ctx.assets)          # win surfaced instead


# ------------------------------------------------- declared-but-unexercised action-route levers (opt 2)

def _routemap_doc():
    rm = ('{"v1":{"user":{"GET":{"/api/v1":"Route List"}},'
          '"admin":{"GET":{"/api/v1/admin/auth":"Check if user is admin"},'
          '"POST":{"/api/v1/admin/vpn/generate":"Generate VPN for specific user"},'
          '"PUT":{"/api/v1/admin/settings/update":"Update user settings"}}}}')
    return json.dumps({"url": "http://h/api/v1", "method": "GET", "status": 200,
                       "content_type": "application/json", "location": "", "session_cookies": ["PHPSESSID"],
                       "body_excerpt": rm, "sent": {}})


def test_unexercised_action_routes_surface_as_hot_levers():
    kg = KnowledgeGraph(); kg.observe_service("h", 80); kg.observe_access("h", level="user")
    ParserRegistry.default().parse("http_action_json", _routemap_doc(), target="h", port=80, kg=kg)
    ctx = ContextManager(ToolRegistry.default(), kg, None, None, seed_targets=["h"]).assemble("exploit")
    levers = [s for s in ctx.sinks if "NOT yet exercised" in s["kind"]]
    joined = " ".join(s["summary"] for s in levers)
    # both state-changing admin routes are surfaced; the GET route list is NOT a lever
    assert "settings/update" in joined and "vpn/generate" in joined
    assert "/api/v1 " not in joined and "Route List" not in joined
    assert ctx.sinks and "NOT yet exercised" in ctx.sinks[0]["kind"]        # leads the sinks


def test_exercising_an_action_route_removes_it_from_untested():
    kg = KnowledgeGraph(); kg.observe_service("h", 80); kg.observe_access("h", level="user")
    reg = ParserRegistry.default()
    reg.parse("http_action_json", _routemap_doc(), target="h", port=80, kg=kg)
    reg.parse("http_action_json", json.dumps(
        {"url": "http://h/api/v1/admin/settings/update", "method": "PUT", "status": 200,
         "content_type": "application/json", "location": "", "session_cookies": ["PHPSESSID"],
         "body_excerpt": '{"id":1,"is_admin":1}',
         "sent": {"method": "PUT", "body_fields": ["email", "is_admin"]}}), target="h", port=80, kg=kg)
    ctx = ContextManager(ToolRegistry.default(), kg, None, None, seed_targets=["h"]).assemble("exploit")
    joined = " ".join(s["summary"] for s in ctx.sinks if "NOT yet exercised" in s["kind"])
    assert "settings/update" not in joined            # exercised -> no longer flagged untested
    assert "vpn/generate" in joined                   # still never called -> still a lever


# ------------------------------------------------- session fingerprint + auth-regression (session loss)

def test_session_fingerprint_is_one_way_deterministic_and_value_free():
    from types import SimpleNamespace
    from capis.tools.http_action import _session_fingerprint
    jar = [SimpleNamespace(name="PHPSESSID", value="6pc6vdvvhfnnms1g3fio5jsk41"),
           SimpleNamespace(name="other", value="xyz")]
    fp = _session_fingerprint(jar)
    assert set(fp) == {"PHPSESSID", "other"}
    assert all(len(v) == 8 and v.isalnum() for v in fp.values())    # short hex prefix
    # the VALUE never appears in the fingerprint (it is one-way hashed, not stored)
    assert "6pc6vdvvhfnnms1g3fio5jsk41" not in "".join(fp.values())
    # SAME value -> SAME fingerprint (so continuity is observable); DIFFERENT value -> different fp
    assert _session_fingerprint([SimpleNamespace(name="PHPSESSID", value="6pc6vdvvhfnnms1g3fio5jsk41")]
                                )["PHPSESSID"] == fp["PHPSESSID"]
    assert _session_fingerprint([SimpleNamespace(name="PHPSESSID", value="DIFFERENT")]
                                )["PHPSESSID"] != fp["PHPSESSID"]


def test_session_state_finding_surfaces_fingerprint_names_only():
    kg = KnowledgeGraph(); kg.observe_service("h", 80)
    _parse("http_action_json", {"url": "http://h/api", "method": "GET", "status": 200,
                                "content_type": "application/json", "location": "",
                                "session_cookies": ["PHPSESSID"], "set_cookie": [],
                                "session_fp": {"PHPSESSID": "deadbeef"},
                                "body_excerpt": '{"/api/v1":"Version 1"}',
                                "sent": {"method": "GET", "body_fields": [], "body_bytes": 0}}, kg)
    ss = [f for f in kg.export()["findings"] if f["vuln_class"] == "session_state"]
    assert ss and "fingerprint" in ss[0]["detail"] and "PHPSESSID=deadbeef" in ss[0]["detail"]


def _get(url, status, body=""):
    return {"url": url, "method": "GET", "status": status, "content_type": "application/json",
            "location": "", "session_cookies": ["PHPSESSID"], "set_cookie": [],
            "body_excerpt": body, "sent": {"method": "GET", "body_fields": [], "body_bytes": 0}}


def test_auth_regression_emits_session_lost_after_a_prior_2xx():
    kg = KnowledgeGraph(); kg.observe_service("h", 80)
    reg = ParserRegistry.default()
    reg.parse("http_action_json", json.dumps(_get("http://h/api", 200, '{"/api/v1":"v1"}')),
              target="h", port=80, kg=kg)
    reg.parse("http_action_json", json.dumps(_get("http://h/api", 401)), target="h", port=80, kg=kg)
    lost = [f for f in kg.export()["findings"] if f["vuln_class"] == "session_lost"]
    assert lost and "re-authenticate" in lost[0]["detail"].lower()


def test_no_session_lost_when_route_never_succeeded():
    # a pre-auth 401 (the route never returned 2xx yet) must NOT be read as a session loss
    kg = KnowledgeGraph(); kg.observe_service("h", 80)
    _parse("http_action_json", _get("http://h/api", 401), kg)
    assert not [f for f in kg.export()["findings"] if f["vuln_class"] == "session_lost"]


def test_session_loss_detected_across_tools_fetch_after_request_success():
    # http_request reached /api/v1 (200); a later http_fetch of the same URL 401s -> session lost
    kg = KnowledgeGraph(); kg.observe_service("h", 80)
    reg = ParserRegistry.default()
    reg.parse("http_action_json", json.dumps(_get("http://h/api/v1", 200, '{"v1":{}}')),
              target="h", port=80, kg=kg)
    reg.parse("content_json", json.dumps({"url": "http://h/api/v1", "kind": "html", "status": 401,
                                          "location": "", "body_excerpt": "", "endpoints": []}),
              target="h", port=80, kg=kg)
    assert [f for f in kg.export()["findings"] if f["vuln_class"] == "session_lost"]


def test_capability_unconfirmed_when_admin_route_401s_with_elevated_access():
    kg = KnowledgeGraph(); kg.observe_service("h", 80); kg.observe_access("h", level="admin")
    _parse("http_action_json", {"url": "http://h/api/v1/admin/vpn/generate", "method": "POST",
                                "status": 401, "content_type": "text/html", "location": "",
                                "session_cookies": ["PHPSESSID"], "set_cookie": [], "body_excerpt": "",
                                "sent": {"method": "POST", "body_fields": ["username"], "body_bytes": 18}}, kg)
    assert [f for f in kg.export()["findings"] if f["vuln_class"] == "capability_unconfirmed"]


def test_no_capability_unconfirmed_without_elevated_access():
    kg = KnowledgeGraph(); kg.observe_service("h", 80); kg.observe_access("h", level="user")
    _parse("http_action_json", {"url": "http://h/api/v1/admin/vpn/generate", "method": "POST",
                                "status": 401, "content_type": "text/html", "location": "",
                                "session_cookies": ["PHPSESSID"], "set_cookie": [], "body_excerpt": "",
                                "sent": {"method": "POST", "body_fields": ["username"], "body_bytes": 18}}, kg)
    assert not [f for f in kg.export()["findings"] if f["vuln_class"] == "capability_unconfirmed"]


def test_echo_escalation_also_records_a_provisional_capability():
    kg = KnowledgeGraph(); kg.observe_service("h", 80); kg.observe_access("h", level="user")
    ParserRegistry.default().parse("http_action_json", _put(
        "http://h/api/v1/admin/settings/update", '{"id":14,"username":"u","is_admin":1}',
        ["email", "is_admin"]), target="h", port=80, kg=kg)
    classes = [f["vuln_class"] for f in kg.export()["findings"]]
    assert "breakthrough" in classes and "provisional_capability" in classes


def test_session_lost_alert_leads_the_sinks_in_context():
    kg = KnowledgeGraph(); kg.observe_service("h", 80)
    reg = ParserRegistry.default()
    reg.parse("http_action_json", json.dumps(_get("http://h/api", 200, '{"/api/v1":"v1"}')),
              target="h", port=80, kg=kg)
    reg.parse("http_action_json", json.dumps(_get("http://h/api", 401)), target="h", port=80, kg=kg)
    ctx = ContextManager(ToolRegistry.default(), kg, None, None, seed_targets=["h"]).assemble("exploit")
    assert ctx.sinks and "SESSION LOST" in ctx.sinks[0]["kind"]
    assert "re-authenticate" in ctx.sinks[0]["summary"].lower()


# ------------------------------------------------- rejection reported via a redirect ?error= param

def _post_redirect(url, location, fields):
    return json.dumps({"url": url, "method": "POST", "status": 302, "content_type": "text/html",
                       "location": location, "session_cookies": ["PHPSESSID"], "set_cookie": [],
                       "body_excerpt": "",
                       "sent": {"method": "POST", "body_kind": "json", "body_fields": fields,
                                "body_bytes": 180}})


def test_redirect_error_is_a_rejection_surfaced_as_negotiation_not_success():
    kg = KnowledgeGraph(); kg.observe_service("h", 80)
    ParserRegistry.default().parse("http_action_json", _post_redirect(
        "http://h/api/v1/user/register", "/register?error=Please+fill+in+all+fields",
        ["code", "username", "email", "password", "password_confirmation"]),
        target="h", port=80, kg=kg)
    classes = [f["vuln_class"] for f in kg.export()["findings"]]
    assert "action_negotiation" in classes          # surfaced as a fix-and-retry lever
    assert "auth_success" not in classes            # a 302 to an ?error= page is NOT a success
    neg = next(f for f in kg.export()["findings"] if f["vuln_class"] == "action_negotiation")
    assert "url-encoded" in neg["detail"].lower()   # coaches the likely fix (body not parsed)


def test_success_redirect_is_still_a_success_not_a_rejection():
    kg = KnowledgeGraph(); kg.observe_service("h", 80)
    ParserRegistry.default().parse("http_action_json", _post_redirect(
        "http://h/api/v1/user/register", "/login",
        ["code", "username", "email", "password", "password_confirmation"]),
        target="h", port=80, kg=kg)
    classes = [f["vuln_class"] for f in kg.export()["findings"]]
    assert "auth_success" in classes                # 302 to a different page, no error -> success
    assert "action_negotiation" not in classes


# ------------------------------------------- response variance (input->output change, no RCE verdict)

def _resp(url, length, body, fields=("username",)):
    return json.dumps({"url": url, "method": "POST", "status": 200, "content_type": "text/html",
                       "length": length, "session_cookies": ["PHPSESSID"], "set_cookie": [],
                       "body_excerpt": body,
                       "sent": {"method": "POST", "body_kind": "json", "body_fields": list(fields),
                                "body_bytes": 20}})


def test_response_variance_is_surfaced_as_fact_without_a_verdict():
    kg = KnowledgeGraph(); kg.observe_service("h", 80)
    reg = ParserRegistry.default()
    url = "http://h/api/v1/admin/vpn/generate"
    reg.parse("http_action_json", _resp(url, 8001, "client\ndev tun\nproto udp"), target="h", port=80, kg=kg)
    assert not [f for f in kg.export()["findings"] if f["vuln_class"] == "response_variance"]  # 1st call
    reg.parse("http_action_json", _resp(url, 54, "uid=33(www-data) gid=33(www-data)"), target="h", port=80, kg=kg)
    var = [f for f in kg.export()["findings"] if f["vuln_class"] == "response_variance"]
    assert len(var) == 1                                   # the different-sized response is flagged
    d = var[0]["detail"].lower()
    assert "54" in var[0]["detail"] and "8001" in var[0]["detail"]   # it states the sizes (the fact)
    assert "changed with your input" in d                  # frames it as input->output sensitivity
    # PRINCIPLE: it is a fact, not a verdict — it does NOT conclude RCE or name a vuln class
    assert "rce" not in d and "command injection" not in d and "vulnerab" not in d


def test_no_variance_when_response_shape_repeats():
    kg = KnowledgeGraph(); kg.observe_service("h", 80)
    reg = ParserRegistry.default()
    url = "http://h/api/v1/user/login"
    reg.parse("http_action_json", _resp(url, 67, '{"success":0,"error":"invalid"}'), target="h", port=80, kg=kg)
    reg.parse("http_action_json", _resp(url, 67, '{"success":0,"error":"invalid"}'), target="h", port=80, kg=kg)
    assert not [f for f in kg.export()["findings"] if f["vuln_class"] == "response_variance"]
