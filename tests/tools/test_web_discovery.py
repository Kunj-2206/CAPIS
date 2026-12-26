"""Tests for the web-discovery upgrade: ffuf vhost discovery, extension fuzzing, bigger/overridable
wordlists, the ffuf vhost/login parsers, and the login_fuzz request-file seam (with its scope guard)."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from capis.common.types import ProposedAction
from capis.control.scope import ScopeEnforcer
from capis.engagement.config import EngagementConfig
from capis.state.knowledge_graph import KnowledgeGraph
from capis.tools.parsers import ParserRegistry
from capis.tools.registry import ToolRegistry
from capis.tools.scanner_executor import ScannerExecutor, ScannerError
import capis.tools.scanner_executor as se


def _scope():
    return ScopeEnforcer(EngagementConfig.load("examples/engagement.example.yaml"))


def _exec():
    return ScannerExecutor(ToolRegistry.default(), _scope())


def _ffuf_doc(results):
    """Wrap result dicts the way ffuf -of json -o <file> writes them (single document)."""
    return json.dumps({"commandline": "ffuf ...", "time": "now", "results": results})


# ---- vhost_fuzz is now ffuf Host-header fuzzing (the IppSec pattern) ----

def test_vhost_tool_is_ffuf_host_header():
    vf = ToolRegistry.default().get("vhost_fuzz")
    argv = vf.backend.argv_template
    assert vf.backend.binary == "ffuf"
    assert "{target_root}" in argv and "{vhost_header}" in argv and "{vhost_wordlist}" in argv
    assert "-ac" in argv                                   # auto-calibration filters the default host
    assert vf.backend.output_parser == "ffuf_vhost"


def test_ffuf_vhost_parser_records_vhosts():
    kg = KnowledgeGraph()
    doc = _ffuf_doc([
        {"input": {"FUZZ": "admin"}, "status": 200, "length": 2048, "url": "http://10.129.2.211/"},
        {"input": {"FUZZ": "dev"}, "status": 302, "length": 0, "url": "http://10.129.2.211/"},
    ])
    ParserRegistry.default().parse("ffuf_vhost", doc, target="darkness.htb", port=80, kg=kg)
    titles = {f.title for f in kg.findings()}
    assert "Virtual host: admin.darkness.htb" in titles
    assert "Virtual host: dev.darkness.htb" in titles


def test_ffuf_vhost_parser_drops_baseline():
    """When one (status,length) dominates (the default-host catch-all), those are dropped and only
    the genuinely-different responses survive."""
    kg = KnowledgeGraph()
    results = [{"input": {"FUZZ": f"w{i}"}, "status": 200, "length": 500,
                "url": "http://x/"} for i in range(10)]           # baseline: 10x (200,500)
    results.append({"input": {"FUZZ": "internal"}, "status": 200, "length": 7777, "url": "http://x/"})
    ParserRegistry.default().parse("ffuf_vhost", _ffuf_doc(results),
                                   target="darkness.htb", port=80, kg=kg)
    titles = {f.title for f in kg.findings()}
    assert titles == {"Virtual host: internal.darkness.htb"}     # only the outlier


# ---- extension / wordlist config ----

def test_extension_fuzzing_configured():
    reg = ToolRegistry.default()
    assert ".aspx,.asp,.txt,.config" in reg.get("ffuf").backend.argv_template
    # gobuster's extension list is trimmed (7 -> 4) to cut the request count / runtime
    assert "php,txt,config,bak" in reg.get("gobuster").backend.argv_template


def test_web_tools_send_host_header():
    """ffuf/gobuster/katana must present the hostname in a Host header so a name-based IIS site
    serves real content instead of 302-redirecting bare-IP requests (which makes discovery find
    nothing)."""
    reg = ToolRegistry.default()
    for tool in ("ffuf", "gobuster", "katana"):
        argv = reg.get(tool).backend.argv_template
        assert "-H" in argv and "{http_host_header}" in argv, tool


def test_http_host_header_derivation():
    act = ProposedAction("ffuf", "darkness.htb", port=80)
    out = _exec()._build_argv(ToolRegistry.default().get("ffuf").backend, act, "10.129.3.20")
    assert "Host: darkness.htb" in out                      # hostname presented, IP connected
    assert "http://10.129.3.20:80/FUZZ" in out              # ...while pinned to the verified IP


def test_gobuster_has_no_wildcard_flag():
    """Newer gobuster removed --wildcard ('flag provided but not defined: -wildcard'); it must
    not appear or every run hard-errors."""
    argv = ToolRegistry.default().get("gobuster").backend.argv_template
    assert "--wildcard" not in argv and "-wildcard" not in argv


def test_ffuf_writes_json_report_file():
    argv = ToolRegistry.default().get("ffuf").backend.argv_template
    assert "{report_json}" in argv and "json" in argv            # -of json -o {report_json}


def test_katana_crawls_js_and_known_files():
    argv = ToolRegistry.default().get("katana").backend.argv_template
    assert "-jc" in argv and "-kf" in argv and "all" in argv


def test_wordlists_are_substantial_and_clean():
    web_lines = Path(se._WORDLIST_PATH).read_text().splitlines()
    sub_lines = Path(se._VHOST_WORDLIST_PATH).read_text().splitlines()
    assert len(web_lines) > 1000 and all(l.strip() for l in web_lines)   # big + no blank lines
    assert "admin" in web_lines and "aspnet_client" in web_lines         # common + IIS-aware
    assert len(sub_lines) > 1000 and "admin" in sub_lines and all(l.strip() for l in sub_lines)


def test_wordlist_env_override(monkeypatch, tmp_path):
    custom = tmp_path / "big.txt"
    custom.write_text("a\nb\nc\n")
    monkeypatch.setenv("CAPIS_WEB_WORDLIST", str(custom))
    assert se._resolve_wordlist("CAPIS_WEB_WORDLIST", se._WORDLIST_PATH) == str(custom)
    monkeypatch.delenv("CAPIS_WEB_WORDLIST")
    assert se._resolve_wordlist("CAPIS_WEB_WORDLIST", se._WORDLIST_PATH) == str(se._WORDLIST_PATH)


# ---- vhost header derivation (hostname required, IP refused) ----

def test_vhost_header_built_from_hostname():
    act = ProposedAction("vhost_fuzz", "darkness.htb", port=80)
    assert _exec()._derive_vhost_header(act) == "Host: FUZZ.darkness.htb"


def test_vhost_header_refuses_bare_ip():
    act = ProposedAction("vhost_fuzz", "10.0.0.139", port=80)
    with pytest.raises(ScannerError):
        _exec()._derive_vhost_header(act)


# ---- Layer 3: http_request — the governed generic HTTP primitive (the agent's hands) ----

def test_http_request_is_governed_action_tool():
    d = ToolRegistry.default().get("http_request")
    assert d.risk_class.value == "exploit"                 # approval-gated, sealed-lab executor
    assert d.backend.binary == "python"
    argv = d.backend.argv_template
    assert "{http_action}" in argv and "{method}" in argv
    assert "{request_body_file}" in argv and "{request_headers_file}" in argv
    assert "{session_file}" in argv                        # stateful across calls
    assert d.backend.output_parser == "http_action_json"


def _hr_action(**args):
    return ProposedAction("http_request", "10.0.0.139", port=80, arguments=args)


def test_http_request_method_allowlisted_and_upcased():
    be = ToolRegistry.default().get("http_request").backend
    argv = _exec()._build_argv(be, _hr_action(method="post", path="/x"), "10.0.0.139")
    assert "POST" in argv                                  # lower-case accepted, upper-cased
    with pytest.raises(ScannerError):
        _exec()._build_argv(be, _hr_action(method="TRACE"), "10.0.0.139")   # not allowlisted


def test_http_request_body_and_headers_go_to_temp_files_host_stripped():
    be = ToolRegistry.default().get("http_request").backend
    act = _hr_action(method="POST", path="/login",
                     headers={"Content-Type": "application/json", "Host": "evil.example"},
                     body='{"u":"admin"}')
    argv = _exec()._build_argv(be, act, "10.0.0.139")
    body_file = next(t for t in argv if "capis_req_body" in t)
    hdr_file = next(t for t in argv if "capis_req_headers" in t)
    assert Path(body_file).read_text() == '{"u":"admin"}'  # arbitrary body, not on the argv
    hdrs = json.loads(Path(hdr_file).read_text())
    assert hdrs == {"Content-Type": "application/json"}    # Host stripped — scope stays fixed


def test_http_request_rejects_non_json_headers():
    be = ToolRegistry.default().get("http_request").backend
    with pytest.raises(ScannerError, match="JSON object"):
        _exec()._build_argv(be, _hr_action(method="GET", headers="not json"), "10.0.0.139")


def test_http_action_json_parser_records_response_session_and_leads():
    kg = KnowledgeGraph()
    doc = json.dumps({
        "method": "GET", "url": "/api/v1/secret", "status": 200,
        "content_type": "application/json", "set_cookie": [], "session_cookies": ["SESSION"],
        "body_excerpt": '{"flag":"HTB{x}","ref":"/api/v1/admin"}',
    })
    ParserRegistry.default().parse("http_action_json", doc, target="2million.htb", port=80, kg=kg)
    titles = {f.title for f in kg.findings()}
    classes = {f.vuln_class for f in kg.findings()}
    assert "GET /api/v1/secret [200]" in titles            # the response is readable in the KG
    assert "http_response" in classes and "session_state" in classes
    assert "Endpoint lead: /api/v1/admin" in titles        # response reference -> new lead
    # cookie VALUE never stored — only names
    assert all("abc123" not in (f.detail or "") for f in kg.findings())


def test_http_action_path_derivation_points_at_script():
    from capis.tools.scanner_executor import _HTTP_ACTION_PATH
    assert _HTTP_ACTION_PATH.name == "http_action.py" and _HTTP_ACTION_PATH.is_file()


# ---- login_fuzz: exploit-class, DYNAMIC (no saved request file) ----

def test_login_fuzz_is_dynamic_exploit_tool():
    d = ToolRegistry.default().get("login_fuzz")
    assert d.risk_class.value == "exploit"                 # approval-gated, sealed-lab executor
    assert d.backend.binary == "python"
    argv = d.backend.argv_template
    # runs the probe by PATH ({login_probe}), not `-m capis.tools.login_probe` — the -m form
    # imported the capis package (pydantic) in a subprocess that lacked it and crashed.
    assert "{login_probe}" in argv and "-m" not in argv
    assert "{target_url}" in argv and "{userlist}" in argv
    assert d.backend.output_parser == "ffuf_login"


def test_login_probe_path_derivation_points_at_script():
    from capis.tools.scanner_executor import _LOGIN_PROBE_PATH
    assert _LOGIN_PROBE_PATH.name == "login_probe.py" and _LOGIN_PROBE_PATH.is_file()


def test_login_fuzz_has_no_saved_request_seam():
    """The saved-request-file machinery is gone: login requests are generated dynamically."""
    import capis.tools.artifact as art
    assert "req_file" not in art._DERIVED_PLACEHOLDERS
    assert not hasattr(_exec(), "_derive_req_file")


def test_ffuf_login_parser_records_usernames_and_form_not_secrets():
    kg = KnowledgeGraph()
    doc = json.dumps({
        "form": {"user_field": "username", "pass_field": "password",
                 "hidden": {"csrf_token": "x"}, "login_url": "http://10.129.2.211/login"},
        "results": [
            {"input": {"FUZZ": "administrator"}, "status": 200, "length": 1500},
            {"input": {"FUZZ": "john"}, "status": 200, "length": 1800},
        ],
    })
    ParserRegistry.default().parse("ffuf_login", doc, target="10.129.2.211", port=80, kg=kg)
    users = {i.name for i in kg.identities()}
    assert {"administrator", "john"} <= users
    titles = {f.title for f in kg.findings()}
    assert "Login form: http://10.129.2.211/login" in titles   # form recorded as context
    # nothing records the (wrong) password value used during probing
    assert all("password=" not in (f.detail or "") for f in kg.findings())


# ---- login_probe: dynamic form discovery (unit, no network) ----

def test_login_probe_picks_form_and_fields():
    from capis.tools.login_probe import _FormParser, _pick_login_form
    html = ("<form action='/login' method='post'>"
            "<input type='text' name='username'>"
            "<input type='password' name='password'>"
            "<input type='hidden' name='csrf_token' value='abc'>"
            "</form>")
    p = _FormParser(); p.feed(html); p.close()
    form = _pick_login_form(p.forms)
    assert form["user_field"] == "username" and form["pass_field"] == "password"
    assert form["method"] == "post" and form["hidden"] == {"csrf_token": "abc"}


def test_login_probe_no_password_form_returns_none():
    from capis.tools.login_probe import _FormParser, _pick_login_form
    p = _FormParser(); p.feed("<form><input name='q' type='text'></form>"); p.close()
    assert _pick_login_form(p.forms) is None


# ---- Layer 1: http_fetch — content into the KG ----

def test_http_fetch_is_content_tool():
    d = ToolRegistry.default().get("http_fetch")
    assert d.risk_class.value == "enumeration"              # read-only GET
    assert d.backend.binary == "python"
    argv = d.backend.argv_template
    assert "{content_fetch}" in argv and "-m" not in argv   # runs the stdlib script by path
    assert "{target_url}" in argv and "{http_host_header}" in argv
    assert d.backend.output_parser == "content_json"


def test_content_fetch_extracts_referenced_endpoints():
    """The chaining seed: a JS body naming /api/... must surface those paths as leads, and skip
    static assets."""
    from capis.tools.content_fetch import _extract
    js = ("fetch('/api/v1/invite/verify');var u='/api/v1/invite/generate';"
          "img.src='/static/logo.png';link='/css/app.css';// token=BEARER_x")
    out = _extract("javascript", js)
    assert "/api/v1/invite/verify" in out["endpoints"]
    assert "/api/v1/invite/generate" in out["endpoints"]
    assert "/static/logo.png" not in out["endpoints"]       # static asset filtered
    assert "/css/app.css" not in out["endpoints"]
    assert any("token" in s.lower() for s in out["interesting"])


def test_content_json_stores_content_and_leads():
    kg = KnowledgeGraph()
    doc = json.dumps({
        "url": "/js/inviteapi.min.js", "kind": "javascript", "status": 200,
        "comments": ["TODO remove debug cred"], "interesting": ["url:'/api/v1/invite/verify'"],
        "endpoints": ["/api/v1/invite/verify", "/api/v1/invite/generate", "/"],
        "body_excerpt": "function makeInviteCode(){...}",
    })
    ParserRegistry.default().parse("content_json", doc, target="2million.htb", port=80, kg=kg)
    titles = {f.title for f in kg.findings()}
    assert "Content javascript: /js/inviteapi.min.js" in titles      # the body is in the KG
    assert "Endpoint lead: /api/v1/invite/verify" in titles          # referenced path = a lead
    assert "Endpoint lead: /api/v1/invite/generate" in titles
    assert not any(t.endswith(": /") for t in titles)                # bare root skipped


def test_content_findings_are_surfaced_to_model():
    """web_content + endpoint leads must be flagged notable so the model actually sees the content."""
    from capis.reasoning.context_manager import _is_notable
    assert _is_notable("web_content", "info", "body: function makeInvite()")
    assert _is_notable("web_endpoint", "info", "referenced in x: /api/v1/invite/verify")


def test_content_fetch_path_derivation_points_at_script():
    from capis.tools.scanner_executor import _CONTENT_FETCH_PATH
    assert _CONTENT_FETCH_PATH.name == "content_fetch.py" and _CONTENT_FETCH_PATH.is_file()


def test_login_probe_action_forced_onto_in_scope_host():
    """A form action pointing at another host is rewritten back onto the in-scope host, so the
    probe can't be walked off-target."""
    from capis.tools.login_probe import _same_host_action
    out = _same_host_action("http://evil.example/login", "http://10.0.0.139:80/",
                            "http://10.0.0.139:80/")
    assert out == "http://10.0.0.139:80/login"
