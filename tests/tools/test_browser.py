"""Tests for Layer 4 — the governed browser primitive (browser_fetch read / browser_action act).

Covers the governance + parsing plumbing (artifact validation, dependency-aware preflight hiding,
argv derivation with the structured-step allowlist, scope-pinned URL + resolver IP, the two
parsers), plus a live headless render/interact against a local mock that SKIPS automatically where
Playwright/Chromium is not installed. The capability is general — nothing here is box-specific."""
from __future__ import annotations

import json
import os
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from capis.common.types import ProposedAction
from capis.reasoning.context_manager import tool_binary_available
from capis.state.knowledge_graph import KnowledgeGraph
from capis.tools.artifact import SubprocessBackend, ToolDefinition
from capis.tools.parsers import ParserRegistry
from capis.tools.registry import ToolRegistry
from capis.tools.scanner_executor import ScannerExecutor, ScannerError


# --------------------------------------------------------------------------- artifact + preflight

def test_browser_artifacts_load_with_preflight_import():
    reg = ToolRegistry.default()
    bf, ba = reg.get("browser_fetch"), reg.get("browser_action")
    assert bf.risk_class.value == "enumeration" and ba.risk_class.value == "exploit"
    assert bf.backend.preflight_import == "playwright"
    assert ba.backend.preflight_import == "playwright"
    assert bf.backend.output_parser == "browser_content_json"
    assert ba.backend.output_parser == "browser_action_json"
    for name in ("browser_content_json", "browser_action_json"):
        assert name in ParserRegistry.default().names()


def _defn_with_import(mod):
    return ToolDefinition(
        tool_id="x", risk_class="enumeration",
        backend=SubprocessBackend(binary="python", argv_template=[], preflight_import=mod))


def test_preflight_hides_a_tool_whose_module_is_missing():
    # a tool that needs a module which cannot be imported is treated as unavailable on this host
    assert tool_binary_available(_defn_with_import("a_module_that_does_not_exist_zzz")) is False
    # a tool with no declared module (and a present binary) stays available
    assert tool_binary_available(_defn_with_import(None)) is True


# --------------------------------------------------------------------------- argv derivation

def _backend(tool_id):
    return ToolRegistry.default().get(tool_id).backend


def test_browser_fetch_argv_pins_hostname_to_verified_ip():
    ex = ScannerExecutor.__new__(ScannerExecutor)
    act = ProposedAction(tool_id="browser_fetch", target="2million.htb", port=80,
                         arguments={"path": "/invite"})
    argv = ex._build_argv(_backend("browser_fetch"), act, "10.129.229.66")
    assert argv[0].endswith("browser_probe.py")
    assert "--mode" in argv and argv[argv.index("--mode") + 1] == "read"
    # URL is hostname-based (so the vhost serves real content) ...
    assert argv[argv.index("--url") + 1] == "http://2million.htb:80/invite"
    # ... and the resolver pins that hostname to the SCOPE-VERIFIED IP (no rebinding)
    assert argv[argv.index("--resolve") + 1] == "10.129.229.66"


def test_browser_action_writes_validated_steps_and_session(tmp_path):
    ex = ScannerExecutor.__new__(ScannerExecutor)
    steps = [{"op": "fill", "name": "email", "value": "a@b.c"},
             {"op": "click", "selector": "button[type=submit]"}]
    act = ProposedAction(tool_id="browser_action", target="2million.htb", port=80,
                         arguments={"path": "/login", "actions": steps})
    argv = ex._build_argv(_backend("browser_action"), act, "10.129.229.66")
    assert argv[argv.index("--mode") + 1] == "act"
    actions_file = argv[argv.index("--actions-file") + 1]
    assert json.loads(open(actions_file).read()) == steps     # steps ride a file, not the argv
    os.remove(actions_file)
    assert argv[argv.index("--storage-file") + 1].endswith(".json")   # per-host session state


def test_browser_action_rejects_a_non_allowlisted_step():
    ex = ScannerExecutor.__new__(ScannerExecutor)
    act = ProposedAction(tool_id="browser_action", target="h", port=80,
                         arguments={"actions": [{"op": "evaluate", "value": "alert(1)"}]})
    with pytest.raises(ScannerError, match="not allowed"):
        ex._build_argv(_backend("browser_action"), act, "10.0.0.1")


# --------------------------------------------------------------------------- parsers

def test_browser_content_parser_records_rendered_content_forms_and_leads():
    doc = json.dumps({
        "mode": "read", "final_url": "http://2million.htb/invite", "status": 200,
        "title": "Invite", "text_excerpt": "enter your invite code",
        "forms": [{"action": "/api/v1/user/login", "method": "POST",
                   "fields": [{"name": "email", "type": "email"},
                              {"name": "password", "type": "password"}]}],
        "endpoints": ["/api/v1/invite/verify", "/register"]})
    kg = KnowledgeGraph(); kg.observe_service("2million.htb", 80)
    ParserRegistry.default().parse("browser_content_json", doc, target="2million.htb", port=80, kg=kg)
    cls = {f["vuln_class"] for f in kg.export()["findings"]}
    assert "web_content" in cls and "login_form" in cls and "web_endpoint" in cls


def test_browser_action_parser_records_result_and_cookie_names_only():
    doc = json.dumps({
        "mode": "act", "final_url": "http://2million.htb/dashboard", "status": 200,
        "steps": [{"op": "fill", "ok": True}, {"op": "click", "ok": True}],
        "text_excerpt": "Signed in", "cookies": ["PHPSESSID"], "endpoints": []})
    kg = KnowledgeGraph(); kg.observe_service("2million.htb", 80)
    ParserRegistry.default().parse("browser_action_json", doc, target="2million.htb", port=80, kg=kg)
    findings = kg.export()["findings"]
    assert any(f["vuln_class"] == "http_response" for f in findings)
    sess = [f for f in findings if f["vuln_class"] == "session_state"]
    assert sess and "PHPSESSID" in sess[0]["detail"]
    assert "secret" not in json.dumps(findings).lower()        # no cookie VALUES leaked


# --------------------------------------------------------------------------- live browser (skippable)

_INVITE = (b"<!doctype html><html><head><title>Invite</title></head><body>"
           b"<form action='/api/v1/invite/verify' method='POST'><input name='code'></form>"
           b"<script>window.onload=function(){document.body.insertAdjacentHTML('beforeend',"
           b"'<a href=\"/api/secret/rendered\">x</a>');}</script></body></html>")


class _Mock(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(_INVITE)))
        self.end_headers()
        self.wfile.write(_INVITE)


def _browser_available():
    try:
        from playwright.sync_api import sync_playwright
    except Exception:  # noqa: BLE001
        return False
    try:
        with sync_playwright() as p:
            p.chromium.launch(headless=True, args=["--no-sandbox"]).close()
        return True
    except Exception:  # noqa: BLE001
        return False


@pytest.mark.skipif(not _browser_available(), reason="Playwright/Chromium not installed on this host")
def test_live_render_captures_js_injected_content_and_stays_in_scope():
    from capis.tools.browser_probe import _run
    srv = HTTPServer(("127.0.0.1", 8137), _Mock)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    time.sleep(0.3)
    try:
        r = _run("read", "http://mock.lab:8137/invite", "127.0.0.1", None, None, 8000, 15)
        assert r.get("title") == "Invite"
        # the link only exists after the page's JS runs -> proves real rendering
        assert "/api/secret/rendered" in r.get("endpoints", [])
        assert any("/api/v1/invite/verify" in f["action"] for f in r.get("forms", []))
    finally:
        srv.shutdown()
