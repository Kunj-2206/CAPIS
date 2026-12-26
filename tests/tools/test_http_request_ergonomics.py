"""Tests for #2 (request echo) and #4 (body/Content-Type ergonomics) on the Layer-3 HTTP primitive:
the executor url-encodes a form dict, the parser shows the model what it SENT next to the server's
response, and http_action infers a Content-Type so a body's fields actually reach the server."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from capis.common.types import ProposedAction
from capis.state.knowledge_graph import KnowledgeGraph
from capis.tools.parsers import ParserRegistry
from capis.tools.scanner_executor import ScannerExecutor

_SCRIPT = Path(__file__).resolve().parents[2] / "capis" / "tools" / "http_action.py"


# --------------------------------------------------------------- #4 executor form encoding

def test_executor_urlencodes_a_form_dict():
    ex = ScannerExecutor.__new__(ScannerExecutor)
    act = ProposedAction(tool_id="http_request", target="h", port=80,
                         arguments={"form": {"code": "X", "email": "a@b.c"}})
    p = ex._write_request_body(act)
    try:
        assert open(p).read() == "code=X&email=a%40b.c"
    finally:
        os.remove(p)


def test_raw_body_takes_precedence_over_form():
    ex = ScannerExecutor.__new__(ScannerExecutor)
    act = ProposedAction(tool_id="http_request", target="h", port=80,
                         arguments={"body": '{"a":1}', "form": {"x": "y"}})
    p = ex._write_request_body(act)
    try:
        assert open(p).read() == '{"a":1}'
    finally:
        os.remove(p)


# --------------------------------------------------------------- #2 parser echo

def test_parser_shows_what_was_sent_next_to_the_error():
    doc = json.dumps({
        "url": "http://h/api/v1/user/register", "method": "POST", "status": 302,
        "location": "/register?error=Please+fill+in+all+fields", "body_excerpt": "",
        "sent": {"method": "POST", "content_type": "application/json",
                 "body_fields": ["code", "email"], "body_bytes": 40}})
    kg = KnowledgeGraph()
    kg.observe_service("h", 80)
    ParserRegistry.default().parse("http_action_json", doc, target="h", port=80, kg=kg)
    resp = [f for f in kg.export()["findings"] if f["vuln_class"] == "http_response"][0]
    assert "SENT" in resp["detail"] and "application/json" in resp["detail"]
    assert "fill+in+all+fields" in resp["detail"]      # error and echo visible together


# --------------------------------------------------------------- #4 http_action Content-Type inference

class _Echo(BaseHTTPRequestHandler):
    received: dict = {}

    def log_message(self, *a):
        pass

    def do_POST(self):
        ln = int(self.headers.get("Content-Length", "0"))
        self.rfile.read(ln)
        _Echo.received = {"content_type": self.headers.get("Content-Type")}
        out = b'{"ok":1}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)


def _run_action(tmp_path, body, headers=None):
    args = [sys.executable, str(_SCRIPT), "http://127.0.0.1:8166/x", "--method", "POST"]
    bf = tmp_path / "body.txt"
    bf.write_text(body)
    args += ["--body-file", str(bf)]
    if headers is not None:
        hf = tmp_path / "h.json"
        hf.write_text(json.dumps(headers))
        args += ["--headers-file", str(hf)]
    return json.loads(subprocess.run(args, capture_output=True, text=True).stdout)


def test_http_action_infers_content_type_and_echoes_fields(tmp_path):
    srv = HTTPServer(("127.0.0.1", 8166), _Echo)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    time.sleep(0.2)
    try:
        out = _run_action(tmp_path, '{"code":"X","email":"a@b.c"}')          # JSON, no CT
        assert _Echo.received["content_type"] == "application/json"
        assert set(out["sent"]["body_fields"]) == {"code", "email"}

        out = _run_action(tmp_path, "code=X&email=a%40b.c")                   # form, no CT
        assert _Echo.received["content_type"] == "application/x-www-form-urlencoded"

        _run_action(tmp_path, '{"a":1}', headers={"Content-Type": "text/plain"})  # explicit wins
        assert _Echo.received["content_type"] == "text/plain"
    finally:
        srv.shutdown()
