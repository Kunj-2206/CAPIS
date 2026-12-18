"""Tests for endpoint/path targeting — pointing a web tool at a specific discovered URL.

The derived {target_url}/{target_fuzz} now honour an optional, sanitised ``arguments.path`` so the
model can drill into a finding's exact endpoint (e.g. a Swagger doc). The authority stays the
scope-verified host, so a path can never move the request off-scope. subprocess.run is monkeypatched
so nothing is actually launched.
"""
from __future__ import annotations

import pytest

from capis.common.types import ProposedAction
from capis.control.scope import ScopeEnforcer
from capis.engagement.config import EngagementConfig
from capis.engagement.seams import ExecStatus
from capis.tools.registry import ToolRegistry
from capis.tools.scanner_executor import ScannerExecutor, ScannerError
import capis.tools.scanner_executor as se


def _scope():
    return ScopeEnforcer(EngagementConfig.load("examples/engagement.example.yaml"))


class _FakeProc:
    stdout, stderr, returncode = "", "", 0


def _exec():
    return ScannerExecutor(ToolRegistry.default(), _scope())


# ---- unit: the path sanitiser ----

@pytest.mark.parametrize("raw,expected", [
    ("/api-docs/swagger.yaml", "/api-docs/swagger.yaml"),
    ("rest/products", "/rest/products"),                      # rooted automatically
    ("/rest/products/search?q=test", "/rest/products/search?q=test"),  # query allowed
])
def test_derive_path_accepts_safe_paths(raw, expected):
    act = ProposedAction("httpx", "10.0.0.139", port=80, arguments={"path": raw})
    assert _exec()._derive_path(act) == expected


def test_derive_path_blank_when_absent():
    assert _exec()._derive_path(ProposedAction("httpx", "10.0.0.139", port=80)) == ""


@pytest.mark.parametrize("bad", ["/a b", "/x;rm -rf", "/..//etc/passwd", "/\"quote", "/`cmd`"])
def test_derive_path_rejects_unsafe(bad):
    act = ProposedAction("httpx", "10.0.0.139", port=80, arguments={"path": bad})
    with pytest.raises(ScannerError):
        _exec()._derive_path(act)


# ---- integration: path reaches the built argv, host stays fixed ----

def test_path_is_appended_to_target_url(monkeypatch):
    cap = {}
    monkeypatch.setattr(se.shutil, "which", lambda b: "/usr/bin/" + str(b))
    monkeypatch.setattr(se.subprocess, "run",
                        lambda argv, **k: (cap.__setitem__("argv", argv), _FakeProc())[1])

    r = _exec().execute(ProposedAction("httpx", "10.0.0.139", port=80,
                                       arguments={"path": "/api-docs/swagger.yaml"}))
    assert r.status is ExecStatus.OK
    # the scope-verified host:port is intact and the path is appended to it
    assert "http://10.0.0.139:80/api-docs/swagger.yaml" in cap["argv"]


def test_without_path_url_is_host_only(monkeypatch):
    cap = {}
    monkeypatch.setattr(se.shutil, "which", lambda b: "/usr/bin/" + str(b))
    monkeypatch.setattr(se.subprocess, "run",
                        lambda argv, **k: (cap.__setitem__("argv", argv), _FakeProc())[1])

    _exec().execute(ProposedAction("httpx", "10.0.0.139", port=80))
    assert "http://10.0.0.139:80" in cap["argv"]
    assert not any("swagger" in tok for tok in cap["argv"])
