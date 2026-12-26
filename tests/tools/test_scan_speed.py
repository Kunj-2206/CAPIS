"""Tests for the long-scan speedups: tunable concurrency/time cap for the brute-forcers, and
returning the hits found so far when a scan hits its time cap (instead of discarding everything)."""
from __future__ import annotations

import subprocess

import pytest

from capis.common.types import ProposedAction
from capis.engagement.seams import ExecStatus
from capis.tools import scanner_executor as se
from capis.tools.registry import ToolRegistry
from capis.tools.scanner_executor import ScannerExecutor


def _argv(tool, **env):
    reg = ToolRegistry.default()
    ex = ScannerExecutor.__new__(ScannerExecutor)
    act = ProposedAction(tool_id=tool, target="2million.htb", port=80, arguments={})
    return ex._build_argv(reg.get(tool).backend, act, "10.10.11.221")


def test_threads_and_maxtime_default(monkeypatch):
    monkeypatch.delenv("CAPIS_SCAN_THREADS", raising=False)
    monkeypatch.delenv("CAPIS_FUZZ_MAXTIME", raising=False)
    a = _argv("ffuf")
    assert a[a.index("-t") + 1] == "50" and a[a.index("-maxtime") + 1] == "180"


def test_threads_and_maxtime_env_tunable_and_clamped(monkeypatch):
    monkeypatch.setenv("CAPIS_SCAN_THREADS", "120")
    monkeypatch.setenv("CAPIS_FUZZ_MAXTIME", "90")
    a = _argv("ffuf")
    assert a[a.index("-t") + 1] == "120" and a[a.index("-maxtime") + 1] == "90"
    monkeypatch.setenv("CAPIS_SCAN_THREADS", "99999")       # out of range -> clamped
    a = _argv("gobuster")
    assert a[a.index("-t") + 1] == "300"


def test_gobuster_is_time_bounded_with_fewer_extensions():
    g = ToolRegistry.default().get("gobuster")
    assert g.backend.timeout_s == 300                        # hard wall-clock cap (was 1200)
    assert "php,txt,config,bak" in g.backend.argv_template   # trimmed from 7 extensions to 4


class _AllowScope:
    """Minimal scope stub that allows the target (so _run reaches the subprocess)."""
    def check(self, target, port):
        return type("SD", (), {"allowed": True, "resolved_ips": ["10.10.11.221"], "reason": ""})()


def test_timeout_keeps_partial_hits(monkeypatch):
    # a bounded scan that is cut off must still return what it streamed before the cap
    reg = ToolRegistry.default()
    ex = ScannerExecutor(reg, _AllowScope())

    def _timeout(*a, **k):
        raise subprocess.TimeoutExpired(cmd=["x"], timeout=1,
                                        output="register (Status: 200)\nlogin (Status: 200)\n")

    monkeypatch.setattr(se.subprocess, "run", _timeout)
    # 'transform' runs under the python interpreter (binary present here), so _run reaches subprocess
    res = ex.execute(ProposedAction(tool_id="transform", target="2million.htb", port=80,
                                    arguments={"op": "auto", "data": "x"}))
    assert res.status is ExecStatus.OK                       # partial output -> treated as a result
    assert "register" in (res.payload or "")                 # the hits found before the cap survived


def test_timeout_with_no_output_is_a_real_timeout(monkeypatch):
    reg = ToolRegistry.default()
    ex = ScannerExecutor(reg, _AllowScope())

    def _timeout(*a, **k):
        raise subprocess.TimeoutExpired(cmd=["x"], timeout=1, output="")

    monkeypatch.setattr(se.subprocess, "run", _timeout)
    res = ex.execute(ProposedAction(tool_id="transform", target="2million.htb", port=80,
                                    arguments={"op": "auto", "data": "x"}))
    assert res.status is ExecStatus.TIMEOUT                  # nothing captured -> genuine timeout


# ---- Layer-4 browser per-step timeout: a wrong selector fails fast instead of stalling the whole
#      act at the page-nav timeout, so a multi-step flow with a miss still finishes inside timeout_s.

def _browser_argv(**_):
    reg = ToolRegistry.default()
    ex = ScannerExecutor.__new__(ScannerExecutor)
    act = ProposedAction(tool_id="browser_action", target="2million.htb", port=80,
                         arguments={"actions": [{"op": "fill", "name": "email", "value": "a@b.c"}]})
    return ex._build_argv(reg.get("browser_action").backend, act, "10.10.11.221")


def test_browser_step_timeout_default(monkeypatch):
    monkeypatch.delenv("CAPIS_BROWSER_STEP_TIMEOUT", raising=False)
    a = _browser_argv()
    assert a[a.index("--step-timeout") + 1] == "8.0"


def test_browser_step_timeout_env_tunable_and_clamped(monkeypatch):
    monkeypatch.setenv("CAPIS_BROWSER_STEP_TIMEOUT", "15")
    assert _browser_argv()[_browser_argv().index("--step-timeout") + 1] == "15.0"
    monkeypatch.setenv("CAPIS_BROWSER_STEP_TIMEOUT", "999")          # out of range -> clamped
    a = _browser_argv()
    assert a[a.index("--step-timeout") + 1] == "60.0"


def test_browser_action_has_timeout_headroom():
    # the outer subprocess cap gives a real multi-step flow room to finish
    assert ToolRegistry.default().get("browser_action").backend.timeout_s >= 180
