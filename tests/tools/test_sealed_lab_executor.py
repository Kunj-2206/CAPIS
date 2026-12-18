"""Tests for the WORKING sealed-lab exploit executor (SealedLabExecutor).

These prove the new _invoke actually runs the governed argv as a contained subprocess, WITHOUT
contacting any network target: subprocess.run and shutil.which are monkeypatched, so we assert
the governed command CAPIS would launch and the result mapping, not real tool traffic.

Covered:
  * the approved, scope-verified argv is handed to subprocess.run verbatim (fixed, shell=False),
    and its stdout becomes the OK payload;
  * a missing binary fails cleanly (ERROR, nothing contacted) — CAPIS never assumes the tool is
    installed;
  * a non-zero exit with NO output is a real failure (ERROR); a non-zero exit WITH output is kept
    (OK) — security tools use non-zero codes to signal "no finding", not a crash;
  * scope is still re-verified before anything runs (out-of-scope target never reaches subprocess).
"""
from __future__ import annotations

import subprocess

from capis.common.types import ProposedAction
from capis.control.scope import ScopeEnforcer
from capis.engagement.config import EngagementConfig
from capis.engagement.seams import ExecStatus
from capis.tools.exploit_executor import SealedLabExecutor
from capis.tools.registry import ToolRegistry
import capis.tools.exploit_executor as ee


def _cfg():
    return EngagementConfig.load("examples/engagement.example.yaml")


class _FakeProc:
    def __init__(self, stdout="", stderr="", returncode=0):
        self.stdout, self.stderr, self.returncode = stdout, stderr, returncode


def _patch_run(monkeypatch, *, stdout="", stderr="", returncode=0, capture=None):
    """Make the binary look present and capture the subprocess.run call args."""
    monkeypatch.setattr(ee.shutil, "which", lambda _b: "/usr/bin/" + str(_b))

    def fake_run(argv, **kwargs):
        if capture is not None:
            capture["argv"] = argv
            capture["kwargs"] = kwargs
        return _FakeProc(stdout=stdout, stderr=stderr, returncode=returncode)

    monkeypatch.setattr(ee.subprocess, "run", fake_run)


def test_sealed_lab_runs_the_governed_argv_and_returns_stdout(monkeypatch):
    cap = {}
    _patch_run(monkeypatch, stdout="RAW TOOL OUTPUT", returncode=0, capture=cap)

    ex = SealedLabExecutor(ToolRegistry.default(), ScopeEnforcer(_cfg()))
    r = ex.execute(ProposedAction("nuclei", "10.0.0.139", port=55000))

    assert r.status is ExecStatus.OK
    assert r.payload == "RAW TOOL OUTPUT"
    # the exact governed command: fixed template + scope-verified target_url, binary first
    assert cap["argv"][0] == "nuclei"
    assert "http://10.0.0.139:55000" in cap["argv"]
    # contained: never shell-built, always a fixed argv
    assert cap["kwargs"]["shell"] is False


def test_sealed_lab_missing_binary_fails_clean(monkeypatch):
    # binary genuinely absent -> clean ERROR, nothing contacted (do NOT assume tools are present)
    monkeypatch.setattr(ee.shutil, "which", lambda _b: None)
    # if the guard fails, this would blow up loudly instead of returning a clean result
    monkeypatch.setattr(ee.subprocess, "run",
                        lambda *a, **k: (_ for _ in ()).throw(AssertionError("must not run")))

    ex = SealedLabExecutor(ToolRegistry.default(), ScopeEnforcer(_cfg()))
    r = ex.execute(ProposedAction("nuclei", "10.0.0.139", port=55000))

    assert r.status is ExecStatus.ERROR
    assert "not found on PATH" in (r.error or "")


def test_sealed_lab_nonzero_exit_with_output_is_kept(monkeypatch):
    # sqlmap/nmap often exit non-zero yet produced usable output -> keep it (OK), don't false-error
    _patch_run(monkeypatch, stdout="scan complete; results below", returncode=1)
    ex = SealedLabExecutor(ToolRegistry.default(), ScopeEnforcer(_cfg()))
    r = ex.execute(ProposedAction("sqlmap", "10.0.0.139", port=80))
    assert r.status is ExecStatus.OK
    assert "results below" in (r.payload or "")


def test_sealed_lab_nonzero_exit_with_no_output_is_error(monkeypatch):
    _patch_run(monkeypatch, stdout="", stderr="fatal: could not connect", returncode=2)
    ex = SealedLabExecutor(ToolRegistry.default(), ScopeEnforcer(_cfg()))
    r = ex.execute(ProposedAction("sqlmap", "10.0.0.139", port=80))
    assert r.status is ExecStatus.ERROR
    assert "could not connect" in (r.error or "")


def test_sealed_lab_reverifies_scope_before_running(monkeypatch):
    # even with a working _invoke, an out-of-scope target must never reach subprocess.run
    monkeypatch.setattr(ee.subprocess, "run",
                        lambda *a, **k: (_ for _ in ()).throw(AssertionError("must not run")))
    ex = SealedLabExecutor(ToolRegistry.default(), ScopeEnforcer(_cfg()))
    r = ex.execute(ProposedAction("nuclei", "8.8.8.8", port=80))     # out of scope
    assert r.status is ExecStatus.ERROR
    assert "out of scope" in (r.error or "")
