"""tests/tools/test_scanner_executor.py — the real recon/enum subprocess executor.

nmap is NOT invoked here: subprocess.run and shutil.which are stubbed, so these tests prove
the governance (class / backend / scope / arg checks and the fixed argv) without contacting
any host. The one job the executor must never get wrong — running a tool against a target
that is not in scope — is tested from several angles.
"""
from pathlib import Path

import subprocess

import pytest

from capis.common.types import ProposedAction, RiskClass
from capis.control.scope import ScopeEnforcer
from capis.engagement.config import EngagementConfig
from capis.engagement.kill_switch import KillSwitch
from capis.engagement.seams import ExecStatus
from capis.tools.artifact import ToolDefinition
from capis.tools.registry import ToolRegistry
from capis.tools.scanner_executor import ScannerExecutor

CONFIG = Path(__file__).resolve().parents[2] / "examples" / "engagement.example.yaml"
IN_SCOPE = "10.0.0.50"          # inside 10.0.0.0/24
OUT_OF_SCOPE = "8.8.8.8"        # on no allowlist entry


def _cfg():
    return EngagementConfig.load(CONFIG)


def _executor(cfg=None, *, registry=None, resolver=None, kill_switch=None):
    cfg = cfg or _cfg()
    scope = ScopeEnforcer(cfg, resolver=resolver) if resolver else ScopeEnforcer(cfg)
    return ScannerExecutor(registry or ToolRegistry.default(), scope, kill_switch=kill_switch)


class FakeProc:
    def __init__(self, returncode=0, stdout="<nmaprun/>", stderr=""):
        self.returncode, self.stdout, self.stderr = returncode, stdout, stderr


def _patch_run(monkeypatch, proc=None, *, raises=None, record=None):
    """Stub shutil.which (binary present) and subprocess.run (never really exec)."""
    monkeypatch.setattr("capis.tools.scanner_executor.shutil.which", lambda b: f"/usr/bin/{b}")

    def fake_run(argv, **kw):
        if record is not None:
            record["argv"] = argv
            record["kw"] = kw
        if raises is not None:
            raise raises
        return proc or FakeProc()

    monkeypatch.setattr("capis.tools.scanner_executor.subprocess.run", fake_run)


# ---- the hard safeguard: scope ----

def test_out_of_scope_target_is_refused_and_nothing_runs(monkeypatch):
    called = {"ran": False}
    monkeypatch.setattr("capis.tools.scanner_executor.shutil.which", lambda b: "/usr/bin/nmap")
    monkeypatch.setattr("capis.tools.scanner_executor.subprocess.run",
                        lambda *a, **k: called.__setitem__("ran", True))
    res = _executor().execute(ProposedAction("tcp_scan", OUT_OF_SCOPE, arguments={"ports": "1-100"}))
    assert res.status is ExecStatus.ERROR
    assert "out of scope" in res.error
    assert called["ran"] is False          # the scope gate fired before any exec


def test_hostname_runs_against_the_verified_resolved_ip(monkeypatch):
    # app.lab.example is on the allowlist; resolve it to an in-range IP and confirm the argv
    # targets that IP, not the name (closes the DNS-rebinding TOCTOU window).
    rec = {}
    _patch_run(monkeypatch, record=rec)
    ex = _executor(resolver=lambda h: ["10.0.0.7"])
    res = ex.execute(ProposedAction("tcp_scan", "app.lab.example", arguments={"ports": "443"}))
    assert res.status is ExecStatus.OK
    assert rec["argv"][-1] == "10.0.0.7"            # verified IP substituted, not the hostname
    assert "app.lab.example" not in rec["argv"]


# ---- the Tier-4 boundary, enforced in code ----

def test_exploit_class_tool_is_refused(monkeypatch):
    _patch_run(monkeypatch)                          # even with a binary present and target in scope
    res = _executor().execute(ProposedAction("pw_spray", IN_SCOPE))
    assert res.status is ExecStatus.ERROR
    assert "exploit-class" in res.error and "sealed-lab" in res.error


def test_mcp_backend_is_refused(monkeypatch):
    # an enum-class mcp tool (class check passes) — the backend check refuses it as Tier-4.
    reg = ToolRegistry()
    reg.register(ToolDefinition.from_yaml(
        "tool_id: mcp_enum\nrisk_class: enumeration\n"
        "backend:\n  kind: mcp\n  server: op_server\n  tool: enum\n"
        "  arguments:\n    target: {type: target, required: true}\n"))
    _patch_run(monkeypatch)
    res = _executor(registry=reg).execute(ProposedAction("mcp_enum", IN_SCOPE))
    assert res.status is ExecStatus.ERROR
    assert "non-subprocess backend" in res.error


def test_operator_supplied_binary_is_refused(monkeypatch):
    # an enum-class subprocess tool whose binary is the operator placeholder: class/backend
    # checks pass, the binary check refuses it as Tier-4.
    reg = ToolRegistry()
    reg.register(ToolDefinition.from_yaml(
        "tool_id: op_tool\nrisk_class: enumeration\n"
        "backend:\n  kind: subprocess\n  binary: operator-supplied\n"
        "  arguments:\n    target: {type: target, required: true}\n"))
    _patch_run(monkeypatch)
    res = _executor(registry=reg).execute(ProposedAction("op_tool", IN_SCOPE))
    assert res.status is ExecStatus.ERROR
    assert "operator-supplied" in res.error


# ---- binary presence ----

def test_missing_binary_fails_cleanly(monkeypatch):
    monkeypatch.setattr("capis.tools.scanner_executor.shutil.which", lambda b: None)
    ran = {"x": False}
    monkeypatch.setattr("capis.tools.scanner_executor.subprocess.run",
                        lambda *a, **k: ran.__setitem__("x", True))
    res = _executor().execute(ProposedAction("tcp_scan", IN_SCOPE, arguments={"ports": "1-100"}))
    assert res.status is ExecStatus.ERROR
    assert "not found on PATH" in res.error
    assert ran["x"] is False


# ---- the happy path and the fixed command ----

def test_tcp_scan_builds_the_fixed_argv_shell_false(monkeypatch):
    rec = {}
    _patch_run(monkeypatch, FakeProc(stdout="<nmaprun>ok</nmaprun>"), record=rec)
    res = _executor().execute(ProposedAction("tcp_scan", IN_SCOPE, arguments={"ports": "139,445"}))
    assert res.status is ExecStatus.OK
    assert res.payload == "<nmaprun>ok</nmaprun>"
    assert rec["argv"] == ["nmap", "-sT", "-Pn", "-p", "139,445", "-oX", "-", IN_SCOPE]
    assert rec["kw"]["shell"] is False


def test_tcp_scan_uses_declared_default_ports(monkeypatch):
    rec = {}
    _patch_run(monkeypatch, record=rec)
    _executor().execute(ProposedAction("tcp_scan", IN_SCOPE))      # no ports supplied
    assert "1-1000" in rec["argv"]                                 # the artifact's default


def test_smb_enum_is_enumeration_with_a_fixed_safe_script_set(monkeypatch):
    reg = ToolRegistry.default()
    defn = reg.get("smb_enum")
    assert defn is not None and defn.risk_class is RiskClass.ENUMERATION
    rec = {}
    _patch_run(monkeypatch, record=rec)
    res = _executor(registry=reg).execute(ProposedAction("smb_enum", IN_SCOPE))
    assert res.status is ExecStatus.OK
    argv = rec["argv"]
    assert argv[0] == "nmap" and "445" in argv and argv[-1] == IN_SCOPE
    scripts = argv[argv.index("--script") + 1]
    assert "smb-os-discovery" in scripts
    # no intrusive/auth/brute scripts in the fixed set
    for bad in ("brute", "smb-enum-users", "smb-enum-shares", "vuln", "dos", "exploit"):
        assert bad not in scripts


# ---- argument sanitisation ----

@pytest.mark.parametrize("ports", ["445; rm -rf /", "445 && id", "-oG out", "445|tee x"])
def test_bad_port_spec_is_rejected(monkeypatch, ports):
    ran = {"x": False}
    monkeypatch.setattr("capis.tools.scanner_executor.shutil.which", lambda b: "/usr/bin/nmap")
    monkeypatch.setattr("capis.tools.scanner_executor.subprocess.run",
                        lambda *a, **k: ran.__setitem__("x", True))
    res = _executor().execute(ProposedAction("tcp_scan", IN_SCOPE, arguments={"ports": ports}))
    assert res.status is ExecStatus.ERROR
    assert ran["x"] is False


# ---- subprocess outcomes ----

def test_timeout_maps_to_timeout_status(monkeypatch):
    _patch_run(monkeypatch, raises=subprocess.TimeoutExpired(cmd="nmap", timeout=1))
    res = _executor().execute(ProposedAction("tcp_scan", IN_SCOPE, arguments={"ports": "1-100"}))
    assert res.status is ExecStatus.TIMEOUT


def test_nonzero_exit_is_an_error(monkeypatch):
    _patch_run(monkeypatch, FakeProc(returncode=1, stderr="permission denied"))
    res = _executor().execute(ProposedAction("service_scan", IN_SCOPE, arguments={"ports": "445"}))
    assert res.status is ExecStatus.ERROR
    assert "permission denied" in res.error


def test_kill_switch_tripped_halts_before_running(monkeypatch):
    ran = {"x": False}
    monkeypatch.setattr("capis.tools.scanner_executor.shutil.which", lambda b: "/usr/bin/nmap")
    monkeypatch.setattr("capis.tools.scanner_executor.subprocess.run",
                        lambda *a, **k: ran.__setitem__("x", True))
    ks = KillSwitch()
    ks.trip(reason="operator stop")
    res = _executor(kill_switch=ks).execute(ProposedAction("tcp_scan", IN_SCOPE,
                                                           arguments={"ports": "1-100"}))
    assert res.status is ExecStatus.HALTED
    assert ran["x"] is False
