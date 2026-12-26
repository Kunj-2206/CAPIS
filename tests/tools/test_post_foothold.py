"""Tests for the Layer-5 post-foothold capability — host_exec + local_enum, credential reuse, and
the foothold/privesc state. All GENERAL (no box-specific logic); the overriding invariant is that a
harvested credential VALUE never enters the knowledge graph.

  * host_exec / local_enum load as approval-gated exploit-class tools.
  * The executor resolves the foothold placeholders: channel is allowlisted, the command and the
    credential ride temp files (never the argv), the SSH host is scope-fixed.
  * local_enum output -> facts: a foothold (access), local users, privesc leads, AND a harvested
    credential recorded by NAME only — its value held out-of-KG in the cred store.
  * host_exec output -> a command result + a foothold from an 'id', and harvests creds from stdout.
  * The context exposes a harvested credential as an @ref (secret) + a reuse sink; the orchestrator
    substitutes the @ref into a host_exec command at run time (same path as @reg_pass).
  * The runner fails cleanly on bad channels / missing inputs.
"""
from __future__ import annotations

import json
import os
from pathlib import Path

from capis.common.types import ProposedAction
from capis.control.scope import ScopeEnforcer
from capis.engagement.config import EngagementConfig
from capis.engagement.orchestrator import EngagementOrchestrator
from capis.reasoning.context_manager import ContextManager
from capis.state.knowledge_graph import KnowledgeGraph
from capis.tools import cred_store
from capis.tools.host_exec import run_command
from capis.tools.parsers import ParserRegistry
from capis.tools.registry import ToolRegistry
from capis.tools.scanner_executor import ScannerExecutor

CONFIG = Path(__file__).resolve().parents[2] / "examples" / "engagement.example.yaml"
IN_SCOPE = "10.0.0.50"
SECRET = "SuperDuperPass123"


def _executor():
    return ScannerExecutor(ToolRegistry.default(), ScopeEnforcer(EngagementConfig.load(CONFIG)))


def _clear(host):
    try:
        os.remove(cred_store.path_for(host))
    except OSError:
        pass


def _local_enum_doc(host_user="uid=33(www-data) gid=33(www-data)"):
    return json.dumps({"channel": "web", "status": "ok", "results": [
        {"label": "identity", "command": "id", "stdout": host_user},
        {"label": "kernel_os", "command": "uname -a", "stdout": "Linux 5.15.70 x86_64"},
        {"label": "sudo_rights", "command": "sudo -n -l", "stdout": ""},
        {"label": "users", "command": "cat /etc/passwd",
         "stdout": "root:x:0:0::/root:/bin/bash\nadmin:x:1000:1000::/home/admin:/bin/bash"},
        {"label": "suid_binaries", "command": "find", "stdout": "/usr/bin/sudo\n/usr/bin/passwd"},
        {"label": "env_file_contents", "command": "cat .env",
         "stdout": "==== /var/www/html/.env ====\nDB_USERNAME=admin\nDB_PASSWORD=%s" % SECRET},
    ]})


# ------------------------------------------------------------------ tool loading

def test_host_exec_and_local_enum_are_approval_gated_exploit_tools():
    reg = ToolRegistry.default()
    for tid, parser in (("host_exec", "host_exec_json"), ("local_enum", "local_enum_json")):
        t = reg.get(tid)
        assert t is not None, f"{tid} not in catalog"
        assert t.risk_class.value == "exploit"              # eligible in the exploit phase, approval-gated
        assert t.risk_class.is_exploit_class                # -> gated by the exploit budget + approval
        assert t.backend.output_parser == parser


# ------------------------------------------------------------------ executor placeholder wiring

def test_host_exec_argv_fixes_scope_and_keeps_secrets_off_the_argv():
    ex = _executor()
    backend = ToolRegistry.default().get("host_exec").backend
    action = ProposedAction("host_exec", IN_SCOPE,
                            arguments={"channel": "ssh", "command": "id;cat /etc/passwd",
                                       "ssh_user": "admin", "cred": SECRET})
    argv = ex._build_argv(backend, action, IN_SCOPE)
    assert "--channel" in argv and argv[argv.index("--channel") + 1] == "ssh"
    assert IN_SCOPE in argv                                 # ssh host is scope-fixed
    # the command and the credential ride temp FILES, never the argv tokens
    assert SECRET not in argv
    assert "id;cat /etc/passwd" not in argv
    cmd_path = argv[argv.index("--command-file") + 1]
    cred_path = argv[argv.index("--cred-file") + 1]
    assert Path(cmd_path).read_text() == "id;cat /etc/passwd"
    assert Path(cred_path).read_text() == SECRET            # value in the temp file, not argv/KG


def test_host_exec_channel_is_allowlisted():
    ex = _executor()
    backend = ToolRegistry.default().get("host_exec").backend
    bad = ProposedAction("host_exec", IN_SCOPE, arguments={"channel": "rce", "command": "id"})
    try:
        ex._build_argv(backend, bad, IN_SCOPE)
        assert False, "expected a bad channel to be rejected"
    except Exception as e:                                  # ScannerError
        assert "channel" in str(e).lower()


# ------------------------------------------------------------------ parsing -> facts (no secret leak)

def test_local_enum_harvests_credential_without_leaking_the_value():
    _clear(IN_SCOPE)
    kg = KnowledgeGraph(); kg.observe_service(IN_SCOPE, 80)
    caps0 = len(kg.export().get("accesses", [])) + len(kg.export().get("credentials", []))
    ParserRegistry.default().parse("local_enum_json", _local_enum_doc(), target=IN_SCOPE, port=80, kg=kg)
    exp = kg.export()
    classes = [f["vuln_class"] for f in exp["findings"]]
    assert "foothold" in classes and "harvested_credential" in classes and "privesc_lead" in classes
    assert any(a.get("level") == "user" for a in exp.get("accesses", []))     # foothold -> access
    assert exp.get("credentials")                                             # credential ref registered
    # capability gain -> the orchestrator's epoch would bump (re-open the tool set)
    assert (len(exp.get("accesses", [])) + len(exp.get("credentials", []))) > caps0
    # THE INVARIANT: the secret value is nowhere in the KG
    assert SECRET not in json.dumps(exp)
    # but it IS in the out-of-KG cred store, so it can be reused
    assert any(r.get("secret") == SECRET for r in cred_store.load(IN_SCOPE).values())
    _clear(IN_SCOPE)


def test_root_identity_registers_admin_level_foothold():
    _clear(IN_SCOPE)
    kg = KnowledgeGraph(); kg.observe_service(IN_SCOPE, 80)
    ParserRegistry.default().parse("local_enum_json",
                                   _local_enum_doc(host_user="uid=0(root) gid=0(root)"),
                                   target=IN_SCOPE, port=80, kg=kg)
    assert any(a.get("level") == "admin" for a in kg.export().get("accesses", []))
    _clear(IN_SCOPE)


def test_host_exec_result_records_command_and_foothold_and_harvests():
    _clear(IN_SCOPE)
    kg = KnowledgeGraph(); kg.observe_service(IN_SCOPE, 80)
    doc = {"channel": "web", "status": "ok", "exit": 0, "command_preview": "id; cat .env",
           "stdout": "uid=33(www-data)\nDB_PASSWORD=%s" % SECRET}
    ParserRegistry.default().parse("host_exec_json", json.dumps(doc), target=IN_SCOPE, port=80, kg=kg)
    classes = [f["vuln_class"] for f in kg.export()["findings"]]
    assert "command_result" in classes and "foothold" in classes and "harvested_credential" in classes
    assert SECRET not in json.dumps(kg.export())            # invariant holds for host_exec too
    _clear(IN_SCOPE)


def test_host_exec_transport_error_is_surfaced_not_crashed():
    kg = KnowledgeGraph(); kg.observe_service(IN_SCOPE, 80)
    doc = {"channel": "ssh", "status": "error", "error": "no SSH mechanism available", "stdout": ""}
    ParserRegistry.default().parse("host_exec_json", json.dumps(doc), target=IN_SCOPE, port=80, kg=kg)
    assert any(f["vuln_class"] == "host_exec_note" for f in kg.export()["findings"])


# ------------------------------------------------------------------ credential reuse end-to-end

def test_context_exposes_harvested_cred_as_ref_and_reuse_sink():
    _clear(IN_SCOPE)
    kg = KnowledgeGraph(); kg.observe_service(IN_SCOPE, 80)
    ParserRegistry.default().parse("local_enum_json", _local_enum_doc(), target=IN_SCOPE, port=80, kg=kg)
    ctx = ContextManager(ToolRegistry.default(), kg, None, None, seed_targets=[IN_SCOPE]).assemble("exploit")
    cred = [a for a in ctx.assets if a.get("value") == SECRET and a.get("secret")]
    assert cred, "harvested credential not exposed as a secret @ref asset"
    assert any("reuse a harvested credential" in s["kind"] for s in ctx.sinks)
    assert any("FOOTHOLD" in a.get("kind", "") for a in ctx.assets)
    _clear(IN_SCOPE)


def test_orchestrator_substitutes_cred_ref_into_host_exec_command():
    _clear(IN_SCOPE)
    kg = KnowledgeGraph(); kg.observe_service(IN_SCOPE, 80)
    ParserRegistry.default().parse("local_enum_json", _local_enum_doc(), target=IN_SCOPE, port=80, kg=kg)
    ctx = ContextManager(ToolRegistry.default(), kg, None, None, seed_targets=[IN_SCOPE]).assemble("exploit")
    ref = next(a["id"] for a in ctx.assets if a.get("value") == SECRET and a.get("secret"))
    # the model references the harvested password by @ref; the value is substituted at run time
    action = ProposedAction("host_exec", IN_SCOPE,
                            arguments={"channel": "ssh", "ssh_user": "admin",
                                       "cred": f"@{ref}", "command": "id"})
    resolved = EngagementOrchestrator._resolve_value_refs(action, ctx)
    assert resolved.arguments["cred"] == SECRET             # @ref -> real value, model never saw it
    _clear(IN_SCOPE)


# ------------------------------------------------------------------ runner error handling

def test_run_command_rejects_unknown_channel():
    assert "unknown channel" in run_command("telnet", "id", {}).get("error", "")


def test_run_command_ssh_needs_host_and_user():
    assert "ssh_host" in run_command("ssh", "id", {}).get("error", "")


def test_run_command_web_needs_injection_marker():
    res = run_command("web", "id", {"inject_url": "http://10.0.0.50/x", "inject_template": "no marker here"})
    assert "marker" in res.get("error", "").lower()


def test_run_command_empty_command_is_rejected():
    assert "empty" in run_command("ssh", "   ", {"ssh_host": "x", "ssh_user": "y"}).get("error", "")


# -------------------------------------------- structural foothold (no uid= signature) + broad sweep

def test_foothold_registers_from_any_command_output_not_just_uid():
    # local_enum 'identity' output is a bare 'whoami' (no uid=) -> a foothold still registers,
    # because the TRIGGER is "a command ran and returned output", not the text 'uid='.
    _clear(IN_SCOPE)
    kg = KnowledgeGraph(); kg.observe_service(IN_SCOPE, 80)
    doc = {"channel": "web", "status": "ok", "results": [
        {"label": "identity", "command": "whoami", "stdout": "www-data"},
        {"label": "sudo_rights", "command": "sudo -n -l", "stdout": "(ALL) NOPASSWD: /usr/bin/vim"},
    ]}
    ParserRegistry.default().parse("local_enum_json", json.dumps(doc), target=IN_SCOPE, port=80, kg=kg)
    classes = [f["vuln_class"] for f in kg.export()["findings"]]
    assert "foothold" in classes                       # registered without any 'uid=' present
    assert any(a.get("level") == "user" for a in kg.export().get("accesses", []))
    _clear(IN_SCOPE)


def test_host_exec_foothold_from_non_id_command():
    # a `cat /etc/passwd` via host_exec (no uid= anywhere) still counts as a foothold
    _clear(IN_SCOPE)
    kg = KnowledgeGraph(); kg.observe_service(IN_SCOPE, 80)
    doc = {"channel": "ssh", "status": "ok", "exit": 0, "command_preview": "cat /etc/passwd",
           "stdout": "root:x:0:0:root:/root:/bin/bash\nadmin:x:1000:1000::/home/admin:/bin/bash"}
    ParserRegistry.default().parse("host_exec_json", json.dumps(doc), target=IN_SCOPE, port=80, kg=kg)
    assert any(f["vuln_class"] == "foothold" for f in kg.export()["findings"])
    _clear(IN_SCOPE)


def test_http_request_output_is_NOT_auto_detected_as_a_foothold():
    # PRINCIPLE: the engine must NOT pattern-match an http_request response for RCE. Even a response
    # literally containing 'uid=33(www-data)' creates NO foothold here — recognising RCE is the
    # model's job (it then pivots to local_enum/host_exec, which register the foothold structurally).
    kg = KnowledgeGraph(); kg.observe_service(IN_SCOPE, 80)
    doc = {"url": "http://10.0.0.50/api/v1/admin/vpn/generate", "method": "POST", "status": 200,
           "content_type": "text/html", "session_cookies": ["PHPSESSID"], "set_cookie": [],
           "body_excerpt": "uid=33(www-data) gid=33(www-data) groups=33(www-data)",
           "sent": {"method": "POST", "body_fields": ["username"], "body_bytes": 20}}
    ParserRegistry.default().parse("http_action_json", json.dumps(doc), target=IN_SCOPE, port=80, kg=kg)
    classes = [f["vuln_class"] for f in kg.export()["findings"]]
    assert "foothold" not in classes                   # no engine-side RCE signature
    assert "http_response" in classes                  # the response IS recorded for the model to read


def test_local_enum_surfaces_many_escalation_vectors_as_leads():
    _clear(IN_SCOPE)
    kg = KnowledgeGraph(); kg.observe_service(IN_SCOPE, 80)
    doc = {"channel": "ssh", "status": "ok", "results": [
        {"label": "identity", "command": "id", "stdout": "uid=1000(bob) gid=1000(bob)"},
        {"label": "sudo_rights", "command": "sudo -n -l", "stdout": "(root) NOPASSWD: /usr/bin/find"},
        {"label": "suid_binaries", "command": "find", "stdout": "/usr/bin/pkexec\n/usr/bin/sudo"},
        {"label": "capabilities", "command": "getcap", "stdout": "/usr/bin/python3 = cap_setuid+ep"},
        {"label": "writable_files", "command": "find", "stdout": "/opt/app/run.sh"},
        {"label": "scheduled_jobs", "command": "cat", "stdout": "* * * * * root /opt/app/run.sh"},
        {"label": "groups", "command": "groups", "stdout": "bob docker"},
        {"label": "kernel_os", "command": "uname", "stdout": "Linux 5.15.70"},
    ]}
    ParserRegistry.default().parse("local_enum_json", json.dumps(doc), target=IN_SCOPE, port=80, kg=kg)
    leads = [f for f in kg.export()["findings"] if f["vuln_class"] == "privesc_lead"]
    joined = " ".join(f["detail"] for f in leads)
    # several distinct roads up are surfaced as facts — not just one path
    assert len(leads) >= 5
    for term in ("sudo", "SUID", "capabilit", "writable", "cron", "kernel"):
        assert term.lower() in joined.lower(), term
    _clear(IN_SCOPE)


# ------------------------------------------- regression: empty cred-file must not crash the tool
# The web-injection channel needs no credential, so the executor writes an EMPTY cred file. The
# tool read its first line as cred -> "".splitlines()[0] -> IndexError, crashing every local_enum /
# host_exec call at ~0.26s (seen in run 125f9b53 right AFTER the model correctly recognised RCE and
# pivoted to host enumeration). main() must build opts from an empty cred file without raising.

def test_host_exec_main_survives_empty_cred_file(tmp_path, monkeypatch, capsys):
    import capis.tools.host_exec as he
    monkeypatch.setattr(he, "run_command", lambda ch, cmd, opts: {"stdout": "uid=33(www-data)", "exit": 0})
    cmdf = tmp_path / "cmd"; cmdf.write_text("id")
    credf = tmp_path / "cred"; credf.write_text("")               # EMPTY — the crash case
    tmpl = tmp_path / "tmpl"; tmpl.write_text('{"username":"__CMD__"}')
    rc = he.main(["--channel", "web", "--command-file", str(cmdf), "--cred-file", str(credf),
                  "--inject-url", "http://h/x", "--inject-template-file", str(tmpl)])
    assert rc == 0                                                 # no IndexError
    assert json.loads(capsys.readouterr().out)["status"] == "ok"


def test_local_enum_main_survives_empty_cred_file(tmp_path, monkeypatch, capsys):
    import capis.tools.local_enum as le
    monkeypatch.setattr(le, "run_command", lambda ch, cmd, opts: {"stdout": "", "exit": 0})
    credf = tmp_path / "cred"; credf.write_text("")               # EMPTY — the crash case
    tmpl = tmp_path / "tmpl"; tmpl.write_text('{"username":"__CMD__"}')
    rc = le.main(["--channel", "web", "--cred-file", str(credf),
                  "--inject-url", "http://h/x", "--inject-template-file", str(tmpl)])
    assert rc == 0                                                 # no IndexError
