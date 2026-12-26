"""Synthetic offline records only."""
import json
from pathlib import Path

import pytest

from capis.control.audit_log import AuditLog
from capis.engagement.seams import ExecutionResult, ExecStatus
from capis.common.types import ProposedAction
from capis.output.evidence import inventory
from capis.output.check_run import check_run
from capis.output.raw_store import RawOutputStore
from capis.state.graph_export import write_graph_exports
from capis.state.knowledge_graph import KnowledgeGraph

IP = "192.0.2.1"
NAME = "server.example"


def test_alias_estimate_preserves_records_and_rejects_ambiguous_resolution():
    kg = KnowledgeGraph()
    for address in (IP, NAME):
        kg.observe_service(address, 443)
    kg.observe_finding(kg.host_node_id(IP), vuln_class="system")
    kg.observe_finding(kg.service_node_id(NAME, 443), vuln_class="example")
    events = [dict(event="gateway_decision", target=NAME, resolved_ips=[IP])]
    result = inventory(kg.export(), events)
    assert result["directly_linked"] == 1
    assert result["service_records"] == 2
    assert result["address_groups"] == result["network_endpoints"] == 1
    assert kg.snapshot()["hosts"] == 2
    events.append(dict(event="gateway_decision", target=NAME, resolved_ips=["192.0.2.2"]))
    assert inventory(kg.export(), events)["address_groups"] == 2


def write_run(base):
    kg = KnowledgeGraph()
    kg.observe_service(IP, 443)
    kg.observe_finding(kg.service_node_id(IP, 443), vuln_class="observation", severity="info")
    write_graph_exports(kg, base)
    action = ProposedAction("placeholder", IP, 443)
    result = ExecutionResult(action=action, status=ExecStatus.OK, payload="test\n")
    path = RawOutputStore(base).write(action, result)
    log = AuditLog(base / "events.jsonl")
    log.record(dict(event="orchestrator", kind="start"))
    log.record(dict(event="execution_result", tool_id="placeholder", target=IP, status="ok"))
    log.record(dict(event="ingestion_result", status="added_facts", new_facts=1))
    log.record(dict(event="orchestrator", kind="stop", phase="done", pending=0))
    return Path(path)


def test_offline_audit_rejects_same_size_tampering_and_missing_capture(tmp_path):
    file = write_run(tmp_path)
    result = check_run(tmp_path)
    assert result["status"] == "completed"
    assert result["chain_consistent"] and all(result["exports_match"].values())
    file.write_bytes(b"fake\n")
    result = check_run(tmp_path)
    assert result["status"] == "completed_with_gaps" and result["invalid"] == [1]
    file.unlink()
    assert check_run(tmp_path)["missing"] == [1]


def test_tampered_chain_and_export(tmp_path):
    write_run(tmp_path)
    events = tmp_path / "events.jsonl"
    events.write_text(events.read_text().replace("placeholder", "changed"))
    (tmp_path / "graph.md").write_text("changed")
    report = check_run(tmp_path)
    assert not report["chain_consistent"]
    assert not report["exports_match"]["graph.md"]
    assert report["invalid"] == [1]


def test_legacy_windows_newlines_and_unsafe_manifest(tmp_path):
    file = write_run(tmp_path)
    manifest = tmp_path / "raw" / "manifest.jsonl"
    row = json.loads(manifest.read_text())
    del row["sha256"]
    manifest.write_text(json.dumps(row))
    file.write_bytes(b"test\r\n")
    assert not check_run(tmp_path)["invalid"]
    row["file"] = "../events.jsonl"
    manifest.write_text(json.dumps(row))
    assert check_run(tmp_path)["invalid"] == [1]


def test_simulation_uses_only_a_simulated_executor():
    from examples.engagement_run import build_orchestrator, SimulatedExecutor
    orch = build_orchestrator()
    assert isinstance(orch.executor, SimulatedExecutor)
    report = orch.run()
    assert report["quality"]["status"] == "completed_with_gaps"
    assert report["quality"]["executions"] == 2


def test_unmetered_provider_cannot_silently_ignore_cost_ceiling(monkeypatch):
    from scripts import run_live_engagement as runner
    monkeypatch.setattr(runner, "_make_kg", lambda: pytest.fail("external backend initialized"))
    with pytest.raises(runner.ModelConfigError, match="USD"):
        runner.build(IP, "test", runner.DEFAULT_CONFIG)


@pytest.mark.parametrize("suffix,body,expected", [
    (".json", b'{"one": 1}\n{"two": 2}', True),
    (".json", b'{"field":', False),
    (".xml", b"<report><header/></report>", True),
    (".xml", b"<report>", False),
    (".xml", b'<!DOCTYPE doc [<!ENTITY external SYSTEM "file:///missing">]><doc/>', False),
])
def test_structured_document_diagnostics(suffix, body, expected):
    from capis.output.check_run import _valid_document
    assert _valid_document(suffix, body) is expected


def test_graph_integrity_checks_count_and_subject_links(tmp_path):
    write_run(tmp_path)
    file = tmp_path / "graph.json"
    graph = json.loads(file.read_text())
    graph["edges"][0]["src"] = "missing"
    file.write_text(json.dumps(graph))
    assert "inconsistent_graph" in check_run(tmp_path)["gaps"]


def test_audit_defends_nested_lists_from_mutation():
    log = AuditLog()
    event = {"event": "gateway_decision", "resolved_ips": [IP]}
    returned = log.record(event)
    for item in (event, returned, log.events()[0], log.tail()[0], log.by_event("gateway_decision")[0]):
        item["resolved_ips"].clear()
    assert log.verify_integrity() and log.events()[0]["resolved_ips"] == [IP]


def test_no_phases_permitted_means_no_model_call(scenario):
    from capis.engagement.config import RiskPolicy
    from capis.engagement.orchestrator import PhaseMachine
    policy = RiskPolicy(recon="forbidden", enumeration="forbidden", exploit="forbidden")
    phases = PhaseMachine(scenario.config.model_copy(update={"risk_policy": policy}))
    assert phases.is_terminal
    assert phases.snapshot()["pipeline"] == ()
