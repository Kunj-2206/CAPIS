"""Tests for the reporting engine — the engagement deliverable.

Domain inputs: a real knowledge graph populated with representative facts, plus a
ReportContext built the way the orchestrator builds it (header from kg.snapshot(), detail
from the injected graph). Not config-dependent.

The properties under test: counts come from the snapshot; findings trace to the KG and are
behavioural (never invented, never signature/CVE); credentials are listed by reference,
never by value; coverage is labelled diagnostic; remediation is suggested, not prescribed.
"""
from __future__ import annotations

from capis.engagement.seams import ReportContext
from capis.output.reporting import ReportingEngine
from capis.state.knowledge_graph import KnowledgeGraph
from capis.control.audit_log import AuditLog

HOST = "203.0.113.10"


def _populated_kg() -> KnowledgeGraph:
    kg = KnowledgeGraph()
    kg.observe_service(HOST, 445, product="smb")
    kg.observe_credential("vault:ref-abc", identity="svc_admin", kind="password", source="spray")
    kg.observe_access(HOST, level="user", via_identity="svc_admin")
    kg.observe_finding(KnowledgeGraph.host_node_id(HOST),
                       vuln_class="weak_smb_signing", severity="high",
                       detail="SMB signing not required")
    return kg


def _ctx(kg: KnowledgeGraph, **over) -> ReportContext:
    base = dict(
        engagement_id="ENG-TEST",
        outcome="done",
        outcome_detail="exploration drained",
        phase={"current": "recon"},
        budget={"actions_used": 3},
        opportunities={"pending": 0},
        coverage_diagnostic=0.42,
        kg=kg.snapshot(),
        kill_switch={"tripped": False},
        turns=5,
        lifecycle=[{"turn": 1, "kind": "start", "detail": ""}],
    )
    base.update(over)
    return ReportContext(**base)


def test_header_counts_come_from_snapshot():
    kg = _populated_kg()
    report = ReportingEngine(knowledge_graph=kg).generate(_ctx(kg))
    s = report["summary"]
    assert s["hosts"] == 1 and s["services"] == 1
    assert s["findings"] == 1 and s["accesses"] == 1 and s["credentials"] == 1
    assert report["engagement_id"] == "ENG-TEST"


def test_findings_trace_to_kg_and_are_behavioural():
    kg = _populated_kg()
    report = ReportingEngine(knowledge_graph=kg).generate(_ctx(kg))
    findings = report["findings"]
    assert len(findings) == 1
    assert findings[0]["vuln_class"] == "weak_smb_signing"
    assert findings[0]["severity"] == "high"
    assert findings[0]["subject"] == KnowledgeGraph.host_node_id(HOST)


def test_nothing_invented_when_kg_has_no_findings():
    kg = KnowledgeGraph()
    kg.observe_host(HOST)                          # a host, but no findings
    report = ReportingEngine(knowledge_graph=kg).generate(_ctx(kg))
    assert report["findings"] == []
    assert report["remediation"] == []


def test_impact_lists_credentials_by_reference_never_value():
    kg = _populated_kg()
    report = ReportingEngine(knowledge_graph=kg).generate(_ctx(kg))
    creds = report["impact"]["credentials"]
    assert creds and creds[0]["ref"] == "vault:ref-abc"
    assert report["impact"]["accesses"][0]["host"] == HOST


def test_coverage_is_labelled_diagnostic():
    kg = _populated_kg()
    report = ReportingEngine(knowledge_graph=kg).generate(_ctx(kg, coverage_diagnostic=0.42))
    assert report["coverage"]["explored_fraction"] == 0.42
    assert "DIAGNOSTIC" in report["coverage"]["note"]


def test_remediation_is_suggested_not_signature():
    kg = _populated_kg()
    report = ReportingEngine(knowledge_graph=kg).generate(_ctx(kg))
    rem = report["remediation"]
    assert len(rem) == 1
    assert "suggested" in rem[0]["basis"]
    assert rem[0]["class"] == "weak_smb_signing"


def test_termination_and_budget_pass_through():
    kg = _populated_kg()
    report = ReportingEngine(knowledge_graph=kg).generate(_ctx(kg))
    assert report["termination"]["outcome"] == "done"
    assert report["termination"]["kill_switch"] == {"tripped": False}
    assert report["budget"] == {"actions_used": 3}


def test_decision_trail_folds_in_audit_log_and_attests_integrity():
    kg = _populated_kg()
    audit = AuditLog()
    audit.record({"event": "gateway_decision", "outcome": "authorized"})
    report = ReportingEngine(knowledge_graph=kg, audit_log=audit).generate(_ctx(kg))
    assert report["decision_trail"]["integrity_ok"] is True
    assert report["decision_trail"]["summary"]["total"] == 1


def test_degrades_gracefully_without_kg_or_audit():
    kg = _populated_kg()
    report = ReportingEngine().generate(_ctx(kg))   # nothing injected
    assert report["detail_available"] is False
    assert report["findings"] == []
    assert report["summary"]["hosts"] == 1          # header counts still present
    assert "decision_trail" not in report


def test_generate_returns_a_plain_dict():
    kg = _populated_kg()
    assert isinstance(ReportingEngine(knowledge_graph=kg).generate(_ctx(kg)), dict)
