"""Tests for the context manager — the model's per-turn view.

Domain inputs: real registry, KnowledgeGraph, ReferenceStore, OpportunityQueue, plus a tiny
coverage stub. Not config-dependent. Asserts phase scoping of tools, state/reference/
opportunity assembly, optional coverage, and budget trimming.
"""
from __future__ import annotations

import pytest

import capis.reasoning.context_manager as _cm_mod
from capis.reasoning.context_manager import ContextManager, AssembledContext
from capis.reasoning.reference_store import ReferenceStore
from capis.state.knowledge_graph import KnowledgeGraph
from capis.state.planner import Planner
from capis.state.verifier import Verifier
from capis.state.opportunity_queue import OpportunityQueue
from capis.tools.registry import ToolRegistry

REG = ToolRegistry.default()


@pytest.fixture(autouse=True)
def _all_tools_installed(monkeypatch):
    # these tests assert phase/risk scoping, not host tool availability; pretend every tool's
    # binary is installed so the preflight doesn't filter on this (tool-less) CI host.
    monkeypatch.setattr(_cm_mod.shutil, "which", lambda b: "/usr/bin/" + str(b))


class _Coverage:
    def fraction(self):
        return 0.25

    def has_unexplored(self, phase):
        return True


def _cm(kg, refs=None, queue=None, coverage=None, **kw):
    return ContextManager(REG, kg, refs or ReferenceStore(), queue or OpportunityQueue(),
                          coverage=coverage, **kw)


def test_content_findings_get_a_larger_detail_budget():
    """A fetched JS/API body (web_content / http_response) must reach the model with enough detail
    to reason over — far more than the compact 300-char budget ordinary findings get."""
    from capis.tools.parsers import _finding_subject
    kg = KnowledgeGraph()
    kg.observe_service("10.0.0.50", 80, product="http")
    subj = _finding_subject(kg, "10.0.0.50", 80)
    kg.observe_finding(subj, vuln_class="web_content", detail="J" * 1200, severity="info",
                       title="Content javascript: /js/inviteapi.min.js")
    kg.observe_finding(subj, vuln_class="nmap_http_headers", detail="H" * 1200, severity="info",
                       title="header")
    by_class = {f["vuln_class"]: f for f in _cm(kg).assemble("enumeration").findings}
    assert len(by_class["web_content"]["detail"]) > 300        # content: readable
    assert len(by_class["nmap_http_headers"]["detail"]) == 300  # ordinary: compact


def test_recon_phase_surfaces_only_recon_tools():
    cm = _cm(KnowledgeGraph())
    ctx = cm.assemble("recon")
    assert isinstance(ctx, AssembledContext)
    assert {t["tool_id"] for t in ctx.eligible_tools} == {"tcp_scan"}


def test_exploit_phase_surfaces_exploit_tools_too():
    ctx = _cm(KnowledgeGraph()).assemble("exploit")
    ids = {t["tool_id"] for t in ctx.eligible_tools}
    assert {"pw_spray", "burp_active_scan"} <= ids          # plus recon/enum
    assert "tcp_scan" in ids


def test_unknown_phase_fails_safe_to_recon_only():
    ids = {t["tool_id"] for t in _cm(KnowledgeGraph()).assemble("nonsense").eligible_tools}
    assert ids == {"tcp_scan"}


def test_state_slice_is_the_kg_snapshot():
    kg = KnowledgeGraph()
    kg.observe_service("10.0.0.50", 445, product="smb")
    ctx = _cm(kg).assemble("enumeration")
    assert ctx.state["services"] == 1 and ctx.state["hosts"] == 1


def test_references_are_retrieved_from_the_store():
    refs = ReferenceStore()
    refs.add("SMB signing not required enables relay", ref_id="smb", tags=("smb",))
    kg = KnowledgeGraph()
    kg.observe_service("10.0.0.50", 445, product="smb")
    ctx = _cm(kg, refs=refs).assemble("enumeration")
    assert any(r["ref_id"] == "smb" for r in ctx.references)


def test_opportunities_come_from_the_queue_ranked():
    kg = KnowledgeGraph()
    q = OpportunityQueue()
    q.add_many(Verifier(kg, REG).verify(Planner(kg, REG).plan()))
    ctx = _cm(kg, queue=q).assemble("exploit")
    assert ctx.opportunities
    scores = [o["score"] for o in ctx.opportunities]
    assert scores == sorted(scores, reverse=True)


def test_coverage_included_only_when_wired():
    assert _cm(KnowledgeGraph()).assemble("recon").coverage is None
    ctx = _cm(KnowledgeGraph(), coverage=_Coverage()).assemble("recon")
    assert ctx.coverage == {"fraction": 0.25, "has_unexplored": True}


def test_budget_trims_and_flags_truncated():
    refs = ReferenceStore()
    for i in range(5):
        refs.add("smb relay technique note " * 20, ref_id=f"r{i}", tags=("smb",))
    kg = KnowledgeGraph()
    kg.observe_service("10.0.0.50", 445, product="smb")
    ctx = _cm(kg, refs=refs, char_budget=50).assemble("enumeration")
    assert ctx.truncated is True
    assert len(ctx.references) < 5                           # some dropped to fit
