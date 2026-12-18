"""Tests for the tool preflight: tools whose binary isn't installed on this host are hidden from
the model entirely, so it never wastes an exploration step proposing something that can't run."""
from __future__ import annotations

import capis.reasoning.context_manager as cm
from capis.reasoning.context_manager import ContextManager, tool_binary_available
from capis.state.knowledge_graph import KnowledgeGraph
from capis.tools.registry import ToolRegistry


def test_only_installed_tools_are_available(monkeypatch):
    # pretend only nmap is on PATH
    monkeypatch.setattr(cm.shutil, "which", lambda b: "/usr/bin/nmap" if b == "nmap" else None)
    c = ContextManager(ToolRegistry.default(), KnowledgeGraph(), None, None)
    avail = set(c.available_tool_ids())
    assert "tcp_scan" in avail                      # nmap-backed -> available
    assert "netexec_smb" not in avail               # nxc not installed -> hidden
    assert "sqlmap" not in avail
    assert "netexec_smb" in set(c.unavailable_tool_ids())


def test_eligible_tools_are_filtered_to_installed(monkeypatch):
    monkeypatch.setattr(cm.shutil, "which", lambda b: "/usr/bin/nmap" if b == "nmap" else None)
    c = ContextManager(ToolRegistry.default(), KnowledgeGraph(), None, None)
    elig = {t["tool_id"] for t in c.assemble("exploit").eligible_tools}
    assert elig and elig <= set(c.available_tool_ids())
    assert "netexec_smb" not in elig and "nuclei" not in elig


def test_no_registry_introspection_means_no_filtering():
    # a fake registry without .all() (as the orchestrator unit tests use) -> filtering disabled
    class FakeReg:
        def by_risk(self, classes):
            return []
    c = ContextManager(FakeReg(), KnowledgeGraph(), None, None)
    assert c.available_tool_ids() == []             # unknown -> empty list, filtering off
    c.assemble("recon")                             # must not raise


def test_tool_binary_available_helper(monkeypatch):
    monkeypatch.setattr(cm.shutil, "which", lambda b: "/x" if b == "nmap" else None)
    reg = ToolRegistry.default()
    assert tool_binary_available(reg.get("tcp_scan")) is True
    assert tool_binary_available(reg.get("sqlmap")) is False


def test_untried_eligible_tracks_coverage(monkeypatch):
    # every tool installed; coverage shrinks as tools are noted as run, driving phase draining
    monkeypatch.setattr(cm.shutil, "which", lambda b: "/usr/bin/" + str(b))
    c = ContextManager(ToolRegistry.default(), KnowledgeGraph(), None, None)
    initial = c.untried_eligible_tools("enumeration")
    assert initial and c.has_untried_eligible("enumeration")
    for tid in list(initial):
        c.note_execution(tool_id=tid, target="10.0.0.1", port=445, status="ok", facts=0)
    assert c.untried_eligible_tools("enumeration") == []     # all tried
    assert not c.has_untried_eligible("enumeration")          # -> phase can now drain
