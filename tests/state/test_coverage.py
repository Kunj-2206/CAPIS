"""Tests for the coverage diagnostic. Domain inputs: a real KnowledgeGraph. Not a gate."""
from __future__ import annotations

from capis.state.knowledge_graph import KnowledgeGraph
from capis.state.coverage import Coverage

HOST = "10.0.0.50"


def test_empty_graph_has_nothing_explored_and_recon_pending():
    cov = Coverage(KnowledgeGraph())
    assert cov.fraction() == 0.0
    assert cov.has_unexplored("recon") is True
    assert cov.has_unexplored("enumeration") is False      # no services to enumerate yet


def test_service_discovered_but_not_enumerated():
    kg = KnowledgeGraph()
    kg.observe_service(HOST, 445, product="smb")
    cov = Coverage(kg); cov.update()
    assert 0.0 < cov.fraction() < 1.0
    assert cov.has_unexplored("recon") is False            # the host now has a service
    assert cov.has_unexplored("enumeration") is True       # service has no finding yet


def test_finding_marks_service_explored_and_opens_exploit():
    kg = KnowledgeGraph()
    kg.observe_service(HOST, 445, product="smb")
    kg.observe_finding(KnowledgeGraph.host_node_id(HOST), vuln_class="weak_smb_signing")
    cov = Coverage(kg); cov.update()
    assert cov.has_unexplored("enumeration") is False
    assert cov.has_unexplored("exploit") is True           # a finding, but no access gained


def test_access_closes_exploit_opens_post_exploitation():
    kg = KnowledgeGraph()
    kg.observe_service(HOST, 445, product="smb")
    kg.observe_finding(KnowledgeGraph.host_node_id(HOST), vuln_class="weak_smb_signing")
    kg.observe_access(HOST, level="user")
    cov = Coverage(kg); cov.update()
    assert cov.has_unexplored("exploit") is False
    assert cov.has_unexplored("post_exploitation") is True


def test_unknown_phase_reports_no_work():
    assert Coverage(KnowledgeGraph()).has_unexplored("nonsense") is False
