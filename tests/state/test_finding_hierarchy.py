"""Tests for the finding hierarchy + readable IDs: findings hang off the service(port) node, get
port-organized ids, and carry a human-readable title."""
from __future__ import annotations

from capis.state.knowledge_graph import KnowledgeGraph
from capis.tools.parsers import _finding_subject, ParserRegistry


def test_finding_id_is_readable_and_port_organized():
    kg = KnowledgeGraph()
    kg.observe_service("10.129.2.211", 80, product="http")
    sid = kg.service_node_id("10.129.2.211", 80)
    kg.observe_finding(sid, vuln_class="nuclei_swagger-api", severity="info",
                       detail="at http://darkness.htb/api-docs/swagger.yaml", title="Swagger API")
    g = kg.export_graph()
    fn = next(n for n in g["nodes"] if n["kind"] == "finding")
    assert fn["id"].startswith("finding:10.129.2.211:80:")     # readable, grouped by host:port
    assert "swagger" in fn["id"]
    assert fn["title"] == "Swagger API"
    # attached to the SERVICE node (host -> service -> finding), not the host
    assert ("service:10.129.2.211:80/tcp", "has_finding", fn["id"]) in \
           [(e["src"], e["rel"], e["dst"]) for e in g["edges"]]


def test_host_level_finding_when_no_port():
    kg = KnowledgeGraph()
    sub = _finding_subject(kg, "10.129.2.211", None)           # no port -> host-wide
    assert sub == "host:10.129.2.211"
    kg.observe_finding(sub, vuln_class="smb-os-discovery", severity="info", detail="Windows")
    fn = next(n for n in kg.export_graph()["nodes"] if n["kind"] == "finding")
    assert fn["id"].startswith("finding:10.129.2.211:host:")
    assert fn["title"] == "SMB OS Discovery"


def test_finding_subject_prefers_service_when_port_known():
    kg = KnowledgeGraph()
    assert _finding_subject(kg, "10.129.2.211", 445) == "service:10.129.2.211:445/tcp"
    ids = {n["id"] for n in kg.export_graph()["nodes"]}
    assert "service:10.129.2.211:445/tcp" in ids               # ensured to exist


def test_nuclei_parser_attaches_to_service_and_titles():
    kg = KnowledgeGraph()
    line = ('{"template-id":"swagger-api","info":{"name":"Public Swagger API","severity":"info"},'
            '"host":"10.129.2.211","matched-at":"http://10.129.2.211:80/api-docs/swagger.yaml"}')
    ParserRegistry.default().parse("nuclei_jsonl", line, target="10.129.2.211", port=80, kg=kg)
    findings = kg.findings()
    assert len(findings) == 1
    f = findings[0]
    assert f.subject_id == "service:10.129.2.211:80/tcp"       # port-level, not host
    assert f.title == "Public Swagger API"                     # nuclei's own name used as title
    assert "swagger.yaml" in f.detail
