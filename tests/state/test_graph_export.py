"""Tests for whole-graph export (every node + edge) — JSON / Cypher / Markdown for LLMs & Neo4j."""
from __future__ import annotations

import json
from pathlib import Path

from capis.state import graph_export
from capis.state.knowledge_graph import KnowledgeGraph


def _kg_with_swagger():
    kg = KnowledgeGraph()
    kg.observe_service("10.0.0.139", 80, product="http")
    sid = kg.service_node_id("10.0.0.139", 80)
    kg.observe_finding(sid, vuln_class="nuclei_swagger_api", severity="info",
                       detail="Public Swagger API at http://10.0.0.139:80/api-docs/swagger.yaml")
    return kg, sid


def test_export_graph_has_every_node_and_edge():
    kg, sid = _kg_with_swagger()
    g = kg.export_graph()
    ids = {n["id"] for n in g["nodes"]}
    assert "host:10.0.0.139" in ids and sid in ids
    assert any(i.startswith("finding:") for i in ids)       # the finding is its own node
    finding = next(n for n in g["nodes"] if n["kind"] == "finding")
    assert "swagger.yaml" in finding["detail"]              # full content on the node
    rels = {e["rel"] for e in g["edges"]}
    assert "runs" in rels and "has_finding" in rels


def test_to_cypher_is_a_merge_script():
    kg, _ = _kg_with_swagger()
    cy = graph_export.to_cypher(kg.export_graph())
    assert "MERGE (n:CapisNode {id:" in cy
    assert "`has_finding`" in cy                            # relationship recreated
    assert "swagger" in cy.lower()


def test_to_markdown_is_readable():
    kg, _ = _kg_with_swagger()
    md = graph_export.to_markdown(kg.export_graph())
    assert "# CAPIS knowledge graph" in md
    assert "finding" in md and "--[has_finding]-->" in md


def test_write_graph_exports_creates_three_files(tmp_path):
    kg, _ = _kg_with_swagger()
    paths = graph_export.write_graph_exports(kg, tmp_path)
    for fmt in ("json", "cypher", "markdown"):
        assert Path(paths[fmt]).exists()
    data = json.loads(Path(paths["json"]).read_text())
    assert data["counts"]["nodes"] >= 3 and data["edges"]
