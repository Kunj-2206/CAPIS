"""state/graph_export.py — export the whole knowledge graph for an LLM or for Neo4j.

The KG (whatever backend it sits on — in-memory or Neo4j) can be dumped as a complete node+edge
graph via ``KnowledgeGraph.export_graph()``. This module turns that dump into three artefacts an
operator actually uses:

  * ``graph.json``   — the complete graph, every node with all attributes and every edge. The
                       canonical machine-readable form; hand this to ChatGPT / Claude / any LLM.
  * ``graph.cypher`` — a MERGE script that recreates the identical graph in Neo4j, so the graph is
                       portable even from an in-memory run.
  * ``graph.md``     — a human/LLM-readable outline (nodes grouped by kind, then the relationships),
                       handy for pasting into a chat without attaching a file.

Pure serialisation of already-committed facts: nothing here runs a tool or contacts a target.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

_REL_OK = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_RESERVED = {"id", "kind"}


def export_graph(kg) -> dict:
    """The full node+edge graph. Delegates to the KG (works on any backend)."""
    return kg.export_graph()


def _cypher_scalar(v) -> str:
    """A JSON scalar is also a valid Cypher literal (double-quoted strings, numbers, true/false)."""
    return json.dumps(v)


def _props_map(d: dict) -> str:
    items = [f"{k}: {_cypher_scalar(v)}" for k, v in d.items() if v is not None]
    return "{" + ", ".join(items) + "}"


def to_cypher(graph: dict) -> str:
    """A MERGE script that recreates the graph in Neo4j. Node ids are the MERGE key; a relationship
    whose name is not a safe identifier is skipped with a comment rather than interpolated."""
    lines = ["// CAPIS knowledge-graph export — load with: cypher-shell < graph.cypher",
             "// (or paste into Neo4j Browser). Idempotent (MERGE).", ""]
    for n in graph.get("nodes", []):
        nid = n.get("id")
        rest = {k: v for k, v in n.items() if k not in _RESERVED}
        setmap = {"kind": n.get("kind"), **rest}
        lines.append(f"MERGE (n:CapisNode {{id: {_cypher_scalar(nid)}}}) SET n += {_props_map(setmap)};")
    lines.append("")
    for e in graph.get("edges", []):
        rel = e.get("rel", "")
        if not _REL_OK.match(rel):
            lines.append(f"// skipped edge with unsafe relationship name: {rel!r}")
            continue
        lines.append(
            f"MATCH (a:CapisNode {{id: {_cypher_scalar(e.get('src'))}}}), "
            f"(b:CapisNode {{id: {_cypher_scalar(e.get('dst'))}}}) "
            f"MERGE (a)-[:`{rel}`]->(b);")
    return "\n".join(lines) + "\n"


def to_markdown(graph: dict) -> str:
    """A readable outline of the whole graph for pasting into an LLM chat."""
    nodes = graph.get("nodes", [])
    edges = graph.get("edges", [])
    by_kind: dict = {}
    for n in nodes:
        by_kind.setdefault(n.get("kind") or "unknown", []).append(n)

    out = ["# CAPIS knowledge graph",
           f"\n{len(nodes)} nodes, {len(edges)} relationships.\n"]
    for kind in sorted(by_kind):
        out.append(f"## {kind} ({len(by_kind[kind])})")
        for n in by_kind[kind]:
            attrs = {k: v for k, v in n.items() if k not in _RESERVED and v is not None}
            detail = ", ".join(f"{k}={v}" for k, v in attrs.items())
            out.append(f"- `{n.get('id')}`" + (f" — {detail}" if detail else ""))
        out.append("")
    out.append("## relationships")
    for e in edges:
        out.append(f"- {e.get('src')} --[{e.get('rel')}]--> {e.get('dst')}")
    return "\n".join(out) + "\n"


def write_graph_exports(kg, out_dir, basename: str = "graph") -> dict:
    """Write graph.json / graph.cypher / graph.md into ``out_dir``. Returns {fmt: path}."""
    graph = export_graph(kg)
    d = Path(out_dir)
    d.mkdir(parents=True, exist_ok=True)
    paths = {
        "json": d / f"{basename}.json",
        "cypher": d / f"{basename}.cypher",
        "markdown": d / f"{basename}.md",
    }
    paths["json"].write_text(json.dumps(graph, indent=2, default=str), encoding="utf-8")
    paths["cypher"].write_text(to_cypher(graph), encoding="utf-8")
    paths["markdown"].write_text(to_markdown(graph), encoding="utf-8")
    return {k: str(v) for k, v in paths.items()}
