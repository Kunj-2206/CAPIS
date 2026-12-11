"""graph_backend.py — pluggable persistence under the knowledge graph.

The knowledge graph is the domain layer (hosts, services, identities, …); this
is the store beneath it. Keeping them separate is what lets the default
in-memory store be swapped for Neo4j later (for durability and fast
relationship queries) without touching the KG's domain logic — the KG talks to
the ``GraphBackend`` Protocol, not to any particular database.

Shipped here: the ``GraphBackend`` Protocol and ``InMemoryGraphBackend``, the
default the KG runs on today. A Neo4j-backed implementation is the separate
Tier-3 migration this file's original note refers to; it only has to satisfy
the same Protocol.

Everything is simulation-/governance-side state. No tool runs here; the backend
only stores typed facts that a parser has already committed.

Design properties the KG relies on:
  * upserts are idempotent and report whether they CREATED something, so the
    orchestrator's "new facts this turn" signal is meaningful (re-observing a
    known host adds nothing and returns created=False);
  * attributes are plain JSON-serialisable dicts, so a snapshot/export is
    trivial and a Neo4j port is mechanical.
"""
from __future__ import annotations

import copy
from dataclasses import dataclass, field
from typing import Iterator, Optional, Protocol, runtime_checkable


@dataclass(frozen=True)
class Edge:
    rel: str
    src: str
    dst: str
    attrs: dict = field(default_factory=dict)

    def key(self) -> tuple[str, str, str]:
        return (self.rel, self.src, self.dst)


@runtime_checkable
class GraphBackend(Protocol):
    """Generic typed-graph store. The KG maps its domain onto these calls."""

    def upsert_node(self, node_id: str, kind: str, attrs: Optional[dict] = None) -> bool:
        """Create or merge a node. Returns True iff the node did not exist."""

    def get_node(self, node_id: str) -> Optional[dict]: ...

    def has_node(self, node_id: str) -> bool: ...

    def nodes(self, kind: Optional[str] = None) -> list[dict]: ...

    def upsert_edge(self, rel: str, src: str, dst: str,
                    attrs: Optional[dict] = None) -> bool:
        """Create or merge an edge. Returns True iff the edge did not exist."""

    def edges(self, rel: Optional[str] = None, src: Optional[str] = None,
              dst: Optional[str] = None) -> list[Edge]: ...

    def neighbors(self, node_id: str, rel: Optional[str] = None,
                  outgoing: bool = True) -> list[str]: ...

    def counts(self) -> dict: ...


class InMemoryGraphBackend:
    """Dict-backed default store. Deterministic iteration order (insertion)."""

    def __init__(self) -> None:
        self._nodes: dict[str, dict] = {}       # node_id -> {"id","kind","attrs"}
        self._edges: dict[tuple[str, str, str], Edge] = {}

    # ---- nodes ----
    def upsert_node(self, node_id: str, kind: str, attrs: Optional[dict] = None) -> bool:
        existing = self._nodes.get(node_id)
        if existing is None:
            self._nodes[node_id] = {"id": node_id, "kind": kind, "attrs": dict(attrs or {})}
            return True
        # merge new, non-None attributes; never silently drop known facts
        if attrs:
            for k, v in attrs.items():
                if v is not None:
                    existing["attrs"][k] = v
        return False

    def get_node(self, node_id: str) -> Optional[dict]:
        n = self._nodes.get(node_id)
        return copy.deepcopy(n) if n is not None else None

    def has_node(self, node_id: str) -> bool:
        return node_id in self._nodes

    def nodes(self, kind: Optional[str] = None) -> list[dict]:
        return [copy.deepcopy(n) for n in self._nodes.values()
                if kind is None or n["kind"] == kind]

    # ---- edges ----
    def upsert_edge(self, rel: str, src: str, dst: str,
                    attrs: Optional[dict] = None) -> bool:
        key = (rel, src, dst)
        existing = self._edges.get(key)
        if existing is None:
            self._edges[key] = Edge(rel=rel, src=src, dst=dst, attrs=dict(attrs or {}))
            return True
        if attrs:
            merged = dict(existing.attrs)
            merged.update({k: v for k, v in attrs.items() if v is not None})
            self._edges[key] = Edge(rel=rel, src=src, dst=dst, attrs=merged)
        return False

    def edges(self, rel: Optional[str] = None, src: Optional[str] = None,
              dst: Optional[str] = None) -> list[Edge]:
        out = []
        for e in self._edges.values():
            if rel is not None and e.rel != rel:
                continue
            if src is not None and e.src != src:
                continue
            if dst is not None and e.dst != dst:
                continue
            out.append(e)
        return out

    def neighbors(self, node_id: str, rel: Optional[str] = None,
                  outgoing: bool = True) -> list[str]:
        out: list[str] = []
        for e in self._edges.values():
            if rel is not None and e.rel != rel:
                continue
            if outgoing and e.src == node_id:
                out.append(e.dst)
            elif not outgoing and e.dst == node_id:
                out.append(e.src)
        return out

    def counts(self) -> dict:
        by_kind: dict[str, int] = {}
        for n in self._nodes.values():
            by_kind[n["kind"]] = by_kind.get(n["kind"], 0) + 1
        by_rel: dict[str, int] = {}
        for e in self._edges.values():
            by_rel[e.rel] = by_rel.get(e.rel, 0) + 1
        return {"nodes": len(self._nodes), "edges": len(self._edges),
                "by_kind": by_kind, "by_rel": by_rel}

    def iter_nodes(self) -> Iterator[dict]:
        yield from self._nodes.values()
