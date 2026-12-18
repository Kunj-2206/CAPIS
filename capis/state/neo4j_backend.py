"""state/neo4j_backend.py — a Neo4j-backed GraphBackend (the durable KG store).

This is the Tier-3 persistence the KG was designed for: it satisfies the SAME ``GraphBackend``
Protocol as ``InMemoryGraphBackend``, so ``KnowledgeGraph(backend=Neo4jGraphBackend.from_env())``
is a drop-in — the KG's domain logic, the parsers, the planner and the context manager are all
unchanged. Every observed fact (host, service, identity, credential-reference, access, finding)
becomes a node in Neo4j, and every relationship an edge, so the whole engagement graph lives in a
real graph database you can browse in Neo4j Browser, query with Cypher, and export to any LLM.

Storage model (kept deliberately simple and injection-safe):
  * every node carries the label ``:CapisNode`` and two reserved properties — ``id`` (the KG's
    deterministic node id, the MERGE key) and ``kind`` (host/service/finding/…). All other
    observation attributes are stored as plain properties, so they are visible and queryable.
  * relationships use the KG's own relation name as the type (``RUNS``, ``HAS_FINDING``, …). The
    name is validated against a strict identifier pattern before it is put in the query, so a
    relation name can never inject Cypher.
  * "created vs already-known" (the KG's new-facts signal) comes from the driver's own
    ``counters.nodes_created`` / ``relationships_created`` — authoritative, not guessed.

No tool runs here; this only stores typed facts a parser already committed. Secrets never reach
the KG (the KnowledgeGraph layer forbids them), so nothing sensitive is persisted to the DB.

Connection is read from the environment (so no credentials are hardcoded):
  CAPIS_NEO4J_URI       e.g. bolt://localhost:7687  (required to use Neo4j)
  CAPIS_NEO4J_USER      default: neo4j
  CAPIS_NEO4J_PASSWORD  required
  CAPIS_NEO4J_DATABASE  optional (default DB otherwise)
If CAPIS_NEO4J_URI is unset the engagement simply uses the in-memory backend — Neo4j is opt-in.
"""
from __future__ import annotations

import os
import re
from typing import Optional

from capis.state.graph_backend import Edge

# A relation name is placed into the Cypher string (Neo4j cannot parametrise a relationship type),
# so it must be a strict identifier. The KG's own relation names all satisfy this; anything else
# is refused rather than interpolated.
_REL_OK = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")

_RESERVED = ("id", "kind", "__created")


class Neo4jConfigError(RuntimeError):
    """Raised when Neo4j is requested but cannot be configured (missing driver / URI / password)."""


class Neo4jGraphBackend:
    """A ``GraphBackend`` stored in Neo4j. Construct with an injected driver (tests) or via
    ``from_env()`` (production). Satisfies the same Protocol as ``InMemoryGraphBackend``."""

    def __init__(self, driver, *, database: Optional[str] = None) -> None:
        self._driver = driver
        self._db = database

    # ---- construction ----

    @classmethod
    def from_env(cls) -> "Neo4jGraphBackend":
        uri = os.environ.get("CAPIS_NEO4J_URI")
        if not uri:
            raise Neo4jConfigError(
                "CAPIS_NEO4J_URI is not set; refusing to build a Neo4j backend. Set it (e.g. "
                "bolt://localhost:7687) plus CAPIS_NEO4J_PASSWORD to use Neo4j, or leave it unset "
                "to use the in-memory graph.")
        password = os.environ.get("CAPIS_NEO4J_PASSWORD")
        if not password:
            raise Neo4jConfigError("CAPIS_NEO4J_PASSWORD is not set; refusing to connect to Neo4j.")
        user = os.environ.get("CAPIS_NEO4J_USER", "neo4j")
        try:
            from neo4j import GraphDatabase
        except ImportError as e:                         # pragma: no cover - env-dependent
            raise Neo4jConfigError(
                "the 'neo4j' driver is not installed; `pip install neo4j`") from e
        driver = GraphDatabase.driver(uri, auth=(user, password))
        return cls(driver, database=os.environ.get("CAPIS_NEO4J_DATABASE") or None)

    def close(self) -> None:
        try:
            self._driver.close()
        except Exception:        # noqa: BLE001 — best-effort cleanup
            pass

    # ---- session helper ----

    def _session(self):
        return self._driver.session(database=self._db) if self._db else self._driver.session()

    @staticmethod
    def _rel(rel: str) -> str:
        if not _REL_OK.match(rel or ""):
            raise ValueError(f"unsafe relationship name {rel!r}")
        return rel

    @staticmethod
    def _to_node(node) -> dict:
        """Map a Neo4j node (dict-like of properties) to the KG's {id, kind, attrs} shape."""
        d = dict(node)
        nid = d.pop("id", None)
        kind = d.pop("kind", None)
        for r in _RESERVED:
            d.pop(r, None)
        return {"id": nid, "kind": kind, "attrs": d}

    # ================= GraphBackend Protocol =========================

    def upsert_node(self, node_id: str, kind: str, attrs: Optional[dict] = None) -> bool:
        props = {k: v for k, v in (attrs or {}).items() if v is not None}
        with self._session() as s:
            res = s.run("MERGE (n:CapisNode {id:$id}) SET n.kind=$kind, n += $props",
                        id=node_id, kind=kind, props=props)
            return res.consume().counters.nodes_created > 0

    def get_node(self, node_id: str) -> Optional[dict]:
        with self._session() as s:
            rec = s.run("MATCH (n:CapisNode {id:$id}) RETURN n LIMIT 1", id=node_id).single()
            return self._to_node(rec["n"]) if rec else None

    def has_node(self, node_id: str) -> bool:
        with self._session() as s:
            rec = s.run("MATCH (n:CapisNode {id:$id}) RETURN count(n) AS c", id=node_id).single()
            return bool(rec and rec["c"] > 0)

    def nodes(self, kind: Optional[str] = None) -> list[dict]:
        with self._session() as s:
            res = s.run("MATCH (n:CapisNode) WHERE $kind IS NULL OR n.kind=$kind RETURN n", kind=kind)
            return [self._to_node(rec["n"]) for rec in res]

    def upsert_edge(self, rel: str, src: str, dst: str, attrs: Optional[dict] = None) -> bool:
        rtype = self._rel(rel)
        props = {k: v for k, v in (attrs or {}).items() if v is not None}
        # MERGE the endpoints too (without touching their kind) so edge creation matches the
        # in-memory backend, which does not require endpoints to pre-exist.
        q = (f"MERGE (a:CapisNode {{id:$src}}) MERGE (b:CapisNode {{id:$dst}}) "
             f"MERGE (a)-[r:`{rtype}`]->(b) SET r += $props")
        with self._session() as s:
            return s.run(q, src=src, dst=dst, props=props).consume().counters.relationships_created > 0

    def edges(self, rel: Optional[str] = None, src: Optional[str] = None,
              dst: Optional[str] = None) -> list[Edge]:
        rtype = f":`{self._rel(rel)}`" if rel else ""
        q = (f"MATCH (a:CapisNode)-[r{rtype}]->(b:CapisNode) "
             "WHERE ($src IS NULL OR a.id=$src) AND ($dst IS NULL OR b.id=$dst) "
             "RETURN type(r) AS rel, a.id AS src, b.id AS dst, properties(r) AS props")
        with self._session() as s:
            return [Edge(rel=rec["rel"], src=rec["src"], dst=rec["dst"],
                         attrs=dict(rec["props"] or {})) for rec in s.run(q, src=src, dst=dst)]

    def neighbors(self, node_id: str, rel: Optional[str] = None,
                  outgoing: bool = True) -> list[str]:
        if rel is not None and not _REL_OK.match(rel):
            return []
        rtype = f":`{rel}`" if rel else ""
        if outgoing:
            q = f"MATCH (a:CapisNode {{id:$id}})-[r{rtype}]->(b:CapisNode) RETURN b.id AS nid"
        else:
            q = f"MATCH (a:CapisNode)-[r{rtype}]->(b:CapisNode {{id:$id}}) RETURN a.id AS nid"
        with self._session() as s:
            return [rec["nid"] for rec in s.run(q, id=node_id)]

    def counts(self) -> dict:
        with self._session() as s:
            nodes = s.run("MATCH (n:CapisNode) RETURN count(n) AS c").single()["c"]
            edges = s.run("MATCH (:CapisNode)-[r]->(:CapisNode) RETURN count(r) AS c").single()["c"]
            by_kind = {rec["k"]: rec["c"] for rec in
                       s.run("MATCH (n:CapisNode) RETURN n.kind AS k, count(*) AS c")}
            by_rel = {rec["t"]: rec["c"] for rec in
                      s.run("MATCH (:CapisNode)-[r]->(:CapisNode) RETURN type(r) AS t, count(*) AS c")}
        return {"nodes": int(nodes), "edges": int(edges), "by_kind": by_kind, "by_rel": by_rel}
