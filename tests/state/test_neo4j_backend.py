"""Tests for the Neo4j GraphBackend.

A LIVE Neo4j server is not available in CI, so these use an injected fake driver that records the
Cypher + params and returns canned results. They verify the mapping to/from the driver: the
GraphBackend Protocol is satisfied, 'created' is read from the driver's own counters, nodes map
back to the KG's {id, kind, attrs} shape, None attributes are dropped, and an unsafe relationship
name is refused rather than interpolated into Cypher. The live DB round-trip must be verified
against a real Neo4j (see the delivery notes).
"""
from __future__ import annotations

import pytest

from capis.state.graph_backend import GraphBackend
from capis.state.neo4j_backend import Neo4jGraphBackend


# ---- fake driver ----

class _Counters:
    def __init__(self, nodes_created=0, relationships_created=0):
        self.nodes_created = nodes_created
        self.relationships_created = relationships_created


class _Summary:
    def __init__(self, counters): self.counters = counters


class _Result:
    def __init__(self, records=None, counters=None):
        self._records = list(records or [])
        self._counters = counters or _Counters()

    def __iter__(self): return iter(self._records)
    def single(self): return self._records[0] if self._records else None
    def consume(self): return _Summary(self._counters)


class _Session:
    def __init__(self, handler): self._handler = handler
    def __enter__(self): return self
    def __exit__(self, *a): return False
    def run(self, cypher, **params): return self._handler(cypher, params)


class _Driver:
    def __init__(self, handler): self._handler, self.closed = handler, False
    def session(self, **kw): return _Session(self._handler)
    def close(self): self.closed = True


def _backend(handler):
    return Neo4jGraphBackend(_Driver(handler))


# ---- tests ----

def test_satisfies_graphbackend_protocol():
    assert isinstance(_backend(lambda c, p: _Result()), GraphBackend)


def test_upsert_node_reads_created_from_counters_and_filters_none():
    calls = []

    def handler(cypher, params):
        calls.append((cypher, params))
        return _Result(counters=_Counters(nodes_created=1))

    created = _backend(handler).upsert_node("host:1.2.3.4", "host",
                                            {"ip": "1.2.3.4", "up": True, "os": None})
    assert created is True
    cy, params = calls[-1]
    assert "MERGE (n:CapisNode {id:$id})" in cy
    assert params["id"] == "host:1.2.3.4" and params["kind"] == "host"
    assert params["props"] == {"ip": "1.2.3.4", "up": True}      # None dropped


def test_upsert_node_false_when_nothing_created():
    assert _backend(lambda c, p: _Result(counters=_Counters(nodes_created=0))) \
        .upsert_node("x", "host") is False


def test_nodes_map_back_to_kg_shape():
    row = {"id": "service:1.2.3.4:80/tcp", "kind": "service",
           "host_ip": "1.2.3.4", "port": 80, "product": "http"}

    def handler(cypher, params):
        if cypher.startswith("MATCH (n:CapisNode) WHERE"):
            return _Result(records=[{"n": row}])
        return _Result()

    got = _backend(handler).nodes("service")
    assert got == [{"id": "service:1.2.3.4:80/tcp", "kind": "service",
                    "attrs": {"host_ip": "1.2.3.4", "port": 80, "product": "http"}}]


def test_upsert_edge_created_and_rel_is_injection_safe():
    be = _backend(lambda c, p: _Result(counters=_Counters(relationships_created=1)))
    assert be.upsert_edge("has_finding", "service:1", "finding:abc") is True
    with pytest.raises(ValueError):
        be.upsert_edge("evil`); DROP", "a", "b")        # unsafe rel never reaches the query


def test_neighbors_with_unsafe_rel_returns_empty():
    assert _backend(lambda c, p: _Result()).neighbors("x", rel="bad rel;") == []


def test_counts_aggregates():
    def handler(cypher, params):
        if "count(n) AS c" in cypher:
            return _Result(records=[{"c": 3}])
        if "count(r) AS c" in cypher:
            return _Result(records=[{"c": 2}])
        if "n.kind AS k" in cypher:
            return _Result(records=[{"k": "host", "c": 1}, {"k": "service", "c": 2}])
        if "type(r) AS t" in cypher:
            return _Result(records=[{"t": "runs", "c": 2}])
        return _Result()

    assert _backend(handler).counts() == {
        "nodes": 3, "edges": 2, "by_kind": {"host": 1, "service": 2}, "by_rel": {"runs": 2}}
