"""Tests for the in-memory graph backend."""
from capis.state.graph_backend import InMemoryGraphBackend


def test_upsert_node_created_flag_and_merge():
    g = InMemoryGraphBackend()
    assert g.upsert_node("a", "host", {"ip": "10.0.0.1"}) is True      # created
    assert g.upsert_node("a", "host", {"os": "linux"}) is False        # merged, not created
    node = g.get_node("a")
    assert node["attrs"] == {"ip": "10.0.0.1", "os": "linux"}          # merged attrs kept
    assert g.has_node("a") and not g.has_node("z")


def test_merge_does_not_drop_known_facts_on_none():
    g = InMemoryGraphBackend()
    g.upsert_node("a", "host", {"ip": "10.0.0.1", "os": "linux"})
    g.upsert_node("a", "host", {"os": None})                           # None must not erase
    assert g.get_node("a")["attrs"]["os"] == "linux"


def test_upsert_edge_created_flag():
    g = InMemoryGraphBackend()
    assert g.upsert_edge("runs", "h", "s") is True
    assert g.upsert_edge("runs", "h", "s") is False
    assert len(g.edges(rel="runs")) == 1


def test_neighbors_direction():
    g = InMemoryGraphBackend()
    g.upsert_edge("runs", "h", "s1")
    g.upsert_edge("runs", "h", "s2")
    g.upsert_edge("reachable_from", "h0", "h")
    assert sorted(g.neighbors("h", "runs", outgoing=True)) == ["s1", "s2"]
    assert g.neighbors("h", "reachable_from", outgoing=False) == ["h0"]


def test_counts():
    g = InMemoryGraphBackend()
    g.upsert_node("h", "host")
    g.upsert_node("s", "service")
    g.upsert_edge("runs", "h", "s")
    c = g.counts()
    assert c["nodes"] == 2 and c["edges"] == 1
    assert c["by_kind"]["host"] == 1 and c["by_rel"]["runs"] == 1


def test_get_node_returns_copy():
    g = InMemoryGraphBackend()
    g.upsert_node("a", "host", {"ip": "10.0.0.1"})
    g.get_node("a")["attrs"]["ip"] = "tampered"
    assert g.get_node("a")["attrs"]["ip"] == "10.0.0.1"     # external mutation ignored
