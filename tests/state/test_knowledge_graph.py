"""Tests for the knowledge graph — canonical engagement state.

The KG is config-independent (it records observed state), so values here are
plain test inputs. Focus: idempotent typed writes with a new-fact count,
the no-raw-secrets invariant, relationships, reachability/impact, and the
snapshot/export the orchestrator and reporting read.
"""
import pytest

from capis.state.knowledge_graph import (
    AccessLevel,
    KnowledgeGraph,
    KnowledgeGraphError,
)


def test_observe_host_is_idempotent_and_counts_new():
    kg = KnowledgeGraph()
    assert kg.observe_host("10.0.0.1") == 1        # created: host node
    assert kg.observe_host("10.0.0.1") == 0        # already known -> no new facts
    assert [h.ip for h in kg.hosts()] == ["10.0.0.1"]


def test_observe_service_implies_host_and_edge():
    kg = KnowledgeGraph()
    # new host + new service + RUNS edge = 3 new facts
    assert kg.observe_service("10.0.0.5", 80, product="nginx") == 3
    assert kg.observe_service("10.0.0.5", 80, product="nginx") == 0   # idempotent
    svcs = kg.services("10.0.0.5")
    assert len(svcs) == 1 and svcs[0].port == 80 and svcs[0].product == "nginx"
    assert [h.ip for h in kg.hosts()] == ["10.0.0.5"]                 # host auto-created once


def test_bad_port_rejected():
    kg = KnowledgeGraph()
    with pytest.raises(KnowledgeGraphError):
        kg.observe_service("10.0.0.5", 70000)


def test_credential_stores_reference_not_secret():
    kg = KnowledgeGraph()
    kg.observe_credential("vault://cred/42", identity="svc_admin", realm="CORP", kind="password")
    creds = kg.credentials()
    assert len(creds) == 1
    c = creds[0]
    assert c.ref == "vault://cred/42" and c.kind == "password"
    # the identity link exists
    assert c.identity and "svc_admin" in c.identity
    # nothing in the exported credential carries a plaintext secret field
    dumped = kg.export()["credentials"][0]
    assert set(dumped) == {"ref", "identity", "kind", "source"}
    assert "vault://" in dumped["ref"]


def test_credential_refuses_raw_secret():
    kg = KnowledgeGraph()
    for bad in ("password", "secret", "hash", "ntlm", "token", "private_key"):
        with pytest.raises(KnowledgeGraphError):
            kg.observe_credential("vault://x", **{bad: "hunter2"})


def test_finding_requires_subject_in_graph():
    kg = KnowledgeGraph()
    with pytest.raises(KnowledgeGraphError):
        kg.observe_finding("host:10.9.9.9", vuln_class="anon_smb_read")
    kg.observe_host("10.0.0.5")
    n = kg.observe_finding(kg.host_node_id("10.0.0.5"),
                           vuln_class="anon_smb_read", detail="guest share listable")
    assert n == 2                                   # finding node + HAS_FINDING edge
    assert kg.observe_finding(kg.host_node_id("10.0.0.5"),
                              vuln_class="anon_smb_read", detail="guest share listable") == 0
    fs = kg.findings()
    assert len(fs) == 1 and fs[0].vuln_class == "anon_smb_read"


def test_access_records_level_and_identity():
    kg = KnowledgeGraph()
    kg.observe_access("10.0.0.5", level=AccessLevel.USER, via_identity="webuser")
    a = kg.accesses()[0]
    assert a.host_ip == "10.0.0.5" and a.level == "user" and a.via_identity == "webuser"
    # string level accepted too
    kg.observe_access("10.0.0.5", level="admin")
    assert {x.level for x in kg.accesses()} == {"user", "admin"}


def test_reachability_is_transitive():
    kg = KnowledgeGraph()
    kg.observe_reachability("10.0.0.5", "10.0.1.5")
    kg.observe_reachability("10.0.1.5", "10.0.2.5")
    assert kg.reachable_from("10.0.0.5") == {"10.0.1.5", "10.0.2.5"}
    assert kg.reachable_from("10.0.2.5") == set()


def test_impact_score_reflects_structure():
    kg = KnowledgeGraph()
    kg.observe_service("10.0.0.5", 80)
    kg.observe_service("10.0.0.5", 445)
    # no reach yet: impact = its two services
    assert kg.impact_score("10.0.0.5") == 2
    # make a subnet reachable from it, each with a service -> impact grows
    kg.observe_reachability("10.0.0.5", "10.0.1.5")
    kg.observe_service("10.0.1.5", 22)
    # 2 own services + 1 reachable host + 1 service on it = 4
    assert kg.impact_score("10.0.0.5") == 4


def test_hosts_without_services_is_unexplored_surface():
    kg = KnowledgeGraph()
    kg.observe_host("10.0.0.1")                      # discovered, not yet scanned
    kg.observe_service("10.0.0.5", 80)               # scanned
    assert kg.hosts_without_services() == ["10.0.0.1"]


def test_snapshot_and_export_shapes():
    kg = KnowledgeGraph()
    kg.observe_service("10.0.0.5", 80)
    kg.observe_access("10.0.0.5", level="user", via_identity="u")
    snap = kg.snapshot()
    assert snap["hosts"] == 1 and snap["services"] == 1 and snap["accesses"] == 1
    assert snap["nodes"] >= 3 and snap["edges"] >= 2
    exp = kg.export()
    assert {"hosts", "services", "identities", "credentials", "accesses",
            "findings", "counts"} <= set(exp)


def test_observe_authentication_links_identity_and_feeds_impact():
    kg = KnowledgeGraph()
    kg.observe_service("10.0.0.5", 445)                 # host + 1 service
    base = kg.impact_score("10.0.0.5")                  # no auth yet
    # identity authenticates to the host -> impact grows by 1
    created = kg.observe_authentication("svc_admin", kg.host_node_id("10.0.0.5"))
    assert created >= 1                                 # new identity + edge
    assert kg.observe_authentication("svc_admin", kg.host_node_id("10.0.0.5")) == 0  # idempotent
    assert kg.impact_score("10.0.0.5") == base + 1
    # identity authenticating to a SERVICE on the host also counts
    kg.observe_authentication("webuser", kg.service_node_id("10.0.0.5", 445))
    assert kg.impact_score("10.0.0.5") == base + 2


def test_observe_authentication_requires_target_in_graph():
    kg = KnowledgeGraph()
    with pytest.raises(KnowledgeGraphError):
        kg.observe_authentication("ghost", kg.host_node_id("10.9.9.9"))   # host not observed
