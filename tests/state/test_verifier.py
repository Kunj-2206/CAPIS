"""Tests for the verifier — grounds planner chains in real KG evidence.

Domain inputs: real registry + KnowledgeGraph, plus a few hand-built chains to exercise the
drop paths (ungrounded, unknown tool, duplicate). Not config-dependent.
"""
from __future__ import annotations

from capis.state.knowledge_graph import KnowledgeGraph
from capis.state.planner import Planner, AttackChain
from capis.state.verifier import Verifier, Opportunity
from capis.tools.registry import ToolRegistry

REG = ToolRegistry.default()


def _chain(*steps):
    return AttackChain(steps=tuple(steps), produces=frozenset(), goal_reached=frozenset(),
                       impact=0.0, confidence=1.0, score=0.0)


def test_planner_chains_pass_verification_and_become_opportunities():
    kg = KnowledgeGraph()
    chains = Planner(kg, REG).plan()
    opps = Verifier(kg, REG).verify(chains)
    assert opps and all(isinstance(o, Opportunity) for o in opps)
    assert len(opps) == len({"->".join(c.steps) for c in chains})     # 1:1, deduped


def test_ungrounded_chain_is_dropped():
    kg = KnowledgeGraph()                                   # empty: no identity known
    # pw_spray requires an identity that does not exist yet -> not grounded
    assert Verifier(kg, REG).verify([_chain("pw_spray")]) == []


def test_grounded_single_step_is_kept():
    kg = KnowledgeGraph()
    opps = Verifier(kg, REG).verify([_chain("tcp_scan")])  # requires nothing
    assert [o.key for o in opps] == ["tcp_scan"]


def test_unknown_tool_in_chain_is_dropped():
    assert Verifier(KnowledgeGraph(), REG).verify([_chain("does_not_exist")]) == []


def test_out_of_sequence_chain_is_dropped():
    # pw_spray before any identity-producer: inconsistent against an empty start
    assert Verifier(KnowledgeGraph(), REG).verify([_chain("pw_spray", "ldap_enum")]) == []


def test_duplicates_are_collapsed():
    kg = KnowledgeGraph()
    opps = Verifier(kg, REG).verify([_chain("tcp_scan"), _chain("tcp_scan")])
    assert len(opps) == 1


def test_grounding_reflects_current_kg_state():
    # with an identity already in the KG, a bare pw_spray chain IS grounded
    kg = KnowledgeGraph()
    kg.observe_identity("svc_admin")
    opps = Verifier(kg, REG).verify([_chain("pw_spray")])
    assert [o.key for o in opps] == ["pw_spray"]
