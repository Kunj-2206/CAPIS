"""Tests for the symbolic attack planner.

Domain inputs: the real tool registry (its requires/produces) and a real KnowledgeGraph
(the current facts). Not config-dependent. Asserts forward progress, precondition ordering,
deterministic ranking, and that the depth bound and the no-progress rule hold.
"""
from __future__ import annotations

from capis.state.knowledge_graph import KnowledgeGraph
from capis.state.planner import Planner, AttackChain
from capis.tools.registry import ToolRegistry

REG = ToolRegistry.default()


def test_plans_a_full_chain_from_an_empty_graph():
    chains = Planner(KnowledgeGraph(), REG).plan()
    assert chains and isinstance(chains[0], AttackChain)
    top = chains[0]
    # the highest-impact path reaches credential+access: recon -> an identity producer -> pw_spray.
    # (Several tools now produce 'identity' — ldap_enum, netexec_smb, enum4linux, rpcclient_enum —
    # so the middle step is asserted by capability, not by a single hard-coded tool name.)
    assert top.steps[0] == "tcp_scan" and top.steps[-1] == "pw_spray"
    assert "identity" in REG.get(top.steps[1]).produces
    assert {"credential", "access"} <= top.goal_reached


def test_chains_are_ranked_by_score_descending():
    chains = Planner(KnowledgeGraph(), REG).plan()
    scores = [c.score for c in chains]
    assert scores == sorted(scores, reverse=True)


def test_preconditions_are_respected_in_order():
    # pw_spray requires an identity; SOME identity-producer must precede it in any chain
    for c in Planner(KnowledgeGraph(), REG).plan():
        if "pw_spray" in c.steps:
            spray_i = c.steps.index("pw_spray")
            assert any("identity" in REG.get(s).produces for s in c.steps[:spray_i])


def test_planning_is_deterministic():
    assert Planner(KnowledgeGraph(), REG).plan() == Planner(KnowledgeGraph(), REG).plan()


def test_no_progress_steps_are_skipped():
    # a graph that already knows a service -> tcp_scan (host+service) adds nothing, so no
    # chain begins with it; forward progress starts from service-consuming tools
    kg = KnowledgeGraph()
    kg.observe_service("10.0.0.50", 445, product="smb")
    chains = Planner(kg, REG).plan()
    assert chains
    assert all(c.steps[0] != "tcp_scan" for c in chains)
    assert any("pw_spray" in c.steps for c in chains)     # creds still reachable via ldap_enum


def test_depth_bound_yields_no_single_step_goal_from_empty():
    # from empty, no one tool reaches a goal (tcp_scan only yields host/service)
    assert Planner(KnowledgeGraph(), REG, max_depth=1).plan() == []


def test_custom_goal_set():
    chains = Planner(KnowledgeGraph(), REG, goals={"identity"}).plan()
    assert chains
    assert all("identity" in c.goal_reached for c in chains)
    assert ("tcp_scan", "ldap_enum") in {c.steps for c in chains}
