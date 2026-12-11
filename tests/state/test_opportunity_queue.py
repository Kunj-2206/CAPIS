"""Tests for the opportunity queue — the dedup store the verifier feeds.

Domain inputs: Opportunity objects wrapping planner chains. Not config-dependent.
"""
from __future__ import annotations

from capis.state.planner import AttackChain
from capis.state.verifier import Opportunity
from capis.state.opportunity_queue import OpportunityQueue


def _opp(key, score=0.0, phase=None):
    chain = AttackChain(steps=tuple(key.split("->")), produces=frozenset(),
                        goal_reached=frozenset(), impact=score, confidence=1.0, score=score)
    return Opportunity(chain=chain, key=key, phase=phase)


def test_add_many_returns_count_of_new():
    q = OpportunityQueue()
    assert q.add_many([_opp("a"), _opp("b")]) == 2
    assert len(q) == 2


def test_duplicates_dropped_across_batches():
    q = OpportunityQueue()
    q.add_many([_opp("a"), _opp("b")])
    assert q.add_many([_opp("a"), _opp("c")]) == 1          # only "c" is new
    assert len(q) == 3
    assert q.counts()["duplicates"] == 1


def test_pending_counts_all_and_by_phase():
    q = OpportunityQueue()
    q.add_many([_opp("a", phase="exploit"), _opp("b", phase="recon"), _opp("c")])
    assert q.pending() == 3
    assert q.pending("exploit") == 1
    assert q.pending("recon") == 1
    assert q.pending("nope") == 0


def test_all_is_ranked_by_score_descending():
    q = OpportunityQueue()
    q.add_many([_opp("low", score=1.0), _opp("high", score=9.0), _opp("mid", score=5.0)])
    assert [o.key for o in q.all()] == ["high", "mid", "low"]


def test_counts_snapshot_shape():
    q = OpportunityQueue()
    q.add_many([_opp("a"), _opp("a")])                      # one new, one dup
    c = q.counts()
    assert c["pending"] == 1 and c["offered"] == 2 and c["duplicates"] == 1
