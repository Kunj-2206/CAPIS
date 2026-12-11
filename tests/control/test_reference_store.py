"""Tests for the reference store — dependency-free RAG grounding.

Domain inputs: reference documents and queries. Retrieval is deterministic lexical TF-IDF
with no external service, so these assert ranking, determinism, tag scoping, and that
nothing is retrieved for an unrelated query.
"""
from __future__ import annotations

import pytest

from capis.reasoning.reference_store import ReferenceStore, Reference, ScoredReference


def _store() -> ReferenceStore:
    s = ReferenceStore()
    s.add("SMB signing not required lets an attacker relay authentication",
          source="notes", tags=("recon", "smb"), ref_id="smb-relay")
    s.add("Kerberoasting requests service tickets to crack offline",
          source="attack", tags=("enumeration", "kerberos"), ref_id="kerb")
    s.add("Password spraying tries one password across many accounts",
          source="attack", tags=("enumeration", "credentials"), ref_id="spray")
    return s


def test_add_returns_reference_and_len_tracks():
    s = ReferenceStore()
    ref = s.add("hello world", source="x", tags=("t",))
    assert isinstance(ref, Reference)
    assert ref.ref_id in s and len(s) == 1


def test_retrieve_ranks_relevant_first():
    s = _store()
    hits = s.retrieve("smb signing relay")
    assert hits and isinstance(hits[0], ScoredReference)
    assert hits[0].reference.ref_id == "smb-relay"


def test_retrieve_respects_k():
    s = _store()
    assert len(s.retrieve("password tickets authentication", k=1)) == 1


def test_unrelated_query_returns_nothing():
    s = _store()
    assert s.retrieve("quantum helicopter banana") == []


def test_empty_query_returns_nothing():
    s = _store()
    assert s.retrieve("") == []
    assert s.retrieve("   ") == []


def test_tag_filter_restricts_candidates():
    s = _store()
    # 'password' lives only in the spray doc; restricting to kerberos yields no candidate
    assert s.retrieve("password", tags=("kerberos",)) == []
    hits = s.retrieve("password", tags=("credentials",))
    assert hits and hits[0].reference.ref_id == "spray"


def test_retrieval_is_deterministic_and_tie_breaks_by_id():
    s = ReferenceStore()
    s.add("alpha term", ref_id="b-doc")
    s.add("alpha term", ref_id="a-doc")        # identical text, different id
    hits = s.retrieve("alpha")
    assert [h.reference.ref_id for h in hits] == ["a-doc", "b-doc"]   # tie -> id order
    assert hits == s.retrieve("alpha")                                # repeatable


def test_idf_favours_discriminating_terms():
    s = ReferenceStore()
    s.add("common common common rare", ref_id="d1")
    s.add("common common common", ref_id="d2")
    s.add("common common common", ref_id="d3")
    hits = s.retrieve("rare")                  # 'rare' only in d1
    assert [h.reference.ref_id for h in hits] == ["d1"]


def test_add_many_and_get():
    s = ReferenceStore()
    n = s.add_many([
        {"text": "first doc", "ref_id": "one"},
        {"text": "second doc", "ref_id": "two"},
    ])
    assert n == 2
    assert s.get("one").text == "first doc"
    with pytest.raises(KeyError):
        s.get("missing")


def test_add_rejects_empty_text():
    s = ReferenceStore()
    with pytest.raises(ValueError):
        s.add("   ")


def test_retrieve_on_empty_store_is_empty():
    assert ReferenceStore().retrieve("anything") == []
