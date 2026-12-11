"""reasoning/reference_store.py — the Reference Store (RAG): grounding for the model.

The hosted model is not fine-tuned on this domain, so its grounding comes from retrieval:
technique notes, tool documentation, prior-engagement write-ups the model can pull in for
the current phase. This store holds that material and answers retrieval queries. The
context manager reads it when assembling what the model sees.

Two engagement rules shape the implementation:
  * NO ASSUMED TOOLS. Retrieval here depends on nothing external — no vector database, no
    embedding service, no third-party library. It uses a deterministic, self-contained
    lexical score (TF-IDF over simple tokens). It is a baseline, and intentionally
    swappable: the same ``add`` / ``retrieve`` shape can be backed by embeddings later, the
    way the knowledge graph swaps its backend.
  * NOT A SIGNATURE MATCHER. This returns reference *material* for the model to reason
    over; it does not classify a target or assert a vulnerability. Nothing retrieved is a
    predefined vulnerability signature or an automated verdict.

Retrieval is deterministic: equal scores break ties by reference id, so the same corpus
and query always return the same ordering.
"""
from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass, field
from typing import Iterable, Optional

_TOKEN = re.compile(r"[a-z0-9]+")


def _tokens(text: str) -> list[str]:
    return _TOKEN.findall(text.lower())


@dataclass(frozen=True)
class Reference:
    """One retrievable item of grounding material."""
    ref_id: str
    text: str
    source: str = ""
    tags: tuple[str, ...] = ()
    metadata: dict = field(default_factory=dict)


@dataclass(frozen=True)
class ScoredReference:
    """A retrieval hit: the reference plus its relevance score (higher is more relevant)."""
    reference: Reference
    score: float


class ReferenceStore:
    """A dependency-free retrieval store with deterministic lexical scoring."""

    def __init__(self) -> None:
        self._refs: dict[str, Reference] = {}
        self._tokens: dict[str, Counter] = {}     # ref_id -> token counts (cached)
        self._auto = 0

    # ---- add ----

    def add(self, text: str, *, source: str = "", tags: Iterable[str] = (),
            ref_id: Optional[str] = None, **metadata) -> Reference:
        if not isinstance(text, str) or text.strip() == "":
            raise ValueError("a reference needs non-empty text")
        if ref_id is None:
            self._auto += 1
            ref_id = f"ref-{self._auto}"
        ref = Reference(ref_id=ref_id, text=text, source=source,
                        tags=tuple(tags), metadata=dict(metadata))
        self._refs[ref_id] = ref
        self._tokens[ref_id] = Counter(_tokens(text))
        return ref

    def add_many(self, items: Iterable[dict]) -> int:
        """Add several references from dicts shaped like ``add``'s keyword args. Returns the
        count added."""
        n = 0
        for item in items:
            self.add(**item)
            n += 1
        return n

    # ---- lookup ----

    def get(self, ref_id: str) -> Reference:
        ref = self._refs.get(ref_id)
        if ref is None:
            raise KeyError(f"no reference {ref_id!r}")
        return ref

    def __len__(self) -> int:
        return len(self._refs)

    def __contains__(self, ref_id: object) -> bool:
        return ref_id in self._refs

    # ---- retrieve ----

    def retrieve(self, query: str, k: int = 5, *,
                 tags: Optional[Iterable[str]] = None) -> list[ScoredReference]:
        """Return up to ``k`` references most relevant to ``query`` (TF-IDF, descending).

        ``tags`` restricts the candidate pool to references sharing at least one tag —
        e.g. the current phase or an ATT&CK tactic. Zero-score hits are dropped; ties break
        by reference id for deterministic ordering."""
        q_tokens = set(_tokens(query))
        if not q_tokens or not self._refs:
            return []

        tag_filter = set(tags) if tags is not None else None
        candidates = {
            rid: counts for rid, counts in self._tokens.items()
            if tag_filter is None or (set(self._refs[rid].tags) & tag_filter)
        }
        if not candidates:
            return []

        idf = self._idf(q_tokens, candidates)
        scored: list[ScoredReference] = []
        for rid, counts in candidates.items():
            total = sum(counts.values()) or 1
            score = 0.0
            for t in q_tokens:
                tf = counts.get(t, 0)
                if tf:
                    score += (tf / total) * idf[t]
            if score > 0:
                scored.append(ScoredReference(self._refs[rid], round(score, 6)))

        scored.sort(key=lambda s: (-s.score, s.reference.ref_id))
        return scored[:k] if k > 0 else scored

    # ---- internals ----

    def _idf(self, q_tokens: set[str], candidates: dict[str, Counter]) -> dict[str, float]:
        """Smoothed inverse document frequency over the candidate pool, so a term common to
        every reference contributes little and a rare, discriminating term contributes more."""
        n = len(candidates)
        idf: dict[str, float] = {}
        for t in q_tokens:
            df = sum(1 for counts in candidates.values() if t in counts)
            idf[t] = math.log((n + 1) / (df + 1)) + 1.0
        return idf
