"""state/opportunity_queue.py — holds verified opportunities awaiting exploitation.

The verifier feeds this queue; the orchestrator reads it as part of the per-turn progress
signal. It is a deduplicating store keyed by each opportunity's stable key (its chain's step
sequence), so the same opportunity offered twice is counted once.

  * ``add_many`` returns how many were GENUINELY NEW (duplicates dropped) — the orchestrator
    reads that count as progress for the turn.
  * ``pending(phase)`` counts eligible opportunities, optionally for one phase, so the
    stop-gate can tell whether real work remains.
  * ``counts`` is a diagnostic snapshot (pending, unique added, duplicates dropped).

Opportunities are read back ranked by score (highest first). The queue is deterministic and
holds only metadata; it reaches no target.
"""
from __future__ import annotations

from typing import Optional, Sequence


def _key_of(opp) -> str:
    """A stable dedup key for an opportunity (duck-typed so the queue stays generic)."""
    key = getattr(opp, "key", None)
    if key:
        return str(key)
    chain = getattr(opp, "chain", None)
    steps = getattr(chain, "steps", None)
    return "->".join(steps) if steps else repr(opp)


class OpportunityQueue:
    """A deduplicating store of verified opportunities."""

    def __init__(self) -> None:
        self._items: dict[str, object] = {}
        self._offered = 0
        self._duplicates = 0

    def add_many(self, opportunities: Sequence[object]) -> int:
        """Add verified opportunities; return how many were genuinely new."""
        new = 0
        for opp in opportunities:
            self._offered += 1
            key = _key_of(opp)
            if key in self._items:
                self._duplicates += 1
                continue
            self._items[key] = opp
            new += 1
        return new

    def pending(self, phase: Optional[str] = None) -> int:
        """Count eligible opportunities, optionally only those tagged with ``phase``."""
        if phase is None:
            return len(self._items)
        return sum(1 for o in self._items.values() if getattr(o, "phase", None) == phase)

    def counts(self) -> dict:
        return {"pending": len(self._items),
                "unique_added": len(self._items),
                "offered": self._offered,
                "duplicates": self._duplicates}

    def all(self) -> list:
        """Opportunities ranked by score, highest first (ties keep insertion order)."""
        return sorted(self._items.values(),
                      key=lambda o: -float(getattr(o, "score", 0.0)))

    def __len__(self) -> int:
        return len(self._items)

    def __bool__(self) -> bool:
        # A wired queue is always truthy, even when empty: the orchestrator checks
        # ``if self.opportunity_queue`` to mean "is this seam present", not "is it non-empty".
        return True
