"""state/verifier.py — grounds the planner's candidate chains in real evidence.

The planner reasons over fact KINDS and can over-produce: stale chains (the KG moved on),
duplicates, or — if a chain came from somewhere other than the planner — sequences that do
not actually chain. The verifier is the check between "proposed" and "worth queueing": it
re-derives each chain independently against the CURRENT knowledge graph and the registry,
and keeps only the ones that hold up.

It drops a chain that is:
  * ungrounded / inconsistent — replaying its steps against the current KG, some step's
    ``requires`` are not satisfied by what is known plus what earlier steps produce (this also
    catches an unknown tool_id); the verifier trusts the planner for nothing and re-checks.
  * out of scope — only applies when a chain is bound to a concrete target; the scope
    enforcer (if wired) must allow it. The planner's chains are target-agnostic, so this is a
    no-op for them and a guard for anything richer fed in later.
  * a duplicate — the same step sequence seen earlier in the batch.

Survivors become ``Opportunity`` objects (a validated chain + a stable key) for the queue.
The verifier reads state and capabilities; it executes nothing.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Optional, Sequence

from capis.state.planner import AttackChain

_SNAPSHOT_KINDS = {"hosts": "host", "services": "service", "identities": "identity",
                   "credentials": "credential", "accesses": "access", "findings": "finding"}


@dataclass(frozen=True)
class Opportunity:
    """A verified, queue-ready attack chain."""
    chain: AttackChain
    key: str                        # stable dedup key = the step sequence
    phase: Optional[str] = None

    @property
    def score(self) -> float:
        return float(getattr(self.chain, "score", 0.0))


class Verifier:
    """Grounds candidate chains against the current KG + registry. Reads; never executes."""

    def __init__(self, knowledge_graph, registry, *, scope=None):
        self._kg = knowledge_graph
        self._registry = registry
        self._scope = scope          # optional ScopeEnforcer; used only for target-bound chains

    def verify(self, chains: Sequence[AttackChain]) -> list[Opportunity]:
        current = self._current_kinds()
        out: list[Opportunity] = []
        seen: set[str] = set()
        for ch in chains:
            if not self._feasible(ch, current):
                continue
            if not self._in_scope(ch):
                continue
            key = "->".join(ch.steps)
            if key in seen:
                continue
            seen.add(key)
            out.append(Opportunity(chain=ch, key=key))
        return out

    # ---- internals ----

    def _feasible(self, chain: AttackChain, current: set) -> bool:
        """Replay the chain's steps against the CURRENT KG + registry; every step's
        preconditions must be met in sequence. Independent of the planner."""
        avail = set(current)
        for tool_id in chain.steps:
            defn = self._registry.get(tool_id)
            if defn is None:                                   # unknown tool -> ungrounded
                return False
            requires = {r.split(":", 1)[0] for r in defn.requires}
            if not requires <= avail:                          # precondition unmet in order
                return False
            avail |= {p.split(":", 1)[0] for p in defn.produces}
        return True

    def _in_scope(self, chain: AttackChain) -> bool:
        target = getattr(chain, "target", None)                # planner chains have none
        if target is None or self._scope is None:
            return True
        decision = self._scope.check(target)
        return bool(getattr(decision, "allowed", False))

    def _current_kinds(self) -> set:
        snap = self._kg.snapshot() if hasattr(self._kg, "snapshot") else {}
        return {kind for key, kind in _SNAPSHOT_KINDS.items() if snap.get(key, 0)}
