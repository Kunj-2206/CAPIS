"""state/planner.py — the symbolic attack planner.

Deterministic graph search over capability pre/post-conditions. Given the current knowledge
graph (what facts are already known) and the tool registry (each tool's ``requires`` /
``produces`` fact kinds), it finds multi-step chains that make forward progress toward
high-impact facts, and ranks them by impact x confidence. It reads state and capabilities
and proposes chains; it runs nothing. The verifier grounds its output in real KG evidence.

How it searches (forward chaining to a fixpoint over fact kinds):
  * the start state is the set of fact kinds the KG already holds;
  * a tool is applicable when its ``requires`` are all present; it is only taken when it
    ``produces`` at least one NEW fact kind (no-progress steps are skipped, which also bounds
    the search — the fact-kind universe is small and finite);
  * whenever a step first unlocks a GOAL fact kind (by default access / credential / finding),
    the path that reached it is emitted as a candidate chain.

Ranking (a transparent heuristic, not a signature):
  * impact  = sum of impact weights of the fact kinds the chain newly produces;
  * confidence = 0.9 ** (steps - 1) — every extra step is one more thing that can fail;
  * score = impact x confidence, sorted descending, ties broken by shorter chain then tool id,
    so the same state + registry always yields the same ranked list.

Nothing here relies on predefined vulnerability signatures: it reasons only over the declared
pre/post-conditions of the tools actually in the registry and the facts actually in the KG.
"""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from typing import Iterable, Optional

# how much each fact kind is "worth" when a chain unlocks it (access/credential highest)
_IMPACT = {"host": 1, "service": 2, "identity": 2, "finding": 3, "credential": 4, "access": 5}
_DEFAULT_GOALS = frozenset({"access", "credential", "finding"})
# KG snapshot count key -> fact kind
_SNAPSHOT_KINDS = {"hosts": "host", "services": "service", "identities": "identity",
                   "credentials": "credential", "accesses": "access", "findings": "finding"}


@dataclass(frozen=True)
class AttackChain:
    """One candidate attack path: an ordered tool sequence and what it unlocks."""
    steps: tuple[str, ...]            # tool_ids in order
    produces: frozenset[str]          # fact kinds the chain newly adds to the start state
    goal_reached: frozenset[str]      # the goal fact kinds among them
    impact: float
    confidence: float
    score: float


class Planner:
    """Deterministic planner over the KG + tool registry. Reads; never executes."""

    def __init__(self, knowledge_graph, registry, *,
                 goals: Optional[Iterable[str]] = None,
                 max_depth: int = 6, max_chains: int = 50):
        self._kg = knowledge_graph
        self._registry = registry
        self._goals = frozenset(goals) if goals is not None else _DEFAULT_GOALS
        self._max_depth = max_depth
        self._max_chains = max_chains

    def plan(self):
        """Return candidate attack chains, ranked by score (descending)."""
        start = frozenset(self._current_kinds())
        tools = sorted(self._registry.all(), key=lambda t: t.tool_id)   # deterministic order

        shortest: dict[frozenset, tuple[str, ...]] = {start: ()}
        queue: deque[frozenset] = deque([start])
        chains: list[AttackChain] = []
        seen_paths: set[tuple[str, ...]] = set()

        while queue:
            avail = queue.popleft()
            if len(shortest[avail]) >= self._max_depth:
                continue
            for tool in tools:
                requires = {r.split(":", 1)[0] for r in tool.requires}
                if not requires <= avail:                   # preconditions unmet
                    continue
                produces = {p.split(":", 1)[0] for p in tool.produces}
                if produces <= avail:                       # adds nothing new -> no progress
                    continue
                steps = shortest[avail] + (tool.tool_id,)
                nxt = frozenset(avail | produces)

                newly_goal = (produces & self._goals) - avail
                if newly_goal and steps not in seen_paths:
                    seen_paths.add(steps)
                    chains.append(self._chain(steps, nxt, start, newly_goal))

                if nxt not in shortest:                     # first (shortest) way to this state
                    shortest[nxt] = steps
                    queue.append(nxt)

        chains.sort(key=lambda c: (-c.score, len(c.steps), c.steps))
        return chains[:self._max_chains]

    # ---- internals ----

    def _current_kinds(self) -> set[str]:
        """Fact kinds already present in the KG (a kind counts when it has >= 1 node)."""
        snap = self._kg.snapshot() if hasattr(self._kg, "snapshot") else {}
        return {kind for key, kind in _SNAPSHOT_KINDS.items() if snap.get(key, 0)}

    def _chain(self, steps: tuple[str, ...], final: frozenset, start: frozenset,
               newly_goal: set) -> AttackChain:
        produced = set(final) - set(start)
        goals_hit = frozenset(newly_goal)                 # the goal(s) this chain's last step unlocks
        impact = float(sum(_IMPACT.get(k, 1) for k in goals_hit))
        confidence = round(0.9 ** (len(steps) - 1), 4)
        return AttackChain(
            steps=steps,
            produces=frozenset(produced),
            goal_reached=goals_hit,
            impact=impact,
            confidence=confidence,
            score=round(impact * confidence, 4),
        )
