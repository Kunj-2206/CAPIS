"""reasoning/context_manager.py — assembles what the hosted model sees each turn.

The hosted model decides WHAT to try; this decides what it gets to look at. For a given
phase the context manager gathers, from components it holds references to (wired at
construction):

  * eligible tools — only the tools whose risk class is surfaced for this phase (the gateway
    still governs every call; this just scopes what the model is shown);
  * the current KG state slice (a light snapshot — counts, not the whole graph);
  * retrieved references — grounding material from the RAG store, queried from the phase and
    the fact kinds currently known;
  * validated opportunities — the top of the opportunity queue, ranked;
  * coverage gaps — diagnostic only, when a coverage tracker is wired.

It fits a (character-approximate) budget: when the assembled view is too large it drops the
least-relevant references first, then the lowest-ranked opportunities, and flags ``truncated``.
The orchestrator tells it only the phase. It reads; it proposes nothing and executes nothing —
that separation (model proposes, gateway disposes) is the whole point of the control plane.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

from capis.common.types import RiskClass

_SNAPSHOT_KINDS = {"hosts": "host", "services": "service", "identities": "identity",
                   "credentials": "credential", "accesses": "access", "findings": "finding"}

# which risk classes to SURFACE for each phase (the gateway still governs each call).
# Unknown phases fall back to recon only — fail safe (show the least).
_DEFAULT_PHASE_RISK: dict[str, set] = {
    "recon": {RiskClass.RECON},
    "enumeration": {RiskClass.RECON, RiskClass.ENUMERATION},
    "exploit": {RiskClass.RECON, RiskClass.ENUMERATION, RiskClass.EXPLOIT},
    "post_exploitation": {RiskClass.RECON, RiskClass.ENUMERATION,
                          RiskClass.EXPLOIT, RiskClass.POST_EXPLOITATION},
}


@dataclass(frozen=True)
class AssembledContext:
    """The per-turn view handed to the hosted model."""
    phase: str
    eligible_tools: tuple
    state: dict
    references: tuple
    opportunities: tuple
    coverage: Optional[dict]
    truncated: bool
    targets: dict = field(default_factory=dict)


class ContextManager:
    """Builds the model's per-turn context from the registry, KG, RAG store, and queue."""

    def __init__(self, registry, knowledge_graph, reference_store, opportunity_queue, *,
                 coverage=None, config=None, seed_targets=None,
                 phase_risk: Optional[dict] = None,
                 max_references: int = 5, max_opportunities: int = 10,
                 char_budget: int = 8000):
        self._registry = registry
        self._kg = knowledge_graph
        self._refs = reference_store
        self._queue = opportunity_queue
        self._coverage = coverage
        self._config = config                 # EngagementConfig: surfaces the authorized allowlist
        self._seed_targets = list(seed_targets or [])   # concrete targets to begin from
        self._phase_risk = phase_risk or _DEFAULT_PHASE_RISK
        self._max_refs = max_references
        self._max_opps = max_opportunities
        self._budget = char_budget

    def assemble(self, phase: str) -> AssembledContext:
        state = self._kg.snapshot() if hasattr(self._kg, "snapshot") else {}
        present = sorted(kind for key, kind in _SNAPSHOT_KINDS.items() if state.get(key, 0))

        tools = self._eligible_tools(phase)
        references = self._retrieve(phase, present)
        opportunities = self._opportunities(phase)
        references, opportunities, truncated = self._fit(references, opportunities)

        return AssembledContext(
            phase=phase,
            eligible_tools=tuple(tools),
            state=state,
            references=tuple(references),
            opportunities=tuple(opportunities),
            coverage=self._coverage_view(phase),
            truncated=truncated,
            targets=self._targets(),
        )

    # ---- pieces ----

    def _eligible_tools(self, phase: str) -> list:
        allowed = self._phase_risk.get(phase, {RiskClass.RECON})
        tools = self._registry.by_risk(set(allowed)) if hasattr(self._registry, "by_risk") else []
        return [{
            "tool_id": t.tool_id,
            "risk_class": t.risk_class.value,
            "description": t.description,
            "requires": list(t.requires),
            "produces": list(t.produces),
            "backend": t.backend.kind,
            "guidance": t.guidance,
        } for t in sorted(tools, key=lambda t: t.tool_id)]

    def _retrieve(self, phase: str, present: list) -> list:
        if self._refs is None or not hasattr(self._refs, "retrieve"):
            return []
        # ground the query in actual observed terms (service products, finding classes),
        # not just fact-kind names, so retrieval matches real technique material
        terms = [phase, *self._state_terms(), *present]
        query = " ".join(dict.fromkeys(t for t in terms if t)).strip()
        if not query:
            return []
        hits = self._refs.retrieve(query, k=self._max_refs)
        return [{
            "ref_id": h.reference.ref_id,
            "source": h.reference.source,
            "text": h.reference.text,
            "score": h.score,
        } for h in hits]

    def _opportunities(self, phase: str) -> list:
        if self._queue is None or not hasattr(self._queue, "all"):
            return []
        out = []
        for opp in self._queue.all()[:self._max_opps]:
            chain = getattr(opp, "chain", None)
            out.append({
                "key": getattr(opp, "key", None),
                "steps": list(getattr(chain, "steps", ())),
                "score": float(getattr(opp, "score", 0.0)),
                "goal_reached": sorted(getattr(chain, "goal_reached", frozenset())),
            })
        return out

    def _state_terms(self) -> list:
        """Observed content terms from the KG (service products/banners, finding classes),
        used to make retrieval relevant to what is actually known."""
        export = getattr(self._kg, "export", None)
        if not callable(export):
            return []
        data = export() or {}
        terms: list = []
        for svc in data.get("services", []):
            if isinstance(svc, dict):
                terms += [str(svc[k]) for k in ("product", "banner") if svc.get(k)]
        for finding in data.get("findings", []):
            if isinstance(finding, dict) and finding.get("vuln_class"):
                terms.append(str(finding["vuln_class"]))
        return terms

    def _targets(self) -> dict:
        """The concrete targets the model may act on: the authorized scope (seed targets + the
        engagement allowlist) and the hosts/services discovered so far. Without this the model
        sees only counts and can never name a target to scan — so it drains every phase."""
        in_scope = list(self._seed_targets)
        cfg = self._config
        if cfg is not None and hasattr(cfg, "allowlist"):
            for entry in cfg.allowlist:
                value = getattr(entry, "value", None)
                if value and value not in in_scope:
                    in_scope.append(value)
        data = self._export()
        hosts = [h.get("ip") for h in data.get("hosts", []) if isinstance(h, dict) and h.get("ip")]
        services = [{"host": s.get("host_ip"), "port": s.get("port"), "protocol": s.get("protocol")}
                    for s in data.get("services", []) if isinstance(s, dict)]
        return {"in_scope": in_scope, "discovered_hosts": hosts, "discovered_services": services}

    def _export(self) -> dict:
        export = getattr(self._kg, "export", None)
        return (export() or {}) if callable(export) else {}

    def _coverage_view(self, phase: str) -> Optional[dict]:
        if self._coverage is None:
            return None
        return {
            "fraction": float(self._coverage.fraction()),
            "has_unexplored": bool(self._coverage.has_unexplored(phase)),
        }

    def _fit(self, references: list, opportunities: list) -> tuple:
        """Trim to the character budget: least-relevant references first, then lowest-ranked
        opportunities (both arrive ranked). Flags whether anything was dropped."""
        truncated = False

        def size() -> int:
            return (sum(len(r.get("text", "")) for r in references)
                    + sum(len(str(o.get("steps", ""))) for o in opportunities))

        while size() > self._budget and (references or opportunities):
            truncated = True
            if references:
                references.pop()
            else:
                opportunities.pop()
        return references, opportunities, truncated
