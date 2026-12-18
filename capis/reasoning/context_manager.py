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

import shutil
from dataclasses import dataclass, field
from typing import Optional

from capis.common.types import RiskClass


def tool_binary_available(defn) -> bool:
    """True if this tool can actually run on THIS host. A subprocess tool needs its binary on PATH;
    anything else is assumed runnable. This is what lets ONE cross-platform catalog adapt to the
    host — a Windows box hides Linux-only tools (rpcclient, enum4linux), a Linux box shows them — so
    the model is never shown a tool it cannot run and never burns an exploration step on a
    'binary not found'."""
    backend = getattr(defn, "backend", None)
    if getattr(backend, "kind", None) == "subprocess":
        binary = getattr(backend, "binary", None)
        return bool(binary) and shutil.which(binary) is not None
    return True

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

# Importance heuristic for findings (a PRIORITISATION hint, not a vulnerability signature — the
# finding itself still comes only from a tool; this only decides display ordering + a `notable`
# flag so the model pursues leads instead of ignoring them). Severity does most of the work;
# the surface-keyword list is a small, editable set of "worth a closer look" markers that the
# model sees as a hint, never as a verdict.
_NOTABLE_SEVERITIES = {"medium", "high", "critical"}
_SURFACE_HINTS = (
    "api", "swagger", "openapi", "graphql", "login", "signin", "admin", "upload", "backup",
    "config", "debug", "actuator", "token", "jwt", ".git", "env", "setup", "install",
    "register", "password", "secret", "sqli", "sql injection", "idor", "redirect", "xxe",
    "lfi", "rfi", "ssrf", "traversal", "default", "anonymous", "unauth",
)


def _is_notable(vuln_class, severity, detail) -> bool:
    """True if a finding is worth the model's attention: medium+ severity, OR its class/detail
    mentions an exposed surface (an API, login, admin area, backup, etc.). Transparent and
    editable on purpose — adjust _SURFACE_HINTS to tune what gets flagged."""
    if str(severity or "").lower() in _NOTABLE_SEVERITIES:
        return True
    blob = f"{vuln_class or ''} {detail or ''}".lower()
    return any(h in blob for h in _SURFACE_HINTS)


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
    # the actual KG findings (with content + a notability flag), the engagement's action history,
    # and per-service tool coverage — so the model reasons over what was FOUND and what it has
    # ALREADY TRIED, not just counts. Defaulted so older constructions/tests still work.
    findings: tuple = ()
    history: tuple = ()
    service_coverage: tuple = ()


class ContextManager:
    """Builds the model's per-turn context from the registry, KG, RAG store, and queue."""

    def __init__(self, registry, knowledge_graph, reference_store, opportunity_queue, *,
                 coverage=None, config=None, seed_targets=None,
                 phase_risk: Optional[dict] = None,
                 max_references: int = 5, max_opportunities: int = 10,
                 max_findings: int = 30, max_history: int = 60,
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
        self._max_findings = max_findings
        self._max_history = max_history
        self._budget = char_budget
        # PREFLIGHT: which tools can actually run on this host (binary present). Computed once at
        # construction. None = can't introspect the registry (a test fake) -> don't filter.
        self._available = ({t.tool_id for t in registry.all() if tool_binary_available(t)}
                           if hasattr(registry, "all") else None)
        # the orchestrator reports each executed/denied/skipped action here (note_execution), so
        # the model can see what it has already tried and which services remain uncovered.
        self._history: list[dict] = []

    def note_execution(self, *, tool_id: str, target: str, port=None,
                       status: str, facts: int = 0) -> None:
        """Record one resolved action for the model's run-history view. Called by the orchestrator
        after every action (executed OK/error, denied, pending-approval, or dedup-skipped). Kept
        compact; the oldest entries past max_history are dropped."""
        self._history.append({"tool_id": tool_id, "target": target, "port": port,
                              "status": status, "facts": int(facts or 0)})
        if len(self._history) > self._max_history:
            self._history = self._history[-self._max_history:]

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
            findings=tuple(self._findings_view()),
            history=tuple(self._history[-self._max_history:]),
            service_coverage=tuple(self._service_coverage()),
        )

    # ---- pieces ----

    def available_tool_ids(self) -> list:
        """Tool ids whose binary is present on this host (what the model may be shown)."""
        return sorted(self._available) if self._available is not None else []

    def unavailable_tool_ids(self) -> list:
        """Tool ids hidden from the model because their binary is not installed here."""
        if self._available is None or not hasattr(self._registry, "all"):
            return []
        return sorted(t.tool_id for t in self._registry.all() if t.tool_id not in self._available)

    def untried_eligible_tools(self, phase: str) -> list:
        """Available, phase-eligible tools that have NOT yet been run this engagement (by the
        action history). This is what makes phase-draining coverage-aware: a phase is only truly
        'drained' once every applicable installed tool has been tried — not after an arbitrary
        couple of empty results."""
        allowed = self._phase_risk.get(phase, {RiskClass.RECON})
        tools = self._registry.by_risk(set(allowed)) if hasattr(self._registry, "by_risk") else []
        tried = {h.get("tool_id") for h in self._history}
        out = []
        for t in tools:
            if self._available is not None and t.tool_id not in self._available:
                continue
            if t.tool_id in tried:
                continue
            out.append(t.tool_id)
        return out

    def has_untried_eligible(self, phase: str) -> bool:
        """True if at least one installed, phase-eligible tool hasn't been run yet."""
        return bool(self.untried_eligible_tools(phase))

    def _eligible_tools(self, phase: str) -> list:
        allowed = self._phase_risk.get(phase, {RiskClass.RECON})
        tools = self._registry.by_risk(set(allowed)) if hasattr(self._registry, "by_risk") else []
        if self._available is not None:        # PREFLIGHT: hide tools whose binary isn't installed
            tools = [t for t in tools if t.tool_id in self._available]
        return [{
            "tool_id": t.tool_id,
            "risk_class": t.risk_class.value,
            "description": t.description,
            "requires": list(t.requires),
            "produces": list(t.produces),
            "backend": t.backend.kind,
            "guidance": t.guidance,
            "best_for": getattr(t, "best_for", ""),
            "profile": dict(getattr(t, "profile", {}) or {}),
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

    def _findings_view(self) -> list:
        """The actual KG findings with their content and a notability flag, notable-first. This is
        what lets the model DRILL IN: a finding's detail carries the specifics (e.g. a Swagger URL
        at /api-docs/swagger.yaml) it can then target with a follow-up tool."""
        data = self._export()
        out = []
        for f in data.get("findings", []):
            if not isinstance(f, dict):
                continue
            vc, sev, detail = f.get("vuln_class"), f.get("severity"), f.get("detail")
            out.append({
                "subject": f.get("subject_id"),
                "title": f.get("title") or vc,       # readable name for the model
                "vuln_class": vc,
                "severity": sev,
                "notable": _is_notable(vc, sev, detail),
                "detail": (str(detail)[:300] if detail else ""),
            })
        out.sort(key=lambda x: (not x["notable"],))      # notable first; stable otherwise
        return out[: self._max_findings]

    def _service_coverage(self) -> list:
        """For each discovered service, which tools have ALREADY run against it (host:port), from
        the action history. The model uses this to cover every service (SMB/VNC/… not just HTTP)
        and to avoid re-proposing a tool that already ran there."""
        run: dict = {}
        for h in self._history:
            key = (h.get("target"), h.get("port"))
            run.setdefault(key, set()).add(h.get("tool_id"))
        data = self._export()
        cov = []
        for s in data.get("services", []):
            if not isinstance(s, dict):
                continue
            host, port = s.get("host_ip"), s.get("port")
            # host-level runs (port=None, e.g. tcp_scan) count toward every service on that host
            tools = run.get((host, port), set()) | run.get((host, None), set())
            cov.append({
                "host": host, "port": port,
                "service": s.get("product") or s.get("banner") or "unknown",
                "tools_run": sorted(t for t in tools if t),
            })
        return cov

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
        services = [{"host": s.get("host_ip"), "port": s.get("port"), "protocol": s.get("protocol"),
                     "service": s.get("product") or s.get("banner")}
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
