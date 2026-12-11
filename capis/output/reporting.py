"""output/reporting.py — the Reporting Engine: the engagement deliverable.

This is the point of the whole exercise: turn the canonical state (the knowledge graph)
and the decision trail (the audit log) into a findings report an operator can act on —
what was in scope, what was discovered, what it unlocked, and what to do about it.

It satisfies the orchestrator's ``Reporting`` seam — ``generate(ctx: ReportContext) ->
dict`` — triggered on termination (always, even on a kill-switch halt).

Two principles, straight from the engagement rules:
  * NOTHING INVENTED. Every finding traces to a fact already in the knowledge graph. The
    engine never adds a vulnerability the state didn't show.
  * UNCERTAINTY IS LABELLED. Coverage is reported as a diagnostic estimate, never as proof
    of completeness; remediation is principle-based guidance tied to observed behaviour,
    not signature-matched CVE claims (the platform does not use predefined vulnerability
    signatures, and KG findings are behavioural by construction).

Wiring. The orchestrator hands ``ctx.kg`` as the KG *snapshot* (flat counts) — enough for
the header. The detailed findings and impact come from the full ``KnowledgeGraph.export()``,
so the engine optionally holds a reference to the live graph, wired at construction (the
same way the context manager holds its refs). An audit log, also optional, lets the report
fold in a decision summary and a tamper-evidence attestation. Given neither, the engine
still produces a valid report from the ReportContext alone.

Secrets never appear here: KG credentials are vault *references*, so the deliverable lists
captured credentials by reference, never by value.
"""
from __future__ import annotations

from typing import Any, Optional

from capis.engagement.seams import ReportContext

_COUNT_KEYS = ("hosts", "services", "identities", "credentials", "accesses", "findings")


class ReportingEngine:
    """Produces the engagement deliverable from the KG (+ optional audit log)."""

    def __init__(self, knowledge_graph: Optional[Any] = None,
                 audit_log: Optional[Any] = None):
        # Duck-typed: ``knowledge_graph`` exposes export(); ``audit_log`` exposes
        # summary()/verify_integrity(). Both optional so the engine degrades gracefully.
        self._kg = knowledge_graph
        self._audit = audit_log

    # ---- the seam ----

    def generate(self, ctx: ReportContext) -> dict:
        header = ctx.kg if isinstance(ctx.kg, dict) else {}
        export = self._export()
        report: dict = {
            "engagement_id": ctx.engagement_id,
            "summary": self._summary(ctx, header),
            "termination": {
                "outcome": ctx.outcome,
                "detail": ctx.outcome_detail,
                "turns": ctx.turns,
                "final_phase": ctx.phase,
                "kill_switch": ctx.kill_switch,
            },
            "budget": ctx.budget,
            "findings": self._findings(export),
            "impact": self._impact(export),
            "opportunities": ctx.opportunities,
            "coverage": {
                "explored_fraction": ctx.coverage_diagnostic,
                "note": ("DIAGNOSTIC ONLY — an estimate of the surface explored, not a "
                         "guarantee that the target is fully assessed."),
            },
            "remediation": self._remediation(export),
            "evidence": {"lifecycle": ctx.lifecycle, "turns": ctx.turns},
            "detail_available": export is not None,
        }
        trail = self._decision_trail()
        if trail is not None:
            report["decision_trail"] = trail
        return report

    # ---- sections ----

    def _summary(self, ctx: ReportContext, header: dict) -> dict:
        out = {"outcome": ctx.outcome, "turns": ctx.turns}
        for key in _COUNT_KEYS:
            out[key] = int(header.get(key, 0) or 0)
        return out

    def _findings(self, export: Optional[dict]) -> list[dict]:
        """KG findings surfaced verbatim — no synthesis, no invention. KG findings are
        behavioural (``vuln_class``), never signature/CVE matches."""
        if not export:
            return []
        out = []
        for f in export.get("findings", []):
            if not isinstance(f, dict):
                continue
            out.append({
                "subject": f.get("subject_id"),
                "vuln_class": f.get("vuln_class"),
                "severity": f.get("severity") or "unlabeled",
                "detail": f.get("detail") or "",
            })
        return out

    def _impact(self, export: Optional[dict]) -> dict:
        """What was reached: access footholds, and captured credentials BY REFERENCE."""
        if not export:
            return {"accesses": [], "credentials": []}
        accesses = [
            {"host": a.get("host_ip"), "level": a.get("level"),
             "via_identity": a.get("via_identity")}
            for a in export.get("accesses", []) if isinstance(a, dict)
        ]
        credentials = [
            {"ref": c.get("ref"), "kind": c.get("kind"),
             "source": c.get("source"), "identity": c.get("identity")}
            for c in export.get("credentials", []) if isinstance(c, dict)
        ]
        return {"accesses": accesses, "credentials": credentials}

    def _remediation(self, export: Optional[dict]) -> list[dict]:
        """Principle-based guidance tied to what was actually found — one entry per finding,
        explicitly labelled suggested, never a signature/CVE prescription."""
        if not export:
            return []
        rec = []
        for f in export.get("findings", []):
            if not isinstance(f, dict):
                continue
            subject = f.get("subject_id") or "the subject"
            vclass = f.get("vuln_class") or "the observed weakness"
            rec.append({
                "for": subject,
                "class": f.get("vuln_class"),
                "guidance": (f"Reduce the exposure behind '{vclass}' on {subject}; "
                             f"validate against the captured evidence before acting."),
                "basis": "suggested — derived from observed state, not a signature match",
            })
        return rec

    def _decision_trail(self) -> Optional[dict]:
        if self._audit is None:
            return None
        trail: dict = {}
        summary = getattr(self._audit, "summary", None)
        if callable(summary):
            trail["summary"] = summary()
        verify = getattr(self._audit, "verify_integrity", None)
        if callable(verify):
            trail["integrity_ok"] = bool(verify())
        return trail or None

    # ---- internals ----

    def _export(self) -> Optional[dict]:
        if self._kg is None:
            return None
        export = getattr(self._kg, "export", None)
        return export() if callable(export) else None
