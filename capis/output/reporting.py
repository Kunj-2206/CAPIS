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

    def render(self, ctx: ReportContext) -> str:
        """Generate the report and render it as a readable exploration report (markdown)."""
        return render_markdown(self.generate(ctx))


def _pct(value) -> str:
    try:
        return f"{float(value) * 100:.0f}%"
    except (TypeError, ValueError):
        return "n/a"


def _phase(value) -> str:
    if isinstance(value, dict):
        return str(value.get("current", value))
    return str(value)


def render_markdown(report: dict) -> str:
    """Render a report dict (from ``ReportingEngine.generate``) as a readable exploration
    report in Markdown. Pure formatting — invents nothing not already in the report."""
    s = report.get("summary", {}) or {}
    term = report.get("termination", {}) or {}
    cov = report.get("coverage", {}) or {}
    budget = report.get("budget", {}) or {}
    out: list[str] = []

    out.append(f"# Exploration Report — {report.get('engagement_id', '(unknown)')}")
    out.append("")
    out.append(f"- **Outcome:** {term.get('outcome', '?')} — {term.get('detail', '')}")
    out.append(f"- **Turns:** {term.get('turns', '?')} · **Final phase:** {_phase(term.get('final_phase'))}")
    out.append(f"- **Coverage (diagnostic):** {_pct(cov.get('explored_fraction'))} — "
               f"_{cov.get('note', '')}_")
    ks = term.get("kill_switch")
    if isinstance(ks, dict) and ks.get("event") == "kill_switch_tripped":
        out.append(f"- **Kill switch:** tripped — {ks.get('reason', '')}")
    out.append("")

    out.append("## Discovered state")
    for k in ("hosts", "services", "identities", "credentials", "accesses", "findings"):
        out.append(f"- {k.capitalize()}: {s.get(k, 0)}")
    out.append("")

    out.append("## Budget")
    out.append(f"- Actions: {budget.get('actions_used', '?')} / {budget.get('actions_budget', '?')}")
    out.append(f"- Exploit actions: {budget.get('exploit_actions_used', '?')} / "
               f"{budget.get('exploit_actions_budget', '?')}")
    out.append(f"- Time: {budget.get('elapsed_minutes', '?')} / "
               f"{budget.get('duration_budget_minutes', '?')} min")
    out.append("")

    out.append("## Findings")
    findings = report.get("findings", []) or []
    if findings:
        out.append("")
        out.append("| Subject | Class | Severity | Detail |")
        out.append("|---|---|---|---|")
        for f in findings:
            out.append(f"| {f.get('subject', '')} | {f.get('vuln_class', '')} | "
                       f"{f.get('severity', '')} | {f.get('detail', '')} |")
    else:
        out.append("_No findings recorded._")
    out.append("")

    out.append("## Impact")
    impact = report.get("impact", {}) or {}
    accesses = impact.get("accesses", []) or []
    credentials = impact.get("credentials", []) or []
    for a in accesses:
        out.append(f"- Access on {a.get('host')} ({a.get('level')}) via {a.get('via_identity')}")
    for c in credentials:
        out.append(f"- Credential `{c.get('ref')}` ({c.get('kind')}) from {c.get('source')}")
    if not accesses and not credentials:
        out.append("_No access or credentials captured._")
    out.append("")

    out.append("## Opportunities (unpursued)")
    opp = report.get("opportunities", {}) or {}
    if isinstance(opp, dict) and opp:
        out.append(f"- Pending: {opp.get('pending', 0)} · unique: {opp.get('unique_added', 0)} · "
                   f"duplicates dropped: {opp.get('duplicates', 0)}")
    else:
        out.append("_None queued._")
    out.append("")

    out.append("## Remediation (suggested)")
    remediation = report.get("remediation", []) or []
    if remediation:
        for r in remediation:
            out.append(f"- **{r.get('for', '')}** — {r.get('guidance', '')} _({r.get('basis', '')})_")
    else:
        out.append("_No remediation items._")
    out.append("")

    trail = report.get("decision_trail")
    if trail:
        summ = trail.get("summary", {}) or {}
        out.append("## Decision trail")
        out.append(f"- Audit events: {summ.get('total', '?')} · integrity verified: "
                   f"{trail.get('integrity_ok')}")
        if summ.get("by_event"):
            out.append(f"- By event: {summ['by_event']}")
        out.append("")

    evidence = report.get("evidence", {}) or {}
    lifecycle = evidence.get("lifecycle", []) if isinstance(evidence, dict) else []
    if lifecycle:
        out.append("## Timeline")
        for e in lifecycle:
            out.append(f"- turn {e.get('turn')} [{e.get('phase')}] **{e.get('kind')}**: "
                       f"{e.get('detail', '')}")
        out.append("")

    out.append("---")
    out.append("_Generated by the CAPIS reporting component._")
    return "\n".join(out)
