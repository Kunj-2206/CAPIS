"""state/coverage.py — the coverage diagnostic over the knowledge graph.

Tracks how much of the discovered surface has been followed up. It is DIAGNOSTIC ONLY —
``fraction`` is reported, never used to stop or continue, and ``has_unexplored`` is a soft
hint for phase advancement, never a gate. The authoritative "phase drained" signal is the
model running out of new actions; this only colours the picture.

It reads the KG and computes:
  * ``fraction`` (0..1) — explored surface units over total. A host counts as explored once
    it has a service; a service once its host or itself carries a finding.
  * ``has_unexplored(phase)`` — a per-phase hint: recon has work while hosts lack services,
    enumeration while services lack findings, exploit while findings exist but no access was
    gained, post-exploitation once any access exists.

``update()`` recomputes and caches; the readers compute on demand if never updated. Nothing
here gates the engagement, and nothing relies on vulnerability signatures — only on the
facts actually in the graph.
"""
from __future__ import annotations

from typing import Optional

from capis.state.knowledge_graph import KnowledgeGraph


class Coverage:
    """A read-only diagnostic over the KG. Never a gate."""

    def __init__(self, knowledge_graph):
        self._kg = knowledge_graph
        self._metrics: Optional[dict] = None

    def update(self) -> None:
        self._metrics = self._compute()

    def fraction(self) -> float:
        return float(self._ensure()["fraction"])

    def has_unexplored(self, phase: str) -> bool:
        return bool(self._ensure()["unexplored"].get(phase, False))

    # ---- internals ----

    def _ensure(self) -> dict:
        if self._metrics is None:
            self._metrics = self._compute()
        return self._metrics

    def _compute(self) -> dict:
        export = getattr(self._kg, "export", None)
        data = export() if callable(export) else {}
        hosts = [h for h in (data.get("hosts") or []) if isinstance(h, dict)]
        services = [s for s in (data.get("services") or []) if isinstance(s, dict)]
        findings = [f for f in (data.get("findings") or []) if isinstance(f, dict)]
        accesses = [a for a in (data.get("accesses") or []) if isinstance(a, dict)]

        host_ips = [h.get("ip") for h in hosts]
        svc_hosts = {s.get("host_ip") for s in services}
        finding_subjects = {f.get("subject_id") for f in findings}

        explored_hosts = sum(1 for ip in host_ips if ip in svc_hosts)
        explored_services = 0
        for s in services:
            ip, port = s.get("host_ip"), s.get("port")
            proto = s.get("protocol", "tcp")
            sid = KnowledgeGraph.service_node_id(ip, port, proto)
            hid = KnowledgeGraph.host_node_id(ip)
            if sid in finding_subjects or hid in finding_subjects:
                explored_services += 1

        total = len(host_ips) + len(services)
        explored = explored_hosts + explored_services
        fraction = round(explored / total, 4) if total else 0.0

        unexplored = {
            "recon": (len(host_ips) == 0) or any(ip not in svc_hosts for ip in host_ips),
            "enumeration": explored_services < len(services),
            "exploit": len(findings) > 0 and len(accesses) == 0,
            "post_exploitation": len(accesses) > 0,
        }
        return {"fraction": fraction, "explored": explored, "total": total,
                "unexplored": unexplored}
