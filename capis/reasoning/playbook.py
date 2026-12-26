"""reasoning/playbook.py — loads the editable engagement PLAYBOOK (playbook.yaml) and renders,
for the current phase and the services discovered so far, the ordered tool chain the model should
work through. The rendered text is injected into the model's prompt each turn (see api_model).

The playbook sequences the model's options; it does not force a tool. The model still chooses the
single next action — this just tells it, per discovered service, which tools fit and in what order,
so it covers the surface instead of looping. It is pure data (playbook.yaml): edit that file to
change strategy, with no code change.
"""
from __future__ import annotations

import os
from functools import lru_cache
from typing import Optional

import yaml

_PLAYBOOK_PATH = os.path.join(os.path.dirname(__file__), "playbook.yaml")


@lru_cache(maxsize=4)
def load_playbook(path: str = _PLAYBOOK_PATH) -> Optional[dict]:
    """Load and cache the playbook. Returns None (so the caller just omits the playbook) if the
    file is missing or malformed — the playbook is guidance, never load-bearing."""
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = yaml.safe_load(fh)
        return data if isinstance(data, dict) else None
    except (OSError, yaml.YAMLError):
        return None


def _categorize(service_name: Optional[str], port, categories: dict) -> str:
    """Map a discovered service to a playbook category by name (substring) first, then port."""
    name = (service_name or "").lower()
    try:
        port_i = int(port) if port is not None else None
    except (TypeError, ValueError):
        port_i = None
    for cat, spec in categories.items():
        if not isinstance(spec, dict):
            continue
        for n in (spec.get("names") or []):
            if n and str(n).lower() in name:
                return cat
        if port_i is not None and port_i in (spec.get("ports") or []):
            return cat
    return "default"


def categorize(service_name: Optional[str], port, playbook: Optional[dict] = None) -> str:
    """Public: map a discovered service to its playbook category (by name, then port)."""
    pb = playbook if playbook is not None else load_playbook()
    return _categorize(service_name, port, (pb or {}).get("service_categories") or {})


def chain_for(category: str, phase: str, playbook: Optional[dict] = None) -> list:
    """Public: the ordered candidate tool_ids for a category + phase (falls back to 'default')."""
    pb = playbook if playbook is not None else load_playbook()
    chains = (pb or {}).get("chains") or {}
    return ((chains.get(category) or {}).get(phase)) or ((chains.get("default") or {}).get(phase)) or []


_PROFILE_FIELDS = (("use_when", "use when"), ("how", "how"),
                   ("strengths", "strengths"), ("limits", "limits"))


def render_playbook(phase: str, discovered_services: list, in_scope_targets: list,
                    playbook: Optional[dict] = None, ledger=None, best_for: Optional[dict] = None,
                    profiles: Optional[dict] = None, available: Optional[set] = None) -> str:
    """Render the per-service tool guidance for this phase.

    recon (or nothing discovered yet): the recon guidance + in-scope hosts.
    enumeration/exploit: for each discovered service, the candidate tools for its category —
      * with a ledger: RANKED by learned effectiveness and annotated with each tool's `best_for`
        hint and its learned stats ("avg 2.4 findings over 5 runs"), so the model sees what has
        actually worked on this kind of target and why each tool fits;
      * without a ledger: the plain ordered chain.
    Returns '' when there is nothing to show."""
    pb = playbook if playbook is not None else load_playbook()
    if not pb:
        return ""

    phase = (phase or "").lower()
    best_for = best_for or {}
    profiles = profiles or {}
    lines: list[str] = []

    if phase == "recon" or not discovered_services:
        steps = pb.get("recon") or []
        if phase == "recon" and steps:
            lines.append(f"PLAYBOOK — phase '{phase}':")
            lines += [f"  - {s}" for s in steps]
            if in_scope_targets:
                lines.append("  In-scope hosts to cover: " + ", ".join(str(t) for t in in_scope_targets))
            return "\n".join(lines)
        if not discovered_services:
            return ""  # enumeration/exploit with nothing discovered yet — nothing to sequence

    categories = pb.get("service_categories") or {}
    chains = pb.get("chains") or {}
    header = ("RECOMMENDED TOOLS per discovered service for phase '%s' — ranked by what has "
              "actually worked on this kind of target; pick the best-fitting tool you have NOT "
              "yet run (you may pick any eligible tool, this is guidance):" % phase) if ledger \
        else ("PLAYBOOK — phase '%s': CANDIDATE tools per service (priority hint, not a required "
              "order — pick the best-fitting one you have not run, or follow a finding):" % phase)
    lines.append(header)

    for svc in discovered_services:
        if not isinstance(svc, dict):
            continue
        host, port = svc.get("host"), svc.get("port")
        cat = _categorize(svc.get("service"), port, categories)
        chain = ((chains.get(cat) or {}).get(phase)) or ((chains.get("default") or {}).get(phase)) or []
        if available is not None:              # hide tools whose binary isn't installed on this host
            chain = [t for t in chain if t in available]
        endpoint = f"{host}:{port}" if port is not None else str(host)

        if ledger is not None:
            from capis.learning.ledger import service_context
            ctx = service_context(cat, svc.get("service"))
            lines.append(f"  {endpoint}  [{ctx}]:")
            if not chain:
                lines.append("      (no tools for this service in this phase; skip)")
            for row in ledger.rank(ctx, chain):
                tid = row["tool_id"]
                hint = (best_for.get(tid) or "").strip()
                stat = ledger.annotate(tid, ctx)
                prefix = f"{hint} | " if hint else ""
                lines.append(f"      {tid:<13} — {prefix}{stat}")
                prof = profiles.get(tid) or {}
                for key, label in _PROFILE_FIELDS:
                    val = (prof.get(key) or "").strip()
                    if val:
                        lines.append(f"          {label}: {val}")
        else:
            label = cat if not svc.get("service") else f"{svc.get('service')} -> {cat}"
            tools = ", ".join(chain) if chain else "(no tools for this service in this phase; skip)"
            lines.append(f"  {endpoint} [{label}] candidates: {tools}")

    rules = pb.get("rules") or []
    if rules:
        lines.append("Rules:")
        lines += [f"  - {r}" for r in rules]
    return "\n".join(lines)
