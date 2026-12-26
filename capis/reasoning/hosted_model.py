"""reasoning/hosted_model.py — the hosted-model decider (the model proposes).

Takes an ``AssembledContext``, asks a hosted model (Claude / OpenAI) to choose ONE next
action, and returns it as a ``ProposedAction`` — or ``None`` when the model has nothing new to
propose (the orchestrator's "phase drained" signal). The model only proposes; the policy
gateway disposes.

The live API call is INJECTED as ``complete`` — operator-supplied. This module owns the
governance-shaped parts, not the network call:

  * it builds the request from the assembled context (eligible tools, state, references,
    opportunities) — a structured dict the operator's ``complete`` turns into a prompt;
  * it parses the reply into a proposal;
  * it REFUSES any proposal naming a tool that is not eligible in the assembled context — a
    belt-and-suspenders guard at the reasoning boundary (the gateway would also deny it), so
    the model cannot reach outside the tools the context deliberately surfaced.

No live model is called from this package. ``ScriptedModel`` is a deterministic stand-in
(propose queued actions, then ``None``) for wiring the orchestrator and for tests.
"""
from __future__ import annotations

import json
from typing import Any, Callable, Optional

from capis.common.types import ProposedAction

# operator-supplied: a request dict -> the model's reply (a dict, a JSON string, or None/"done")
Complete = Callable[[dict], Any]


class HostedModelDecider:
    """Turns assembled context into at most one governed proposal, via an injected model call."""

    def __init__(self, complete: Complete,
                 parse: Optional[Callable[[Any], Optional[dict]]] = None):
        self._complete = complete
        self._parse = parse or _default_parse

    def propose(self, context) -> Optional[ProposedAction]:
        reply = self._complete(self._build_request(context))
        proposal = self._parse(reply)
        if not proposal:                                   # None / {} / "done" -> drained
            return None
        tool_id = proposal.get("tool_id")
        if not tool_id or tool_id not in self._eligible_ids(context):
            return None                                    # refuse ineligible / out-of-catalog
        return ProposedAction(
            tool_id=tool_id,
            target=str(proposal.get("target", "")),
            port=_as_int(proposal.get("port")),
            arguments=dict(proposal.get("arguments") or {}),
        )

    # ---- internals ----

    def _build_request(self, context) -> dict:
        return {
            "phase": getattr(context, "phase", None),
            "eligible_tools": list(getattr(context, "eligible_tools", ())),
            "state": getattr(context, "state", {}),
            "references": list(getattr(context, "references", ())),
            "opportunities": list(getattr(context, "opportunities", ())),
            "coverage": getattr(context, "coverage", None),
            "targets": getattr(context, "targets", {}),
            # the live KG findings (with content), the engagement's action history, and per-service
            # tool coverage — so the model reasons over what was found and what it has already tried.
            "findings": list(getattr(context, "findings", ())),
            "history": list(getattr(context, "history", ())),
            "service_coverage": list(getattr(context, "service_coverage", ())),
            # the relational state: values held (assets) and things that consume a value (sinks).
            # A secret asset's literal value is stripped here — the model sees only its @ref and
            # label; the orchestrator substitutes the real value at execution.
            "assets": [self._safe_asset(a) for a in getattr(context, "assets", ())],
            "sinks": list(getattr(context, "sinks", ())),
            # the exploration frontier: discovered leads not yet pursued (don't stop while non-empty)
            "frontier": list(getattr(context, "frontier", ())),
            # churn-aware progress read: breadth is not chain advance; which axes are spent
            "productivity": dict(getattr(context, "productivity", {}) or {}),
        }

    @staticmethod
    def _safe_asset(a):
        """Hide a secret asset's literal value from the model prompt (keep its id + label so it can
        still reference it by @id). Non-secret assets pass through unchanged."""
        if isinstance(a, dict) and a.get("secret") and "value" in a:
            return {k: v for k, v in a.items() if k != "value"}
        return a

    @staticmethod
    def _eligible_ids(context) -> set:
        return {t.get("tool_id") for t in getattr(context, "eligible_tools", ())
                if isinstance(t, dict)}


class ScriptedModel:
    """A deterministic HostedModel for wiring/tests: proposes queued actions, then None.
    Calls no API and performs no reasoning."""

    def __init__(self, actions=None):
        self._actions = list(actions or [])

    def propose(self, context) -> Optional[ProposedAction]:
        return self._actions.pop(0) if self._actions else None


def _default_parse(reply: Any) -> Optional[dict]:
    if reply is None:
        return None
    if isinstance(reply, dict):
        return reply
    if isinstance(reply, str):
        text = reply.strip()
        if not text or text.lower() in {"done", "none", "stop"}:
            return None
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            return None
        return data if isinstance(data, dict) else None
    return None


def _as_int(value) -> Optional[int]:
    try:
        return int(value) if value is not None else None
    except (TypeError, ValueError):
        return None
