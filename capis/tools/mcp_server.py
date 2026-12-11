"""tools/mcp_server.py — the export MCP server: CAPIS's governed tools, published.

In the architecture the tools ARE an MCP server: this surface advertises the governed tool
catalog and receives tool calls. It has two responsibilities, both governance-first:

  * ``list_tools()`` advertises each catalog artifact as an MCP tool descriptor
    (``name`` / ``description`` / ``inputSchema``). Building ``inputSchema`` from the artifact's
    ``ArgSpec``s is the exact inverse of the import adapter's JSON-Schema → ArgSpec mapping.
  * ``call_tool()`` routes a call through the policy gateway BEFORE anything runs, and reaches
    the executor ONLY on an AUTHORIZED decision. Co-location cannot bypass the gateway — the
    authorize() call is the first, unconditional step of every handler, so there is no path
    from a tool call to the target that skips governance.

TRUST BOUNDARY. The executor is the operator-supplied Tier-4 seam — the single thing that
reaches a real target, run in a sealed lab. In this package it is injectable and, by
default, absent: an AUTHORIZED call with no executor wired is reported as "authorized but
not executed", so this server never contacts a target on its own. Shipping it is shipping
the governed interface, not an attack capability.

The server binds to the catalog through a small ``ToolCatalog`` Protocol, so the registry
(the production catalog, built next) plugs in with no change. ``InMemoryCatalog`` is a
trivial reference implementation for demos and tests.

A server can be scoped to a set of risk classes (recon-only, exploit-only, ...), which is
how the architecture's "recon + exploit servers, split by risk class" is realised: a tool
outside the server's classes is neither advertised nor callable on it.
"""
from __future__ import annotations

from typing import Callable, Optional, Protocol, runtime_checkable

from capis.common.types import ProposedAction, RiskClass
from capis.tools.artifact import ArgSpec, ToolDefinition

AuditSink = Callable[[dict], None]

# argument types that name the action's target host (mapped onto ProposedAction.target)
_TARGET_TYPES = {"target", "hostname"}


@runtime_checkable
class ToolCatalog(Protocol):
    """What the server needs from a catalog. The tool registry satisfies this."""
    def all(self) -> list[ToolDefinition]: ...
    def get(self, tool_id: str) -> Optional[ToolDefinition]: ...
    def risk_of(self, tool_id: str) -> Optional[RiskClass]: ...


@runtime_checkable
class Gateway(Protocol):
    """What the server needs from the policy gateway: authorize one action."""
    def authorize(self, action: ProposedAction): ...


@runtime_checkable
class Executor(Protocol):
    """Operator-supplied Tier-4 seam. Only ever called after an AUTHORIZED decision."""
    def execute(self, action: ProposedAction): ...


class InMemoryCatalog:
    """A trivial catalog — the reference implementation of ``ToolCatalog`` for demos/tests.
    The registry (built next) is the production catalog and satisfies the same Protocol."""

    def __init__(self, definitions: Optional[list[ToolDefinition]] = None):
        self._tools: dict[str, ToolDefinition] = {}
        for d in definitions or []:
            self.register(d)

    def register(self, defn: ToolDefinition) -> None:
        if defn.tool_id in self._tools:
            raise ValueError(f"duplicate tool_id: {defn.tool_id!r}")
        self._tools[defn.tool_id] = defn

    def all(self) -> list[ToolDefinition]:
        return list(self._tools.values())

    def get(self, tool_id: str) -> Optional[ToolDefinition]:
        return self._tools.get(tool_id)

    def risk_of(self, tool_id: str) -> Optional[RiskClass]:
        t = self._tools.get(tool_id)
        return t.risk_class if t else None


class McpToolServer:
    """Publishes a governed tool catalog as an MCP surface. Every call is gateway-first."""

    def __init__(self, catalog: ToolCatalog, gateway: Gateway,
                 executor: Optional[Executor] = None,
                 risk_classes: Optional[set[RiskClass]] = None,
                 audit_sink: Optional[AuditSink] = None):
        self._catalog = catalog
        self._gateway = gateway
        self._executor = executor                  # Tier-4, operator-supplied; None in the demo
        self._risk_classes = risk_classes          # None => serve every class
        self._audit = audit_sink

    # ---- advertise (MCP tools/list) ----

    def list_tools(self) -> list[dict]:
        """Advertise the in-scope catalog as MCP tool descriptors."""
        return [self._advertise(t) for t in self._catalog.all() if self._serves(t.risk_class)]

    def _advertise(self, defn: ToolDefinition) -> dict:
        return {
            "name": defn.tool_id,
            "description": defn.description,
            "inputSchema": _args_to_json_schema(defn.backend.arguments),
            "_meta": {"capis": {
                "risk_class": defn.risk_class.value,
                "requires": list(defn.requires),
                "produces": list(defn.produces),
                "backend": defn.backend.kind,
            }},
        }

    # ---- call (MCP tools/call) — gateway first, always ----

    def call_tool(self, tool_id: str, arguments: Optional[dict] = None) -> dict:
        arguments = dict(arguments or {})
        defn = self._catalog.get(tool_id)
        if defn is None or not self._serves(defn.risk_class):
            return self._emit({"status": "error", "tool_id": tool_id,
                               "reason": "unknown tool (not advertised on this server)"})

        action = self._action_from_call(defn, tool_id, arguments)

        # GOVERNANCE FIRST — unconditional, before anything else happens.
        decision = self._gateway.authorize(action)
        if not _authorized(decision):
            return self._emit({
                "status": _outcome_value(decision),           # denied | pending_approval
                "tool_id": tool_id, "target": action.target, "port": action.port,
                "reason": getattr(decision, "reason", ""),
                "decision": _audit_of(decision),
                "executed": False,
            })

        # AUTHORIZED. Reach the executor only now — and only if one is wired.
        if self._executor is None:
            return self._emit({
                "status": "authorized", "executed": False,
                "tool_id": tool_id, "target": action.target, "port": action.port,
                "reason": "authorized; no executor wired (inert demo — no target contacted)",
                "decision": _audit_of(decision),
            })

        result = self._executor.execute(action)
        return self._emit({
            "status": "authorized", "executed": True,
            "tool_id": tool_id, "target": action.target, "port": action.port,
            "decision": _audit_of(decision),
            "execution": _exec_summary(result),
        })

    # ---- internals ----

    def _serves(self, risk: RiskClass) -> bool:
        return self._risk_classes is None or risk in self._risk_classes

    def _action_from_call(self, defn: ToolDefinition, tool_id: str,
                          arguments: dict) -> ProposedAction:
        """Build the ProposedAction the gateway governs. The target is taken from the
        argument the artifact declares as a target/hostname; the port from an int 'port'
        argument when present."""
        target = ""
        for name, spec in defn.backend.arguments.items():
            if spec.type in _TARGET_TYPES and name in arguments:
                target = str(arguments[name])
                break
        port: Optional[int] = None
        if "port" in arguments:
            try:
                port = int(arguments["port"])
            except (TypeError, ValueError):
                port = None
        return ProposedAction(tool_id=tool_id, target=target, port=port, arguments=arguments)

    def _emit(self, result: dict) -> dict:
        if self._audit is not None:
            self._audit({"event": "tool_call", "tool_id": result.get("tool_id"),
                         "target": result.get("target"), "status": result.get("status"),
                         "executed": result.get("executed", False)})
        return result


# ---- helpers ----

def _args_to_json_schema(arguments: dict[str, ArgSpec]) -> dict:
    """ArgSpec map -> JSON Schema inputSchema (the inverse of the import adapter). CAPIS
    arg types are preserved under ``x-capis-type`` so a round-trip keeps the richer typing."""
    props: dict = {}
    required: list[str] = []
    for name, spec in arguments.items():
        p: dict = {"type": "string", "x-capis-type": spec.type}
        if spec.choices:
            p["enum"] = list(spec.choices)
        if spec.default is not None:
            p["default"] = spec.default
        props[name] = p
        if spec.required:
            required.append(name)
    schema: dict = {"type": "object", "properties": props}
    if required:
        schema["required"] = required
    return schema


def _authorized(decision) -> bool:
    fn = getattr(decision, "authorized", None)
    return bool(fn()) if callable(fn) else bool(fn)


def _outcome_value(decision) -> str:
    outcome = getattr(decision, "outcome", None)
    return getattr(outcome, "value", "denied")


def _audit_of(decision) -> dict:
    fn = getattr(decision, "to_audit_record", None)
    return fn() if callable(fn) else {}


def _exec_summary(result) -> dict:
    """A redacted summary of an execution result — status/duration/cost, never raw payload."""
    status = getattr(result, "status", None)
    return {
        "status": getattr(status, "value", str(status)),
        "ok": bool(getattr(result, "ok", False)),
        "error": getattr(result, "error", None),
        "duration_s": getattr(result, "duration_s", 0.0),
        "cost": getattr(result, "cost", 0.0),
    }
