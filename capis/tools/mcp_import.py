"""tools/mcp_import.py — import third-party MCP tools as GOVERNED artifacts (quarantined).

An external MCP server — for example an operator's Burp Suite bridge — advertises its tools
through the standard ``tools/list`` result: each entry has a ``name``, a ``description``, and
an ``inputSchema`` (JSON Schema). This adapter turns those advertisements into CAPIS tool
artifacts so the rest of the platform can reason about and govern them.

THE TRUST RULE — the whole reason this module exists: a third-party server's self-description
is NEVER trusted to say how dangerous its tools are. Every import is QUARANTINED:

  * it is not a usable ``ToolDefinition`` yet — ``to_definition`` refuses until an operator has
    reviewed it and assigned a risk class (fail closed);
  * its suggested risk is the most dangerous class (``post_exploitation``), which the engagement
    config forbids by default — so even a mistaken early registration is denied by the gateway,
    not run;
  * argument types are mapped conservatively to ``string_safe`` with the uncertainty recorded —
    the adapter does not infer that some string is a target / host / port from a third party's
    schema.

Boundary: this module only parses advertisements and records operator decisions. It does not
connect to the server, invoke a tool, or reach a target. The real MCP driver — and, for Burp,
the real offensive tooling — is operator-supplied and runs in the sealed lab (Tier 4). What
this produces is metadata; execution lives behind the gateway and the operator's executor.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, replace
from typing import Optional

from capis.common.types import RiskClass
from capis.tools.artifact import ArgSpec, McpBackend, ToolDefinition

# the posture an unreviewed import sits at: the most dangerous class, which the engagement
# config forbids by default (fail closed if it is ever registered without review).
_QUARANTINE_RISK = RiskClass.POST_EXPLOITATION
_ID_UNSAFE = re.compile(r"[^a-z0-9_.-]+")


def _slug(s: str) -> str:
    """A conservative, collision-resistant id fragment from an arbitrary name."""
    return _ID_UNSAFE.sub("_", s.strip().lower()).strip("_") or "tool"


@dataclass(frozen=True)
class ImportedTool:
    """A third-party MCP tool, imported under quarantine pending operator review."""
    source_server: str
    name: str                                    # original MCP tool name
    tool_id: str                                 # namespaced CAPIS id, e.g. "burp.active_scan"
    description: str
    input_schema: dict
    arguments: dict                              # name -> ArgSpec (conservative)
    arg_map: dict                                # artifact arg -> MCP property (identity by default)
    suggested_risk: RiskClass = _QUARANTINE_RISK
    reviewed: bool = False
    assigned_risk: Optional[RiskClass] = None
    reviewed_by: Optional[str] = None
    notes: tuple = ()

    @property
    def quarantined(self) -> bool:
        return not self.reviewed


class McpToolImporter:
    """Parses external MCP tool advertisements into quarantined artifacts, and records the
    operator review that releases one into a usable ``ToolDefinition``."""

    def import_tools(self, server: str, tools_list: list[dict]) -> list[ImportedTool]:
        """Import every tool from one server's ``tools/list`` result (all quarantined)."""
        if not server:
            raise ValueError("an import must name its source server")
        return [self._import_one(server, t) for t in tools_list]

    def _import_one(self, server: str, tool: dict) -> ImportedTool:
        if not isinstance(tool, dict):
            raise ValueError("each MCP tool advertisement must be a mapping")
        name = tool.get("name")
        if not name:
            raise ValueError("MCP tool advertisement has no 'name'")
        schema = tool.get("inputSchema") or tool.get("input_schema") or {}
        args, notes = _args_from_schema(schema)
        return ImportedTool(
            source_server=server,
            name=name,
            tool_id=f"{_slug(server)}.{_slug(name)}",
            description=str(tool.get("description", "")),
            input_schema=schema if isinstance(schema, dict) else {},
            arguments=args,
            arg_map={a: a for a in args},        # identity map; MCP property names preserved
            notes=tuple(notes),
        )

    def review(self, imported: ImportedTool, risk_class: "RiskClass | str", *,
               reviewed_by: str) -> ImportedTool:
        """Record an operator's review: assign a risk class. This is the ONLY exit from
        quarantine. Returns a reviewed copy; the original is left untouched."""
        if not reviewed_by:
            raise ValueError("a review must record who approved it (reviewed_by)")
        return replace(imported, reviewed=True,
                       assigned_risk=RiskClass(risk_class), reviewed_by=reviewed_by)

    def to_definition(self, imported: ImportedTool, *,
                      requires: Optional[list[str]] = None,
                      produces: Optional[list[str]] = None,
                      guidance: str = "", timeout_s: int = 300) -> ToolDefinition:
        """Emit a usable, mcp-backed ``ToolDefinition`` — ONLY for a reviewed import.

        Raises ``PermissionError`` while the tool is still quarantined, so an unreviewed
        third-party tool can never become something the registry will serve."""
        if not imported.reviewed or imported.assigned_risk is None:
            raise PermissionError(
                f"{imported.tool_id!r} is quarantined: an operator must review it and assign a "
                "risk class before it can be registered")
        backend = McpBackend(server=imported.source_server, tool=imported.name,
                             arguments=imported.arguments, arg_map=imported.arg_map,
                             timeout_s=timeout_s)
        return ToolDefinition(
            tool_id=imported.tool_id,
            risk_class=imported.assigned_risk,
            description=imported.description,
            requires=list(requires or []),
            produces=list(produces or []),
            backend=backend,
            guidance=guidance,
        )


def _args_from_schema(schema: object) -> tuple[dict, list[str]]:
    """Map a JSON-Schema ``inputSchema`` to conservative ``ArgSpec``s.

    Unknown-by-design: every string maps to ``string_safe`` — the adapter never assumes a
    value is a target / host / port from a third party's schema — with the uncertainty
    recorded in notes for the operator to resolve during review."""
    if not isinstance(schema, dict):
        return {}, ["inputSchema missing or not an object; imported with no declared arguments"]
    props = schema.get("properties")
    if not isinstance(props, dict):
        return {}, ["inputSchema has no 'properties'; imported with no declared arguments"]

    required = set(schema.get("required") or [])
    args: dict = {}
    for pname, pspec in props.items():
        pspec = pspec if isinstance(pspec, dict) else {}
        choices = pspec.get("enum")
        default = pspec.get("default")
        args[pname] = ArgSpec(
            type="string_safe",                  # conservative: never infer target/host/port
            required=pname in required,
            default=str(default) if default is not None else None,
            choices=[str(c) for c in choices] if isinstance(choices, list) else None,
        )
    if not args:
        return {}, ["inputSchema declares no properties; imported with no declared arguments"]
    notes = ["argument types mapped conservatively to 'string_safe'; operator should refine "
             "types (target/port_spec/hostname) during review"]
    return args, notes
