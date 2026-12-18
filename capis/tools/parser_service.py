"""tools/parser_service.py — the Parsers seam: executor output -> knowledge-graph facts.

Bridges the two registries into the orchestrator's ``Parsers.ingest(result)`` contract: it
looks up the tool artifact to learn which output parser applies, runs that parser over the
execution result's raw payload, and writes the resulting facts to the knowledge graph.

It is the only writer of the KG (through the parser registry), and it is deterministic — it
never calls the model and never reaches a target. An unknown tool (or a result with no
action) falls back to the ``raw`` parser, which records nothing.
"""
from __future__ import annotations


class ParserService:
    """Satisfies the orchestrator's ``Parsers`` seam by composing tool registry + parser
    registry + knowledge graph."""

    def __init__(self, tool_registry, parser_registry, knowledge_graph):
        self._tools = tool_registry
        self._parsers = parser_registry
        self._kg = knowledge_graph

    def ingest(self, result) -> int:
        """Parse one execution result into KG facts; return the count of NEW facts."""
        action = getattr(result, "action", None)
        if action is None:
            return 0
        defn = self._tools.get(action.tool_id)
        parser_name = defn.backend.output_parser if defn is not None else "raw"
        payload = getattr(result, "payload", None)
        text = payload if isinstance(payload, str) else ("" if payload is None else str(payload))
        port = getattr(action, "port", None)
        return int(self._parsers.parse(parser_name, text, target=action.target,
                                       port=port, kg=self._kg))
