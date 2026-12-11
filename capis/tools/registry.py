"""tools/registry.py — the Tool Registry: the catalog of tool artifacts.

The registry is the production ``ToolCatalog``: it loads tool artifacts from YAML, validates
them on load (the same discipline as the engagement config), and answers the queries every
other component needs:

  * policy gateway   — ``risk_of(tool_id)`` IS the gateway's ``classify_risk`` seam.
  * export server    — ``all()`` / ``get()`` / ``risk_of()`` satisfy its ``ToolCatalog`` Protocol
                       with no adapter.
  * planner          — each tool's ``requires`` / ``produces`` drive the attack-chain search.
  * context manager  — ``by_risk()`` for eligible tools + each tool's ``guidance``.

The artifact SCHEMA lives in ``artifact.py`` (the single source of truth); the registry only
loads, holds, and indexes artifacts — it does not re-declare the schema. A tool artifact
describes the toolkit, not an engagement, so the catalog is engagement-independent.

Trust boundary unchanged: an exploit-class artifact's real backend is operator-supplied and
runs in a sealed lab (Tier 4). The catalog stores declared metadata — a ``subprocess`` whose
binary is ``operator-supplied``, or an ``mcp`` backend naming an operator-run server (never an
endpoint or credentials). Shipping an artifact is shipping metadata, not an implementation.
"""
from __future__ import annotations

from pathlib import Path
from typing import Optional

import yaml

from capis.common.types import RiskClass
from capis.tools.artifact import ToolDefinition


class ToolRegistry:
    """A catalog of tool artifacts, loaded from YAML and queried by other components."""

    def __init__(self) -> None:
        self._tools: dict[str, ToolDefinition] = {}

    # ---- building ----

    def register(self, defn: ToolDefinition) -> None:
        if defn.tool_id in self._tools:
            raise ValueError(f"duplicate tool_id: {defn.tool_id!r}")
        self._tools[defn.tool_id] = defn

    @classmethod
    def load_dir(cls, directory: "str | Path") -> "ToolRegistry":
        """Load + validate every ``*.yaml`` / ``*.yml`` artifact in a directory."""
        reg = cls()
        d = Path(directory)
        if not d.is_dir():
            raise FileNotFoundError(f"tool catalog directory not found: {d}")
        for f in sorted(list(d.glob("*.yaml")) + list(d.glob("*.yml"))):
            reg.register(_load_artifact(f))
        return reg

    @classmethod
    def default(cls) -> "ToolRegistry":
        """Load the catalog shipped with the package (``capis/tools/catalog/``)."""
        return cls.load_dir(Path(__file__).resolve().parent / "catalog")

    # ---- queries (the ToolCatalog Protocol + extras) ----

    def get(self, tool_id: str) -> Optional[ToolDefinition]:
        return self._tools.get(tool_id)

    def risk_of(self, tool_id: str) -> Optional[RiskClass]:
        """The policy gateway's ``classify_risk`` seam: tool_id -> RiskClass | None."""
        t = self._tools.get(tool_id)
        return t.risk_class if t else None

    def all(self) -> list[ToolDefinition]:
        return list(self._tools.values())

    def by_risk(self, classes: set[RiskClass]) -> list[ToolDefinition]:
        return [t for t in self._tools.values() if t.risk_class in classes]

    def tool_ids(self) -> list[str]:
        return list(self._tools)

    def __len__(self) -> int:
        return len(self._tools)

    def __contains__(self, tool_id: object) -> bool:
        return tool_id in self._tools


def _load_artifact(path: Path) -> ToolDefinition:
    """Parse + validate one artifact file, naming the file in any error so a bad entry in a
    large catalog is easy to find."""
    raw = yaml.safe_load(path.read_text())
    if not isinstance(raw, dict):
        raise ValueError(f"tool artifact {path.name} must be a YAML mapping")
    try:
        return ToolDefinition.model_validate(raw)
    except Exception as e:                      # pydantic ValidationError, etc.
        raise ValueError(f"invalid tool artifact {path.name}: {e}") from e
