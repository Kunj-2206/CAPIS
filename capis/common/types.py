"""common/types.py — shared vocabulary used across subsystems.

These types are referenced by multiple subsystems (engagement config, control plane,
tools). They live here, in a neutral module with no dependencies, so the control plane
can use them WITHOUT importing from engagement (which would couple the layers and risk
circular imports). engagement.config re-exports RiskClass/ApprovalMode for backward
compatibility.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Optional


class RiskClass(str, Enum):
    """The risk tier a tool/action belongs to. Ordered least -> most dangerous."""
    RECON = "recon"
    ENUMERATION = "enumeration"
    EXPLOIT = "exploit"
    POST_EXPLOITATION = "post_exploitation"

    @property
    def is_exploit_class(self) -> bool:
        """Exploit-class actions are the ones gated by the exploit budget + approval."""
        return self in (RiskClass.EXPLOIT, RiskClass.POST_EXPLOITATION)


class ApprovalMode(str, Enum):
    """How a given risk class is authorized at run time."""
    AUTO = "auto"                          # permitted without human approval
    REQUIRE_APPROVAL = "require_approval"  # needs out-of-band human approval per call
    FORBIDDEN = "forbidden"                # never permitted this engagement


@dataclass(frozen=True)
class ProposedAction:
    """What the hosted model proposes each turn: a single tool call. The policy gateway
    governs it; the model never reaches a tool directly."""
    tool_id: str
    target: str
    port: Optional[int] = None
    arguments: dict = field(default_factory=dict)