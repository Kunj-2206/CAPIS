"""CAPIS � authorized multi-agent penetration-testing platform (hosted-model architecture)."""
"""CAPIS — authorized multi-agent penetration-testing platform (hosted-model architecture).

Built component by component per the v1 build checklist. This __init__ grows as
components are added. Current: engagement config (Tier 0 — the authorization source).
"""
from .engagement.config import (
    EngagementConfig, TargetEntry, RiskPolicy, Budgets, RiskClass, ApprovalMode,
)

__all__ = [
    "EngagementConfig", "TargetEntry", "RiskPolicy", "Budgets",
    "RiskClass", "ApprovalMode",
]