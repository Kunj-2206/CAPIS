"""Engagement management: config (authorization), orchestrator (control loop), kill switch."""
from .config import (
    EngagementConfig, TargetEntry, RiskPolicy, Budgets, RiskClass, ApprovalMode,
)

__all__ = [
    "EngagementConfig", "TargetEntry", "RiskPolicy", "Budgets",
    "RiskClass", "ApprovalMode",
]