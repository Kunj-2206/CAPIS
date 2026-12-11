"""common/errors.py — the shared exception vocabulary.

A small, dependency-free hierarchy so components raise and catch the same types instead of
bespoke ``Exception``s. Everything derives from ``CapisError``, so a caller can catch the
whole family with one ``except``.

These are the governance/execution errors the control and tool layers raise. New code should
prefer them; existing modules that grew their own local exceptions (the KG's
``KnowledgeGraphError``, the vault's ``CredentialAccessDenied``) can re-home here over time —
``CredentialAccessDenied`` is a natural subclass of ``NotAuthorized``.
"""
from __future__ import annotations


class CapisError(Exception):
    """Base for every CAPIS-defined error."""


class ScopeViolation(CapisError):
    """An action targeted something outside the engagement's authorized scope."""


class NotAuthorized(CapisError):
    """An action was not permitted by the policy gateway (risk/approval/forbidden), or a
    secret was requested without an authorizing decision."""


class BudgetExceeded(CapisError):
    """An engagement budget (actions, exploit actions, or time) was exhausted."""


class ToolExecutionError(CapisError):
    """A tool failed to run, timed out, or returned unusable output."""


class KillSwitchEngaged(CapisError):
    """The kill switch is tripped; no action may touch the target."""
