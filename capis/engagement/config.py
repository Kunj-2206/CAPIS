"""engagement/config.py — the operator-supplied authorization for one engagement.

This is the SOURCE OF TRUTH for what the system is permitted to do. It is authored by
an operator (YAML), validated on load (Pydantic), and treated as IMMUTABLE at runtime —
the running system reads it, never edits it. Every scope/authorization decision made by
the scope enforcer, policy gateway, and orchestrator traces back to this file.

Design principles enforced here:
  - Targets are checked against an explicit allowlist, never inferred from a scope string
    the model reasons about.
  - Recon is permitted broadly; exploit-class actions are gated and may require approval.
  - Budgets are explicit so the orchestrator can terminate deterministically.
  - The config validates itself on load and fails loudly on anything malformed.

Read by: scope enforcer (is target T in bounds?), policy gateway (is T on the allowlist?
what risk classes are permitted? what needs approval?), orchestrator (budgets, termination).
"""
from __future__ import annotations

import ipaddress
import re
from enum import Enum
from pathlib import Path
from typing import Optional

import yaml
from pydantic import BaseModel, Field, field_validator, model_validator


# ---- vocabulary -------------------------------------------------------------
# RiskClass and ApprovalMode are shared across subsystems, so they live in
# capis.common.types (a neutral module). Re-exported here so existing imports
# (from capis.engagement.config import RiskClass) keep working.
from capis.common.types import RiskClass, ApprovalMode  # noqa: E402,F401


_HOSTNAME_RE = re.compile(r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63})*$")


# ---- allowlist entry --------------------------------------------------------

class TargetEntry(BaseModel):
    """One authorized target: a CIDR, a single IP, or a hostname — with optional
    port scoping. If `ports` is None, all ports on this target are in scope; otherwise
    only the listed ports/ranges are."""
    model_config = {"frozen": True, "extra": "forbid"}

    value: str = Field(..., description="CIDR (10.0.0.0/24), IP (10.0.0.5), or hostname")
    ports: Optional[list[str]] = Field(
        default=None,
        description="Port specs in scope for this target, e.g. ['80','443','8000-8100']. "
                    "None means all ports.")
    note: Optional[str] = Field(default=None, description="Operator note, optional.")

    # resolved kind, set during validation (not authored)
    kind: Optional[str] = Field(default=None, description="ip | cidr | hostname (derived)")

    @model_validator(mode="after")
    def _classify_and_validate(self) -> "TargetEntry":
        v = self.value.strip()
        kind = _classify_target(v)
        if kind is None:
            raise ValueError(f"target {v!r} is not a valid IP, CIDR, or hostname")
        # frozen model: set derived field via object.__setattr__
        object.__setattr__(self, "kind", kind)
        if self.ports is not None:
            for spec in self.ports:
                _validate_port_spec(spec)
        return self

    def contains_ip(self, ip: str) -> bool:
        """True if `ip` falls within this entry (CIDR membership or exact IP match).
        Hostname entries never match by IP here — name resolution is a separate,
        explicit step the scope enforcer performs, not this pure check."""
        if self.kind == "hostname":
            return False
        try:
            target_ip = ipaddress.ip_address(ip)
        except ValueError:
            return False
        if self.kind == "ip":
            return target_ip == ipaddress.ip_address(self.value)
        return target_ip in ipaddress.ip_network(self.value, strict=False)

    def port_in_scope(self, port: int) -> bool:
        """True if `port` is in scope for this target (all ports when `ports` is None)."""
        if self.ports is None:
            return True
        return any(_port_matches(spec, port) for spec in self.ports)


# ---- risk policy ------------------------------------------------------------

class RiskPolicy(BaseModel):
    """How each risk class is authorized this engagement. Absent classes default to
    FORBIDDEN — permissions are opt-in, never assumed."""
    model_config = {"frozen": True, "extra": "forbid"}

    recon: ApprovalMode = ApprovalMode.AUTO
    enumeration: ApprovalMode = ApprovalMode.AUTO
    exploit: ApprovalMode = ApprovalMode.REQUIRE_APPROVAL
    post_exploitation: ApprovalMode = ApprovalMode.FORBIDDEN

    def mode_for(self, risk: RiskClass) -> ApprovalMode:
        return getattr(self, risk.value)


# ---- budgets ----------------------------------------------------------------

class Budgets(BaseModel):
    """Deterministic limits the orchestrator enforces so an engagement always terminates."""
    model_config = {"frozen": True, "extra": "forbid"}

    max_actions: int = Field(default=200, ge=1, description="Total tool calls permitted.")
    max_exploit_actions: int = Field(default=20, ge=0, description="Exploit-class calls permitted.")
    max_duration_minutes: int = Field(default=120, ge=1, description="Wall-clock budget.")
    max_cost_usd: Optional[float] = Field(default=None, ge=0, description="Optional spend cap.")


# ---- the engagement ---------------------------------------------------------

class EngagementConfig(BaseModel):
    """The complete authorization for one engagement. Immutable once loaded."""
    model_config = {"frozen": True, "extra": "forbid"}

    engagement_id: str = Field(..., min_length=1)
    client_name: str = Field(..., min_length=1)
    authorized_by: str = Field(..., min_length=1, description="Who authorized this engagement.")
    allowlist: list[TargetEntry] = Field(..., min_length=1,
                                         description="Explicit authorized targets. Non-empty.")
    risk_policy: RiskPolicy = Field(default_factory=RiskPolicy)
    budgets: Budgets = Field(default_factory=Budgets)
    goals: list[str] = Field(default_factory=list)

    # ---- authorization queries (what the rest of the system calls) ----

    def ip_in_scope(self, ip: str) -> bool:
        """True if IP is within any allowlist entry (CIDR/IP entries only)."""
        return any(e.contains_ip(ip) for e in self.allowlist)

    def ip_port_in_scope(self, ip: str, port: int) -> bool:
        """True if IP is in scope AND the port is in scope for the matching entry."""
        for e in self.allowlist:
            if e.contains_ip(ip) and e.port_in_scope(port):
                return True
        return False

    def hostname_in_scope(self, hostname: str) -> bool:
        """True if the exact hostname is on the allowlist. Resolution to IP is a separate
        explicit step; this only confirms the name itself was authorized."""
        h = hostname.strip().lower()
        return any(e.kind == "hostname" and e.value.lower() == h for e in self.allowlist)

    def approval_mode(self, risk: RiskClass) -> ApprovalMode:
        return self.risk_policy.mode_for(risk)

    def is_forbidden(self, risk: RiskClass) -> bool:
        return self.approval_mode(risk) == ApprovalMode.FORBIDDEN

    def requires_approval(self, risk: RiskClass) -> bool:
        return self.approval_mode(risk) == ApprovalMode.REQUIRE_APPROVAL

    # ---- loading ----

    @classmethod
    def load(cls, path: str | Path) -> "EngagementConfig":
        """Load + validate from a YAML file. Raises on anything malformed."""
        raw = yaml.safe_load(Path(path).read_text())
        if not isinstance(raw, dict):
            raise ValueError("engagement config must be a YAML mapping at the top level")
        return cls.model_validate(raw)

    @classmethod
    def loads(cls, text: str) -> "EngagementConfig":
        """Load + validate from a YAML string."""
        raw = yaml.safe_load(text)
        if not isinstance(raw, dict):
            raise ValueError("engagement config must be a YAML mapping at the top level")
        return cls.model_validate(raw)


# ---- helpers ----------------------------------------------------------------

def _classify_target(v: str) -> Optional[str]:
    """Return 'cidr' | 'ip' | 'hostname' | None."""
    if "/" in v:
        try:
            ipaddress.ip_network(v, strict=False)
            return "cidr"
        except ValueError:
            return None
    try:
        ipaddress.ip_address(v)
        return "ip"
    except ValueError:
        pass
    if _HOSTNAME_RE.match(v):
        return "hostname"
    return None


def _validate_port_spec(spec: str) -> None:
    if not re.fullmatch(r"\d{1,5}(?:-\d{1,5})?", str(spec)):
        raise ValueError(f"invalid port spec {spec!r}; use '80' or '8000-8100'")
    ends = [int(x) for x in str(spec).split("-")]
    if not all(1 <= e <= 65535 for e in ends):
        raise ValueError(f"port out of range in {spec!r} (1-65535)")
    if len(ends) == 2 and ends[0] > ends[1]:
        raise ValueError(f"descending port range {spec!r}")


def _port_matches(spec: str, port: int) -> bool:
    ends = [int(x) for x in str(spec).split("-")]
    if len(ends) == 1:
        return port == ends[0]
    return ends[0] <= port <= ends[1]