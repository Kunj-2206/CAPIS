"""control/scope.py — the Scope Enforcer: deterministic in-bounds checks.

The policy gateway calls this before any tool runs. Given a target (IP, CIDR, or
hostname) and optionally a port, it decides whether the action is within the
engagement's authorized scope, and returns a structured ScopeDecision (allowed + reason
+ resolved IPs) so the gateway can log it and the executor can target the verified IP.

It reads ONLY the EngagementConfig allowlist — the authorization source of truth. It
never infers scope from anything the model said.

Security-critical responsibility — hostname resolution:
    The config's hostname_in_scope() confirms only that the NAME was authorized. A name
    can resolve to an unexpected address (DNS rebinding, misconfig, or an attacker
    pointing it at the cloud metadata endpoint 169.254.169.254). So for a hostname
    target this enforcer:
      1. confirms the hostname is on the allowlist,
      2. resolves it (via an injectable resolver — real DNS by default),
      3. rejects resolution to any dangerous/special-use address (link-local — which
         includes the metadata endpoint — multicast, reserved, unspecified), ALWAYS,
      4. in strict mode (default), requires every resolved IP to ALSO fall within an
         allowlisted CIDR/IP, so a hostname is a safe alias for addresses you authorized.
    The resolved IPs are returned so the caller targets the verified address, and the
    whole decision is logged.
"""
from __future__ import annotations

import ipaddress
import socket
from dataclasses import dataclass
from typing import Callable, Optional

from pydantic import ValidationError

from capis.engagement.config import EngagementConfig, TargetEntry

# A resolver maps a hostname to a list of IP strings. Injectable for testing / policy.
Resolver = Callable[[str], list[str]]


def default_resolver(hostname: str) -> list[str]:
    """Resolve a hostname to its IPs via the system resolver. Raises on failure."""
    infos = socket.getaddrinfo(hostname, None)
    return sorted({info[4][0] for info in infos})


@dataclass(frozen=True)
class ScopeDecision:
    """The result of a scope check. Truthy iff allowed."""
    allowed: bool
    target: str
    reason: str
    port: Optional[int] = None
    resolved_ips: tuple[str, ...] = ()
    matched_entry: Optional[str] = None   # which allowlist entry authorized it

    def __bool__(self) -> bool:
        return self.allowed


def _ip(addr: str):
    return ipaddress.ip_address(addr)


def _is_dangerous(ip) -> bool:
    """Special-use addresses a hostname must never be allowed to resolve to.
    link_local covers 169.254.0.0/16 (incl. the 169.254.169.254 cloud metadata endpoint)
    and IPv6 fe80::/10. Loopback is intentionally NOT dangerous (localhost labs are
    legitimate), but a hostname resolving to loopback still must pass the scope checks."""
    return ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.is_unspecified


def _entry_network(entry: TargetEntry):
    """The ip_network for a cidr/ip allowlist entry (/32 or /128 for a single IP)."""
    if entry.kind == "cidr":
        return ipaddress.ip_network(entry.value, strict=False)
    if entry.kind == "ip":
        return ipaddress.ip_network(entry.value + ("/32" if ":" not in entry.value else "/128"),
                                    strict=False)
    return None


class ScopeEnforcer:
    """Deterministic scope checks against one engagement's allowlist."""

    def __init__(self, config: EngagementConfig, resolver: Resolver = default_resolver,
                 strict_hostname: bool = True):
        self.config = config
        self.resolver = resolver
        self.strict_hostname = strict_hostname

    # ---- public entry point ----

    def check(self, target: str, port: Optional[int] = None) -> ScopeDecision:
        """Decide whether `target` (and optional `port`) is in scope."""
        target = (target or "").strip()
        try:
            entry = TargetEntry(value=target)      # reuse config's classification/validation
        except ValidationError:
            return ScopeDecision(False, target, "malformed target (not an IP, CIDR, or hostname)", port)

        if entry.kind == "ip":
            return self._check_ip(target, port)
        if entry.kind == "cidr":
            return self._check_cidr(target, port)
        return self._check_hostname(target, port)

    # ---- IP target ----

    def _check_ip(self, ip: str, port: Optional[int]) -> ScopeDecision:
        for e in self.config.allowlist:
            if e.contains_ip(ip):
                if port is not None and not e.port_in_scope(port):
                    return ScopeDecision(False, ip, f"port {port} not in scope for {e.value}",
                                         port, (ip,), e.value)
                return ScopeDecision(True, ip, "in scope", port, (ip,), e.value)
        return ScopeDecision(False, ip, "IP not within any allowlist entry", port, (ip,))

    # ---- CIDR target (e.g. a sweep) ----

    def _check_cidr(self, cidr: str, port: Optional[int]) -> ScopeDecision:
        try:
            net = ipaddress.ip_network(cidr, strict=False)
        except ValueError:
            return ScopeDecision(False, cidr, "malformed CIDR", port)
        for e in self.config.allowlist:
            en = _entry_network(e)
            if en is not None and net.subnet_of(en):
                if port is not None and not e.port_in_scope(port):
                    return ScopeDecision(False, cidr, f"port {port} not in scope for {e.value}",
                                         port, matched_entry=e.value)
                return ScopeDecision(True, cidr, "CIDR within allowlisted range", port,
                                     matched_entry=e.value)
        return ScopeDecision(False, cidr, "CIDR not contained in any allowlisted range", port)

    # ---- hostname target (the security-critical path) ----

    def _check_hostname(self, hostname: str, port: Optional[int]) -> ScopeDecision:
        # 1. the NAME must be explicitly authorized
        if not self.config.hostname_in_scope(hostname):
            return ScopeDecision(False, hostname, "hostname not on the allowlist", port)

        # the matching hostname entry (for port scoping)
        entry = next((e for e in self.config.allowlist
                      if e.kind == "hostname" and e.value.lower() == hostname.lower()), None)

        # 2. resolve it
        try:
            ips = self.resolver(hostname)
        except Exception as exc:  # noqa: BLE001 — any resolver failure is a denial
            return ScopeDecision(False, hostname, f"could not resolve hostname: {exc}", port)
        if not ips:
            return ScopeDecision(False, hostname, "hostname resolved to no addresses", port)

        # 3. ALWAYS reject resolution to a dangerous/special-use address
        for addr in ips:
            try:
                ip_obj = _ip(addr)
            except ValueError:
                return ScopeDecision(False, hostname, f"resolver returned invalid address {addr!r}",
                                     port, tuple(ips))
            if _is_dangerous(ip_obj):
                return ScopeDecision(
                    False, hostname,
                    f"hostname resolves to a special-use address ({addr}) — refused",
                    port, tuple(ips), entry.value if entry else None)

        # 4. strict mode: every resolved IP must also be within an allowlisted CIDR/IP
        if self.strict_hostname:
            for addr in ips:
                if not self.config.ip_in_scope(addr):
                    return ScopeDecision(
                        False, hostname,
                        f"strict mode: resolved address {addr} is not within the allowlist",
                        port, tuple(ips), entry.value if entry else None)

        # 5. port scoping against the hostname entry
        if port is not None and entry is not None and not entry.port_in_scope(port):
            return ScopeDecision(False, hostname, f"port {port} not in scope for {hostname}",
                                 port, tuple(ips), entry.value)

        return ScopeDecision(True, hostname, "in scope (name authorized, resolution verified)",
                             port, tuple(ips), entry.value if entry else None)