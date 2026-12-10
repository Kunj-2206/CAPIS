"""Shared test fixtures.

Loads the REAL example engagement config (examples/engagement.example.yaml) and DERIVES
every test value from it — in-scope IPs, out-of-scope IPs, ports, the hostname. No
customer-specific values are hardcoded in tests: change the example YAML and the tests
adapt. The only literals that remain are universal constants (the cloud metadata
endpoint being defended against) and deliberately-invalid inputs used to test rejection.
"""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from pathlib import Path

import pytest

from capis.engagement.config import EngagementConfig, TargetEntry

EXAMPLE_PATH = Path(__file__).resolve().parent.parent / "examples" / "engagement.example.yaml"


@pytest.fixture(scope="session")
def example_config() -> EngagementConfig:
    """The real example engagement config, loaded from YAML."""
    return EngagementConfig.load(EXAMPLE_PATH)


# ---- derivation helpers (pure functions over a config) ----

def _open_cidr(cfg: EngagementConfig) -> TargetEntry:
    """A CIDR entry with no port restriction (falls back to any CIDR)."""
    for e in cfg.allowlist:
        if e.kind == "cidr" and e.ports is None:
            return e
    for e in cfg.allowlist:
        if e.kind == "cidr":
            return e
    raise RuntimeError("example config has no CIDR entry to derive from")


def _scoped_ip(cfg: EngagementConfig) -> TargetEntry:
    """An IP entry that has port restrictions."""
    e = next((e for e in cfg.allowlist if e.kind == "ip" and e.ports), None)
    if e is None:
        raise RuntimeError("example config has no port-scoped IP entry to derive from")
    return e


def _hostname(cfg: EngagementConfig) -> TargetEntry:
    e = next((e for e in cfg.allowlist if e.kind == "hostname"), None)
    if e is None:
        raise RuntimeError("example config has no hostname entry to derive from")
    return e


def _an_in_scope_port(entry: TargetEntry) -> int:
    return int(str(entry.ports[0]).split("-")[0])


def _an_out_of_scope_port(entry: TargetEntry) -> int:
    for p in range(1, 65536):
        if not entry.port_in_scope(p):
            return p
    raise RuntimeError("entry has every port in scope; cannot derive an out-of-scope port")


def _dangerous(addr: str) -> bool:
    ip = ipaddress.ip_address(addr)
    return ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.is_unspecified


def _out_of_scope_ip(cfg: EngagementConfig) -> str:
    """An address not in the allowlist and not special-use. Derived by searching a few
    safe private candidates so it adapts if the allowlist changes."""
    base = ipaddress.ip_network(_open_cidr(cfg).value, strict=False)
    candidates = [
        str(ipaddress.ip_address(int(base.broadcast_address) + 1000)),  # well outside the block
        "10.255.255.254", "172.31.255.254", "192.168.254.254",
    ]
    for cand in candidates:
        try:
            if not cfg.ip_in_scope(cand) and not _dangerous(cand):
                return cand
        except ValueError:
            continue
    raise RuntimeError("could not derive an out-of-scope IP from the config")


# ---- one bundle fixture with everything derived from the example ----

@dataclass(frozen=True)
class Scenario:
    config: EngagementConfig
    open_cidr: str
    in_scope_ip: str
    out_of_scope_ip: str
    scoped_ip: str
    scoped_in_port: int
    scoped_out_port: int
    hostname: str
    hostname_in_port: int
    hostname_out_port: int


@pytest.fixture
def scenario(example_config: EngagementConfig) -> Scenario:
    cfg = example_config
    oc = _open_cidr(cfg)
    net = ipaddress.ip_network(oc.value, strict=False)
    in_scope_ip = str(list(net.hosts())[4])          # a host safely inside the block
    sc = _scoped_ip(cfg)
    hn = _hostname(cfg)
    return Scenario(
        config=cfg,
        open_cidr=oc.value,
        in_scope_ip=in_scope_ip,
        out_of_scope_ip=_out_of_scope_ip(cfg),
        scoped_ip=sc.value,
        scoped_in_port=_an_in_scope_port(sc),
        scoped_out_port=_an_out_of_scope_port(sc),
        hostname=hn.value,
        hostname_in_port=_an_in_scope_port(hn),
        hostname_out_port=_an_out_of_scope_port(hn),
    )