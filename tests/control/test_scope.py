"""Tests for the Scope Enforcer.

All config/target values are DERIVED from the example engagement config (via the
`scenario` fixture in conftest.py) — nothing customer-specific is hardcoded. The only
literals are the cloud metadata endpoint (169.254.169.254 — the universal address the
hostname defense exists to block) and deliberately-malformed inputs.
"""
import ipaddress

import pytest

from capis.control.scope import ScopeEnforcer, ScopeDecision

METADATA_ENDPOINT = "169.254.169.254"   # universal: the thing the hostname defense blocks


def in_scope_resolver(scenario):
    """A fake resolver that maps the config's hostname to an in-scope IP (both derived)."""
    return lambda h: [scenario.in_scope_ip] if h == scenario.hostname else []


def enforcer(scenario, resolver=None, strict=True):
    return ScopeEnforcer(scenario.config,
                         resolver=resolver or in_scope_resolver(scenario),
                         strict_hostname=strict)


# ---- IP targets ----

def test_ip_in_scope(scenario):
    d = enforcer(scenario).check(scenario.in_scope_ip)
    assert d.allowed and bool(d) is True


def test_ip_out_of_scope(scenario):
    d = enforcer(scenario).check(scenario.out_of_scope_ip)
    assert not d.allowed and "not within any allowlist" in d.reason


def test_ip_port_scoping(scenario):
    e = enforcer(scenario)
    assert e.check(scenario.scoped_ip, scenario.scoped_in_port).allowed
    assert not e.check(scenario.scoped_ip, scenario.scoped_out_port).allowed


def test_ip_unscoped_host_any_port(scenario):
    # the open CIDR has no port restriction -> any port allowed
    assert enforcer(scenario).check(scenario.in_scope_ip, 31337).allowed


# ---- CIDR targets ----

def test_cidr_within_allowlist(scenario):
    net = ipaddress.ip_network(scenario.open_cidr, strict=False)
    subnet = f"{net.network_address}/{net.prefixlen + 1}"   # a sub-block of the open CIDR
    assert enforcer(scenario).check(subnet).allowed


def test_cidr_supernet_not_contained(scenario):
    net = ipaddress.ip_network(scenario.open_cidr, strict=False)
    if net.prefixlen == 0:
        pytest.skip("open CIDR is already /0")
    supernet = ipaddress.ip_network(f"{net.network_address}/{net.prefixlen - 1}", strict=False)
    assert not enforcer(scenario).check(str(supernet)).allowed


def test_cidr_out_of_scope(scenario):
    oos_net = ipaddress.ip_network(f"{scenario.out_of_scope_ip}/24", strict=False)
    assert not enforcer(scenario).check(str(oos_net)).allowed


# ---- hostname: the security-critical path ----

def test_hostname_in_scope_resolves_in_scope(scenario):
    d = enforcer(scenario).check(scenario.hostname)
    assert d.allowed
    assert d.resolved_ips == (scenario.in_scope_ip,)


def test_hostname_not_on_allowlist_denied(scenario):
    r = lambda h: [scenario.in_scope_ip]            # resolves in-scope regardless of name
    d = ScopeEnforcer(scenario.config, resolver=r).check("unlisted-" + scenario.hostname)
    assert not d.allowed and "not on the allowlist" in d.reason


def test_hostname_rebinding_to_metadata_endpoint_denied(scenario):
    # THE KEY TEST: an authorized name that resolves to the metadata endpoint -> refused
    r = lambda h: [METADATA_ENDPOINT]
    d = ScopeEnforcer(scenario.config, resolver=r).check(scenario.hostname)
    assert not d.allowed
    assert "special-use" in d.reason
    assert d.resolved_ips == (METADATA_ENDPOINT,)


def test_hostname_resolving_out_of_scope_denied_in_strict(scenario):
    r = lambda h: [scenario.out_of_scope_ip]
    d = ScopeEnforcer(scenario.config, resolver=r, strict_hostname=True).check(scenario.hostname)
    assert not d.allowed and "not within the allowlist" in d.reason


def test_hostname_out_of_scope_allowed_nonstrict_but_dangerous_still_blocked(scenario):
    # non-strict: an out-of-scope but non-dangerous resolution is permitted...
    r_ok = lambda h: [scenario.out_of_scope_ip]
    d_ok = ScopeEnforcer(scenario.config, resolver=r_ok, strict_hostname=False
                         ).check(scenario.hostname, scenario.hostname_in_port)
    assert d_ok.allowed
    # ...but a dangerous resolution is STILL blocked even in non-strict mode
    r_bad = lambda h: [METADATA_ENDPOINT]
    d_bad = ScopeEnforcer(scenario.config, resolver=r_bad, strict_hostname=False
                          ).check(scenario.hostname)
    assert not d_bad.allowed and "special-use" in d_bad.reason


def test_hostname_resolution_failure_denied(scenario):
    def boom(h): raise OSError("name resolution failed")
    d = ScopeEnforcer(scenario.config, resolver=boom).check(scenario.hostname)
    assert not d.allowed and "could not resolve" in d.reason


def test_hostname_empty_resolution_denied(scenario):
    d = ScopeEnforcer(scenario.config, resolver=lambda h: []).check(scenario.hostname)
    assert not d.allowed and "no addresses" in d.reason


def test_hostname_port_scoping(scenario):
    e = enforcer(scenario)
    assert e.check(scenario.hostname, scenario.hostname_in_port).allowed
    assert not e.check(scenario.hostname, scenario.hostname_out_port).allowed


# ---- malformed input (deliberately invalid, not customer values) ----

def test_malformed_target_denied(scenario):
    d = enforcer(scenario).check("not a target!!")
    assert not d.allowed and "malformed" in d.reason


def test_empty_target_denied(scenario):
    assert not enforcer(scenario).check("").allowed


# ---- decision is a clean frozen value ----

def test_decision_is_frozen_and_truthy(scenario):
    d = enforcer(scenario).check(scenario.in_scope_ip)
    assert isinstance(d, ScopeDecision)
    with pytest.raises((AttributeError, TypeError)):
        d.allowed = False