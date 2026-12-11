"""Tests for the recon-only tool cache."""
from __future__ import annotations

from capis.common.types import ProposedAction, RiskClass
from capis.tools.cache import ToolCache


def _action(target="10.0.0.50", **args):
    return ProposedAction(tool_id="tcp_scan", target=target, arguments=args)


def test_recon_result_is_cached_and_returned():
    cache = ToolCache()
    a = _action(ports="1-100")
    assert cache.put(a, RiskClass.RECON, "scan-output") is True
    assert cache.get(a, RiskClass.RECON) == "scan-output"


def test_exploit_results_are_never_cached():
    cache = ToolCache()
    a = _action()
    assert cache.put(a, RiskClass.EXPLOIT, "exploit-output") is False
    assert cache.get(a, RiskClass.EXPLOIT) is None
    assert len(cache) == 0


def test_different_arguments_are_different_keys():
    cache = ToolCache()
    cache.put(_action(ports="1-100"), RiskClass.RECON, "a")
    assert cache.get(_action(ports="1-65535"), RiskClass.RECON) is None   # miss


def test_ttl_expiry_against_an_injectable_clock():
    now = [0.0]
    cache = ToolCache(ttl_s=10, clock=lambda: now[0])
    a = _action()
    cache.put(a, RiskClass.ENUMERATION, "v")
    now[0] = 5
    assert cache.get(a, RiskClass.ENUMERATION) == "v"       # still fresh
    now[0] = 11
    assert cache.get(a, RiskClass.ENUMERATION) is None      # expired


def test_cacheable_reflects_configured_classes():
    cache = ToolCache()
    assert cache.cacheable(RiskClass.RECON) is True
    assert cache.cacheable(RiskClass.POST_EXPLOITATION) is False
