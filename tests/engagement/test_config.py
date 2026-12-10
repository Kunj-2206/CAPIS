"""Tests for the engagement config.

SCOPE / QUERY tests derive all values from the real example config (via the `scenario`
and `example_config` fixtures) — nothing customer-specific is hardcoded. SCHEMA /
VALIDATION tests use small, deliberately-INVALID literal inputs to prove the loader
rejects them; those literals are test inputs for the validator, not customer config.
"""
import pytest
from pydantic import ValidationError

from capis.engagement.config import (
    EngagementConfig, TargetEntry, RiskClass, ApprovalMode,
)


# ---- loading & structure (from the example) ----

def test_example_loads(example_config):
    assert example_config.engagement_id
    assert len(example_config.allowlist) >= 1


def test_target_kinds_classified(example_config):
    kinds = {e.kind for e in example_config.allowlist}
    assert kinds <= {"ip", "cidr", "hostname"}
    assert kinds  # at least one classified


# ---- scope queries (derived values) ----

def test_cidr_membership(scenario):
    assert scenario.config.ip_in_scope(scenario.in_scope_ip) is True
    assert scenario.config.ip_in_scope(scenario.out_of_scope_ip) is False


def test_single_ip_scope(scenario):
    assert scenario.config.ip_in_scope(scenario.scoped_ip) is True


def test_port_scoping(scenario):
    c = scenario.config
    assert c.ip_port_in_scope(scenario.scoped_ip, scenario.scoped_in_port) is True
    assert c.ip_port_in_scope(scenario.scoped_ip, scenario.scoped_out_port) is False


def test_all_ports_when_unscoped(scenario):
    # a host in the open CIDR (no port restriction) -> any port in scope
    assert scenario.config.ip_port_in_scope(scenario.in_scope_ip, 31337) is True


def test_hostname_scope_is_name_only(scenario):
    c = scenario.config
    assert c.hostname_in_scope(scenario.hostname) is True
    assert c.hostname_in_scope(scenario.hostname.upper()) is True   # case-insensitive
    assert c.hostname_in_scope("unlisted-" + scenario.hostname) is False
    # a hostname entry must NOT match by IP — resolution is a separate explicit step
    hn = next(e for e in c.allowlist if e.kind == "hostname")
    assert hn.contains_ip(scenario.in_scope_ip) is False


# ---- risk policy / budgets (from the example) ----

def test_risk_policy_from_example(example_config):
    # read whatever the example declares; assert the query API returns a valid mode
    for rc in RiskClass:
        assert isinstance(example_config.approval_mode(rc), ApprovalMode)


def test_budgets_present(example_config):
    assert example_config.budgets.max_actions >= 1
    assert example_config.budgets.max_duration_minutes >= 1


# ---- safe defaults (minimal config, exercises defaults not customer values) ----

MINIMAL = """
engagement_id: ENG-MIN
client_name: Acme
authorized_by: op@acme.test
allowlist:
  - value: 10.0.0.0/24
"""


def test_defaults_are_safe():
    c = EngagementConfig.loads(MINIMAL)
    assert c.approval_mode(RiskClass.RECON) == ApprovalMode.AUTO
    assert c.requires_approval(RiskClass.EXPLOIT) is True
    assert c.is_forbidden(RiskClass.POST_EXPLOITATION) is True
    assert c.budgets.max_actions == 200          # default


# ---- schema validation (deliberately-INVALID literal inputs) ----

def test_empty_allowlist_rejected():
    bad = """
engagement_id: X
client_name: Y
authorized_by: z@z.t
allowlist: []
"""
    with pytest.raises(ValidationError):
        EngagementConfig.loads(bad)


def test_malformed_target_rejected():
    with pytest.raises((ValidationError, ValueError)):
        TargetEntry(value="not an ip or host!!")


def test_unknown_field_rejected():
    bad = MINIMAL + "\nunexpected_key: 1\n"
    with pytest.raises(ValidationError):
        EngagementConfig.loads(bad)


def test_invalid_port_spec_rejected():
    with pytest.raises((ValidationError, ValueError)):
        TargetEntry(value="10.0.0.5", ports=["99999"])      # out of range
    with pytest.raises((ValidationError, ValueError)):
        TargetEntry(value="10.0.0.5", ports=["80;rm -rf"])  # injection
    with pytest.raises((ValidationError, ValueError)):
        TargetEntry(value="10.0.0.5", ports=["9000-8000"])  # descending


# ---- immutability ----

def test_config_is_frozen(example_config):
    with pytest.raises((ValidationError, AttributeError, TypeError)):
        example_config.engagement_id = "changed"