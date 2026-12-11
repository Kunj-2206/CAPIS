"""Tests for the credential vault — the deterministic secret broker.

Domain inputs only (a secret string, a target, real gateway decisions). The vault is not
config-dependent, so there is no scenario fixture — like the KG and audit-log tests, its
inputs are its own domain.

The load-bearing property under test: a raw secret comes out ONLY against an authorized
gateway decision whose action targets the host the credential is scoped to, and the secret
never appears in a reference, a repr, or an audit record.
"""
from __future__ import annotations

import pytest

from capis.common.types import ProposedAction
from capis.control.gateway import GatewayDecision, Outcome
from capis.control.credential_vault import (
    CredentialVault, CredentialRef, CredentialAccessDenied,
)

TARGET = "203.0.113.10"
OTHER = "203.0.113.99"
SECRET = "correct-horse-battery-staple"


def _decision(outcome: Outcome, target: str = TARGET,
              tool_id: str = "smb_login") -> GatewayDecision:
    """A real gateway decision — exercises the vault's duck-typing against the genuine type."""
    return GatewayDecision(outcome=outcome,
                           action=ProposedAction(tool_id=tool_id, target=target),
                           reason="test")


def test_store_returns_ref_carrying_no_secret():
    vault = CredentialVault()
    ref = vault.store(SECRET, target=TARGET, kind="password", label="svc@app")
    assert isinstance(ref, CredentialRef)
    assert ref.target == TARGET and ref.kind == "password"
    assert SECRET not in repr(ref)
    assert SECRET not in repr(vault)
    assert ref.ref_id in vault and len(vault) == 1


def test_release_returns_secret_for_matching_authorized_decision():
    vault = CredentialVault()
    ref = vault.store(SECRET, target=TARGET)
    assert vault.release(ref, _decision(Outcome.AUTHORIZED)) == SECRET


def test_release_refuses_unauthorized_decisions():
    vault = CredentialVault()
    ref = vault.store(SECRET, target=TARGET)
    with pytest.raises(CredentialAccessDenied):
        vault.release(ref, _decision(Outcome.DENIED))
    with pytest.raises(CredentialAccessDenied):
        vault.release(ref, _decision(Outcome.PENDING_APPROVAL))


def test_release_refuses_scope_mismatch_even_when_authorized():
    vault = CredentialVault()
    ref = vault.store(SECRET, target=TARGET)
    # authorized, but for an action against a different host than the credential's scope
    with pytest.raises(CredentialAccessDenied):
        vault.release(ref, _decision(Outcome.AUTHORIZED, target=OTHER))


def test_release_accepts_a_bare_ref_id_string():
    vault = CredentialVault()
    ref = vault.store(SECRET, target=TARGET)
    assert vault.release(ref.ref_id, _decision(Outcome.AUTHORIZED)) == SECRET


def test_unknown_reference_raises_keyerror():
    vault = CredentialVault()
    with pytest.raises(KeyError):
        vault.release("does-not-exist", _decision(Outcome.AUTHORIZED))
    with pytest.raises(KeyError):
        vault.reference("nope")


def test_audit_trail_records_events_but_never_the_secret():
    events: list[dict] = []
    vault = CredentialVault(audit_sink=events.append)
    ref = vault.store(SECRET, target=TARGET)
    vault.release(ref, _decision(Outcome.AUTHORIZED))              # authorized release
    with pytest.raises(CredentialAccessDenied):
        vault.release(ref, _decision(Outcome.DENIED))             # denied release
    kinds = [e["event"] for e in events]
    assert {"credential_stored", "credential_released", "credential_release_denied"} <= set(kinds)
    assert all(SECRET not in str(e) for e in events)              # the secret is in none of them
    released = next(e for e in events if e["event"] == "credential_released")
    assert released["ref_id"] == ref.ref_id and released["target"] == TARGET


def test_references_filter_by_target_and_never_expose_secret():
    vault = CredentialVault()
    a = vault.store("secret-a", target=TARGET)
    vault.store("secret-b", target=OTHER)
    here = vault.references(TARGET)
    assert [r.ref_id for r in here] == [a.ref_id]
    assert all("secret-a" not in repr(r) and "secret-b" not in repr(r)
               for r in vault.references())


def test_store_rejects_empty_secret_or_target():
    vault = CredentialVault()
    with pytest.raises(ValueError):
        vault.store("", target=TARGET)
    with pytest.raises(ValueError):
        vault.store("x", target="")


def test_malformed_decision_fails_closed():
    """An object that is not a real authorized decision releases nothing, even if its
    action target matches — the gate fails closed."""
    vault = CredentialVault()
    ref = vault.store(SECRET, target=TARGET)

    class Bogus:                       # no authorized() / no truthy 'authorized'
        action = ProposedAction(tool_id="x", target=TARGET)

    with pytest.raises(CredentialAccessDenied):
        vault.release(ref, Bogus())
