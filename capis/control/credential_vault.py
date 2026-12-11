"""control/credential_vault.py — the Credential Vault: a deterministic secret broker.

Recon and parsing frequently surface secret material — a recovered password, an API
token, a captured hash. The knowledge graph deliberately REFUSES to store raw secrets
(its no-raw-secrets invariant), so the graph holds only an opaque *reference*; the raw
material lives here, behind a release check.

The safety property, in one line: a raw secret is released ONLY against an already
AUTHORIZED gateway decision for a matching action — so the hosted model, which only ever
proposes actions and never holds an authorized decision, can never obtain one.

  * STORE returns a ``CredentialRef`` carrying no secret — that is the thing safe to put
    in the knowledge graph and to show the model.
  * RELEASE takes the gateway's decision for the call that needs the secret. It yields
    the raw value only if that decision is authorized AND its action targets the host the
    credential is scoped to. Any other case raises ``CredentialAccessDenied``.
  * Every store / release / denial is emitted to the audit sink — by reference id and
    target, NEVER the secret. ``__repr__`` and every view are redacted too.

Injectable seam (same shape the gateway uses):
    audit_sink : (record: dict) -> None | None   (the audit log provides this)

Deterministic Tier-2 control-plane machinery: it does not reach any target and never
calls the model. The release gate trusts the control plane (the executor path) to pass a
real gateway decision; the model is never on that path.
"""
from __future__ import annotations

import secrets as _secrets
from dataclasses import dataclass
from typing import Callable, Optional, Protocol, runtime_checkable

from capis.common.types import ProposedAction

AuditSink = Callable[[dict], None]


@runtime_checkable
class Authorization(Protocol):
    """What ``release`` needs from a decision. The real object is
    ``capis.control.gateway.GatewayDecision``; duck-typed here so the vault stays
    decoupled from — and independently testable of — the gateway."""
    action: ProposedAction

    def authorized(self) -> bool: ...


class CredentialAccessDenied(Exception):
    """Raised when a raw secret is requested without a matching authorized decision.
    (Re-homes to a shared ``NotAuthorized`` once ``common/errors.py`` lands.)"""


@dataclass(frozen=True)
class CredentialRef:
    """An opaque handle to a stored secret. Carries NO secret material, so it is safe to
    store in the knowledge graph (as its ``ref``), to log, and to show the model."""
    ref_id: str
    target: str
    kind: str = "secret"       # descriptive only: password / token / hash / ...
    label: str = ""            # human tag, e.g. "svc_admin@app-01"

    def __repr__(self) -> str:   # defensive: there is no secret here, keep it that way
        return (f"CredentialRef(ref_id={self.ref_id!r}, target={self.target!r}, "
                f"kind={self.kind!r}, label={self.label!r})")


class CredentialVault:
    """Holds raw secrets; releases them only for already-authorized, scope-matching calls."""

    def __init__(self, audit_sink: Optional[AuditSink] = None,
                 ref_factory: Callable[[], str] = lambda: _secrets.token_hex(8)):
        self._secrets: dict[str, str] = {}          # ref_id -> raw secret (never leaves except via release)
        self._refs: dict[str, CredentialRef] = {}
        self._audit = audit_sink
        self._new_ref_id = ref_factory

    # ---- store ----

    def store(self, secret: str, *, target: str, kind: str = "secret",
              label: str = "") -> CredentialRef:
        """Store a raw secret scoped to ``target``; return a reference carrying no secret.
        Put the returned ``ref.ref_id`` in the KG (via ``observe_credential``), never the
        secret itself."""
        if not isinstance(secret, str) or secret == "":
            raise ValueError("secret must be a non-empty string")
        if not target:
            raise ValueError("a credential must be scoped to a target")
        ref_id = self._new_ref_id()
        while ref_id in self._refs:                 # vanishingly unlikely; stay correct anyway
            ref_id = self._new_ref_id()
        ref = CredentialRef(ref_id=ref_id, target=target, kind=kind, label=label)
        self._secrets[ref_id] = secret
        self._refs[ref_id] = ref
        self._emit("credential_stored", ref, reason="stored")
        return ref

    # ---- reference lookup (never returns a secret) ----

    def reference(self, ref_id: str) -> CredentialRef:
        ref = self._refs.get(ref_id)
        if ref is None:
            raise KeyError(f"no credential reference {ref_id!r}")
        return ref

    def references(self, target: Optional[str] = None) -> list[CredentialRef]:
        """All references, optionally filtered to one target. Never exposes secrets."""
        return [r for r in self._refs.values() if target is None or r.target == target]

    def __contains__(self, ref_id: object) -> bool:
        return ref_id in self._refs

    def __len__(self) -> int:
        return len(self._refs)

    # ---- release (the single guarded path to a raw secret) ----

    def release(self, ref: "CredentialRef | str", decision: Authorization) -> str:
        """Return the raw secret — ONLY for an authorized decision whose action targets the
        host this credential is scoped to. Raises ``CredentialAccessDenied`` otherwise.

        ``decision`` is a gateway decision for the call that needs the secret (in tests, any
        object exposing ``authorized()`` and ``action``)."""
        ref_id = ref.ref_id if isinstance(ref, CredentialRef) else ref
        stored = self._refs.get(ref_id)
        if stored is None:
            raise KeyError(f"no credential reference {ref_id!r}")

        if not _is_authorized(decision):
            self._emit("credential_release_denied", stored, reason="decision is not authorized")
            raise CredentialAccessDenied(
                f"release of {ref_id!r} refused: decision is not authorized")

        action = getattr(decision, "action", None)
        action_target = getattr(action, "target", None)
        if action_target != stored.target:
            self._emit("credential_release_denied", stored,
                       reason=f"scope mismatch: decision targets {action_target!r}, "
                              f"credential scoped to {stored.target!r}")
            raise CredentialAccessDenied(
                f"release of {ref_id!r} refused: authorized action targets {action_target!r}, "
                f"credential is scoped to {stored.target!r}")

        self._emit("credential_released", stored, reason="authorized release",
                   tool_id=getattr(action, "tool_id", None))
        return self._secrets[ref_id]

    # ---- internals ----

    def _emit(self, event: str, ref: CredentialRef, *, reason: str,
              tool_id: Optional[str] = None) -> None:
        if self._audit is None:
            return
        record = {"event": event, "ref_id": ref.ref_id, "target": ref.target,
                  "kind": ref.kind, "label": ref.label, "reason": reason}
        if tool_id is not None:
            record["tool_id"] = tool_id
        self._audit(record)        # by design the record never carries the secret

    def __repr__(self) -> str:
        return f"CredentialVault(stored={len(self._secrets)})"   # never the secrets


def _is_authorized(decision: Authorization) -> bool:
    """True only for an affirmatively-authorized decision. Accepts a callable
    ``authorized()`` (the real ``GatewayDecision``) or a truthy ``authorized`` attribute;
    anything else — including an object missing the attribute — is treated as NOT
    authorized (fail closed)."""
    attr = getattr(decision, "authorized", None)
    if callable(attr):
        return bool(attr())
    return bool(attr)
