"""tools/cred_store.py — the out-of-KG store for HARVESTED credential VALUES.

A credential found on a foothold (e.g. a password in a `.env` file) must be usable to pivot — but
its VALUE must never enter the knowledge graph (the KG records only a vault REFERENCE + the name and
source). This is the operational vault: a per-host JSON file in the temp dir (exactly like the
per-host cookie jar), mapping a short ref id (cred1, cred2, …) to {username, secret, source}. The
parser writes here when it harvests a credential; the context manager reads here to expose the value
as an @ref asset (secret), which the orchestrator substitutes into a host_exec command at run time —
the same path @reg_pass already takes. The secret lives only here and transiently in that
substitution; never in the KG, never on an argv.
"""
from __future__ import annotations

import json
import os
import re
import tempfile

_PREFIX = "capis_creds_"


def path_for(host: str) -> str:
    safe = re.sub(r"[^A-Za-z0-9._-]", "_", str(host or "unknown"))
    return os.path.join(tempfile.gettempdir(), f"{_PREFIX}{safe}.json")


def load(host: str) -> dict:
    """{ref_id: {"username":.., "secret":.., "source":..}} — empty if none/unreadable."""
    try:
        with open(path_for(host), "r", encoding="utf-8") as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def next_ref_id(host: str) -> str:
    return f"cred{len(load(host)) + 1}"


def save(host: str, ref_id: str, *, username: str = "", secret: str = "", source: str = "") -> None:
    """Merge one credential into the host's store. Idempotent on (secret, source): a value already
    stored under the same source is not duplicated under a new ref."""
    data = load(host)
    for rid, rec in data.items():
        if isinstance(rec, dict) and rec.get("secret") == secret and rec.get("source") == source:
            return                                           # already held — keep the first ref id
    data[ref_id] = {"username": username, "secret": secret, "source": source}
    try:
        with open(path_for(host), "w", encoding="utf-8") as fh:
            json.dump(data, fh)
    except OSError:
        pass                                                 # best-effort; harvesting never breaks parsing
