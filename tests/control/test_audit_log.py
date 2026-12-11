"""Tests for the Audit Log.

Unit tests use plain event dicts (the audit log records events; it is not engagement-
config-dependent). The integration test wires `audit_log.record` in as the gateway's
`audit_sink` (using the `scenario` fixture for the config/scope parts) to prove the
canonical wiring.
"""
import json

import pytest

from capis.common.types import ProposedAction
from capis.control.audit_log import AuditLog
from capis.control.scope import ScopeEnforcer
from capis.control.gateway import PolicyGateway
from capis.common.types import RiskClass


def counter_clock():
    t = {"n": 0}
    def now():
        t["n"] += 1
        return f"t{t['n']}"
    return now


# ---- append + enrichment ----

def test_record_enriches_with_seq_ts_and_hash():
    log = AuditLog(now=counter_clock())
    entry = log.record({"event": "gateway_decision", "outcome": "authorized"})
    assert entry["seq"] == 0 and entry["ts"] == "t1"
    assert entry["prev_hash"] == "0" * 64
    assert len(entry["hash"]) == 64
    assert log.count() == 1


def test_sequence_increments_and_chains():
    log = AuditLog()
    a = log.record({"event": "x"})
    b = log.record({"event": "y"})
    assert b["seq"] == 1
    assert b["prev_hash"] == a["hash"]          # chained to the previous entry


def test_non_dict_event_rejected():
    with pytest.raises(TypeError):
        AuditLog().record("not a dict")


# ---- append-only / defensive copies ----

def test_events_returns_defensive_copies():
    log = AuditLog()
    log.record({"event": "x", "data": 1})
    got = log.events()
    got[0]["data"] = 999            # mutate the returned copy
    assert log.events()[0]["data"] == 1    # internal trail unchanged


def test_reserved_fields_cannot_be_injected():
    # a caller trying to set seq/hash is ignored; the log assigns them
    log = AuditLog(now=counter_clock())
    entry = log.record({"event": "x", "seq": 999, "hash": "fake"})
    assert entry["seq"] == 0 and entry["hash"] != "fake"


# ---- tamper-evidence ----

def test_integrity_holds_for_untouched_log():
    log = AuditLog()
    for i in range(5):
        log.record({"event": "e", "i": i})
    assert log.verify_integrity() is True


def test_tampering_is_detected():
    log = AuditLog()
    for i in range(5):
        log.record({"event": "e", "i": i})
    # tamper with a past record's content directly in the internal list
    log._events[2]["i"] = 999
    assert log.verify_integrity() is False      # chain broken -> detected


def test_reordering_is_detected():
    log = AuditLog()
    for i in range(4):
        log.record({"event": "e", "i": i})
    log._events[1], log._events[2] = log._events[2], log._events[1]
    assert log.verify_integrity() is False


# ---- durable JSONL persistence ----

def test_persists_to_jsonl(tmp_path):
    p = tmp_path / "audit" / "trail.jsonl"
    log = AuditLog(path=p)
    log.record({"event": "a"})
    log.record({"event": "b"})
    lines = p.read_text().strip().splitlines()
    assert len(lines) == 2
    assert json.loads(lines[0])["event"] == "a"
    assert json.loads(lines[1])["seq"] == 1


# ---- queries ----

def test_by_event_and_summary():
    log = AuditLog()
    log.record({"event": "gateway_decision", "outcome": "authorized"})
    log.record({"event": "gateway_decision", "outcome": "denied"})
    log.record({"event": "orchestrator", "phase": "recon"})
    assert len(log.by_event("gateway_decision")) == 2
    s = log.summary()
    assert s["total"] == 3
    assert s["by_event"]["gateway_decision"] == 2
    assert s["by_outcome"]["authorized"] == 1 and s["by_outcome"]["denied"] == 1


def test_tail():
    log = AuditLog()
    for i in range(10):
        log.record({"event": "e", "i": i})
    last3 = log.tail(3)
    assert [e["i"] for e in last3] == [7, 8, 9]


# ---- integration: audit_log.record IS the gateway's audit_sink ----

def test_audit_log_is_the_gateway_sink(scenario):
    log = AuditLog()
    scope = ScopeEnforcer(scenario.config, resolver=lambda h: [scenario.in_scope_ip])
    gw = PolicyGateway(scenario.config, scope,
                       classify_risk=lambda tid: RiskClass.RECON if tid == "scan" else None,
                       audit_sink=log.record)          # <-- the canonical wiring
    gw.authorize(ProposedAction(tool_id="scan", target=scenario.in_scope_ip))         # authorized
    gw.authorize(ProposedAction(tool_id="scan", target=scenario.out_of_scope_ip))     # denied
    assert log.count() == 2
    assert log.verify_integrity() is True
    outcomes = [e["outcome"] for e in log.by_event("gateway_decision")]
    assert outcomes == ["authorized", "denied"]
