"""Tests for the kill switch — the one-way halt latch."""
import time

from capis.engagement.kill_switch import KillSwitch, KillSignal


def test_starts_untripped():
    assert KillSwitch().is_tripped is False


def test_trip_latches_and_records():
    ks = KillSwitch()
    ks.trip(reason="operator pressed stop", source="console")
    assert ks.is_tripped is True
    assert isinstance(ks.signal, KillSignal)
    assert ks.signal.reason == "operator pressed stop"
    assert ks.signal.source == "console"


def test_trip_is_idempotent_first_wins():
    ks = KillSwitch()
    ks.trip(reason="first", source="a")
    ks.trip(reason="second", source="b")
    assert ks.signal.reason == "first"       # first trip is kept
    assert ks.signal.source == "a"


def test_trip_condition_latches_on_read():
    ks = KillSwitch()
    flag = {"stop": False}
    ks.add_trip_condition(lambda: "deadline exceeded" if flag["stop"] else None)
    assert ks.is_tripped is False
    flag["stop"] = True
    assert ks.is_tripped is True             # condition trips it on read
    assert ks.signal.reason == "deadline exceeded"
    assert ks.signal.source == "condition"


def test_audit_record_shape():
    ks = KillSwitch()
    ks.trip(reason="r", source="s")
    rec = ks.signal.to_audit_record()
    assert rec["event"] == "kill_switch_tripped"
    assert rec["reason"] == "r" and rec["source"] == "s"
    assert isinstance(rec["at"], float)
