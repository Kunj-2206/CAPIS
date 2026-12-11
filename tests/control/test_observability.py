"""Tests for the observability feed — the live operator view.

Domain inputs: event dicts shaped like gateway decisions and executor results. The feed is
a pure read-model (it never governs), so these assert what it surfaces, not any decision.
"""
from __future__ import annotations

import pytest

from capis.output.observability import Observability


def _decision(outcome, tool_id="scan", target="203.0.113.10", port=445) -> dict:
    return {"event": "gateway_decision", "outcome": outcome,
            "tool_id": tool_id, "target": target, "port": port}


def test_emit_buffers_and_timestamps():
    obs = Observability()
    stored = obs.emit({"event": "gateway_decision", "outcome": "authorized"})
    assert "ts" in stored
    assert obs.recent(10)[-1]["outcome"] == "authorized"
    assert obs.metrics()["total_events"] == 1


def test_metrics_count_decisions_by_outcome_and_results_by_status():
    obs = Observability()
    obs.emit(_decision("authorized"))
    obs.emit(_decision("denied"))
    obs.emit(_decision("authorized"))
    obs.emit({"event": "execution", "status": "ok"})
    obs.emit({"event": "execution", "status": "error"})
    m = obs.metrics()
    assert m["decisions_by_outcome"] == {"authorized": 2, "denied": 1}
    assert m["results_by_status"] == {"ok": 1, "error": 1}


def test_pending_approval_surfaces_then_clears_on_resolution():
    obs = Observability()
    obs.emit(_decision("pending_approval", tool_id="pw_spray"))
    pending = obs.pending_approvals()
    assert len(pending) == 1 and pending[0]["tool_id"] == "pw_spray"
    obs.emit(_decision("authorized", tool_id="pw_spray"))   # same action, now resolved
    assert obs.pending_approvals() == []
    assert obs.metrics()["pending_approvals"] == 0


def test_distinct_pending_actions_tracked_separately():
    obs = Observability()
    obs.emit(_decision("pending_approval", tool_id="pw_spray", port=445))
    obs.emit(_decision("pending_approval", tool_id="pw_spray", port=3389))
    assert len(obs.pending_approvals()) == 2


def test_subscribe_receives_live_events_and_unsubscribe_stops_them():
    obs = Observability()
    seen: list[dict] = []
    unsub = obs.subscribe(seen.append)
    obs.emit(_decision("authorized"))
    assert len(seen) == 1
    unsub()
    obs.emit(_decision("denied"))
    assert len(seen) == 1                       # nothing after unsubscribe


def test_a_crashing_subscriber_does_not_break_the_feed():
    obs = Observability()
    good: list[dict] = []
    obs.subscribe(lambda _e: (_ for _ in ()).throw(RuntimeError("console blew up")))
    obs.subscribe(good.append)
    obs.emit(_decision("authorized"))           # must not raise
    assert len(good) == 1
    assert obs.metrics()["subscriber_errors"] == 1


def test_redacts_secret_bearing_keys_as_a_backstop():
    obs = Observability()
    stored = obs.emit({"event": "execution", "status": "ok",
                       "password": "hunter2", "token": "abc"})
    assert "password" not in stored and "token" not in stored
    assert all("hunter2" not in str(e) for e in obs.recent(10))


def test_recent_returns_defensive_copies():
    obs = Observability()
    obs.emit(_decision("authorized"))
    obs.recent(10)[0]["outcome"] = "tampered"
    assert obs.recent(10)[0]["outcome"] == "authorized"


def test_buffer_is_bounded_but_metrics_are_cumulative():
    obs = Observability(buffer_size=5)
    for _ in range(20):
        obs.emit(_decision("authorized"))
    assert len(obs.recent(100)) == 5            # buffer capped
    assert obs.metrics()["total_events"] == 20  # counters not capped


def test_emit_rejects_non_dict():
    obs = Observability()
    with pytest.raises(TypeError):
        obs.emit("not a dict")
