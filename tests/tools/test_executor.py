"""Tests for the executor skeleton. The test subclasses implement a fake `_run` that returns
a string — they contact no target; they exercise the base scaffolding only.
"""
from __future__ import annotations

from capis.common.types import ProposedAction
from capis.engagement.kill_switch import KillSwitch
from capis.engagement.seams import ExecStatus
from capis.tools.executor import Executor, InertExecutor

ACTION = ProposedAction(tool_id="tcp_scan", target="10.0.0.50")


class _Spy(Executor):
    def __init__(self, **kw):
        super().__init__(**kw)
        self.ran = False

    def _run(self, action):
        self.ran = True
        return "fake-output"


def test_inert_executor_contacts_nothing():
    r = InertExecutor().execute(ACTION)
    assert r.status is ExecStatus.ERROR and not r.ok
    assert "inert" in r.error


def test_subclass_ok_path_returns_payload():
    r = _Spy().execute(ACTION)
    assert r.ok and r.payload == "fake-output"


def test_tripped_before_run_halts_and_run_is_not_called():
    ks = KillSwitch()
    ks.trip(reason="test")
    spy = _Spy(kill_switch=ks)
    r = spy.execute(ACTION)
    assert r.status is ExecStatus.HALTED and spy.ran is False


def test_exception_becomes_an_error_result():
    class Boom(Executor):
        def _run(self, action):
            raise ValueError("nope")
    r = Boom().execute(ACTION)
    assert r.status is ExecStatus.ERROR and "ValueError" in r.error


def test_timeout_becomes_a_timeout_result():
    class Slow(Executor):
        def _run(self, action):
            raise TimeoutError("too slow")
    assert Slow().execute(ACTION).status is ExecStatus.TIMEOUT


def test_trip_during_run_halts_on_the_post_check():
    ks = KillSwitch()

    class Tripper(Executor):
        def _run(self, action):
            ks.trip(reason="mid")          # switch flips while the call is in flight
            return "late-output"
    r = Tripper(kill_switch=ks).execute(ACTION)
    assert r.status is ExecStatus.HALTED and "mid-run" in r.error
