"""Tests for the learning ledger as a read-only aggregation over append-only per-run logs:
correct scoring, explore/exploit ranking, the concurrency property (two concurrent run files are
BOTH counted — the lost-update bug is gone), tolerance of partial lines, and path naming."""
from __future__ import annotations

import json
import os

from capis.learning.ledger import (ToolLedger, normalize_server, service_context, run_log_path)


def _event(tool, ctx, ok=True, findings=0):
    return {"event": "execution_result", "tool_id": tool, "context": ctx,
            "status": "ok" if ok else "error", "findings": findings}


def _write(d, name, events):
    with open(os.path.join(d, name), "w", encoding="utf-8") as fh:
        for e in events:
            fh.write(json.dumps(e) + "\n")


def test_normalize_and_context():
    assert normalize_server("Apache httpd 2.4.49") == "apache"
    assert normalize_server("Microsoft Windows RPC") == "windows"
    assert service_context("http", "nginx 1.25") == "http:nginx"


def test_scores_smoothed_from_run_logs(tmp_path):
    d = str(tmp_path)
    _write(d, "run_a.jsonl", [_event("nuclei", "http:apache", findings=3)] * 4)
    led = ToolLedger(log_dir=d)
    assert abs(led.score("nuclei", "http:apache") - 2.0) < 1e-9     # 12 / (4 + 2)
    assert led.score("nuclei", "http:nginx") is None


def test_concurrent_runs_are_both_counted(tmp_path):
    # Two runs executing at the same time write SEPARATE files; both must count. This is the
    # lost-update race the old shared-aggregate ledger had — now impossible.
    d = str(tmp_path)
    _write(d, "run_1.jsonl", [_event("nuclei", "http:apache", findings=2)] * 2)
    _write(d, "run_2.jsonl", [_event("nuclei", "http:apache", findings=4)] * 2)
    s = ToolLedger(log_dir=d).stats("nuclei", "http:apache")
    assert s["runs"] == 4 and s["findings"] == 12


def test_rank_prefers_proven_then_untried_then_poor(tmp_path):
    d = str(tmp_path)
    _write(d, "a.jsonl",
           [_event("nuclei", "http:apache", findings=4)] * 5
           + [_event("gobuster", "http:apache", ok=False, findings=0)] * 5)
    order = [r["tool_id"] for r in ToolLedger(log_dir=d).rank("http:apache",
                                                             ["gobuster", "nuclei", "nikto"])]
    assert order[0] == "nuclei"
    assert order.index("nikto") < order.index("gobuster")          # untried beats proven-poor


def test_tolerates_partial_or_corrupt_lines(tmp_path):
    # a line being appended by a concurrent run may be half-written; it must be skipped, not crash
    d = str(tmp_path)
    with open(os.path.join(d, "a.jsonl"), "w", encoding="utf-8") as fh:
        fh.write(json.dumps(_event("nuclei", "http:apache", findings=3)) + "\n")
        fh.write('{"event":"execution_result","tool_id":"nuc')     # truncated, no newline
    assert ToolLedger(log_dir=d).stats("nuclei", "http:apache")["runs"] == 1


def test_run_log_path_encodes_machine_time_target(tmp_path):
    p = run_log_path("HOST-1", "10.0.0.139", "abc12345", log_dir=str(tmp_path))
    base = os.path.basename(p)
    assert "HOST-1" in base and "10.0.0.139" in base and base.endswith(".jsonl")
    assert base[:8].isdigit()                                      # starts with a UTC date stamp
