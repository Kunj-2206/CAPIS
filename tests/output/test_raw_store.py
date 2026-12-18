"""Tests for the raw-output logging pipeline — full, untruncated tool output persisted to disk."""
from __future__ import annotations

import json
from pathlib import Path

from capis.output.raw_store import RawOutputStore, CapturingExecutor


class _Status:
    def __init__(self, value): self.value = value


class _Result:
    def __init__(self, payload=None, status="ok", error=None):
        self.payload, self.status, self.error, self.duration_s = payload, _Status(status), error, 0.1


class _Action:
    def __init__(self, tool_id, target, port=None):
        self.tool_id, self.target, self.port, self.arguments = tool_id, target, port, {}


def test_full_output_is_written_untruncated(tmp_path):
    store = RawOutputStore(tmp_path)
    big = "<?xml version='1.0'?>\n" + ("A" * 10000)        # way past any console snippet
    path = store.write(_Action("nmap", "10.0.0.139"), _Result(payload=big))
    assert path and Path(path).exists()
    assert Path(path).read_text() == big                   # byte-for-byte, nothing trimmed
    assert Path(path).suffix == ".xml"                     # sniffed from content


def test_manifest_records_each_run(tmp_path):
    store = RawOutputStore(tmp_path)
    store.write(_Action("nuclei", "10.0.0.139", 80), _Result(payload='{"a":1}'))
    store.write(_Action("gobuster", "10.0.0.139", 80), _Result(payload="/admin\n/login"))
    lines = (Path(tmp_path) / "raw" / "manifest.jsonl").read_text().strip().splitlines()
    assert len(lines) == 2
    first = json.loads(lines[0])
    assert first["tool_id"] == "nuclei" and first["port"] == 80 and first["status"] == "ok"
    assert first["bytes"] == len('{"a":1}'.encode())
    assert first["file"].endswith(".json")                 # json sniffed


def test_error_payload_is_still_logged(tmp_path):
    store = RawOutputStore(tmp_path)
    path = store.write(_Action("sqlmap", "10.0.0.139", 80),
                       _Result(payload=None, status="error", error="binary not found on PATH"))
    assert "binary not found on PATH" in Path(path).read_text()


def test_capturing_executor_is_transparent(tmp_path):
    store = RawOutputStore(tmp_path)
    result = _Result(payload="hello world")

    class _Inner:
        def execute(self, action):
            return result

    out = CapturingExecutor(_Inner(), store).execute(_Action("httpx", "10.0.0.139", 80))
    assert out is result                                   # returns the inner result unchanged
    files = [p for p in (Path(tmp_path) / "raw").glob("*.txt")]
    assert files and files[0].read_text() == "hello world"
