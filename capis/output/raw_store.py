"""output/raw_store.py — persist every tool's FULL, untruncated raw output to disk.

The executor returns each tool's complete stdout (or its report-file contents) as
``ExecutionResult.payload``; the parser then distils that into KG facts, and the console trace
only ever showed a 1200-char snippet. This module keeps the *whole* output, per run, so nmap /
gobuster / nuclei / nikto / arjun / … output is never lost to truncation.

Two pieces:
  * ``RawOutputStore`` — writes each result's full payload to its own file under ``<run>/raw/`` and
    appends a line to ``<run>/raw/manifest.jsonl`` (seq, timestamp, tool, target, port, status,
    bytes, filename). The file extension is sniffed from the content (xml / json / txt) so the
    files open sensibly, but the bytes are exactly what the tool produced — nothing trimmed.
  * ``CapturingExecutor`` — a transparent wrapper around any executor: it runs the inner executor,
    writes the raw output via the store, and returns the result unchanged. Drop it into the
    executor chain and every tool run is captured, with no change to the governed core.

It stores; it runs nothing and contacts no target.
"""
from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

_UNSAFE = re.compile(r"[^A-Za-z0-9._-]+")


def _slug(value) -> str:
    s = _UNSAFE.sub("_", str(value or "")).strip("_")
    return s or "unknown"


def _ext_for(payload: str) -> str:
    """Sniff a sensible extension from the content itself (no per-tool assumptions)."""
    head = (payload or "").lstrip()[:1]
    if head == "<":
        return "xml"
    if head in ("{", "["):
        return "json"
    return "txt"


class RawOutputStore:
    """Writes each tool run's full raw output to its own file + a manifest, under <run_dir>/raw/."""

    def __init__(self, run_dir) -> None:
        self._dir = Path(run_dir) / "raw"
        self._dir.mkdir(parents=True, exist_ok=True)
        self._manifest = self._dir / "manifest.jsonl"
        self._seq = 0

    @property
    def directory(self) -> Path:
        return self._dir

    def write(self, action, result) -> Optional[str]:
        """Persist one result. Returns the file path written, or None if nothing could be written.
        Best-effort: never raises (logging must not break the engagement)."""
        try:
            self._seq += 1
            status = getattr(getattr(result, "status", None), "value",
                             str(getattr(result, "status", "unknown")))
            payload = getattr(result, "payload", None)
            error = getattr(result, "error", None)
            body = payload if (payload is not None and str(payload) != "") else (error or "")
            body = "" if body is None else str(body)

            port = getattr(action, "port", None)
            ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
            name = f"{self._seq:03d}_{ts}_{_slug(getattr(action, 'tool_id', 'tool'))}_" \
                   f"{_slug(getattr(action, 'target', ''))}"
            if port:
                name += f"_p{_slug(port)}"
            path = self._dir / f"{name}.{_ext_for(body)}"
            path.write_text(body, encoding="utf-8", errors="replace")

            entry = {
                "seq": self._seq,
                "ts": ts,
                "tool_id": getattr(action, "tool_id", None),
                "target": getattr(action, "target", None),
                "port": port,
                "status": status,
                "error": error,
                "bytes": len(body.encode("utf-8", errors="replace")),
                "file": path.name,
            }
            with self._manifest.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(entry, default=str) + "\n")
            return str(path)
        except Exception:        # noqa: BLE001 — raw capture is best-effort, never load-bearing
            return None


class CapturingExecutor:
    """Transparent executor wrapper: runs the inner executor, persists the full raw output via a
    RawOutputStore, and returns the result unchanged. Add it to the executor chain to capture every
    tool run; it changes no decision and contacts no target."""

    def __init__(self, inner, store: RawOutputStore) -> None:
        self._inner = inner
        self._store = store

    def execute(self, action):
        result = self._inner.execute(action)
        self._store.write(action, result)
        return result
