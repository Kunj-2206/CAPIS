"""learning/ledger.py — tool-effectiveness learning, built on append-only run logs.

DESIGN (concurrency- and multi-machine-safe):
  * The SOURCE OF TRUTH is the per-run audit log — one append-only JSONL file per engagement,
    named by machine + timestamp + target under ~/.capis/runs/ (override: CAPIS_LOG_DIR). Each
    'execution_result' line carries the machine, target, tool, situation context, status and
    findings. Append-only + a separate file per run means two engagements running at the SAME
    TIME never corrupt or overwrite each other's data, and every event is timestamped.
  * The ToolLedger is a READ-ONLY VIEW: it aggregates those run logs on demand to score and rank
    tools by findings-per-situation. Because it only reads, there is no lost-update race — the
    flaw of a single shared mutable aggregate file.

A *situation* (context) is 'category:server', e.g. http:apache, smb:windows — so learning is per
kind-of-target and accrues across runs and machines (share the runs dir to pool machines).
"""
from __future__ import annotations

import glob
import json
import os
import re
from datetime import datetime, timezone
from typing import Optional

_SMOOTH_K = 2.0            # findings / (runs + K): damps tiny samples
_EXPLORE_SCORE = 0.5       # untried tools rank here: ahead of proven-poor, behind proven-good

_SERVER_TOKENS = ("apache", "nginx", "iis", "express", "node", "tomcat", "werkzeug", "caddy",
                  "openresty", "lighttpd", "gunicorn", "jetty", "haproxy", "windows", "samba",
                  "openssh", "vsftpd", "proftpd", "realvnc", "tightvnc")


def normalize_server(product: Optional[str]) -> str:
    """Reduce a raw banner/product to a stable token: 'Apache httpd 2.4.49' -> 'apache'."""
    if not product:
        return "unknown"
    low = str(product).lower()
    for tok in _SERVER_TOKENS:
        if tok in low:
            return tok
    return "unknown"


def service_context(category: str, product: Optional[str]) -> str:
    """The learning key: '<category>:<server>', e.g. 'http:apache'."""
    return f"{category or 'other'}:{normalize_server(product)}"


def default_log_dir() -> str:
    env = os.environ.get("CAPIS_LOG_DIR")
    if env:
        return env
    return os.path.join(os.path.expanduser("~"), ".capis", "runs")


def _safe(s: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "-", str(s or "x"))[:40]


def run_log_path(machine: str, target: str, run_id: str, log_dir: Optional[str] = None) -> str:
    """Build the per-run log path: <dir>/<utc-ts>_<machine>_<target>_<runid>.jsonl.
    One file per run keeps concurrent runs from colliding and encodes machine+time+target."""
    d = log_dir or default_log_dir()
    os.makedirs(d, exist_ok=True)
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    return os.path.join(d, f"{ts}_{_safe(machine)}_{_safe(target)}_{_safe(run_id)}.jsonl")


class ToolLedger:
    """Read-only effectiveness view aggregated from the per-run logs in a directory."""

    def __init__(self, log_dir: Optional[str] = None) -> None:
        self.log_dir = log_dir or default_log_dir()

    # ---- aggregation (reads every run log; tolerant of partial/concurrent writes) ----
    def _aggregate(self) -> dict:
        agg: dict = {}
        for path in glob.glob(os.path.join(self.log_dir, "*.jsonl")):
            try:
                with open(path, "r", encoding="utf-8", errors="replace") as fh:
                    for line in fh:
                        line = line.strip()
                        if not line:
                            continue
                        try:
                            e = json.loads(line)
                        except json.JSONDecodeError:
                            continue                       # a line mid-append; skip it
                        if not isinstance(e, dict) or e.get("event") != "execution_result":
                            continue
                        tool, ctx = e.get("tool_id"), e.get("context")
                        if not tool or not ctx:
                            continue
                        a = agg.setdefault((tool, ctx), {"runs": 0, "ok": 0, "findings": 0})
                        a["runs"] += 1
                        a["ok"] += 1 if e.get("status") == "ok" else 0
                        a["findings"] += max(0, int(e.get("findings") or 0))
            except OSError:
                continue
        return agg

    # ---- scoring / ranking ----
    def stats(self, tool_id: str, context: str, agg: Optional[dict] = None) -> Optional[dict]:
        return (agg if agg is not None else self._aggregate()).get((tool_id, context))

    @staticmethod
    def _score(entry: Optional[dict]) -> Optional[float]:
        if not entry or entry.get("runs", 0) <= 0:
            return None
        return entry["findings"] / (entry["runs"] + _SMOOTH_K)

    def score(self, tool_id: str, context: str) -> Optional[float]:
        return self._score(self.stats(tool_id, context))

    def rank(self, context: str, candidates: list) -> list:
        """Order candidate tool_ids best-first for this situation. Each row:
        {tool_id, score, runs, findings, tried}. Untried tools take an exploration score so they
        rank ahead of proven-poor tools but behind proven-good ones."""
        agg = self._aggregate()
        rows = []
        for tool_id in candidates:
            e = agg.get((tool_id, context))
            sc = self._score(e)
            rows.append({"tool_id": tool_id, "score": sc, "runs": (e or {}).get("runs", 0),
                         "findings": (e or {}).get("findings", 0), "tried": sc is not None})
        rows.sort(key=lambda r: -(r["score"] if r["score"] is not None else _EXPLORE_SCORE))
        return rows

    def annotate(self, tool_id: str, context: str, agg: Optional[dict] = None) -> str:
        e = self.stats(tool_id, context, agg=agg)
        if not e or e.get("runs", 0) <= 0:
            return "no data yet — worth trying"
        runs = e["runs"]
        label = f"avg {e['findings'] / runs:.1f} findings over {runs} run(s)"
        errs = runs - e.get("ok", 0)
        if errs:
            label += f", {errs} error(s)"
        return label

    def summary(self, top: int = 5) -> str:
        """'What the system has learned': best tools per situation, across all runs/machines."""
        agg = self._aggregate()
        by_ctx: dict = {}
        for (tool_id, ctx), e in agg.items():
            by_ctx.setdefault(ctx, []).append((tool_id, e))
        if not by_ctx:
            return "(no runs logged yet)"
        lines = []
        for ctx in sorted(by_ctx):
            ranked = sorted(by_ctx[ctx], key=lambda te: -(self._score(te[1]) or 0))
            lines.append(f"{ctx}:")
            for tool_id, e in ranked[:top]:
                avg = e["findings"] / e["runs"] if e["runs"] else 0
                lines.append(f"    {tool_id:<14} avg {avg:.1f} findings / {e['runs']} run(s)")
        return "\n".join(lines)
