"""output/llm_log.py — persist EVERY LLM exchange of a run, verbatim, to <run>/llm.jsonl.

One JSON object per line, one line per model call, in call order. For an action turn the line
carries the EXACT prompt the model was shown (system + rendered user brief) and the EXACT reply
it produced (raw text, the parsed decision, and why it stopped). This is an observability log,
not a control surface: it reads what flows through the model seam and writes it down. It makes
no decision, matches no signature, and changes nothing about what the model is asked or told.

Why it exists: when a run reaches RCE but the model reports "no command execution", the only way
to tell a model failure from a context failure is to read what the model actually saw and said.
This file is that record — turn 1's nmap brief and reply, turn 2's, and so on.

Secrets: the prompt is secret-free by construction (a secret asset's literal value is stripped at
the context seam — the model only ever sees its @ref and label), so neither the prompt nor the
model's own text can contain a harvested secret value. This log therefore stores the prompt and
reply in full, with no redaction pass of its own.

It stores; it runs nothing, contacts no target, and never raises into the run — a logging failure
degrades to a dropped line, never a crashed engagement.
"""
from __future__ import annotations

import json
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional


class LLMExchangeLog:
    """Append-only JSONL sink for model exchanges. Wire ``.record`` in as a provider's
    ``exchange_sink``; it is called once per LLM call with a plain dict of fields."""

    def __init__(self, run_dir) -> None:
        self._path = Path(run_dir) / "llm.jsonl"
        self._path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._seq = 0        # every record, in order (decisions AND analysis)
        self._turn = 0        # action turns only (kind == "decision")

    @property
    def path(self) -> Path:
        return self._path

    def record(self, fields: dict) -> None:
        """Write one exchange. Never raises: a logging error must not break the engagement."""
        try:
            with self._lock:
                self._seq += 1
                line = {"seq": self._seq, "ts": datetime.now(timezone.utc).isoformat()}
                if fields.get("kind", "decision") == "decision":
                    self._turn += 1
                    line["turn"] = self._turn
                line.update(fields)
                with self._path.open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps(line, ensure_ascii=False, default=_stringify) + "\n")
        except Exception:    # noqa: BLE001 — observability must never crash the run
            pass


def _stringify(obj: Any) -> str:
    """Last-resort JSON coercion for anything not natively serializable (kept verbatim-ish rather
    than dropped, so the log never loses a field to a type error)."""
    try:
        return str(obj)
    except Exception:        # noqa: BLE001
        return "<unserializable>"


def usage_of(resp: Any) -> Optional[dict]:
    """Pull token counts off a provider response, tolerant of both SDK shapes (Anthropic:
    input_tokens/output_tokens; OpenAI: prompt_tokens/completion_tokens/total_tokens)."""
    u = getattr(resp, "usage", None)
    if u is None:
        return None
    out = {}
    for name in ("input_tokens", "output_tokens", "prompt_tokens",
                 "completion_tokens", "total_tokens"):
        v = getattr(u, name, None)
        if v is not None:
            out[name] = v
    return out or None
