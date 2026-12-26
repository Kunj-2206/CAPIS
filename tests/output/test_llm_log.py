"""tests/output/test_llm_log.py — the per-turn LLM I/O log (<run>/llm.jsonl).

Covers the writer (ordering, turn numbering, never-raises) and the provider wiring (that a real
``complete``/``analyze`` call emits one record carrying the EXACT prompt the model saw and the
EXACT reply it produced). The point of this log is auditability: if a run reaches RCE but the
model says "no execution", the log must show whether uid=/gid= was in the prompt at all.
"""
import json
from pathlib import Path

import pytest

from capis.output.llm_log import LLMExchangeLog, usage_of
from capis.reasoning.api_model import OpenAIProvider, AnthropicProvider


# ------------------------------------------------------------------ fakes (no network, no key)

class _OAMsg:
    def __init__(self, c): self.content = c
class _OAChoice:
    def __init__(self, c, fr): self.message = _OAMsg(c); self.finish_reason = fr
class _OAUsage:
    prompt_tokens = 120; completion_tokens = 8; total_tokens = 128
class _OAResp:
    def __init__(self, c, fr="stop"): self.choices = [_OAChoice(c, fr)]; self.usage = _OAUsage()
class _OAClient:
    def __init__(self, replies): self.scripted = list(replies); self.seen = []
    @property
    def chat(self): return self
    @property
    def completions(self): return self
    def create(self, model, messages, **kw):
        self.seen.append(messages); return _OAResp(self.scripted.pop(0))


class _AnBlock:
    def __init__(self, text): self.type = "text"; self.text = text
class _AnUsage:
    input_tokens = 200; output_tokens = 12
class _AnResp:
    def __init__(self, text, stop="end_turn"):
        self.content = [_AnBlock(text)]; self.stop_reason = stop; self.usage = _AnUsage()
class _AnMessages:
    def __init__(self, outer): self.outer = outer
    def create(self, **kw):
        self.outer.seen.append(kw); return _AnResp(self.outer.scripted.pop(0))
class _AnClient:
    def __init__(self, replies):
        self.scripted = list(replies); self.seen = []; self.messages = _AnMessages(self)


def _lines(d):
    return [json.loads(l) for l in (Path(d) / "llm.jsonl").read_text().splitlines()]


# ------------------------------------------------------------------ writer

def test_writer_orders_records_and_numbers_only_action_turns(tmp_path):
    log = LLMExchangeLog(tmp_path)
    log.record({"kind": "decision", "phase": "recon", "output_text": "a"})
    log.record({"kind": "analysis", "output_text": "narrative"})      # not an action turn
    log.record({"kind": "decision", "phase": "exploit", "output_text": "b"})
    rows = _lines(tmp_path)
    assert [r["seq"] for r in rows] == [1, 2, 3]                        # every call, in order
    assert rows[0]["turn"] == 1 and rows[2]["turn"] == 2               # turns count decisions only
    assert "turn" not in rows[1]                                        # analysis has no turn number
    assert all("ts" in r for r in rows)                                # each stamped


def test_writer_never_raises_on_bad_payload(tmp_path):
    log = LLMExchangeLog(tmp_path)
    log.record({"kind": "decision", "obj": object()})                  # not JSON-native
    # degrades via default=str rather than throwing; a line is still written
    assert len(_lines(tmp_path)) == 1


def test_usage_of_tolerates_both_sdk_shapes():
    assert usage_of(_OAResp("x")) == {"prompt_tokens": 120, "completion_tokens": 8,
                                      "total_tokens": 128}
    assert usage_of(_AnResp("x")) == {"input_tokens": 200, "output_tokens": 12}
    assert usage_of(object()) is None


# ------------------------------------------------------------------ provider wiring (the real path)

def test_openai_complete_logs_exact_prompt_and_reply(tmp_path):
    log = LLMExchangeLog(tmp_path)
    client = _OAClient(['{"tool_id":"nmap_tcp_fast","target":"10.0.0.5","arguments":{}}'])
    prov = OpenAIProvider(model="gpt-6-luna", client=client, exchange_sink=log.record)
    prov.complete({"phase": "recon", "eligible_tools": [{"tool_id": "nmap_tcp_fast"}],
                   "findings": [{"vuln_class": "foothold", "detail": "uid=33(www-data) gid=33"}]})
    (rec,) = _lines(tmp_path)
    assert rec["turn"] == 1 and rec["kind"] == "decision" and rec["provider"] == "openai"
    # the prompt the model ACTUALLY saw is captured verbatim — this is the whole point of the log
    assert "uid=33(www-data)" in rec["input_user"]
    assert rec["input_system"]                                         # system prompt too
    assert rec["input_brief"]["phase"] == "recon"                      # structured brief too
    assert "nmap_tcp_fast" in rec["output_decision"]                   # the reply, verbatim
    assert rec["usage"]["total_tokens"] == 128 and rec["stop_reason"] == "stop"


def test_openai_complete_logs_the_error_turn_instead_of_crashing(tmp_path):
    log = LLMExchangeLog(tmp_path)
    client = _OAClient([])                                             # pop from empty -> raises
    prov = OpenAIProvider(model="gpt-6-luna", client=client, exchange_sink=log.record)
    assert prov.complete({"phase": "recon"}) is None                   # degrades to no-op
    (rec,) = _lines(tmp_path)
    assert rec["kind"] == "decision" and "error" in rec                # the empty turn is still logged
    assert "output_decision" not in rec


def test_anthropic_complete_logs_prompt_reply_and_stop_reason(tmp_path):
    log = LLMExchangeLog(tmp_path)
    client = _AnClient(['{"tool_id":"http_request","target":"h","arguments":{}}'])
    prov = AnthropicProvider(model="claude-x", client=client, exchange_sink=log.record)
    prov.complete({"phase": "exploit", "eligible_tools": [{"tool_id": "http_request"}],
                   "findings": [{"vuln_class": "response_variance", "detail": "len 54 vs 8001"}]})
    (rec,) = _lines(tmp_path)
    assert rec["provider"] == "anthropic" and rec["turn"] == 1
    assert "len 54 vs 8001" in rec["input_user"]
    assert "http_request" in rec["output_decision"]
    assert rec["stop_reason"] == "end_turn" and rec["usage"]["input_tokens"] == 200


def test_analysis_call_is_logged_without_a_turn_number(tmp_path):
    log = LLMExchangeLog(tmp_path)
    client = _OAClient(["www-data RCE via the VPN endpoint; admin via PUT settings."])
    prov = OpenAIProvider(model="gpt-6-luna", client=client, exchange_sink=log.record)
    prov.analyze("you are an analyst", "summarize")
    (rec,) = _lines(tmp_path)
    assert rec["kind"] == "analysis" and "turn" not in rec
    assert rec["input_user"] == "summarize"
    assert rec["output_text"].startswith("www-data RCE")               # the reply, not the prompt


def test_no_sink_means_no_file_and_no_error(tmp_path):
    # a provider built without a sink must behave exactly as before (logging is opt-in)
    client = _OAClient(['{"tool_id":"nmap_tcp_fast","target":"h","arguments":{}}'])
    prov = OpenAIProvider(model="gpt-6-luna", client=client)           # no exchange_sink
    assert prov.complete({"phase": "recon",
                          "eligible_tools": [{"tool_id": "nmap_tcp_fast"}]}) is not None
    assert not (tmp_path / "llm.jsonl").exists()


# ------------------------------------------------------------------ zero-touch env-var fallback

def test_env_var_auto_wires_the_sink_without_a_runner_edit(tmp_path, monkeypatch):
    from capis.reasoning.api_model import build_api_backend
    monkeypatch.setenv("CAPIS_LLM_LOG_DIR", str(tmp_path))
    be = build_api_backend("openai", model="gpt-6-luna",
                           client=_OAClient(['{"tool_id":"nmap_tcp_fast","target":"h","arguments":{}}']))
    assert be._exchange_sink is not None                               # env var alone wired it
    be.complete({"phase": "recon", "eligible_tools": [{"tool_id": "nmap_tcp_fast"}]})
    rows = _lines(tmp_path)
    assert rows and rows[0]["turn"] == 1 and rows[0]["output_decision"]


def test_explicit_sink_takes_precedence_over_env_var(tmp_path, monkeypatch):
    from capis.reasoning.api_model import build_api_backend
    monkeypatch.setenv("CAPIS_LLM_LOG_DIR", str(tmp_path))
    seen = []
    be = build_api_backend("openai", model="gpt-6-luna", client=_OAClient(['done']),
                           exchange_sink=seen.append)
    be.complete({"phase": "x", "eligible_tools": []})
    assert seen and not (tmp_path / "llm.jsonl").exists()               # went to the explicit sink


def test_no_env_and_no_sink_leaves_logging_off(tmp_path, monkeypatch):
    from capis.reasoning.api_model import build_api_backend
    monkeypatch.delenv("CAPIS_LLM_LOG_DIR", raising=False)
    be = build_api_backend("openai", model="gpt-6-luna", client=_OAClient(['done']))
    assert be._exchange_sink is None                                   # unchanged default: opt-in
