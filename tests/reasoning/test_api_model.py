"""tests/reasoning/test_api_model.py — the real API-backed decider, with a mocked client.

No network call is made: every test injects a fake client (or asserts a config error before a
client is built). These prove the decider still governs — ineligible tools refused, unparseable
output degraded to a safe no-op — with a real-shaped provider behind it.
"""
from types import SimpleNamespace

import pytest

from capis.common.types import ProposedAction
from capis.reasoning.api_model import (
    AnthropicProvider, ModelConfigError, OpenAIProvider, build_api_model, _extract_json,
    _render_user,
)


def test_prompt_wires_the_read_act_rechain_loop():
    """The decide->act->re-decide loop must be stated in the prompt, or the model never uses the
    fetch/act tools in sequence."""
    text = _render_user({"phase": "enumeration", "eligible_tools": [], "findings": [],
                         "history": [], "targets": {}})
    assert "READ CONTENT BEFORE ACTING" in text and "http_fetch" in text
    assert "ACT ON WHAT YOU READ" in text and "http_request" in text
    assert "CHAIN, DON'T STOP EARLY" in text
    # it tells the model the request-composition shape
    assert '"method"' in text and '"path"' in text and '"body"' in text

ELIGIBLE = [
    {"tool_id": "tcp_scan", "risk_class": "recon", "description": "port scan",
     "requires": [], "produces": ["host", "service"], "guidance": "use first"},
    {"tool_id": "service_scan", "risk_class": "enumeration", "description": "versions",
     "requires": ["service"], "produces": ["service"], "guidance": "after tcp_scan"},
]


def _context(phase="recon", tools=ELIGIBLE):
    return SimpleNamespace(phase=phase, eligible_tools=tuple(tools), state={"hosts": 1},
                           references=(), opportunities=(), coverage={"explored_fraction": 0.1})


def _anthropic_client(text):
    resp = SimpleNamespace(content=[SimpleNamespace(type="text", text=text)])
    return SimpleNamespace(messages=SimpleNamespace(create=lambda **kw: resp))


def _raising_client(exc):
    def _create(**kw):
        raise exc
    return SimpleNamespace(messages=SimpleNamespace(create=_create))


# ---- the happy path: a real-shaped reply becomes a governed proposal ----

def test_valid_reply_becomes_a_proposed_action():
    client = _anthropic_client(
        '{"tool_id":"tcp_scan","target":"10.0.0.50","port":null,"arguments":{"ports":"1-1000"}}')
    model = build_api_model("anthropic", client=client)
    action = model.propose(_context())
    assert isinstance(action, ProposedAction)
    assert action.tool_id == "tcp_scan" and action.target == "10.0.0.50"
    assert action.arguments == {"ports": "1-1000"}


def test_done_reply_means_phase_drained():
    model = build_api_model("anthropic", client=_anthropic_client('{"done": true}'))
    assert model.propose(_context()) is None


def test_reply_wrapped_in_prose_and_fences_is_still_parsed():
    text = 'Here is my choice:\n```json\n{"tool_id":"service_scan","target":"10.0.0.50",' \
           '"arguments":{"ports":"445"}}\n```\nThat should help.'
    model = build_api_model("anthropic", client=_anthropic_client(text))
    action = model.propose(_context())
    assert action is not None and action.tool_id == "service_scan"


# ---- governance still holds with a real model behind the seam ----

def test_ineligible_tool_is_refused():
    # the model names a tool that is not in the eligible set -> decider drops it
    client = _anthropic_client('{"tool_id":"pw_spray","target":"10.0.0.50","arguments":{}}')
    model = build_api_model("anthropic", client=client)
    assert model.propose(_context()) is None


def test_api_error_degrades_to_safe_noop_not_crash():
    seen = []
    provider = AnthropicProvider(client=_raising_client(RuntimeError("503 overloaded")),
                                 on_error=seen.append)
    from capis.reasoning.hosted_model import HostedModelDecider
    model = HostedModelDecider(complete=provider.complete)
    assert model.propose(_context()) is None          # no exception escapes
    assert seen and isinstance(seen[0], RuntimeError)  # the error was surfaced to the hook


def test_unparseable_reply_is_a_safe_noop():
    model = build_api_model("anthropic", client=_anthropic_client("I cannot help with that."))
    assert model.propose(_context()) is None


# ---- key handling: loud failure, never a silent scripted fallback ----

def test_missing_anthropic_key_fails_loud(monkeypatch):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.delenv("CAPIS_MODEL_ID", raising=False)
    with pytest.raises(ModelConfigError) as e:
        build_api_model("anthropic")                  # no client, no key
    assert "ANTHROPIC_API_KEY" in str(e.value)


def test_missing_openai_key_fails_loud(monkeypatch):
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    with pytest.raises(ModelConfigError) as e:
        build_api_model("openai")
    assert "OPENAI_API_KEY" in str(e.value)


def test_unknown_provider_fails_loud():
    with pytest.raises(ModelConfigError):
        build_api_model("llama-local")


# ---- provider swap: OpenAI behind the identical interface ----

def test_openai_provider_same_interface():
    resp = SimpleNamespace(choices=[SimpleNamespace(
        message=SimpleNamespace(content='{"tool_id":"tcp_scan","target":"10.0.0.50","arguments":{}}'))])
    client = SimpleNamespace(chat=SimpleNamespace(
        completions=SimpleNamespace(create=lambda **kw: resp)))
    model = build_api_model("openai", client=client)
    action = model.propose(_context())
    assert action is not None and action.tool_id == "tcp_scan"


def test_default_model_id_is_configurable(monkeypatch):
    monkeypatch.setenv("CAPIS_MODEL_ID", "claude-sonnet-5-5")
    provider = AnthropicProvider(client=_anthropic_client("{}"))
    assert provider.model == "claude-sonnet-5-5"


# ---- _extract_json unit ----

@pytest.mark.parametrize("text,expected", [
    ('{"a":1}', '{"a":1}'),
    ('```json\n{"a":1}\n```', '{"a":1}'),
    ('prefix {"a":1} suffix', '{"a":1}'),
    ("no json here", None),
    ("", None),
    ("{not valid json}", None),
])
def test_extract_json(text, expected):
    assert _extract_json(text) == expected
