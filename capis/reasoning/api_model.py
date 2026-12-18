"""reasoning/api_model.py — a real API-backed decider behind the hosted_model seam.

``HostedModelDecider`` already owns the governance-shaped parts of "the model proposes":
it builds the per-turn request from the assembled context, parses the reply, and REFUSES any
proposal naming a tool that is not eligible in that context. The only thing it needs is the
live network call, injected as ``complete: request_dict -> reply``. This module supplies that
call for a real LLM, so ``build_api_model(...)`` returns a ``HostedModelDecider`` that drops in
wherever ``ScriptedModel`` sits — same ``propose`` interface, no orchestrator change.

What stays true with a real model wired in:
  * the model only PROPOSES — its output still goes through the gateway (scope, risk class,
    approval, budget); nothing it says becomes canonical state. The parser remains the sole
    writer of the KG.
  * it sees only the sanitized context the context manager built (counts, eligible tools,
    references, opportunities) — no raw secrets, per the credential-vault rule.
  * its reply is parsed into the ``{tool_id, target, port, arguments}`` shape, and the decider
    drops anything ineligible. Unparseable output becomes ``None`` (a safe "nothing more to
    propose"), never a crash.

Providers are swappable behind one ``complete`` shape. Anthropic (Claude) is implemented in
full; OpenAI is implemented behind the same interface. The API key is read from an environment
variable (``ANTHROPIC_API_KEY`` / ``OPENAI_API_KEY``), never hardcoded and never written to
disk; if it is absent the provider fails loud at construction — it does NOT silently fall back
to the scripted model.
"""
from __future__ import annotations

import json
import os
import re
from typing import Any, Callable, Optional

from capis.reasoning.hosted_model import HostedModelDecider

# Sensible default model (configurable via arg or the CAPIS_MODEL_ID env var).
DEFAULT_ANTHROPIC_MODEL = "claude-opus-5-5"
DEFAULT_OPENAI_MODEL = "gpt-6-luna"

_FENCE = re.compile(r"```(?:json)?\s*(.*?)\s*```", re.DOTALL)
_FIRST_OBJECT = re.compile(r"\{.*\}", re.DOTALL)

_SYSTEM = (
    "You are the discovery planner inside a governed, AUTHORIZED penetration-testing engagement. "
    "Each turn you choose the single most useful next action from the eligible tools, or declare "
    "the current phase drained. You only PROPOSE: every action is independently authorized by a "
    "policy gateway (scope, risk class, approval, budget) before it can run, so propose freely "
    "within the eligible set and never assume a proposal will execute. "
    "Respond with ONLY one JSON object and nothing else:\n"
    '  {\"tool_id\": \"<one eligible tool_id>\", \"target\": \"<in-scope target>\", '
    '\"port\": <int or null>, \"arguments\": {<tool args>}, \"reason\": \"<one short clause>\"}\n'
    "or, when no eligible tool would reveal anything new for this phase:\n"
    '  {\"done\": true, \"reason\": \"<why the phase is drained>\"}\n'
    "'reason' is a brief rationale shown to the operator; keep it to one clause. "
    "Choose only a tool_id from the eligible list. Do not invent tools, targets, or arguments "
    "not grounded in the context. No prose, no code fences."
)


class ModelConfigError(RuntimeError):
    """Raised at construction when a provider cannot be configured (e.g. missing API key).
    Deliberately NOT caught into a scripted-model fallback — a missing key must fail loud."""


# --------------------------------------------------------------------------- Anthropic

class AnthropicProvider:
    """A ``complete`` backed by the Anthropic Messages API (Claude)."""

    def __init__(self, *, model: Optional[str] = None, api_key: Optional[str] = None,
                 timeout: float = 30.0, max_retries: int = 2, max_tokens: int = 16000,
                 effort: str = "low", client: Any = None,
                 on_error: Optional[Callable[[Exception], None]] = None,
                 logger: Optional[Callable[[str], None]] = None) -> None:
        # max_tokens is generous ON PURPOSE. On Opus 5/5.5 thinking is always on and cannot be
        # disabled; a small cap (the old 2048) is spent on thinking and the turn hits
        # stop_reason="max_tokens" BEFORE any text block is emitted, so the reply parses as empty
        # and the phase looks "drained" every turn. Only tokens actually produced are billed, so
        # a high ceiling costs nothing extra but leaves room for the answer after thinking.
        self.model = model or os.environ.get("CAPIS_MODEL_ID") or DEFAULT_ANTHROPIC_MODEL
        self.max_tokens = max_tokens
        self.effort = effort
        self._on_error = on_error
        self._log = logger
        self._drop_output_config = False             # set if the SDK rejects output_config

        if client is not None:                       # injected (tests) — no key needed
            self._client = client
            return
        key = api_key or os.environ.get("ANTHROPIC_API_KEY")
        if not key:
            raise ModelConfigError(
                "ANTHROPIC_API_KEY is not set; refusing to run. Set it in the environment "
                "(never hardcode it). CAPIS will not silently fall back to the scripted model.")
        try:
            import anthropic
        except ImportError as e:                     # pragma: no cover - env-dependent
            raise ModelConfigError(
                "the 'anthropic' package is not installed; `pip install anthropic`") from e
        self._client = anthropic.Anthropic(api_key=key, timeout=timeout, max_retries=max_retries)

    def complete(self, request: dict) -> Optional[str]:
        """Turn the assembled-context request into a prompt, call Claude, return its text.
        Any failure becomes ``None`` (the decider reads that as 'nothing to propose') — never a
        raised exception that would crash the orchestrator loop. Every turn is LOGGED when a
        logger is wired, so a failing call is visible, not a silent empty run."""
        try:
            resp = self._create(_render_user(request))
            # Salvage order: text block first; if the model returned a tool_use block instead
            # (we do NOT force tool_choice — Opus 5.5 rejects that with a 400 — but accept one if
            # it comes), read the JSON from its input. This makes the parse robust either way.
            text = _text_of(resp) or _tooluse_json(resp)
            decision = _extract_json(text)
            if not decision:
                # Name WHY the reply had no action, so an empty run is never silent. The most
                # common cause on Opus 5/5.5 is stop_reason="max_tokens" (thinking ate the cap).
                _log_shape(self._log, self.model, resp)
            _log_decision(self._log, self.model, text, decision)
            return decision
        except Exception as e:                        # noqa: BLE001 — degrade to a safe no-op
            _log_error(self._log, self.model, e)
            if self._on_error:
                self._on_error(e)
            return None

    def _create(self, user_content: str):
        """Call the Messages API. If this SDK build rejects ``output_config`` (older release),
        retry once without it rather than die silently — and say so via the logger."""
        kw = dict(model=self.model, max_tokens=self.max_tokens, system=_SYSTEM,
                  messages=[{"role": "user", "content": user_content}])
        if not self._drop_output_config:
            try:
                return self._client.messages.create(output_config={"effort": self.effort}, **kw)
            except TypeError as e:
                if "output_config" not in str(e) and "effort" not in str(e):
                    raise
                self._drop_output_config = True
                if self._log:
                    self._log("[model] note: this anthropic SDK does not accept output_config; "
                              "retrying without it (upgrade the SDK to control effort).")
        return self._client.messages.create(**kw)

    def analyze(self, system: str, user: str) -> Optional[str]:
        """Free-form completion (no JSON parsing): used to produce a narrative analysis of the
        collected facts for the report. Degrades to ``None`` on any error, like ``complete``."""
        try:
            resp = self._client.messages.create(
                model=self.model, max_tokens=self.max_tokens, system=system,
                messages=[{"role": "user", "content": user}])
            return _text_of(resp) or None
        except Exception as e:                            # noqa: BLE001 — analysis is best-effort
            _log_error(self._log, self.model, e)
            return None


def _log_decision(log, model: str, raw: str, decision: Optional[str]) -> None:
    """Emit one per-turn line showing what the model decided, so a live run is visibly the
    model choosing (not a script). No-op when no logger is wired."""
    if not log:
        return
    if not decision:
        snippet = (raw or "").strip().replace("\n", " ")[:120]
        log(f"[model] {model}: no parseable action (treated as phase drained)"
            + (f" — raw: {snippet!r}" if snippet else " — empty reply"))
        return
    try:
        d = json.loads(decision)
    except json.JSONDecodeError:
        log(f"[model] {model}: unparseable decision (phase drained)")
        return
    reason = str(d.get("reason", "")).strip()
    if d.get("tool_id"):
        tgt = d.get("target", "")
        port = d.get("port")
        where = f"{tgt}:{port}" if port else tgt
        log(f"[model] {model} chose {d['tool_id']} -> {where}"
            + (f"  (reason: {reason})" if reason else ""))
    else:
        log(f"[model] {model}: done"
            + (f"  (reason: {reason})" if reason else "  (phase drained)"))


def _log_error(log, model: str, e: Exception) -> None:
    if log:
        log(f"[model] {model} ERROR: {type(e).__name__}: {e} "
            f"-> no action this turn (the loop treats this as 'nothing to propose')")


def _text_of(resp: Any) -> str:
    """Concatenate the text blocks of an Anthropic response (ignores thinking/tool blocks)."""
    parts = []
    for block in getattr(resp, "content", None) or []:
        if getattr(block, "type", None) == "text":
            parts.append(getattr(block, "text", "") or "")
        elif isinstance(block, dict) and block.get("type") == "text":
            parts.append(block.get("text", "") or "")
    return "\n".join(parts)


def _tooluse_json(resp: Any) -> str:
    """If the reply carried a tool_use block (not forced — just accepted), return its input as a
    JSON string so the normal parser can read it. Empty string when there is none."""
    for block in getattr(resp, "content", None) or []:
        btype = getattr(block, "type", None) if not isinstance(block, dict) else block.get("type")
        if btype == "tool_use":
            inp = getattr(block, "input", None) if not isinstance(block, dict) else block.get("input")
            if inp is not None:
                try:
                    return json.dumps(inp)
                except (TypeError, ValueError):
                    return ""
    return ""


def _block_types(resp: Any) -> list:
    out = []
    for block in getattr(resp, "content", None) or []:
        out.append(getattr(block, "type", None) if not isinstance(block, dict) else block.get("type"))
    return out


def _log_shape(log, model: str, resp: Any) -> None:
    """One honest line explaining an action-less reply: the stop_reason and which content-block
    types came back (no block text — nothing sensitive). Pinpoints the Opus-5.5 max_tokens trap."""
    if not log:
        return
    stop = getattr(resp, "stop_reason", None)
    blocks = _block_types(resp)
    if stop == "max_tokens":
        log(f"[model] {model}: stop_reason=max_tokens — the cap was hit (likely during thinking) "
            f"before a text/tool_use block was produced; raise max_tokens. blocks={blocks}")
    elif stop == "refusal":
        log(f"[model] {model}: stop_reason=refusal — the request was declined by a safety "
            f"classifier. blocks={blocks}")
    else:
        log(f"[model] {model}: no action parsed — stop_reason={stop!r}, blocks={blocks}")


# --------------------------------------------------------------------------- OpenAI

class OpenAIProvider:
    """A ``complete`` backed by the OpenAI Chat Completions API, behind the same interface."""

    def __init__(self, *, model: Optional[str] = None, api_key: Optional[str] = None,
                 timeout: float = 30.0, max_retries: int = 2, max_tokens: int = 16000,
                 client: Any = None,
                 on_error: Optional[Callable[[Exception], None]] = None,
                 logger: Optional[Callable[[str], None]] = None) -> None:
        self.model = model or os.environ.get("CAPIS_MODEL_ID") or DEFAULT_OPENAI_MODEL
        self.max_tokens = max_tokens
        self._on_error = on_error
        self._log = logger
        self._token_param = None          # resolved on first call: max_completion_tokens|max_tokens

        if client is not None:
            self._client = client
            return
        key = api_key or os.environ.get("OPENAI_API_KEY")
        if not key:
            raise ModelConfigError(
                "OPENAI_API_KEY is not set; refusing to run. Set it in the environment "
                "(never hardcode it). CAPIS will not silently fall back to the scripted model.")
        try:
            import openai
        except ImportError as e:                     # pragma: no cover - env-dependent
            raise ModelConfigError(
                "the 'openai' package is not installed; `pip install openai`") from e
        self._client = openai.OpenAI(api_key=key, timeout=timeout, max_retries=max_retries)

    def _create_chat(self, messages):
        """Call chat.completions, handling the max_tokens vs max_completion_tokens split across
        OpenAI model generations. Newer models (gpt-5/6, o-series) REQUIRE max_completion_tokens
        and reject max_tokens; older ones accept only max_tokens. Try the modern name first, fall
        back to the legacy one on a parameter error, and remember which this model accepts so only
        the first call ever pays the retry. This is why the analysis call failed with
        'Unsupported parameter: max_tokens ... Use max_completion_tokens' — now handled."""
        order = (["max_completion_tokens", "max_tokens"] if self._token_param is None
                 else [self._token_param])
        last = None
        for param in order:
            try:
                resp = self._client.chat.completions.create(
                    model=self.model, messages=messages, **{param: self.max_tokens})
                self._token_param = param                 # cache the accepted name
                return resp
            except Exception as e:                        # noqa: BLE001
                last = e
                m = str(e).lower()
                # fall through to the other name ONLY on a token-parameter error; re-raise
                # anything else (bad key, rate limit, model not found) immediately.
                if len(order) > 1 and ("max_tokens" in m or "max_completion_tokens" in m
                                       or isinstance(e, TypeError)):
                    continue
                raise
        raise last

    def complete(self, request: dict) -> Optional[str]:
        try:
            resp = self._create_chat([{"role": "system", "content": _SYSTEM},
                                      {"role": "user", "content": _render_user(request)}])
            text = resp.choices[0].message.content or ""
            decision = _extract_json(text)
            _log_decision(self._log, self.model, text, decision)
            return decision
        except Exception as e:                        # noqa: BLE001 — degrade to a safe no-op
            _log_error(self._log, self.model, e)
            if self._on_error:
                self._on_error(e)
            return None

    def analyze(self, system: str, user: str) -> Optional[str]:
        """Free-form completion (no JSON parsing) for the report's findings analysis. Best-effort:
        any error becomes ``None`` rather than crashing the run."""
        try:
            resp = self._create_chat([{"role": "system", "content": system},
                                      {"role": "user", "content": user}])
            return (resp.choices[0].message.content or "") or None
        except Exception as e:                        # noqa: BLE001 — analysis is best-effort
            _log_error(self._log, self.model, e)
            return None


# --------------------------------------------------------------------------- factory

_PROVIDERS = {"anthropic": AnthropicProvider, "openai": OpenAIProvider}


def build_api_backend(provider: str = "openai", **kwargs):
    """Build the raw provider backend (has ``complete`` AND ``analyze``). Use this when you need
    the free-form ``analyze`` for the report; use ``build_api_model`` when you only need the
    action-proposing decider."""
    key = provider.lower().strip()
    if key not in _PROVIDERS:
        raise ModelConfigError(f"unknown provider {provider!r}; one of {sorted(_PROVIDERS)}")
    return _PROVIDERS[key](**kwargs)


def build_api_model(provider: str = "openai", **kwargs) -> HostedModelDecider:
    """Build a seam-compatible decider backed by a real LLM provider.

    Drops in wherever ``ScriptedModel`` sits: ``build_api_model().propose(context)`` returns a
    ``ProposedAction`` or ``None``. Raises ``ModelConfigError`` (loud, no fallback) when the
    provider cannot be configured — e.g. the API key env var is unset.
    """
    return HostedModelDecider(complete=build_api_backend(provider, **kwargs).complete)


# --------------------------------------------------------------------------- prompt / parse

from capis.learning.ledger import ToolLedger
from capis.reasoning.playbook import render_playbook


def _render_user(request: dict) -> str:
    """Render the sanitized per-turn context as a compact JSON brief for the model. Contains
    only what the context manager surfaced — counts, eligible tools, references, opportunities,
    coverage — never raw secrets."""
    brief = {
        "phase": request.get("phase"),
        "known_state": request.get("state", {}),
        "eligible_tools": [
            {k: t.get(k) for k in ("tool_id", "risk_class", "description", "requires",
                                   "produces", "guidance", "best_for", "profile") if k in t}
            for t in request.get("eligible_tools", []) if isinstance(t, dict)
        ],
        "validated_opportunities": request.get("opportunities", []),
        "reference_notes": request.get("references", []),
        "coverage_diagnostic": request.get("coverage"),
        "in_scope_targets": (request.get("targets") or {}).get("in_scope", []),
        "discovered_hosts": (request.get("targets") or {}).get("discovered_hosts", []),
        "discovered_services": (request.get("targets") or {}).get("discovered_services", []),
        # what tools have actually FOUND (KG findings, with content + a notable flag), what has
        # already been TRIED (action history), and which tools have run per service.
        "knowledge_graph_findings": request.get("findings", []),
        "actions_already_taken": request.get("history", []),
        "service_coverage": request.get("service_coverage", []),
    }
    # Per-service tool guidance, RANKED by the learned ledger (read fresh each turn from disk, so
    # it reflects what has worked this engagement and across machines) and annotated with each
    # tool's best_for. The ledger is best-effort; if it can't be read, ranking is just omitted.
    try:
        ledger = ToolLedger()
    except Exception:                                    # noqa: BLE001 — guidance, never load-bearing
        ledger = None
    best_for_map = {t.get("tool_id"): t.get("best_for")
                    for t in brief["eligible_tools"] if t.get("best_for")}
    profiles_map = {t.get("tool_id"): t.get("profile")
                    for t in brief["eligible_tools"] if t.get("profile")}
    # eligible_tools is already preflight-filtered (only installed tools), so use it as the set of
    # available tools the playbook may suggest — the model is never pointed at an uninstalled tool.
    available = {t.get("tool_id") for t in brief["eligible_tools"] if t.get("tool_id")}
    playbook_text = render_playbook(
        str(request.get("phase")), brief["discovered_services"], brief["in_scope_targets"],
        ledger=ledger, best_for=best_for_map, profiles=profiles_map, available=available)

    return (
        "Current engagement context (JSON below). Choose the single best next action for the "
        "'" + str(request.get("phase")) + "' phase, or declare the phase drained.\n\n"
        + (playbook_text + "\n\n" if playbook_text else "")
        + "General rules:\n"
        "- Prefer a SPECIFIC host as the target: a 'discovered_hosts' entry, or a single IP or "
        "hostname from 'in_scope_targets'. Do NOT scan a whole subnet/CIDR unless no specific host "
        "is known — a -Pn subnet sweep is very slow and usually times out.\n"
        "- CHECK 'actions_already_taken' FIRST. Never propose a tool+target+port that already "
        "appears there (any status) — it will be skipped and waste the turn. Pick a tool you have "
        "NOT run on that target, or move to another service.\n"
        "- COVER EVERY SERVICE, not just HTTP. 'service_coverage' lists each discovered host:port "
        "and the tools already run on it. Enumerate and (when permitted) test SMB/microsoft-ds "
        "(445), netbios (139), msrpc (135), VNC (5900), etc. with their applicable tools before "
        "declaring a phase drained — a service whose 'tools_run' is empty is unexplored.\n"
        "- PURSUE FINDINGS. 'knowledge_graph_findings' is what tools actually found. A finding with "
        "\"notable\": true — or whose 'detail' exposes an endpoint/URL, API, login, admin area, "
        "upload or backup — is a lead: choose a tool that investigates it further rather than "
        "repeating broad scans.\n"
        "- DRILL INTO A SPECIFIC URL/PATH. To point a web tool at an exact path from a finding's "
        "detail (e.g. a Swagger doc at /api-docs/swagger.yaml, or an injectable route), include it "
        "as an argument: \"arguments\": {\"path\": \"/api-docs/swagger.yaml\"}. The path is applied "
        "to the scope-verified host automatically (it cannot leave scope); a query string is "
        "allowed (e.g. \"/rest/products/search?q=test\").\n"
        "- Follow the PLAYBOOK above: for each discovered service, pick the next tool in its chain "
        "that you have NOT already run.\n"
        "- Web/HTTP exploit tools apply only once a web/HTTP service is discovered.\n"
        "- DISCOVER WEB CONTENT BEFORE INJECTION TESTING. An injection scanner (sqlmap, dalfox) "
        "against a site with no known endpoints usually finds 'no links/forms' and nothing else. If "
        "'knowledge_graph_findings' has no web paths/endpoints for this service yet, first run "
        "content discovery (gobuster, ffuf, katana, arjun) to surface routes and parameters; THEN "
        "run the injection tool against a discovered route via \"arguments\": {\"path\": \"...\"}.\n"
        "- USE THE VHOST. If a discovered host has a hostname (a vhost such as darkness.htb in "
        "'discovered_hosts'/'in_scope_targets'), prefer the HOSTNAME as the web target so the server "
        "serves the real virtual host rather than a default/empty page on the bare IP.\n"
        "- LOOK FOR OTHER VHOSTS. If the web app on a hostname looks thin/static (just a landing "
        "page), run vhost_fuzz against the HOSTNAME to discover sibling virtual hosts (admin., dev., "
        "portal.) — the real app often lives on one of those, not on the path surface.\n"
        "- arjun / sqlmap / dalfox need a DYNAMIC endpoint. Aim them (via arguments.path) at a route "
        "that takes input (a form or a URL with parameters) found by content discovery or the crawl "
        "— not at a static root, where they correctly find nothing.\n\n"
        + json.dumps(brief, indent=2, default=str)
    )


def _extract_json(text: str) -> Optional[str]:
    """Pull one JSON object out of the model's reply, tolerating code fences or stray prose.
    Returns the JSON string for the decider to parse, or ``None`` if none is found (the decider
    reads ``None`` as 'nothing to propose' — a safe stop, not a crash)."""
    if not text:
        return None
    body = text.strip()
    fenced = _FENCE.search(body)
    if fenced:
        body = fenced.group(1).strip()
    if body.startswith("{") and body.endswith("}"):
        candidate = body
    else:
        m = _FIRST_OBJECT.search(body)
        if not m:
            return None
        candidate = m.group(0)
    try:
        json.loads(candidate)                        # validate; the decider parses it again
    except json.JSONDecodeError:
        return None
    return candidate
