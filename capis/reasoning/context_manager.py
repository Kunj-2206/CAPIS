"""reasoning/context_manager.py — assembles what the hosted model sees each turn.

The hosted model decides WHAT to try; this decides what it gets to look at. For a given
phase the context manager gathers, from components it holds references to (wired at
construction):

  * eligible tools — only the tools whose risk class is surfaced for this phase (the gateway
    still governs every call; this just scopes what the model is shown);
  * the current KG state slice (a light snapshot — counts, not the whole graph);
  * retrieved references — grounding material from the RAG store, queried from the phase and
    the fact kinds currently known;
  * validated opportunities — the top of the opportunity queue, ranked;
  * coverage gaps — diagnostic only, when a coverage tracker is wired.

It fits a (character-approximate) budget: when the assembled view is too large it drops the
least-relevant references first, then the lowest-ranked opportunities, and flags ``truncated``.
The orchestrator tells it only the phase. It reads; it proposes nothing and executes nothing —
that separation (model proposes, gateway disposes) is the whole point of the control plane.
"""
from __future__ import annotations

import re
import secrets
import shutil
from dataclasses import dataclass, field
from typing import Optional

from capis.common.types import RiskClass
from capis.tools.parsers import _is_noise_endpoint, _known_hosts
from capis.tools import cred_store


def tool_binary_available(defn) -> bool:
    """True if this tool can actually run on THIS host. A subprocess tool needs its binary on PATH
    AND, when it declares one, an importable Python module (``preflight_import``); anything else is
    assumed runnable. This is what lets ONE cross-platform catalog adapt to the host — a Windows box
    hides Linux-only tools (rpcclient, enum4linux), a host without Playwright hides the browser
    tools — so the model is never shown a tool it cannot run and never burns a step on a missing
    dependency."""
    backend = getattr(defn, "backend", None)
    if getattr(backend, "kind", None) == "subprocess":
        binary = getattr(backend, "binary", None)
        if not (bool(binary) and shutil.which(binary) is not None):
            return False
        module = getattr(backend, "preflight_import", None)
        if module:
            import importlib.util
            try:
                return importlib.util.find_spec(module) is not None
            except (ImportError, ValueError, ModuleNotFoundError):
                return False
        return True
    return True

_SNAPSHOT_KINDS = {"hosts": "host", "services": "service", "identities": "identity",
                   "credentials": "credential", "accesses": "access", "findings": "finding"}

# which risk classes to SURFACE for each phase (the gateway still governs each call).
# Unknown phases fall back to recon only — fail safe (show the least).
_DEFAULT_PHASE_RISK: dict[str, set] = {
    "recon": {RiskClass.RECON},
    "enumeration": {RiskClass.RECON, RiskClass.ENUMERATION},
    "exploit": {RiskClass.RECON, RiskClass.ENUMERATION, RiskClass.EXPLOIT},
    "post_exploitation": {RiskClass.RECON, RiskClass.ENUMERATION,
                          RiskClass.EXPLOIT, RiskClass.POST_EXPLOITATION},
}

# Importance heuristic for findings (a PRIORITISATION hint, not a vulnerability signature — the
# finding itself still comes only from a tool; this only decides display ordering + a `notable`
# flag so the model pursues leads instead of ignoring them). Severity does most of the work;
# the surface-keyword list is a small, editable set of "worth a closer look" markers that the
# model sees as a hint, never as a verdict.
_NOTABLE_SEVERITIES = {"medium", "high", "critical"}
_SURFACE_HINTS = (
    "api", "swagger", "openapi", "graphql", "login", "signin", "admin", "upload", "backup",
    "config", "debug", "actuator", "token", "jwt", ".git", "env", "setup", "install",
    "register", "password", "secret", "sqli", "sql injection", "idor", "redirect", "xxe",
    "lfi", "rfi", "ssrf", "traversal", "default", "anonymous", "unauth",
    # NB: "endpoint" is deliberately NOT a blanket hint — every discovered path is a web_endpoint,
    # and flagging them all "notable" buries the real signal. A web_endpoint becomes notable only
    # when its own detail carries one of the interesting words below (api, invite, admin, login...).
    "invite", "web_content", "api_key", "credential", "/v1", "/v2",
    "session", "http_response", "cookie", "generate", "verify",
    # Layer-2 transform/decoder leads: a decoded string, an identified hash, or candidate usernames
    # are all "worth a closer look" so the model pursues them rather than ignoring them.
    "decoded", "decode", "transform", "encoded", "base64", "rot", "jwt", "hash",
    "username_candidates", "permut",
    # a response that DECLARES or CONTAINS encoded data, or that redirects to a hostname, is a lead:
    # decode it, or retarget the hostname — don't let it look like a dead end. (Kept specific to the
    # new finding classes so benign fingerprints like a "TLS cipher list" are not falsely flagged.)
    "encoded_data", "enctype", "redirect_retarget", "retarget",
    # a recognised registration/login success is a high-value state change the model must see.
    "auth_success", "access", "breakthrough",
    # an endpoint that was 401/403 is a lead the model should revisit once it holds a session.
    "access_controlled", "access-controlled",
    # routes the API itself declared (with method + purpose) — the actionable admin/user levers.
    "api_route", "action route",
    # an action route the server rejected with a corrective message — a LIVE lever to iterate on; and
    # the catch-all-404 state that tells the model bare path guesses dead-end.
    "action_negotiation", "mid-negotiation", "corrective", "dead_end",
    # a state-changing route that SUCCEEDED (a lever pulled / privilege gained) — retires its negotiation sink.
    "action_result", "succeeded",
    # session dropped (a route that worked now 401/403), an echo-inferred elevated access that is not
    # holding, and an elevated access not yet independently confirmed — all must reach the model.
    "session_lost", "session lost", "capability_unconfirmed", "not holding",
    "provisional_capability", "provisional", "re-authenticate", "re-auth",
    # Layer-5 post-foothold: a gained foothold, a command result, harvested credentials to REUSE,
    # local users, local services to pivot to, and privilege-escalation leads (sudo/SUID/kernel/mail).
    "foothold", "command_result", "harvested_credential", "harvested credential", "reuse",
    "privesc_lead", "privilege", "sudo", "suid", "kernel", "local_users", "local_service", "pivot",
    # an endpoint whose OUTPUT changed when the input changed — the differential tell of injection;
    # surfaced as a fact for the model to read and reason over (no verdict attached).
    "response_variance", "changed with input", "different-sized",
)

# Words that mark a sink the engagement could AUTHENTICATE against (a registration or login
# surface). When one is present, the engagement's own test account is surfaced as held credentials
# so the model can register then log in with the same values. Matching words, not an attack step.
_AUTH_SINK_WORDS = ("register", "sign up", "signup", "login", "log in", "signin", "sign-in",
                    "sign in", "/auth", "user/login", "user/register")

# Findings whose detail IS the point — a fetched body / an HTTP response / a DECODED string the
# model must read to decide its next action. These get a larger detail budget in the model's
# context than the compact 300-char default used for ordinary findings.
_CONTENT_CLASSES = {"web_content", "http_response", "decoded_content", "command_result"}


def _is_notable(vuln_class, severity, detail) -> bool:
    """True if a finding is worth the model's attention: medium+ severity, OR its class/detail
    mentions an exposed surface (an API, login, admin area, backup, etc.). Transparent and
    editable on purpose — adjust _SURFACE_HINTS to tune what gets flagged."""
    if str(severity or "").lower() in _NOTABLE_SEVERITIES:
        return True
    blob = f"{vuln_class or ''} {detail or ''}".lower()
    return any(h in blob for h in _SURFACE_HINTS)


# Importance of a finding CLASS, used only to decide which findings survive the per-turn cap when
# there are more than fit. HIGHER = a louder signal the model should not miss, regardless of age: a
# just-returned command output or a privilege gain must never be culled by stale endpoint noise.
# This orders WHICH facts are shown; it never tells the model what a fact MEANS — each finding still
# carries its own bytes (e.g. a response body) for the model to read and conclude over. Classes not
# listed get a neutral weight (above routine discovery noise, below a real capability signal).
_SIGNAL_WEIGHT = {
    "command_result": 100, "foothold": 100, "access": 96, "credential": 92,
    "breakthrough": 88, "response_variance": 85, "privesc_lead": 84,
    "provisional_capability": 82, "capability_unconfirmed": 80, "session_lost": 80,
    "auth_success": 72, "decoded_content": 60, "action_result": 55, "action_negotiation": 50,
    "http_response": 45, "session_state": 35, "api_route": 30, "web_content": 30,
    "web_form": 28, "login_form": 28, "encoded_data": 25, "service_fingerprint": 18,
    "access_controlled": 16, "web_path": 6, "web_endpoint": 5, "dead_end": 2,
}
_DEFAULT_SIGNAL_WEIGHT = 22
_NOTABLE_BONUS = 35       # a surface-hint/severity match lifts a finding, but never past a real signal


def _signal_weight(vuln_class) -> int:
    return _SIGNAL_WEIGHT.get(str(vuln_class or ""), _DEFAULT_SIGNAL_WEIGHT)


def _norm_path(url_or_path: str) -> str:
    """Reduce a URL or path to a canonical path for frontier comparison: drop scheme+host, query and
    fragment, collapse a trailing slash. '' when there is no path. GENERAL string handling."""
    s = (url_or_path or "").strip()
    if not s:
        return ""
    if s.startswith(("http://", "https://")):
        rest = s.split("://", 1)[1]
        s = "/" + rest.split("/", 1)[1] if "/" in rest else "/"
    s = s.split("#", 1)[0].split("?", 1)[0]
    if not s.startswith("/"):
        s = "/" + s
    if len(s) > 1 and s.endswith("/"):
        s = s.rstrip("/")
    return s


# Paths that are never worth a frontier slot even if discovered: static assets and well-known noise.
_STATIC_SUFFIX = (".css", ".js", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".woff",
                  ".woff2", ".ttf", ".map", ".json", ".xml", ".txt")


@dataclass(frozen=True)
class AssembledContext:
    """The per-turn view handed to the hosted model."""
    phase: str
    eligible_tools: tuple
    state: dict
    references: tuple
    opportunities: tuple
    coverage: Optional[dict]
    truncated: bool
    targets: dict = field(default_factory=dict)
    # the actual KG findings (with content + a notability flag), the engagement's action history,
    # and per-service tool coverage — so the model reasons over what was FOUND and what it has
    # ALREADY TRIED, not just counts. Defaulted so older constructions/tests still work.
    findings: tuple = ()
    history: tuple = ()
    service_coverage: tuple = ()
    # the relational state slice: values the engagement HOLDS (assets) and things that CONSUME a
    # value (sinks) — so the model can connect an obtained value to the form/endpoint that takes it
    # itself. Facts and relationships only; the decision stays the model's.
    assets: tuple = ()
    sinks: tuple = ()
    # the KG EXPLORATION FRONTIER: discovered leads the engagement has NOT yet pursued (endpoints
    # not yet fetched, encoded values not yet decoded) at the current auth epoch. The engagement
    # keeps going while this is non-empty; each action that discovers new leads expands it.
    frontier: tuple = ()
    # churn-aware progress read set by the orchestrator (tier, chain_stall, exhausted_axes): lets the
    # model see that breadth is not advancing the chain and which axes are spent, so it can pivot.
    productivity: dict = field(default_factory=dict)


class ContextManager:
    """Builds the model's per-turn context from the registry, KG, RAG store, and queue."""

    def __init__(self, registry, knowledge_graph, reference_store, opportunity_queue, *,
                 coverage=None, config=None, seed_targets=None,
                 phase_risk: Optional[dict] = None,
                 max_references: int = 5, max_opportunities: int = 10,
                 max_findings: int = 30, max_history: int = 60,
                 char_budget: int = 8000):
        self._registry = registry
        self._kg = knowledge_graph
        self._refs = reference_store
        self._queue = opportunity_queue
        self._coverage = coverage
        self._config = config                 # EngagementConfig: surfaces the authorized allowlist
        self._seed_targets = list(seed_targets or [])   # concrete targets to begin from
        self._phase_risk = phase_risk or _DEFAULT_PHASE_RISK
        self._max_refs = max_references
        self._max_opps = max_opportunities
        self._max_findings = max_findings
        self._max_history = max_history
        self._budget = char_budget
        # PREFLIGHT: which tools can actually run on this host (binary present). Computed once at
        # construction. None = can't introspect the registry (a test fake) -> don't filter.
        self._available = ({t.tool_id for t in registry.all() if tool_binary_available(t)}
                           if hasattr(registry, "all") else None)
        # the orchestrator reports each executed/denied/skipped action here (note_execution), so
        # the model can see what it has already tried and which services remain uncovered.
        self._history: list[dict] = []
        # The current authentication epoch, pushed in by the orchestrator. It increments whenever the
        # engagement gains a capability (an authenticated access / a credential). History and coverage
        # are scoped to it: a tool "tried" while UNAUTHENTICATED is untried again once a session is
        # held, so a breakthrough re-opens the whole tool set for authenticated exploration instead of
        # the phase draining because "every tool ran once".
        self._auth_epoch = 0
        self._productivity: dict = {}       # set each turn by the orchestrator; surfaced to the model
        # A per-run test account the engagement CONTROLS (minted lazily, stable for the whole run).
        # NOT discovered target data: it never enters the KG or the report — it is surfaced only as
        # held assets (with @refs) so the model can register it and then authenticate with the SAME
        # values instead of inventing a password it forgets a turn later.
        self._identity: Optional[dict] = None

    def note_execution(self, *, tool_id: str, target: str, port=None,
                       status: str, facts: int = 0, path: str = "") -> None:
        """Record one resolved action for the model's run-history view. Called by the orchestrator
        after every action (executed OK/error, denied, pending-approval, or dedup-skipped). ``path``
        (when the action targeted a specific URL path) marks that path VISITED at the current epoch,
        which removes it from the exploration frontier. Kept compact; oldest entries past
        max_history are dropped."""
        self._history.append({"tool_id": tool_id, "target": target, "port": port,
                              "status": status, "facts": int(facts or 0),
                              "epoch": self._auth_epoch, "path": _norm_path(path)})
        if len(self._history) > self._max_history:
            self._history = self._history[-self._max_history:]

    def assemble(self, phase: str) -> AssembledContext:
        state = self._kg.snapshot() if hasattr(self._kg, "snapshot") else {}
        present = sorted(kind for key, kind in _SNAPSHOT_KINDS.items() if state.get(key, 0))

        tools = self._eligible_tools(phase)
        references = self._retrieve(phase, present)
        opportunities = self._opportunities(phase)
        references, opportunities, truncated = self._fit(references, opportunities)

        return AssembledContext(
            phase=phase,
            eligible_tools=tuple(tools),
            state=state,
            references=tuple(references),
            opportunities=tuple(opportunities),
            coverage=self._coverage_view(phase),
            truncated=truncated,
            targets=self._targets(),
            findings=tuple(self._findings_view()),
            history=tuple(self._history[-self._max_history:]),
            service_coverage=tuple(self._service_coverage()),
            frontier=tuple(self._frontier()),
            productivity=dict(self._productivity or {}),
            **dict(zip(("assets", "sinks"), self._assets_and_sinks())),
        )

    # ---- pieces ----

    def available_tool_ids(self) -> list:
        """Tool ids whose binary is present on this host (what the model may be shown)."""
        return sorted(self._available) if self._available is not None else []

    def unavailable_tool_ids(self) -> list:
        """Tool ids hidden from the model because their binary is not installed here."""
        if self._available is None or not hasattr(self._registry, "all"):
            return []
        return sorted(t.tool_id for t in self._registry.all() if t.tool_id not in self._available)

    def untried_eligible_tools(self, phase: str) -> list:
        """Available, phase-eligible tools that have NOT yet been run this engagement (by the
        action history). This is what makes phase-draining coverage-aware: a phase is only truly
        'drained' once every applicable installed tool has been tried — not after an arbitrary
        couple of empty results."""
        allowed = self._phase_risk.get(phase, {RiskClass.RECON})
        tools = self._registry.by_risk(set(allowed)) if hasattr(self._registry, "by_risk") else []
        # tried AT THE CURRENT EPOCH only — a breakthrough (new session/credential) bumps the epoch,
        # so tools run unauthenticated count as untried again and authenticated re-exploration is not
        # mistaken for exhaustion.
        tried = {h.get("tool_id") for h in self._history if h.get("epoch", 0) == self._auth_epoch}
        out = []
        for t in tools:
            if self._available is not None and t.tool_id not in self._available:
                continue
            if t.tool_id in tried:
                continue
            out.append(t.tool_id)
        return out

    def has_untried_eligible(self, phase: str) -> bool:
        """True if at least one installed, phase-eligible tool hasn't been run yet."""
        return bool(self.untried_eligible_tools(phase))

    def _eligible_tools(self, phase: str) -> list:
        allowed = self._phase_risk.get(phase, {RiskClass.RECON})
        tools = self._registry.by_risk(set(allowed)) if hasattr(self._registry, "by_risk") else []
        if self._available is not None:        # PREFLIGHT: hide tools whose binary isn't installed
            tools = [t for t in tools if t.tool_id in self._available]
        return [{
            "tool_id": t.tool_id,
            "risk_class": t.risk_class.value,
            "description": t.description,
            "requires": list(t.requires),
            "produces": list(t.produces),
            "backend": t.backend.kind,
            "guidance": t.guidance,
            "best_for": getattr(t, "best_for", ""),
            "profile": dict(getattr(t, "profile", {}) or {}),
        } for t in sorted(tools, key=lambda t: t.tool_id)]

    def _retrieve(self, phase: str, present: list) -> list:
        if self._refs is None or not hasattr(self._refs, "retrieve"):
            return []
        # ground the query in actual observed terms (service products, finding classes),
        # not just fact-kind names, so retrieval matches real technique material
        terms = [phase, *self._state_terms(), *present]
        query = " ".join(dict.fromkeys(t for t in terms if t)).strip()
        if not query:
            return []
        hits = self._refs.retrieve(query, k=self._max_refs)
        return [{
            "ref_id": h.reference.ref_id,
            "source": h.reference.source,
            "text": h.reference.text,
            "score": h.score,
        } for h in hits]

    def _opportunities(self, phase: str) -> list:
        if self._queue is None or not hasattr(self._queue, "all"):
            return []
        out = []
        for opp in self._queue.all()[:self._max_opps]:
            chain = getattr(opp, "chain", None)
            out.append({
                "key": getattr(opp, "key", None),
                "steps": list(getattr(chain, "steps", ())),
                "score": float(getattr(opp, "score", 0.0)),
                "goal_reached": sorted(getattr(chain, "goal_reached", frozenset())),
            })
        return out

    def _findings_view(self) -> list:
        """The KG findings the model reads to decide its next move, ranked so the view survives the
        cap intelligently: most IMPORTANT and most RECENT first. This lets the model DRILL IN — a
        finding's detail carries the specifics (a Swagger URL, an HTTP response body) it can target
        next.

        Earlier this was a stable sort on a binary notable flag over oldest-first findings, then a
        truncate to _max_findings. On a long engagement that silently culled the freshest, strongest
        observations: with 100+ findings and well over _max_findings of them "notable", the slots
        filled with the EARLIEST notable items (enumeration-era endpoints) and a just-returned
        command output or a privilege gain was dropped out of the window — so the model could not see
        proof that was one finding away. Now identical findings are de-duplicated and survivors are
        ordered by (signal weight + notable bonus, then recency). This decides WHICH facts are shown,
        never what they mean: each surviving finding still carries its own bytes for the model to
        reason over, and the model still draws every conclusion."""
        data = self._export()
        raw = [f for f in data.get("findings", []) if isinstance(f, dict)]

        # De-duplicate literal repeats (same class + same detail), keeping the most recent — three
        # identical command-output responses must not each burn a slot and crowd out other signal.
        latest: dict = {}
        for idx, f in enumerate(raw):                    # idx is insertion order: larger == newer
            latest[(f.get("vuln_class"), f.get("detail"))] = (idx, f)

        rows = []
        for idx, f in latest.values():
            vc, sev, detail = f.get("vuln_class"), f.get("severity"), f.get("detail")
            # ordinary findings get a compact 300-char detail; CONTENT findings (a fetched JS/API
            # body, an HTTP response the model must READ) get a larger budget so the model sees
            # enough to reason over — this is what makes the read->act loop work.
            cap = 1500 if str(vc) in _CONTENT_CLASSES else 300
            notable = _is_notable(vc, sev, detail)
            rows.append({
                "subject": f.get("subject_id"),
                "title": f.get("title") or vc,           # readable name for the model
                "vuln_class": vc,
                "severity": sev,
                "notable": notable,
                "detail": (str(detail)[:cap] if detail else ""),
                "_score": _signal_weight(vc) + (_NOTABLE_BONUS if notable else 0),
                "_recency": idx,
            })
        # highest importance first, then most recent — a pure ordering, no verdicts.
        rows.sort(key=lambda r: (-r["_score"], -r["_recency"]))
        return [{k: v for k, v in r.items() if not k.startswith("_")}
                for r in rows[: self._max_findings]]

    def _assets_and_sinks(self) -> tuple:
        """Build the relational 'what you HOLD vs. what CONSUMES a value' view from the KG. This
        surfaces FACTS and RELATIONSHIPS — values the engagement now holds and the forms/endpoints
        that take a value — so the model can connect the two (e.g. an obtained code and a form with
        a 'code' field) ITSELF. It encodes no decision and no attack step.

          assets : decoded values, encoded values awaiting decode, held session cookies,
                   credentials, and known usernames.
          sinks  : forms (with their field NAMES) and value-taking endpoints (register/login/auth/
                   redeem/verify/token...), which is where a held value would be submitted.
        """
        data = self._export()
        findings = data.get("findings", []) or []
        assets, sinks, hot_sinks, alerts = [], [], [], []
        seen_a: set = set()
        seen_s: set = set()

        def add_asset(kind: str, summary: str, value: str = "", ref_id: str = "",
                      secret: bool = False) -> None:
            summary = (summary or "").strip()
            key = (kind, summary[:120])
            if summary and key not in seen_a:
                seen_a.add(key)
                a = {"kind": kind, "summary": summary[:220]}
                if value:
                    # a concrete held value gets a short ref id (auto v1, v2, … or a fixed ref_id like
                    # reg_pass); the model submits it verbatim as @<id> instead of retyping a long
                    # token (which it was garbling) or inventing a value it then can't reuse.
                    a["id"] = ref_id or f"v{len([x for x in assets if x.get('id')]) + 1}"
                    a["value"] = value[:400]
                    a["summary"] = f"[@{a['id']}] {a['summary']}"
                    if secret:
                        # the literal is hidden from the model (the request builder strips it); the
                        # model references it by @id and the orchestrator substitutes the real value.
                        a["secret"] = True
                assets.append(a)

        def add_sink(kind: str, summary: str, *, hot: bool = False) -> None:
            summary = (summary or "").strip()
            if summary and summary[:120] not in seen_s:
                seen_s.add(summary[:120])
                (hot_sinks if hot else sinks).append({"kind": kind, "summary": summary[:220]})

        def add_alert(kind: str, summary: str) -> None:
            """An ALERT leads every sink: a blocking state the model must act on before anything else
            is worth doing (right now: the session dropped / an elevated access isn't holding)."""
            summary = (summary or "").strip()
            if summary and summary[:120] not in seen_s:
                seen_s.add(summary[:120])
                alerts.append({"kind": kind, "summary": summary[:220]})

        _SINKY = ("register", "login", "signin", "sign-in", "auth", "redeem", "verify", "token",
                  "generate", "reset", "activate", "confirm", "submit", "upload")

        # routes that have since SUCCEEDED (an action_result): their 'mid-negotiation' sink is retired
        # so the model is not told to keep iterating on a lever it already pulled. Match on the route
        # path, parsed from the finding detail ("{METHOD} {url} ...").
        def _route_path(detail: str) -> str:
            parts = (detail or "").split(None, 2)
            return _norm_path(parts[1]) if len(parts) >= 2 else ""

        succeeded_paths = {_route_path(str(f.get("detail") or "")) for f in findings
                           if isinstance(f, dict) and f.get("vuln_class") == "action_result"}
        succeeded_paths.discard("")

        # DECLARED-BUT-UNEXERCISED LEVERS. A state-changing route the API itself declared (api_route)
        # that has never actually been requested is an UNTESTED access control — surfaced distinctly
        # so the model exercises it (the access-control test) instead of only noting it. "Exercised"
        # = any request we made to that method+path (it produced an http_response / negotiation /
        # result / auth finding). Keys on the declared HTTP method + path, never a specific route.
        def _method_path(detail: str) -> tuple:
            parts = (detail or "").split(None, 2)
            return (parts[0].upper(), _route_path(detail)) if len(parts) >= 2 else ("", "")

        _EXERCISED_VC = ("http_response", "action_negotiation", "action_result", "auth_success")
        _CHANGING_M = ("POST", "PUT", "DELETE", "PATCH")
        exercised_actions = set()
        declared_actions: dict = {}
        for f in findings:
            if not isinstance(f, dict):
                continue
            vc, det = f.get("vuln_class"), str(f.get("detail") or "")
            if vc in _EXERCISED_VC:
                mp = _method_path(det)
                if mp[0] and mp[1]:
                    exercised_actions.add(mp)
            elif vc == "api_route":
                m, p = _method_path(det)
                if m in _CHANGING_M and p:
                    declared_actions[(m, p)] = det

        for f in findings:
            if not isinstance(f, dict):
                continue
            vc = str(f.get("vuln_class") or "")
            detail = str(f.get("detail") or "")
            title = str(f.get("title") or "")
            if vc == "decoded_content":
                # detail is "value=<decoded> | via ..." — lift the exact decoded value for a ref
                val = ""
                if detail.startswith("value="):
                    val = detail[len("value="):].split(" | via ", 1)[0]
                add_asset("decoded value", title or detail, value=val)
            elif vc == "encoded_data":
                # lift the EXACT encoded blob (detail is "value=<blob> || <why>. DECODE ...") so the
                # model transforms the blob by @ref, not the human-readable guidance sentence around
                # it (which it was copying wholesale into transform.data — a decode-of-the-hint loop).
                val = ""
                if detail.startswith("value="):
                    val = detail[len("value="):].split(" || ", 1)[0].strip()
                add_asset("encoded value (decode before use)", title or "encoded value", value=val)
            elif vc == "session_state":
                add_asset("session", detail)
            elif vc == "auth_success":
                add_asset("account/access established", title or detail)
            elif vc in ("login_form", "web_form"):
                add_sink("form", detail)                     # "METHOD action fields=[...]"
            elif vc == "access_controlled":
                # an endpoint that returned 401/403 — reachable only WITH a session. Surfaced as a
                # sink so, once an access/session asset exists, the model can connect the two and go
                # back to it authenticated (re-request / re-fuzz). The decision stays the model's.
                add_sink("access-controlled endpoint (needs a session)", title or detail)
            elif vc == "api_route":
                # a route the API itself declared, with its METHOD and purpose. An action route
                # (POST/PUT/DELETE) is a lever the model can act on — e.g. a settings-update PUT or a
                # generate POST — not just a path to GET. A state-changing route NOT yet exercised is
                # surfaced below as a hot "untested lever" instead; everything else is a plain sink.
                m, p = _method_path(detail)
                if m in _CHANGING_M and p and (m, p) not in exercised_actions:
                    continue
                add_sink("api route", detail or title)
            elif vc == "action_negotiation":
                # a state-changing route the server rejected with a corrective message: the request
                # shape was accepted but a parameter is missing/invalid. A LIVE lever the server is
                # guiding — surfaced as a HOT sink (ranked ahead of everything else) so the model
                # iterates on it (fix what the message names, retry) rather than chasing bare guesses.
                # RETIRED once that same route has since succeeded (an action_result) — no point
                # telling the model to keep fixing a request that already worked.
                if _route_path(detail) not in succeeded_paths:
                    add_sink("action route (mid-negotiation — iterate on this)", detail or title, hot=True)
            elif vc == "action_result":
                # a state-changing route that SUCCEEDED — the lever is pulled. Surfaced as an asset
                # (a win to build on / stop re-sending), not a sink to keep poking.
                add_asset("action succeeded (lever pulled)", detail or title)
            elif vc == "session_lost":
                # a route that worked under the session now 401/403s: the session dropped. This LEADS
                # every sink — re-authenticating comes before any further probing of the lever.
                add_alert("SESSION LOST — re-authenticate before retrying", detail or title)
            elif vc == "capability_unconfirmed":
                # an echo-inferred elevated access that the server is not honouring (admin route 401/403).
                add_alert("ELEVATED ACCESS NOT HOLDING — re-confirm or re-escalate", detail or title)
            elif vc == "provisional_capability":
                # elevated access recorded but not independently confirmed — a caveat on the win, so the
                # model confirms it (via a declared auth/role-check route) rather than assuming it holds.
                add_asset("elevated access (PROVISIONAL — confirm it)", detail or title)
            elif vc == "foothold":
                # the engagement HOLDS command execution on the host — surface it as a standing asset so
                # the model knows host_exec / local_enum are now usable here.
                add_asset("FOOTHOLD — command execution on host (use host_exec / local_enum)", detail or title)
            elif vc == "privesc_lead":
                # a concrete privilege-escalation fact gathered locally (sudo rights, SUID, kernel, a
                # mail hint) — surfaced as a sink the model can act on with host_exec.
                add_sink("privilege-escalation lead (act on it with host_exec)", detail or title)
            elif vc == "web_endpoint" and any(w in (detail + title).lower() for w in _SINKY):
                add_sink("endpoint", title or detail)
        for a in (data.get("accesses", []) or []):
            if isinstance(a, dict):
                host = a.get("host_ip", "")
                # A BREAKTHROUGH: an authenticated session on this host is held and persists across
                # tool calls (the HTTP tools share its cookie jar). Stated as a fact about the state
                # — access-controlled endpoints and the path space may return more than they did
                # unauthenticated — so the model has reason to go back and explore/fuzz authenticated.
                add_asset("BREAKTHROUGH — authenticated session",
                          f"{a.get('level', 'user')} session held on {host}; it persists across tool "
                          f"calls. Endpoints that were 401/403, and the whole path space, may now "
                          f"return more than they did before login"
                          + (f" (via {a['via_identity']})" if a.get("via_identity") else ""))
        for c in (data.get("credentials", []) or []):
            if isinstance(c, dict):
                add_asset("credential", str(c.get("username") or c.get("id") or "credential"))
        for i in (data.get("identities", []) or []):
            name = i.get("name") if isinstance(i, dict) else str(i)
            if name:
                add_asset("username", str(name))
        # HARVESTED CREDENTIALS held out-of-KG (from a foothold's .env/config/env). Expose each as an
        # @ref whose VALUE the orchestrator substitutes at run time (never shown, never in the KG —
        # same path as @reg_pass), plus a reuse sink: the credential is a candidate to try on the
        # host's OTHER services (SSH, DB). The model connects the two; nothing here is an attack step.
        for host in sorted(_known_hosts(self._kg)):
            for ref_id, rec in (cred_store.load(host) or {}).items():
                if not isinstance(rec, dict):
                    continue
                secret, user, src = rec.get("secret") or "", rec.get("username") or "", rec.get("source") or ""
                if not secret:
                    continue
                add_asset(f"harvested credential — reuse it (from {src})",
                          "a password harvested from the host"
                          + (f", belonging to user '{user}'" if user else ""),
                          value=secret, ref_id=ref_id, secret=True)
                if user:
                    add_asset(f"username for @{ref_id}", f"the username '{user}' that @{ref_id} belongs to",
                              value=user, ref_id=f"{ref_id}_user")
                add_sink("reuse a harvested credential on another service (try SSH with host_exec channel=ssh)",
                         f"@{ref_id}" + (f" (user {user})" if user else "") + f", harvested from {src}",
                         hot=True)
        # ENGAGEMENT-CONTROLLED TEST IDENTITY. If the app exposes a registration/login surface (a
        # sink the model could authenticate against), surface the test account this engagement
        # controls as held values with stable @refs — so the model can register it and then log in
        # with the SAME values, instead of inventing a password it forgets. Facts about a value we
        # hold plus the sink that takes it; the model still decides whether and how to use them.
        if any(any(w in (s.get("summary") or "").lower() for w in _AUTH_SINK_WORDS) for s in sinks):
            ident = self._engagement_identity()
            add_asset("test account (username) — an account you control",
                      "username of the test account you control", value=ident["username"],
                      ref_id="reg_user")
            add_asset("test account (email) — same account as @reg_user",
                      "email of that same test account", value=ident["email"], ref_id="reg_email")
            add_asset("test account (password) — same account as @reg_user",
                      "password of that same test account", value=ident["password"],
                      ref_id="reg_pass", secret=True)
        # declared action routes never exercised: high-value levers to TEST (a state-changing route,
        # often one labelled for another role, that no request has touched). Surfaced near the top so
        # the model exercises them rather than treating them as mere map entries.
        for (m, p), det in declared_actions.items():
            if (m, p) not in exercised_actions:
                add_sink("declared action route — NOT yet exercised (test it with your session)",
                         det, hot=True)

        # ALERTS lead everything (a dropped session / an elevated access not holding — re-authenticate
        # first), then hot sinks (action routes mid-negotiation, then unexercised declared levers),
        # then already-poked sinks. So the model sees the blocking state, then the live levers, first.
        return tuple(assets[:20]), tuple((alerts + hot_sinks + sinks)[:20])

    def _engagement_identity(self) -> dict:
        """The per-run test account the engagement controls, minted once and stable for the run.
        Random (no box-specifics) and policy-shaped (upper+lower+digit+symbol) so it satisfies a
        typical registration form. It is engagement state, never a discovered secret: it is not
        written to the KG or the report."""
        if self._identity is None:
            tag = secrets.token_hex(4)
            user = f"capis_{tag}"
            self._identity = {
                "username": user,
                "email": f"{user}@test.local",
                "password": f"Cx{secrets.token_hex(5)}!7Aa",
            }
        return self._identity

    def _service_coverage(self) -> list:
        """For each discovered service, which tools have ALREADY run against it (host:port), from
        the action history. The model uses this to cover every service (SMB/VNC/… not just HTTP)
        and to avoid re-proposing a tool that already ran there."""
        run: dict = {}
        for h in self._history:
            if h.get("epoch", 0) != self._auth_epoch:
                continue          # only what ran at the CURRENT epoch — after a breakthrough the
                                  # service reads as uncovered again, inviting authenticated re-runs
            key = (h.get("target"), h.get("port"))
            run.setdefault(key, set()).add(h.get("tool_id"))
        data = self._export()
        cov = []
        for s in data.get("services", []):
            if not isinstance(s, dict):
                continue
            host, port = s.get("host_ip"), s.get("port")
            # host-level runs (port=None, e.g. tcp_scan) count toward every service on that host
            tools = run.get((host, port), set()) | run.get((host, None), set())
            cov.append({
                "host": host, "port": port,
                "service": s.get("product") or s.get("banner") or "unknown",
                "tools_run": sorted(t for t in tools if t),
            })
        return cov

    _PATH_RE = re.compile(r"/[A-Za-z0-9._~\-]+(?:/[A-Za-z0-9._~\-]+)*")
    _FRONTIER_CLASSES = ("web_endpoint", "web_path", "access_controlled")

    def _visited_paths(self) -> set:
        """Paths the engagement has already fetched/requested AT THE CURRENT EPOCH. Epoch-scoped: a
        path visited while unauthenticated is NOT visited at the post-login epoch, so a breakthrough
        re-opens the whole surface to be walked again authenticated."""
        return {h["path"] for h in self._history
                if h.get("path") and h.get("epoch", 0) == self._auth_epoch}

    def _frontier(self) -> list:
        """The KG EXPLORATION FRONTIER: discovered endpoint leads the engagement has NOT yet visited
        at the current epoch. This is what keeps exploration going — the engagement should not stop
        while the frontier is non-empty, and each fetch that reveals new endpoints refills it. Pure
        state (discovered minus visited); the model still chooses which lead to pursue. Noise-filtered
        (HTML/JS token artifacts, static assets) and ranked (access-controlled first, then API routes)
        so the model chases real routes, not parser debris, and capped so the view stays compact."""
        data = self._export()
        hosts = _known_hosts(self._kg)
        # has the app shown a catch-all 404? then bare single-path guesses dead-end — deprioritise them
        dead_end = any(isinstance(f, dict) and f.get("vuln_class") == "dead_end"
                       for f in data.get("findings", []))
        discovered: dict = {}
        for f in data.get("findings", []):
            if not isinstance(f, dict) or f.get("vuln_class") not in self._FRONTIER_CLASSES:
                continue
            vc = f["vuln_class"]
            text = f"{f.get('title', '')} {f.get('detail', '')}"
            for m in self._PATH_RE.findall(text):
                p = _norm_path(m)
                if not p or p == "/" or _is_noise_endpoint(p, hosts):
                    continue
                if p.lower().endswith(_STATIC_SUFFIX):
                    continue
                pr = 0 if vc == "access_controlled" else (1 if "/api" in p.lower() else 2)
                if p not in discovered or pr < discovered[p]:
                    discovered[p] = pr
        visited = self._visited_paths()
        leads = sorted(((pr, p) for p, pr in discovered.items() if p not in visited),
                       key=lambda t: (t[0], t[1]))
        # confirmed leads (access-controlled, API routes) always shown; bare path guesses (pr>=2) are
        # capped hard once the app is known to dead-end unknown paths, so the model stops grinding
        # them and stays on confirmed routes. Pure ranking over observed state; the model still picks.
        confirmed = [(pr, p) for pr, p in leads if pr <= 1]
        guesses = [(pr, p) for pr, p in leads if pr >= 2]
        if dead_end:
            guesses = guesses[:4]
        out = []
        for pr, p in (confirmed + guesses)[:12]:
            why = ("access-controlled — reachable now that a session is held" if pr == 0
                   else "API route" if pr == 1
                   else "unconfirmed path guess — the app dead-ends unknown paths" if dead_end
                   else "discovered endpoint, not yet fetched")
            out.append({"kind": "endpoint", "path": p, "why": why})
        return out

    def has_open_leads(self) -> bool:
        """True while the exploration frontier is non-empty — the engagement has discovered leads it
        has not pursued. The orchestrator uses this so a phase is not declared drained while unvisited
        KG nodes remain."""
        return bool(self._frontier())

    def _state_terms(self) -> list:
        """Observed content terms from the KG (service products/banners, finding classes),
        used to make retrieval relevant to what is actually known."""
        export = getattr(self._kg, "export", None)
        if not callable(export):
            return []
        data = export() or {}
        terms: list = []
        for svc in data.get("services", []):
            if isinstance(svc, dict):
                terms += [str(svc[k]) for k in ("product", "banner") if svc.get(k)]
        for finding in data.get("findings", []):
            if isinstance(finding, dict) and finding.get("vuln_class"):
                terms.append(str(finding["vuln_class"]))
        return terms

    def _targets(self) -> dict:
        """The concrete targets the model may act on: the authorized scope (seed targets + the
        engagement allowlist) and the hosts/services discovered so far. Without this the model
        sees only counts and can never name a target to scan — so it drains every phase."""
        in_scope = list(self._seed_targets)
        cfg = self._config
        if cfg is not None and hasattr(cfg, "allowlist"):
            for entry in cfg.allowlist:
                value = getattr(entry, "value", None)
                if value and value not in in_scope:
                    in_scope.append(value)
        data = self._export()
        hosts = [h.get("ip") for h in data.get("hosts", []) if isinstance(h, dict) and h.get("ip")]
        services = [{"host": s.get("host_ip"), "port": s.get("port"), "protocol": s.get("protocol"),
                     "service": s.get("product") or s.get("banner")}
                    for s in data.get("services", []) if isinstance(s, dict)]
        return {"in_scope": in_scope, "discovered_hosts": hosts, "discovered_services": services}

    def _export(self) -> dict:
        export = getattr(self._kg, "export", None)
        return (export() or {}) if callable(export) else {}

    def _coverage_view(self, phase: str) -> Optional[dict]:
        if self._coverage is None:
            return None
        return {
            "fraction": float(self._coverage.fraction()),
            "has_unexplored": bool(self._coverage.has_unexplored(phase)),
        }

    def _fit(self, references: list, opportunities: list) -> tuple:
        """Trim to the character budget: least-relevant references first, then lowest-ranked
        opportunities (both arrive ranked). Flags whether anything was dropped."""
        truncated = False

        def size() -> int:
            return (sum(len(r.get("text", "")) for r in references)
                    + sum(len(str(o.get("steps", ""))) for o in opportunities))

        while size() > self._budget and (references or opportunities):
            truncated = True
            if references:
                references.pop()
            else:
                opportunities.pop()
        return references, opportunities, truncated
