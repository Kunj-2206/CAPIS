"""tools/scanner_executor.py — a REAL executor for recon/enumeration subprocess tools.

This is the first executor that actually reaches a target: it shells out to real scanner
binaries (nmap for ``tcp_scan`` / ``service_scan`` / ``smb_enum``) and returns their raw
output so a deterministic parser can turn it into KG facts. It subclasses ``Executor``, so
it inherits the kill-switch re-check and the never-raise contract for free, and it drops in
wherever ``InertExecutor`` / ``SimulatedExecutor`` sit — no orchestrator change.

It is deliberately NOT a general command runner. It only ever runs the FIXED command an
artifact declares (``SubprocessBackend.argv_template``): the model fills declared argument
slots, never the command line. Four containment checks gate every run, and any one failing
returns a clean result with nothing executed and no target contacted:

  1. CLASS  — only ``recon`` / ``enumeration`` tools run here. Exploit / post-exploitation
     stay the operator's sealed-lab executor (Tier 4); this scanner refuses them in code,
     so a gateway that merely *approved* an exploit still cannot run it through this path.
  2. BACKEND — subprocess only, with a concrete binary. ``mcp`` backends and the
     ``operator-supplied`` placeholder binary are refused (they are Tier-4 metadata).
  3. SCOPE  — the ScopeEnforcer is re-run here, independently of the gateway, as
     defence-in-depth; an out-of-scope target never reaches a binary. For a hostname the
     run targets the scope-VERIFIED resolved IP, not the name, closing the TOCTOU window
     between the gateway's check and ours (DNS rebinding).
  4. ARGS   — each model-supplied argument is validated and sanitised against its declared
     ``ArgSpec`` type before substitution; nothing that looks like a flag or carries shell
     metacharacters gets through. The subprocess is always ``shell=False``.

The gateway still authorises first; this executor is the belt to the gateway's braces on the
one thing that must never slip — running a tool against a host that was not authorized.
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import uuid
from http.cookiejar import MozillaCookieJar
from pathlib import Path
from typing import Callable, Iterable, Optional

from pydantic import ValidationError

from capis.common.types import ProposedAction, RiskClass
from capis.control.scope import ScopeEnforcer
from capis.engagement.config import TargetEntry
from capis.tools.artifact import ArgSpec, SubprocessBackend
from capis.tools.executor import Executor

# Risk classes this executor is willing to run. Exploit-class is intentionally excluded:
# the Tier-4 boundary is enforced in code here, not only by configuration.
DEFAULT_ALLOWED_RISK = frozenset({RiskClass.RECON, RiskClass.ENUMERATION})

# Placeholder-binary marker used by declared-but-unimplemented (operator/Tier-4) artifacts.
_OPERATOR_BINARY = "operator-supplied"


def effective_binary(binary: str) -> str:
    """Resolve a tool's declared binary to what we actually launch. For CAPIS's own Python
    tool-scripts (binary 'python'/'python3'), use the EXACT interpreter running CAPIS
    (sys.executable) so the subprocess inherits THIS environment — the venv and its installed deps
    (e.g. playwright) — instead of a PATH 'python' that may be a different interpreter without them.
    Any other binary (nmap, ffuf, sqlmap, …) is launched from PATH as before."""
    if binary in ("python", "python3") and sys.executable:
        return sys.executable
    return binary

# CAPIS's packaged wordlists, resolved to absolute paths. {wordlist} = web content/paths;
# {vhost_wordlist} = subdomain/vhost names. Each can be overridden by an env var pointing at a
# bigger list (e.g. SecLists), so power users get real coverage without editing the catalog.
_WORDLIST_DIR = Path(__file__).resolve().parent / "catalog" / "wordlists"
_WORDLIST_PATH = _WORDLIST_DIR / "web-content.txt"
_VHOST_WORDLIST_PATH = _WORDLIST_DIR / "subdomains.txt"
_USERLIST_PATH = _WORDLIST_DIR / "usernames.txt"
_LOGIN_PROBE_PATH = Path(__file__).resolve().parent / "login_probe.py"
_CONTENT_FETCH_PATH = Path(__file__).resolve().parent / "content_fetch.py"
_HTTP_ACTION_PATH = Path(__file__).resolve().parent / "http_action.py"
_TRANSFORM_PATH = Path(__file__).resolve().parent / "transform.py"
_BROWSER_PROBE_PATH = Path(__file__).resolve().parent / "browser_probe.py"
_HOST_EXEC_PATH = Path(__file__).resolve().parent / "host_exec.py"
_LOCAL_ENUM_PATH = Path(__file__).resolve().parent / "local_enum.py"
_EXEC_CHANNELS = {"ssh", "web"}
_HTTP_METHODS = {"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"}
# the structured browser verbs the model may compose — a FIXED allowlist (mirrors browser_probe.py),
# enforced here at the governance layer too: the model never drives the browser with arbitrary code.
_BROWSER_OPS = {"goto", "fill", "click", "submit", "select", "press", "wait", "check", "uncheck"}


def _resolve_wordlist(env_var: str, packaged: Path) -> str:
    """Prefer an operator-supplied list (env var pointing at a readable file, e.g. a SecLists path),
    else fall back to CAPIS's packaged list. Absolute path so it resolves from any working dir."""
    import os as _os
    cand = _os.environ.get(env_var)
    if cand and Path(cand).is_file():
        return cand
    return str(packaged)


def _session_jar_path(verified_target) -> str:
    """The per-host cookie jar path — the SAME one http_request/http_fetch share (keyed by the
    scope-verified resolved host), so every HTTP tool, reads and fuzzers alike, sees one session."""
    safe = re.sub(r"[^A-Za-z0-9._-]", "_", str(verified_target))
    return os.path.join(tempfile.gettempdir(), f"capis_session_{safe}.txt")


def _session_cookie_string(verified_target) -> str:
    """Return 'name=value; name2=value2' for the host's current session, or '' if none yet. Read
    from the shared jar so an authenticated re-fuzz carries the session a prior login established.
    The cookie VALUE is operational state used only at execution — it is never written to the KG."""
    path = _session_jar_path(verified_target)
    if not os.path.exists(path):
        return ""
    try:
        jar = MozillaCookieJar(path)
        jar.load(ignore_discard=True, ignore_expires=True)
    except Exception:                                    # noqa: BLE001 — a missing/partial jar is fine
        return ""
    return "; ".join(f"{c.name}={c.value}" for c in jar if c.value)


# Web fuzzers that accept a session cookie, and the flag each uses. When the host's jar holds a
# session, the cookie is appended so the fuzzer runs AUTHENTICATED — the model can re-fuzz paths
# that were access-controlled (401/403) before it logged in. General: any session, any host.
_COOKIE_FLAG = {"ffuf": "-b", "vhost_fuzz": "-b", "gobuster": "-c"}

# Conservative sanitisers for model-supplied argument values.
_PORT_SPEC = re.compile(r"^[0-9]{1,5}(-[0-9]{1,5})?(,[0-9]{1,5}(-[0-9]{1,5})?)*$")
_STRING_SAFE = re.compile(r"^[A-Za-z0-9._:/@=+-]+$")
_PLACEHOLDER = re.compile(r"^\{(\w+)\}$")
# A model-supplied URL path+query for drilling into a discovered endpoint. Must be rooted ('/'),
# with no whitespace, quotes, backslash, or shell metacharacters — this is a single argv token
# (shell=False), and the authority (http://<verified-host>:<port>) is fixed BEFORE it, so a path
# can never move the request off the scope-verified host.
_PATH_SAFE = re.compile(r"^/[A-Za-z0-9._~%/?=&:@+,;!$()*'-]*$")
# A DNS hostname (not an IP): used to build the "Host: FUZZ.<domain>" header for vhost fuzzing.
_HOSTNAME_SAFE = re.compile(r"^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?$")


class ScannerError(Exception):
    """A containment check refused the action. The base ``Executor.execute`` turns this into
    an ERROR result: nothing ran, no target was contacted. The message says why."""


class ScannerExecutor(Executor):
    """Runs fixed-command recon/enumeration subprocess tools, under four containment checks."""

    def __init__(
        self,
        registry,
        scope: ScopeEnforcer,
        *,
        allowed_risk: Iterable[RiskClass] = DEFAULT_ALLOWED_RISK,
        kill_switch=None,
        clock: Callable[[], float] = time.monotonic,
        env: Optional[dict] = None,
    ) -> None:
        super().__init__(kill_switch=kill_switch, clock=clock)
        self._registry = registry
        self._scope = scope
        self._allowed = frozenset(allowed_risk)
        self._env = env

    # ---- the single method that reaches a target ----

    def _run(self, action: ProposedAction):
        defn = self._registry.get(action.tool_id)
        if defn is None:
            raise ScannerError(f"unknown tool_id {action.tool_id!r}")

        # 1. CLASS — recon/enumeration only; exploit-class is the operator's sealed lab.
        if defn.risk_class not in self._allowed:
            allowed = ", ".join(sorted(r.value for r in self._allowed))
            raise ScannerError(
                f"{action.tool_id} is {defn.risk_class.value}-class; the scanner executor runs "
                f"only [{allowed}]. Exploit-class tools require the operator's sealed-lab executor."
            )

        # 2. BACKEND — a concrete subprocess binary, not mcp or an operator placeholder.
        backend = defn.backend
        if not isinstance(backend, SubprocessBackend):
            raise ScannerError(
                f"{action.tool_id} has a non-subprocess backend; the scanner executor runs only "
                f"fixed subprocess tools (mcp/operator backends are Tier-4, not run here)."
            )
        if not backend.binary or backend.binary == _OPERATOR_BINARY:
            raise ScannerError(
                f"{action.tool_id} declares an operator-supplied binary (Tier-4 sealed lab); "
                f"not run by the scanner executor."
            )

        # 3. SCOPE — re-check independently of the gateway; target the VERIFIED address.
        sd = self._scope.check(action.target, action.port)
        if not sd.allowed:
            raise ScannerError(f"out of scope: {sd.reason}")
        verified_target = sd.resolved_ips[0] if sd.resolved_ips else action.target

        # 4. ARGS — validate/sanitise each declared arg, then substitute into the FIXED argv.
        exe = effective_binary(backend.binary)      # our python scripts run under THIS interpreter
        argv = [exe] + self._build_argv(backend, action, verified_target)

        # The binary must actually be present; fail cleanly (no stack trace) if not. sys.executable
        # (used for our python scripts) is an absolute path and always resolvable.
        if exe != sys.executable and shutil.which(exe) is None:
            raise ScannerError(
                f"required binary {backend.binary!r} not found on PATH; install it on the "
                f"executor host (e.g. `nmap`) before running {action.tool_id}."
            )

        try:
            proc = subprocess.run(                      # noqa: S603 — fixed argv, shell=False
                argv,
                capture_output=True,
                text=True,
                encoding="utf-8",                       # don't decode as the OS locale (cp1252 on
                errors="replace",                       # Windows) — tool output is UTF-8/mixed and
                timeout=backend.timeout_s,              # a stray byte must not crash the reader
                shell=False,
                check=False,
                env=self._env,
            )
        except subprocess.TimeoutExpired as e:
            # A time-bounded scanner (ffuf/gobuster over a big wordlist) streams its hits as it
            # finds them, so the output captured up to the cutoff is still useful — return it as the
            # payload instead of discarding everything. Only when nothing was captured do we report a
            # true timeout (TimeoutExpired is not a TimeoutError, so map it).
            partial = e.stdout.decode("utf-8", "replace") if isinstance(e.stdout, bytes) else (e.stdout or "")
            if partial.strip():
                return self._finalize_payload(partial)
            raise TimeoutError(
                f"{backend.binary} timed out after {backend.timeout_s}s"
            ) from e

        if proc.returncode != 0:
            tail = (proc.stderr or "").strip().splitlines()[-1:] or ["(no stderr)"]
            raise ScannerError(f"{backend.binary} exited {proc.returncode}: {tail[0]}")
        return self._finalize_payload(proc.stdout)

    # ---- report-file capture (for tools that write JSON to a file, e.g. wapiti) ----

    def _finalize_payload(self, fallback: str) -> str:
        """If this action used {report_json}, the tool wrote its report to that temp file rather
        than stdout — read it back as the payload and delete it. Otherwise return stdout."""
        path = getattr(self, "_pending_report", None)
        if not path:
            return fallback
        self._pending_report = None
        content = fallback
        try:
            if os.path.exists(path) and os.path.getsize(path) > 0:
                with open(path, "r", encoding="utf-8", errors="replace") as fh:
                    content = fh.read()
        except OSError:
            content = fallback
        finally:
            try:
                os.remove(path)
            except OSError:
                pass
        return content

    # ---- argument handling ----

    def _build_argv(self, backend: SubprocessBackend, action: ProposedAction,
                    verified_target: str) -> list[str]:
        """Substitute validated argument values into the artifact's fixed argv template.
        Only whole-token ``{name}`` placeholders are filled; every other token is literal."""
        self._pending_report = None                      # reset per build; set if {report_json} seen
        out: list[str] = []
        for token in backend.argv_template:
            m = _PLACEHOLDER.match(token)
            if not m:
                out.append(token)                        # fixed literal — author-controlled
                continue
            name = m.group(1)
            if name == "target_url":
                # DERIVED, not a declared arg: build the URL from the scope-validated target
                # (+ discovered port) so a web tool can never be pointed at an out-of-scope host.
                # An optional, sanitised 'path' argument drills into a specific endpoint/URL (e.g.
                # a Swagger doc) on that SAME host — the authority is fixed, so scope holds.
                port = getattr(action, "port", None) or action.arguments.get("port")
                base = f"http://{verified_target}" + (f":{port}" if port else "")
                out.append(base + self._derive_path(action))
                continue
            if name == "target_fuzz":
                # DERIVED: {target_url}[/path]/FUZZ for ffuf — FUZZ (the wordlist substitution
                # point) stays on the scope-validated host, so fuzzing cannot leave scope.
                port = getattr(action, "port", None) or action.arguments.get("port")
                base = f"http://{verified_target}" + (f":{port}" if port else "")
                out.append((base + self._derive_path(action)).rstrip("/") + "/FUZZ")
                continue
            if name == "target_root":
                # DERIVED: http://<verified-ip>[:port]/ — the base URL for Host-header vhost
                # fuzzing. The request reaches the box by its SCOPE-VERIFIED IP; the subdomain
                # being fuzzed lives only in the Host header ({vhost_header}), so fuzzing cannot
                # leave scope.
                port = getattr(action, "port", None) or action.arguments.get("port")
                base = f"http://{verified_target}" + (f":{port}" if port else "")
                out.append(base + "/")
                continue
            if name == "vhost_header":
                # DERIVED: the literal "Host: FUZZ.<domain>" header for vhost fuzzing. The domain
                # is the HOSTNAME the model targeted (e.g. darkness.htb); vhost fuzzing is
                # meaningless against a bare IP, so refuse that cleanly. FUZZ is ffuf's wordlist
                # substitution point — it only ever prefixes the in-scope domain as a subdomain.
                out.append(self._derive_vhost_header(action))
                continue
            if name == "http_host_header":
                # DERIVED: "Host: <target>" so web tools connecting to the scope-verified IP still
                # present the hostname. Name-based IIS/vhost sites 302-redirect bare-IP requests to
                # their canonical hostname; without this every path is an identical redirect and
                # ffuf/gobuster find nothing. With it, the server serves the real site. When the
                # target is a bare IP this is "Host: <ip>" — the default, i.e. a harmless no-op.
                out.append(f"Host: {str(getattr(action, 'target', '') or '').strip()}")
                continue
            if name == "userlist":
                # DERIVED: username wordlist for the dynamic login_fuzz probe. CAPIS_USERLIST (e.g.
                # the engagement's allusers.txt) overrides the small packaged fallback list.
                out.append(_resolve_wordlist("CAPIS_USERLIST", _USERLIST_PATH))
                continue
            if name == "login_probe":
                # DERIVED: absolute path to the stdlib login-probe script, run directly (python
                # <path>) so it doesn't import the capis package (and pydantic) in the subprocess.
                out.append(str(_LOGIN_PROBE_PATH))
                continue
            if name == "content_fetch":
                # DERIVED: absolute path to the stdlib content-fetch script (Layer 1), run directly
                # (python <path>) — standalone, no capis/pydantic import in the subprocess.
                out.append(str(_CONTENT_FETCH_PATH))
                continue
            if name == "http_action":
                # DERIVED (Layer 3): absolute path to the stdlib generic-request script.
                out.append(str(_HTTP_ACTION_PATH))
                continue
            if name == "host_exec":
                # DERIVED (Layer 5): absolute path to the stdlib foothold-command script.
                out.append(str(_HOST_EXEC_PATH))
                continue
            if name == "local_enum":
                # DERIVED (Layer 5): absolute path to the stdlib read-only local-enum battery.
                out.append(str(_LOCAL_ENUM_PATH))
                continue
            if name == "exec_channel":
                # DERIVED (Layer 5): the foothold channel the model chose, checked against a fixed
                # allowlist (never a free-form token). 'ssh' runs over SSH; 'web' runs through a
                # command-injection point the model already found.
                ch = str(action.arguments.get("channel") or "ssh").strip().lower()
                if ch not in _EXEC_CHANNELS:
                    raise ScannerError(f"exec channel {ch!r} is not allowed (one of {sorted(_EXEC_CHANNELS)})")
                out.append(ch)
                continue
            if name == "ssh_host":
                # DERIVED (Layer 5): the SSH host is FIXED to the scope-verified target — the model
                # cannot point the foothold command at another host.
                out.append(str(verified_target))
                continue
            if name == "ssh_user":
                # DERIVED (Layer 5): the username to authenticate as, sanitised to a safe shell-free
                # token (the credential it pairs with is resolved from an @ref and written to a file).
                u = re.sub(r"[^A-Za-z0-9._@-]", "", str(action.arguments.get("ssh_user") or ""))
                out.append(u)
                continue
            if name == "exec_command_file":
                # DERIVED (Layer 5): the model-composed command, written to a temp file (never the
                # argv). The command is the model's; CAPIS ships no payloads.
                out.append(self._write_request_part("command", action, as_json=False,
                                                    required=True, what="arguments.command (the command to run)"))
                continue
            if name == "exec_cred_file":
                # DERIVED (Layer 5): the credential to authenticate with — a password or a key path —
                # written to a temp file, NEVER the argv and NEVER the KG. The orchestrator has already
                # resolved any @ref (e.g. @cred1) to the real value before this point, exactly as it
                # does for @reg_pass; an empty file means 'none' (the web channel needs no credential).
                out.append(self._write_request_part("cred", action, as_json=False))
                continue
            if name == "inject_template_file":
                # DERIVED (Layer 5): the model's request template for the web command-injection
                # channel (a body/param string containing the __CMD__ marker), written to a temp file.
                out.append(self._write_request_part("inject_template", action, as_json=False))
                continue
            if name == "transform_bin":
                # DERIVED (Layer 2): absolute path to the stdlib general transform/decoder script,
                # run standalone (no capis/pydantic import in the subprocess). No network I/O.
                out.append(str(_TRANSFORM_PATH))
                continue
            if name == "transform_input_file":
                # DERIVED (Layer 2): the model-supplied value to transform (arguments.data), written
                # to a temp file so arbitrary content (leading '-', JSON, binary-ish text) never
                # rides the argv. The script reads the file; the helper caps the size.
                out.append(self._write_request_part("data", action, as_json=False,
                                                    required=True, what="arguments.data"))
                continue
            if name == "threads":
                # DERIVED: concurrency for the brute-forcers (ffuf/gobuster/vhost). Tunable per host
                # via CAPIS_SCAN_THREADS; default 50, clamped to a sane range. More threads hide the
                # per-request VPN latency that makes a big-wordlist run take many minutes.
                try:
                    n = int(os.environ.get("CAPIS_SCAN_THREADS", "50"))
                except ValueError:
                    n = 50
                out.append(str(max(1, min(n, 300))))
                continue
            if name == "fuzz_maxtime":
                # DERIVED: the wall-clock cap (seconds) for a fuzzing run, so a 40k-word list can't
                # run for 10+ minutes. Tunable via CAPIS_FUZZ_MAXTIME; default 180. On the cap the
                # scan still returns the hits it found (partial output is kept, not discarded).
                try:
                    n = int(os.environ.get("CAPIS_FUZZ_MAXTIME", "180"))
                except ValueError:
                    n = 180
                out.append(str(max(10, min(n, 1800))))
                continue
            if name == "browser_bin":
                # DERIVED (Layer 4): absolute path to the stdlib+Playwright browser script, run
                # standalone (no capis/pydantic import in the subprocess).
                out.append(str(_BROWSER_PROBE_PATH))
                continue
            if name == "browser_url":
                # DERIVED (Layer 4): the URL the browser navigates, built from the HOSTNAME the model
                # targeted (so a name-based vhost serves real content) + an optional sanitised path.
                # Containment comes from {browser_resolve_ip} pinning that hostname to the verified
                # IP at the DNS layer — the host can't be re-resolved off-scope.
                port = getattr(action, "port", None) or action.arguments.get("port")
                host = str(getattr(action, "target", "") or "").strip()
                base = f"http://{host}" + (f":{port}" if port else "")
                out.append(base + self._derive_path(action))
                continue
            if name == "browser_resolve_ip":
                # DERIVED (Layer 4): the SCOPE-VERIFIED IP the browser pins the target hostname to
                # (Chromium --host-resolver-rules), so navigating by name can only reach this host.
                out.append(str(verified_target))
                continue
            if name == "browser_actions_file":
                # DERIVED (Layer 4): the model-composed structured UI steps (fill/click/submit/...),
                # validated against the verb allowlist and written to a temp file — never on the argv,
                # and never arbitrary JavaScript.
                out.append(self._write_browser_actions(action))
                continue
            if name == "browser_storage_file":
                # DERIVED (Layer 4): a per-verified-host browser storage-state file, so a sequence of
                # browser_action calls shares cookies/localStorage (a real stateful session).
                safe = re.sub(r"[^A-Za-z0-9._-]", "_", str(verified_target))
                out.append(os.path.join(tempfile.gettempdir(), f"capis_browser_{safe}.json"))
                continue
            if name == "browser_step_timeout":
                # DERIVED (Layer 4): per-UI-step timeout (seconds) for fill/click/etc. A wrong
                # selector then fails fast instead of stalling the whole act at the page-nav timeout,
                # so a multi-step flow with a miss or two still finishes inside the tool's timeout_s.
                # Tunable via CAPIS_BROWSER_STEP_TIMEOUT; default 8, clamped to a sane range.
                try:
                    n = float(os.environ.get("CAPIS_BROWSER_STEP_TIMEOUT", "8"))
                except ValueError:
                    n = 8.0
                out.append(str(max(2.0, min(n, 60.0))))
                continue
            if name == "method":
                # DERIVED (Layer 3): the HTTP method the model chose, upper-cased and checked
                # against a fixed allowlist — never a free-form token.
                m = str(action.arguments.get("method") or "GET").strip().upper()
                if m not in _HTTP_METHODS:
                    raise ScannerError(f"http method {m!r} is not allowed (one of {sorted(_HTTP_METHODS)})")
                out.append(m)
                continue
            if name == "request_body_file":
                # DERIVED (Layer 3): the model-composed request body, written to a temp file the
                # helper reads — NOT passed as an argv token, so arbitrary content (JSON, special
                # chars, leading '-') can't be mis-read as a flag (option-injection safe).
                # Ergonomics: if the model supplies arguments.form (a dict) instead of a raw body,
                # url-encode it here so a form POST is easy to compose; http_action then sets the
                # form Content-Type. A raw 'body' takes precedence when both are given.
                out.append(self._write_request_body(action))
                continue
            if name == "request_headers_file":
                # DERIVED (Layer 3): the model-composed extra headers as a validated JSON object,
                # written to a temp file. A 'Host' key is stripped here and again in the helper, so
                # the scope-fixed Host can never be overridden.
                out.append(self._write_request_part("headers", action, as_json=True))
                continue
            if name == "session_file":
                # DERIVED (Layer 3): a cookie jar keyed to the SCOPE-VERIFIED host, so every HTTP tool
                # on that host (http_request AND http_fetch) shares one session (login -> cookie ->
                # authed call / authed read).
                out.append(_session_jar_path(verified_target))
                continue
            if name == "wordlist":
                # DERIVED: web-content wordlist. CAPIS_WEB_WORDLIST (e.g. a SecLists path) overrides
                # the packaged list, so content discovery gets real coverage without a catalog edit.
                out.append(_resolve_wordlist("CAPIS_WEB_WORDLIST", _WORDLIST_PATH))
                continue
            if name == "vhost_wordlist":
                # DERIVED: subdomain/vhost names for Host-header fuzzing. CAPIS_VHOST_WORDLIST overrides.
                out.append(_resolve_wordlist("CAPIS_VHOST_WORDLIST", _VHOST_WORDLIST_PATH))
                continue
            if name == "report_json":
                # DERIVED: a unique temp file for a tool that writes its report to a path (wapiti).
                # The executor reads this file back as the payload after the run and deletes it.
                path = os.path.join(tempfile.gettempdir(), f"capis_report_{uuid.uuid4().hex}.json")
                self._pending_report = path
                out.append(path)
                continue
            spec = backend.arguments.get(name)
            if spec is None:                             # artifact validation forbids this
                raise ScannerError(f"template slot {{{name}}} has no declared argument")
            raw = verified_target if name == "target" else action.arguments.get(name)
            # the model sometimes sends a port as a JSON list (e.g. [55000]); normalise any
            # list/tuple to a comma-separated port spec so it validates.
            if isinstance(raw, (list, tuple)):
                raw = ",".join(str(x) for x in raw)
            if spec.type == "port_spec":
                out.append(self._resolve_ports(name, spec, action, raw))
            else:
                out.append(self._resolve(name, spec, raw))
        # AUTHENTICATED RE-FUZZ: if this host already has a session (a prior login wrote the shared
        # jar) and this is a cookie-capable fuzzer, carry the cookie so the scan runs as the logged-in
        # user. This is what lets the model go back and re-fuzz endpoints that were 401/403 before.
        cookie_flag = _COOKIE_FLAG.get(action.tool_id)
        if cookie_flag:
            cookie = _session_cookie_string(verified_target)
            if cookie:
                out += [cookie_flag, cookie]
        return out

    def _derive_path(self, action: ProposedAction) -> str:
        """Optional model-supplied URL path+query (``arguments.path`` / ``arguments.endpoint``) to
        drill into a specific discovered endpoint. Returns '' when none. Rooted at '/', length- and
        charset-bounded, and rejects '..'; it is appended AFTER the fixed scope-verified authority,
        so it changes only the path, never the host. Raises ScannerError on anything unsafe."""
        raw = action.arguments.get("path") or action.arguments.get("endpoint")
        if not raw:
            return ""
        p = str(raw).strip()
        if not p:
            return ""
        if not p.startswith("/"):
            p = "/" + p
        if len(p) > 512 or ".." in p or not _PATH_SAFE.match(p):
            raise ScannerError(
                f"argument 'path'={raw!r} is not a safe URL path (must be rooted at '/', no spaces, "
                f"quotes, '..', or shell metacharacters)")
        return p

    def _derive_vhost_header(self, action: ProposedAction) -> str:
        """Build the literal ``Host: FUZZ.<domain>`` header for ffuf vhost fuzzing. The domain is
        the HOSTNAME the model targeted (e.g. darkness.htb). Vhost fuzzing against a bare IP is
        meaningless (no domain to prefix), so refuse that with a clear message. The returned string
        is a single argv token (shell=False); FUZZ is ffuf's substitution point and only ever
        prefixes the in-scope domain as a subdomain, so the request can't be aimed off-scope."""
        domain = str(getattr(action, "target", "") or "").strip()
        try:
            ipaddress.ip_address(domain)
            is_ip = True
        except ValueError:
            is_ip = False
        if is_ip or not _HOSTNAME_SAFE.match(domain):
            raise ScannerError(
                f"vhost_fuzz needs a HOSTNAME target (e.g. darkness.htb) so Host headers form "
                f"<word>.<domain>; got {action.target!r}. Target the hostname, not the bare IP."
            )
        return f"Host: FUZZ.{domain}"

    def _write_request_body(self, action: ProposedAction) -> str:
        """Layer 3 request body. If the model gives a raw ``body`` (string or object) use that; else
        if it gives ``form`` (a dict) url-encode it into an x-www-form-urlencoded body so a form POST
        is trivial to compose. The result rides a temp file, never the argv (option-injection safe)."""
        if action.arguments.get("body") in (None, "") and isinstance(action.arguments.get("form"), dict):
            import urllib.parse
            form = action.arguments["form"]
            payload = urllib.parse.urlencode({str(k): str(v) for k, v in form.items()})
            if len(payload) > 200_000:
                raise ScannerError("'form' body is too large")
            path = os.path.join(tempfile.gettempdir(), f"capis_req_form_{uuid.uuid4().hex}.txt")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(payload)
            return path
        return self._write_request_part("body", action, as_json=False)

    def _write_request_part(self, key: str, action: ProposedAction, *, as_json: bool,
                            required: bool = False, what: Optional[str] = None) -> str:
        """Write a model-composed value (a request body/headers, or the transform input) to a temp
        file and return its path, so arbitrary content never rides the argv (option-injection safe).
        Headers are validated as a JSON object of string:string with any 'Host' key removed (the
        Host stays scope-fixed). Bodies/values are capped. The helper reads the file; an empty file
        means 'none' — unless ``required``, in which case a missing value is a clean ScannerError."""
        val = action.arguments.get(key)
        if required and (val is None or (isinstance(val, str) and val.strip() == "")):
            raise ScannerError(f"missing required argument {what or key!r} (the value to process)")
        if as_json:
            if val in (None, ""):
                obj = {}
            elif isinstance(val, dict):
                obj = val
            elif isinstance(val, str):
                try:
                    obj = json.loads(val) if val.strip() else {}
                except ValueError:
                    raise ScannerError(f"{key!r} must be a JSON object of header name/value strings")
            else:
                raise ScannerError(f"{key!r} must be a JSON object")
            if not isinstance(obj, dict):
                raise ScannerError(f"{key!r} must be a JSON object")
            clean = {str(k): str(v) for k, v in obj.items() if str(k).lower() != "host"}
            payload = json.dumps(clean)
        else:
            if val in (None, ""):
                payload = ""
            elif isinstance(val, (dict, list)):
                payload = json.dumps(val)                 # model sent structured JSON body
            else:
                payload = str(val)
            if len(payload) > 200_000:
                raise ScannerError(f"{key!r} is too large ({len(payload)} bytes; max 200000)")
        path = os.path.join(tempfile.gettempdir(), f"capis_req_{key}_{uuid.uuid4().hex}.txt")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(payload)
        return path

    def _write_browser_actions(self, action: ProposedAction) -> str:
        """Write the model's structured browser steps (``arguments.actions``) to a temp file after
        validating each step's verb against the fixed allowlist. The steps never ride the argv, and
        only allowlisted UI verbs (fill/click/submit/...) are permitted — the model drives the
        browser through a governed vocabulary, never arbitrary JavaScript. An empty list is allowed
        (just navigate + read)."""
        val = action.arguments.get("actions")
        if val in (None, ""):
            steps = []
        else:
            if isinstance(val, dict):
                val = [val]
            if isinstance(val, str):
                try:
                    val = json.loads(val)
                except ValueError:
                    raise ScannerError("'actions' must be a JSON list of step objects")
            if not isinstance(val, list):
                raise ScannerError("'actions' must be a JSON list of step objects")
            for step in val:
                if not isinstance(step, dict):
                    raise ScannerError("each 'actions' step must be an object with an 'op'")
                op = str(step.get("op") or "").lower()
                if op not in _BROWSER_OPS:
                    raise ScannerError(
                        f"browser step op {op!r} is not allowed (one of {sorted(_BROWSER_OPS)})")
            steps = val
        payload = json.dumps(steps)
        if len(payload) > 200_000:
            raise ScannerError(f"'actions' is too large ({len(payload)} bytes; max 200000)")
        path = os.path.join(tempfile.gettempdir(), f"capis_bactions_{uuid.uuid4().hex}.json")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(payload)
        return path

    def _resolve_ports(self, name: str, spec: ArgSpec, action: ProposedAction, raw) -> str:
        """Resolve a port_spec slot resiliently, because the model fills this field itself and
        is unreliable at it. Precedence:

          1. a concrete, valid port spec from the model wins (e.g. "80", "1-1000", "139,445");
          2. benign filler — empty, or a bare word like "default"/"all"/"common" (the model
             often writes "default" meaning "use the usual ports") — falls back to the declared
             default sweep, then to the discovered port, instead of CRASHING the phase;
          3. anything flag-like or carrying shell metacharacters is still rejected hard and is
             never silently defaulted (option-injection stays a clean error).

        This is why a model turn that sent ``ports='default'`` used to drain the whole recon
        phase: it now degrades to the default sweep instead."""
        s = "" if raw is None else str(raw).strip()
        if s and _PORT_SPEC.match(s):                       # 1. a real port spec -> use it
            return s
        if s == "" or re.fullmatch(r"[A-Za-z]+", s):        # 2. empty / bare word -> fall back
            for cand in (spec.default, getattr(action, "port", None)):
                if cand is not None and _PORT_SPEC.match(str(cand)):
                    return str(cand)
            if spec.required:
                raise ScannerError(
                    f"{name!r}: cannot determine ports (model gave {raw!r}; no default on the "
                    f"artifact and no discovered port on the action)")
            return ""
        self._sanitise(name, spec.type, s)                  # 3. flags/metachars -> clean reject
        raise ScannerError(f"argument {name!r}={raw!r} is not a valid port spec")

    def _resolve(self, name: str, spec: ArgSpec, raw) -> str:
        if raw is None or raw == "":
            if spec.default is not None:
                raw = spec.default
            elif spec.required:
                raise ScannerError(f"missing required argument {name!r}")
            else:
                raw = ""
        value = str(raw)

        if spec.choices is not None and value not in spec.choices:
            raise ScannerError(
                f"argument {name!r}={value!r} is not one of the allowed choices {spec.choices}")
        if spec.choices is not None:
            return value                                 # a vetted literal — trusted as-is

        self._sanitise(name, spec.type, value)
        return value

    @staticmethod
    def _sanitise(name: str, kind: str, value: str) -> None:
        """Reject anything that could be read as a flag or carry shell metacharacters. The
        subprocess is shell=False, so this guards against option-injection and junk, not shells."""
        if value.startswith("-"):
            raise ScannerError(f"argument {name!r}={value!r} may not begin with '-' (flag-like)")
        if kind == "port_spec":
            if not _PORT_SPEC.match(value):
                raise ScannerError(f"argument {name!r}={value!r} is not a valid port spec")
            return
        if kind in ("target", "hostname"):
            try:
                entry = TargetEntry(value=value)          # reuse the config's own validation
            except ValidationError:
                raise ScannerError(f"argument {name!r}={value!r} is not a valid {kind}")
            if kind == "hostname" and entry.kind != "hostname":
                raise ScannerError(f"argument {name!r}={value!r} is not a hostname")
            return
        # string_safe (the default)
        if not _STRING_SAFE.match(value):
            raise ScannerError(f"argument {name!r}={value!r} contains unsafe characters")
