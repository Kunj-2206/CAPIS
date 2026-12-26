"""tools/parsers.py - output parsers: raw tool output -> knowledge-graph facts.

The ONLY component that writes to the knowledge graph; everything else reads it. An
artifact's backend names its parser (``backend.output_parser``); after an AUTHORIZED call
runs, the executor's raw output is handed to the matching parser, which records FACTS —
hosts, services, identities — and only the findings the output itself states.

Two engagement rules shape this:
  * NO SIGNATURES. A parser extracts what the output literally reports. It does not match
    output against a vulnerability database or infer a CVE; a finding is recorded only when
    the tool's own output asserts the behaviour, as a behavioural ``vuln_class``.
  * NO ASSUMED TOOLS. Parsing uses the standard library only — no tool bindings, no network.
    Tool output is operator-run (sealed-lab) data; it is parsed defensively (never executed,
    external XML entities never resolved) and a malformed blob yields zero facts, not a crash.

A parser is ``(raw: str, *, target: str, port=None, kg) -> int`` and returns the number of NEW facts it
caused the graph to record — the KG's ``observe_*`` writers are idempotent and return their
own delta, so re-parsing the same output adds nothing. Parsers are looked up by name in a
``ParserRegistry``; an unknown name is an error. The built-in ``raw`` parser records nothing:
it keeps output for the operator without asserting any fact.
"""
from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET
from collections import Counter
from typing import Callable, Optional

from capis.state.knowledge_graph import KnowledgeGraph
from capis.tools import cred_store

# a parser: raw output + the action's target + the graph -> count of new facts recorded
Parser = Callable[..., int]


def _finding_subject(kg, target: str, port) -> str:
    """Pick the node a finding attaches to, building the clean host -> service(port) -> finding
    hierarchy. When the action carried a port, attach to that service node (so port 80 findings
    hang off :80, SMB off :445, etc.), ensuring the service node exists first; with no port it is
    a host-wide finding. Returns the subject node id for ``observe_finding``."""
    if port:
        try:
            kg.observe_service(target, int(port))      # idempotent; guarantees the node exists
            return KnowledgeGraph.service_node_id(target, int(port))
        except Exception:                              # noqa: BLE001 — bad port -> fall back to host
            pass
    kg.observe_host(target)
    return KnowledgeGraph.host_node_id(target)


# HTML/SVG element names — a "/tag" extracted from page/JS source is a parser artifact, not a route.
_HTML_TAGS = {
    "a", "abbr", "area", "article", "aside", "audio", "b", "base", "bdi", "bdo", "blockquote", "body",
    "br", "button", "canvas", "caption", "cite", "code", "col", "colgroup", "data", "datalist", "dd",
    "del", "details", "dfn", "dialog", "div", "dl", "dt", "em", "embed", "fieldset", "figcaption",
    "figure", "footer", "form", "h1", "h2", "h3", "h4", "h5", "h6", "head", "header", "hr", "html",
    "i", "iframe", "img", "input", "ins", "kbd", "label", "legend", "li", "link", "main", "map",
    "mark", "meta", "meter", "nav", "noscript", "object", "ol", "optgroup", "option", "output", "p",
    "param", "picture", "pre", "progress", "q", "rp", "rt", "ruby", "s", "samp", "script", "section",
    "select", "small", "source", "span", "strong", "style", "sub", "summary", "sup", "svg", "table",
    "tbody", "td", "template", "textarea", "tfoot", "th", "thead", "time", "title", "tr", "track", "u",
    "ul", "var", "video", "wbr", "g", "path", "rect", "circle", "line", "polygon", "polyline",
    "ellipse", "defs", "use",
}


# Single-segment tokens that are web/JS/MIME vocabulary scraped out of a minified script, NOT routes
# (e.g. htb-frontend.min.js yields /json, /png, /show, /queueHooks). GENERAL: these are language and
# format keywords, not a specific site's paths, so filtering them never hides a real application route
# like /admin, /home or /api/....
_SCRIPT_NOISE_TOKENS = frozenset((
    "json", "xml", "html", "plain", "text", "javascript", "ecmascript", "css", "octet-stream",
    "x-ecmascript", "x-www-form-urlencoded", "multipart", "form-data", "png", "jpg", "jpeg", "gif",
    "svg", "webp", "bmp", "ico", "woff", "woff2", "ttf", "eot", "mp4", "webm", "pdf",
    "show", "hide", "toggle", "destroy", "create", "remove", "append", "prepend", "checked",
    "selected", "disabled", "duration", "queuehooks", "source", "target", "parent", "children",
    "top", "right", "left", "bottom", "center", "middle", "width", "height", "length", "index",
    "value", "name", "type", "class", "style", "data", "href", "src", "id", "key", "val", "test",
    "exec", "replace", "match", "split", "join", "push", "pop", "slice", "splice", "filter", "map",
    "reduce", "concat", "trim", "charat", "tostring", "gi", "gm", "ig", "true", "false", "null",
    "undefined", "function", "return", "prototype", "constructor", "default", "event", "callback"))


def _looks_like_js_token(seg: str) -> bool:
    """A path segment that is really a minified-JS token/number fragment, not a route name."""
    seg = seg.strip()
    if not seg:
        return True
    if re.fullmatch(r"[0-9]+([.\-][0-9a-z]+)*", seg):          # 1.52, 100, 1e3, 2-i
        return True
    if re.fullmatch(r"[a-z]{1,2}", seg):                       # i, gi, gm, c
        return True
    if re.fullmatch(r"(?i)[a-z]\.[a-z][a-z0-9_.]*", seg):      # i.exec, c.duration, l.image.height
        return True
    if re.fullmatch(r"\.[0-9a-z]+", seg):                      # .76, .source, .test
        return True
    if seg.lower() in _SCRIPT_NOISE_TOKENS:                    # json, png, show, queueHooks, …
        return True
    return False


# Generic public TLDs seen when an absolute URL (a social/external link on a page) is mis-scraped
# into a "/host/..." path. Lab/private hosts (e.g. target.htb) are caught instead by the known-host
# check, so this list stays to real public suffixes and never encodes a specific target.
_PUBLIC_TLDS = frozenset((
    "com", "org", "net", "edu", "gov", "mil", "int", "io", "co", "ai", "app", "dev", "eu", "uk",
    "us", "de", "fr", "gr", "ca", "au", "nl", "ru", "cn", "jp", "info", "biz", "tv", "me", "xyz"))
_IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
_CSS_TOKEN_RE = re.compile(r"\.[a-z][a-z0-9_-]*", re.I)


def _looks_like_host(seg: str) -> bool:
    """True if a single path segment is really a hostname/URL flattened into a path — e.g. the
    leading segment of /www.hackthebox.eu/..., /forum.hackthebox.eu, /twitter.com/..., /10.0.0.5/....
    Scraping a page's absolute links yields these, and they all dead-end, flooding the frontier.
    GENERAL — structural only (www. prefix, IPv4, 3+ dotted labels, or a 2-label name whose suffix is
    a real public TLD); it never names a specific site."""
    s = (seg or "").strip().lower().strip("/")
    if not s or "/" in s or " " in s:
        return False
    if _IPV4_RE.match(s):
        return True
    labels = s.split(".")
    if s.startswith("www.") and len(labels) >= 2:
        return True
    if len(labels) >= 3 and all(re.fullmatch(r"[a-z0-9-]+", lb) for lb in labels):
        return True
    if len(labels) == 2 and labels[1] in _PUBLIC_TLDS and re.fullmatch(r"[a-z0-9-]+", labels[0]):
        return True
    return False


def _known_hosts(kg) -> set:
    """Host strings (hostnames + IPs) already in the KG. Used to drop '/<host>/...' leads — an
    absolute URL a parser flattened into a path — including private/lab TLDs like .htb that are not
    public suffixes. Best-effort; never breaks parsing."""
    out: set = set()
    try:
        for h in kg.hosts():
            ip, hn = getattr(h, "ip", None), getattr(h, "hostname", None)
            if ip:
                out.add(str(ip).lower())
            if hn:
                out.add(str(hn).lower())
    except Exception:                                       # noqa: BLE001
        pass
    return out


def _is_noise_endpoint(ep: str, hosts: "set | None" = None) -> bool:
    """True for a 'path' that is almost certainly a parser artifact rather than a real route:
      * an HTML/SVG tag name (/div, /form, /title) or a minified-JS token/number fragment (/i.exec,
        /.76, /1.52, /gi);
      * a CSS class/selector mis-scraped from markup (/.container-fluid, /.navbar-collapse);
      * a hostname/URL flattened into a path (/www.x.eu/..., /twitter.com/..., /2million.htb/home) —
        structurally host-like, or a leading segment equal to a host already in the KG (``hosts``).
    Extracting slash-prefixed tokens out of HTML/JS and absolute links produces hundreds of these,
    which bury the real surface in the KG. GENERAL — it judges the SHAPE of the path (and known
    hosts), never a specific route, so legitimate routes (/api/v1/invite/generate, /register,
    /admin) are always kept."""
    if not ep or ep.startswith(("http://", "https://")):
        return False
    p = ep.split("?")[0].split("#")[0]
    segs = [s for s in p.split("/") if s]
    if not segs:
        return True
    if len(segs) == 1 and segs[0].lower() in _HTML_TAGS:
        return True
    if len(segs) == 1 and _CSS_TOKEN_RE.fullmatch(segs[0]):     # /.container-fluid, /.navbar-collapse
        return True
    if _looks_like_host(segs[0]) or (hosts and segs[0].lower() in hosts):
        return True
    if len(segs) <= 2 and all(_looks_like_js_token(s) for s in segs):
        return True
    return False


class ParserRegistry:
    """Maps a parser name (an artifact's ``output_parser``) to a parser function."""

    def __init__(self) -> None:
        self._parsers: dict[str, Parser] = {}

    def register(self, name: str, fn: Parser) -> None:
        if name in self._parsers:
            raise ValueError(f"duplicate parser: {name!r}")
        self._parsers[name] = fn

    def get(self, name: str) -> Optional[Parser]:
        return self._parsers.get(name)

    def names(self) -> list[str]:
        return list(self._parsers)

    def __contains__(self, name: object) -> bool:
        return name in self._parsers

    def parse(self, name: str, raw: str, *, target: str, port=None, kg) -> int:
        """Dispatch to the named parser, which writes its facts to ``kg`` and returns the
        number of new facts recorded. An unknown parser name is an error (fail loud — a tool
        whose output nobody can read should not have been registered)."""
        fn = self._parsers.get(name)
        if fn is None:
            raise KeyError(f"no parser named {name!r}; known: {sorted(self._parsers)}")
        return int(fn(raw or "", target=target, port=port, kg=kg))

    @classmethod
    def default(cls) -> "ParserRegistry":
        """The built-in parsers, keyed to match the shipped catalog's ``output_parser`` names."""
        reg = cls()
        reg.register("raw", _parse_raw)
        reg.register("nmap_xml", _parse_nmap_xml)
        reg.register("ldap_users", _parse_ldap_users)
        reg.register("nmap_fingerprint", _parse_nmap_fingerprint)
        reg.register("nmap_scripts", _parse_nmap_scripts)
        reg.register("nmap_ldap", _parse_nmap_ldap)
        reg.register("netexec_smb", _parse_netexec_smb)
        reg.register("enum4linux_text", _parse_enum4linux_text)
        reg.register("rpcclient_text", _parse_rpcclient_text)
        reg.register("gobuster_vhost", _parse_gobuster_vhost)
        reg.register("zap_baseline", _parse_zap_baseline)
        reg.register("nuclei_jsonl", _parse_nuclei_jsonl)
        reg.register("nikto_text", _parse_nikto_text)
        reg.register("sqlmap_text", _parse_sqlmap_text)
        reg.register("wapiti_json", _parse_wapiti_json)
        reg.register("gobuster_text", _parse_gobuster_text)
        reg.register("ffuf_json", _parse_ffuf_json)
        reg.register("ffuf_vhost", _parse_ffuf_vhost)
        reg.register("ffuf_login", _parse_ffuf_login)
        reg.register("content_json", _parse_content_json)
        reg.register("http_action_json", _parse_http_action_json)
        reg.register("host_exec_json", _parse_host_exec_json)
        reg.register("local_enum_json", _parse_local_enum_json)
        reg.register("transform_json", _parse_transform_json)
        reg.register("browser_content_json", _parse_browser_content_json)
        reg.register("browser_action_json", _parse_browser_action_json)
        reg.register("arjun_json", _parse_arjun_json)
        reg.register("katana_jsonl", _parse_katana_jsonl)
        reg.register("httpx_json", _parse_httpx_json)
        reg.register("dalfox_json", _parse_dalfox_json)
        return reg


# ---- built-in parsers ----

def _parse_raw(raw: str, *, target: str, port=None, kg) -> int:
    """Assert nothing. Output is kept for the operator; no fact is inferred from it."""
    return 0


def _parse_nmap_xml(raw: str, *, target: str, port=None, kg) -> int:
    """nmap XML -> hosts + open services. A host is recorded ONLY if it has at least one open
    port. This is deliberate: with ``-Pn`` nmap reports every address in a range as "up", so
    recording every <host> would flood the graph with phantom hosts (a /24 -> 256 ghosts). A
    host with no open port is not actionable, so it is skipped; closed/filtered ports assert
    nothing. Malformed XML yields zero facts."""
    try:
        root = ET.fromstring(raw)                     # no DTD/entity resolution by default
    except ET.ParseError:
        return 0

    delta = 0
    for host in root.findall("host"):
        addr = _nmap_address(host)
        if not addr:
            continue

        open_ports = []
        for port in host.findall("ports/port"):
            state = port.find("state")
            if state is None or state.get("state") != "open":
                continue                              # record only what is actually open
            try:
                portid = int(port.get("portid", ""))
            except (TypeError, ValueError):
                continue
            open_ports.append((portid, port.get("protocol", "tcp"),
                               _nmap_service_label(port.find("service"))))

        if not open_ports:
            continue                                  # no open port -> not a recorded host (skip -Pn phantoms)

        hn = host.find("hostnames/hostname")
        hostname = hn.get("name") if hn is not None else None
        delta += kg.observe_host(addr, hostname=hostname)
        for portid, proto, product in open_ports:
            delta += kg.observe_service(addr, portid, protocol=proto, product=product)
    return delta


def _parse_nmap_fingerprint(raw: str, *, target: str, port=None, kg) -> int:
    """nmap -sV + safe NSE fingerprint output -> services (with product/version) AND a
    behavioural 'service_fingerprint' finding per service, capturing what the target
    DISCLOSED about itself (server header, page title, OS hint). This is an observation of
    what was advertised — never a CVE/signature lookup. Hosts with no open port are skipped."""
    try:
        root = ET.fromstring(raw)
    except ET.ParseError:
        return 0

    delta = 0
    for host in root.findall("host"):
        addr = _nmap_address(host)
        if not addr:
            continue

        open_ports = []
        for port in host.findall("ports/port"):
            state = port.find("state")
            if state is None or state.get("state") != "open":
                continue
            try:
                portid = int(port.get("portid", ""))
            except (TypeError, ValueError):
                continue
            scripts = {}
            for s in port.findall("script"):
                sid, out = s.get("id"), (s.get("output") or "").strip()
                if sid and out:
                    scripts[sid] = out
            open_ports.append((portid, port.get("protocol", "tcp"), port.find("service"), scripts))

        if not open_ports:
            continue

        hn = host.find("hostnames/hostname")
        hostname = hn.get("name") if hn is not None else None
        delta += kg.observe_host(addr, hostname=hostname)
        for portid, proto, svc, scripts in open_ports:
            delta += kg.observe_service(addr, portid, protocol=proto,
                                        product=_nmap_service_label(svc))
            detail = _fingerprint_detail(svc, scripts)
            if detail:
                subject = KnowledgeGraph.service_node_id(addr, portid, proto)
                delta += kg.observe_finding(subject, vuln_class="service_fingerprint",
                                            detail=detail, severity="info")
    return delta


def _fingerprint_detail(svc, scripts: dict) -> str:
    """Summarise what the fingerprint identified: service/version, OS hint, and the HTTP
    server header / page title when present."""
    parts = []
    label = _nmap_service_label(svc)
    if label:
        parts.append(f"service={label}")
    ostype = svc.get("ostype") if svc is not None else None
    if ostype:
        parts.append(f"os_hint={ostype}")
    for key in ("http-server-header", "http-title", "banner"):
        if scripts.get(key):
            parts.append(f"{key}={scripts[key][:160]}")
    return "; ".join(parts)


def _parse_nmap_scripts(raw: str, *, target: str, port=None, kg) -> int:
    """Generic nmap NSE-script output -> findings. Reusable by every enum tool that runs NSE
    scripts (web_content/http-enum, vnc_info, smb_shares, rpc_enum, ...): it records the host,
    its open services, and one behavioural finding per meaningful line of each script's output.

    Multi-line script output (e.g. http-enum's list of discovered paths, smb-enum-shares' share
    list) becomes ONE finding PER LINE, so each discovered path/share/user is its own fact — much
    more useful to the planner and the report than a single opaque blob. Single-line output
    becomes one finding. These are observations of what the target disclosed, severity 'info';
    they are NOT CVE/signature verdicts. Hosts with no open port are skipped."""
    try:
        root = ET.fromstring(raw)
    except ET.ParseError:
        return 0

    delta = 0
    for host in root.findall("host"):
        addr = _nmap_address(host)
        if not addr:
            continue

        open_ports = []
        for port in host.findall("ports/port"):
            state = port.find("state")
            if state is None or state.get("state") != "open":
                continue
            try:
                portid = int(port.get("portid", ""))
            except (TypeError, ValueError):
                continue
            open_ports.append((portid, port.get("protocol", "tcp"),
                               port.find("service"), port.findall("script")))

        if not open_ports:
            continue                                   # skip -Pn phantom hosts

        hn = host.find("hostnames/hostname")
        hostname = hn.get("name") if hn is not None else None
        delta += kg.observe_host(addr, hostname=hostname)

        # host-level scripts (e.g. smb-os-discovery runs as a hostscript) attach to the host
        for script in host.findall("hostscript/script"):
            delta += _script_findings(kg, KnowledgeGraph.host_node_id(addr), script)

        for portid, proto, svc, scripts in open_ports:
            delta += kg.observe_service(addr, portid, protocol=proto,
                                        product=_nmap_service_label(svc))
            subject = KnowledgeGraph.service_node_id(addr, portid, proto)
            for script in scripts:
                delta += _script_findings(kg, subject, script)
    return delta


def _script_findings(kg, subject_id: str, script) -> int:
    """One NSE <script> element -> finding(s) on the subject node. One finding per non-empty
    output line (capped), so each discovered path/share/user/security-type is a distinct fact."""
    sid = script.get("id")
    out = (script.get("output") or "").strip()
    if not sid or not out:
        return 0
    vclass = "nmap_" + re.sub(r"[^a-z0-9]+", "_", sid.lower()).strip("_")
    lines = [ln.strip() for ln in out.splitlines() if ln.strip()]
    delta = 0

    def _sev(text: str) -> str:
        # a vuln-detection script that reports VULNERABLE must not be logged as mere 'info'.
        return "high" if "vulnerable" in text.lower() else "info"

    if len(lines) <= 1:
        delta += kg.observe_finding(subject_id, vuln_class=vclass,
                                    detail=f"{sid}: {out[:400]}", severity=_sev(out))
    else:
        for ln in lines[:30]:                          # cap so a chatty script can't flood the KG
            delta += kg.observe_finding(subject_id, vuln_class=vclass,
                                        detail=f"{sid}: {ln[:300]}", severity=_sev(ln))
    return delta


_LDAP_IDENT = re.compile(r"(?:sAMAccountName|uid)\s*[:=]\s*([A-Za-z0-9._$-]{1,64})", re.IGNORECASE)
_LDAP_DN_CN = re.compile(r"\bdn:\s*CN=([^,]{1,64})", re.IGNORECASE)


def _parse_nmap_ldap(raw: str, *, target: str, port=None, kg) -> int:
    """nmap ldap-rootdse / ldap-search XML -> findings AND identities. Records the naming context
    and any anonymously-readable entries as findings (via _script_findings), and extracts account
    names (sAMAccountName / uid / the CN of entry DNs) as IDENTITY facts the exploit phase (e.g.
    pw_spray, AS-REP) can use. Identities appear only when the directory allows anonymous reads;
    otherwise this still records the RootDSE finding."""
    try:
        root = ET.fromstring(raw)
    except ET.ParseError:
        return 0
    delta = 0
    for host in root.findall("host"):
        addr = _nmap_address(host)
        if not addr:
            continue
        hn = host.find("hostnames/hostname")
        delta += kg.observe_host(addr, hostname=(hn.get("name") if hn is not None else None))
        for port_el in host.findall("ports/port"):
            state = port_el.find("state")
            if state is None or state.get("state") != "open":
                continue
            try:
                portid = int(port_el.get("portid", ""))
            except (TypeError, ValueError):
                continue
            proto = port_el.get("protocol", "tcp")
            delta += kg.observe_service(addr, portid, protocol=proto,
                                        product=_nmap_service_label(port_el.find("service")))
            subject = KnowledgeGraph.service_node_id(addr, portid, proto)
            for script in port_el.findall("script"):
                delta += _script_findings(kg, subject, script)
                out = script.get("output") or ""
                names = set(_LDAP_IDENT.findall(out)) | set(_LDAP_DN_CN.findall(out))
                for nm in (n.strip() for n in names):
                    if nm and nm.lower() not in ("users", "computers", "builtin"):
                        delta += kg.observe_identity(nm)
    return delta


# ---- AD enumeration parsers (netexec / enum4linux-ng / rpcclient) --------------------------
# Tool text output varies by version; these are TOLERANT (regex, skip anything unrecognised, a
# malformed blob yields zero facts). Account names become IDENTITY facts; host/share/policy lines
# become FINDINGS. NOTE: the exact line shapes may need tuning against your installed versions.
_DOMAIN_USER = re.compile(r"(?:^|\s)[A-Za-z0-9_.-]{1,64}\\([A-Za-z0-9_.$-]{1,64})")
_RPC_USER = re.compile(r"user:\[([^\]]{1,64})\]", re.IGNORECASE)
_SHARE_LINE = re.compile(r"\b(READ|WRITE|READ,WRITE)\b", re.IGNORECASE)
_SMB_INFO = re.compile(r"\((name|domain|signing|SMBv1):[^)]*\)", re.IGNORECASE)


_VHOST_FOUND = re.compile(r"Found:\s*([A-Za-z0-9._-]+?)(?:\s|$)", re.IGNORECASE)


def _parse_gobuster_vhost(raw: str, *, target: str, port=None, kg) -> int:
    """gobuster vhost output -> a finding per discovered virtual host. Lines look like
    'Found: admin.darkness.htb (Status: 200) [Size: 1234]'. Each discovered vhost is recorded as a
    finding on the web service so the operator can add it to hosts and re-target web tools at it."""
    subject = _finding_subject(kg, target, port or 80)
    delta = 0
    for ln in raw.splitlines():
        line = ln.strip()
        if not line:
            continue
        m = _VHOST_FOUND.search(line)
        if m:
            delta += kg.observe_finding(subject, vuln_class="virtual_host",
                                        detail=line[:300], severity="info",
                                        title=f"Virtual host: {m.group(1)}")
    return delta


def _parse_netexec_smb(raw: str, *, target: str, port=None, kg) -> int:
    """NetExec (nxc) SMB output -> host/share/policy findings + domain-user identities. Reads the
    host info line (OS/domain/signing/SMBv1), '--shares' access lines, '--users' domain\\user
    lines, and '--pass-pol' policy lines. Anonymous enumeration; nothing is asserted as a CVE."""
    port = port or 445
    subject = _finding_subject(kg, target, port)
    delta = 0
    seen_users: set = set()
    for ln in raw.splitlines():
        line = ln.strip()
        if not line:
            continue
        # domain users -> identities
        for name in _DOMAIN_USER.findall(line):
            low = name.lower()
            if low not in seen_users and not low.endswith("$"):   # skip machine accounts
                seen_users.add(low)
                delta += kg.observe_identity(name)
        # host/domain/signing posture -> one finding
        if _SMB_INFO.search(line):
            delta += kg.observe_finding(subject, vuln_class="smb_host_info",
                                        detail=line[:300], severity="info")
        # shares with access, and password-policy lines -> findings
        elif _SHARE_LINE.search(line) and "SMB" in line:
            delta += kg.observe_finding(subject, vuln_class="smb_share",
                                        detail=line[:300], severity="info")
        elif re.search(r"(password|lockout|minimum|complexity)", line, re.IGNORECASE) \
                and re.search(r"\d", line):
            delta += kg.observe_finding(subject, vuln_class="smb_password_policy",
                                        detail=line[:300], severity="info")
    return delta


def _parse_enum4linux_text(raw: str, *, target: str, port=None, kg) -> int:
    """enum4linux-ng text -> user identities + group/share/policy findings. Tolerant: matches both
    classic ``user:[name]`` and ``DOMAIN\\user`` shapes, and records notable section lines."""
    subject = _finding_subject(kg, target, port or 445)
    delta = 0
    seen: set = set()
    for ln in raw.splitlines():
        line = ln.strip()
        if not line:
            continue
        for name in list(_RPC_USER.findall(line)) + list(_DOMAIN_USER.findall(line)):
            low = name.lower()
            if low not in seen and not low.endswith("$"):
                seen.add(low)
                delta += kg.observe_identity(name)
        if re.search(r"\b(share|group|os|domain sid|password policy|lockout)\b", line, re.IGNORECASE):
            delta += kg.observe_finding(subject, vuln_class="smb_enum",
                                        detail=line[:300], severity="info")
    return delta


def _parse_rpcclient_text(raw: str, *, target: str, port=None, kg) -> int:
    """rpcclient null-session output -> user identities (enumdomusers) + domain/policy findings."""
    subject = _finding_subject(kg, target, port or 445)
    delta = 0
    seen: set = set()
    for name in _RPC_USER.findall(raw):
        low = name.lower()
        if low not in seen and not low.endswith("$"):
            seen.add(low)
            delta += kg.observe_identity(name)
    for ln in raw.splitlines():
        line = ln.strip()
        if re.search(r"(Domain:|Domain SID|min_password|lockout|password_properties)", line, re.IGNORECASE):
            delta += kg.observe_finding(subject, vuln_class="rpc_domain_info",
                                        detail=line[:300], severity="info")
    return delta


_ZAP_ALERT = re.compile(r"^(FAIL|WARN|INFO)(?:-NEW|-INPROG)?:\s+(.+?)\s+\[(\d+)\]\s+x\s+(\d+)",
                        re.MULTILINE)
_ZAP_SEVERITY = {"FAIL": "high", "WARN": "medium", "INFO": "info"}


def _parse_zap_baseline(raw: str, *, target: str, port=None, kg) -> int:
    """OWASP ZAP baseline (spider + passive) stdout -> behavioural findings on the host. Each
    alert line (e.g. 'WARN-NEW: X-Frame-Options Header Not Set [10020] x 2') becomes a finding
    recording WHAT ZAP observed passively — an observation, not a CVE verdict. Findings attach
    to the host (ZAP's summary lines do not carry the port)."""
    if not target:
        return 0
    delta = kg.observe_host(target)                      # ensure the host node exists (idempotent)
    subject = _finding_subject(kg, target, port)
    for level, name, plugin_id, count in _ZAP_ALERT.findall(raw):
        name = name.strip()
        vclass = "zap_" + re.sub(r"[^a-z0-9]+", "_", name.lower()).strip("_")[:48]
        detail = f"{name} [zap:{plugin_id}] x{count} (passive)"
        delta += kg.observe_finding(subject, vuln_class=vclass, detail=detail,
                                    severity=_ZAP_SEVERITY.get(level, "info"))
    return delta


# Nikto prints each result on a line beginning "+ "; these are metadata, not findings.
_NIKTO_META = re.compile(
    r"^(Target\s|Start Time|End Time|Nikto\s|Scan terminated|Host\(s\) tested|"
    r"\d[\d,]*\s+requests?:|No web server found|ERROR:)", re.IGNORECASE)


def _parse_nikto_text(raw: str, *, target: str, port=None, kg) -> int:
    """Nikto text output -> findings on the host. Nikto prints each result as a line starting
    with '+ '; we keep the substantive ones (dangerous files, missing headers, outdated server,
    disclosed server banner) and drop the run metadata (target/time/request-count lines). Each
    kept item is a behavioural observation of what Nikto reported — not a CVE verdict."""
    if not target:
        return 0
    delta = kg.observe_host(target)
    subject = _finding_subject(kg, target, port)
    for line in raw.splitlines():
        s = line.strip()
        if not s.startswith("+ "):
            continue
        item = s[2:].strip()
        if not item or _NIKTO_META.match(item):
            continue
        delta += kg.observe_finding(subject, vuln_class="nikto_item",
                                    detail=f"nikto: {item[:400]}", severity="info")
    return delta


def _parse_arjun_json(raw: str, *, target: str, port=None, kg) -> int:
    """Arjun JSON output -> one finding per DISCOVERED hidden parameter. Arjun writes a JSON doc
    keyed by URL, each value carrying a ``params`` list (older/alternate shapes — a bare list, or
    a list of {url, params} objects — are handled too). Each hidden parameter is surface a crawler
    would miss and a prime target for injection/IDOR testing; recorded as an observation."""
    if not target:
        return 0
    try:
        doc = json.loads(raw)
    except json.JSONDecodeError:
        return 0

    delta = kg.observe_host(target)
    subject = _finding_subject(kg, target, port)
    seen: set = set()

    def add(url: str, params) -> None:
        nonlocal delta
        if not isinstance(params, list):
            return
        for p in params:
            if not p or (url, p) in seen:
                continue
            seen.add((url, p))
            delta += kg.observe_finding(
                subject, vuln_class="http_parameter",
                detail=f"arjun: hidden parameter '{p}'" + (f" at {url}" if url else ""),
                severity="info")

    if isinstance(doc, dict):
        for url, val in doc.items():
            if isinstance(val, dict):
                add(url, val.get("params") or val.get("parameters") or [])
            elif isinstance(val, list):
                add(url, val)
    elif isinstance(doc, list):
        for item in doc:
            if isinstance(item, dict):
                add(item.get("url") or target, item.get("params") or item.get("parameters") or [])
    return delta


def _parse_ffuf_json(raw: str, *, target: str, port=None, kg) -> int:
    """ffuf -json output -> one finding per discovered path. ffuf prints newline-delimited JSON
    records (one per match); some builds instead emit a single {"results": [...]} document, so
    both are handled. ffuf's -ac auto-calibration already filters the SPA catch-all, so these
    records are the genuinely-distinct paths. Each record carries the matched URL/word, status
    and length."""
    if not target:
        return 0
    delta = kg.observe_host(target)
    subject = _finding_subject(kg, target, port)
    seen: set[str] = set()
    found = {"n": 0}

    def emit(obj) -> None:
        nonlocal delta
        if not isinstance(obj, dict):
            return
        inp = obj.get("input") if isinstance(obj.get("input"), dict) else {}
        path = obj.get("url") or inp.get("FUZZ") or ""
        if not path or path in seen:
            return
        seen.add(path)
        found["n"] += 1
        bits = []
        if obj.get("status") is not None:
            bits.append(f"Status {obj.get('status')}")
        if obj.get("length") is not None:
            bits.append(f"Size {obj.get('length')}")
        suffix = f" ({', '.join(bits)})" if bits else ""
        delta += kg.observe_finding(subject, vuln_class="web_path",
                                    detail=f"ffuf: {path}{suffix}"[:300], severity="info")
        delta += _maybe_access_controlled(kg, subject, obj.get("status"), f"ffuf {path}")

    for line in raw.splitlines():                 # newline-delimited JSON records
        s = line.strip()
        if s.startswith("{"):
            try:
                emit(json.loads(s))
            except json.JSONDecodeError:
                pass
    if found["n"] == 0:                           # fallback: single {"results": [...]} document
        try:
            doc = json.loads(raw)
        except json.JSONDecodeError:
            doc = None
        if isinstance(doc, dict) and isinstance(doc.get("results"), list):
            for obj in doc["results"]:
                emit(obj)
    return delta


def _ffuf_records(raw: str):
    """Yield ffuf result dicts from either newline-delimited JSON records (-json on stdout) OR a
    single {"commandline": ..., "results": [...]} document (-of json -o <file>). Both shapes are
    produced by different ffuf invocations/builds, so handle both."""
    recs = []
    for line in raw.splitlines():
        s = line.strip()
        if not s.startswith("{"):
            continue
        try:
            obj = json.loads(s)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict) and isinstance(obj.get("results"), list):
            recs.extend(r for r in obj["results"] if isinstance(r, dict))
        elif isinstance(obj, dict):
            recs.append(obj)
    if not recs:                                   # pretty-printed single document
        try:
            doc = json.loads(raw)
        except json.JSONDecodeError:
            doc = None
        if isinstance(doc, dict) and isinstance(doc.get("results"), list):
            recs = [r for r in doc["results"] if isinstance(r, dict)]
    return recs


def _ffuf_baseline(records):
    """A (status, length) pair that dominates the results is a catch-all baseline (the default
    host/404 page). Returned so vhost/login parsers can drop it as a safety net beyond ffuf's -ac."""
    sized = [(r.get("status"), r.get("length")) for r in records if r.get("length") is not None]
    if not sized:
        return None
    common, count = Counter(sized).most_common(1)[0]
    if count >= 8 and count >= 0.6 * len(records):
        return common
    return None


def _parse_ffuf_vhost(raw: str, *, target: str, port=None, kg) -> int:
    """ffuf Host-header fuzzing output -> a finding per discovered virtual host. Each result's FUZZ
    value is a subdomain word; the vhost is <word>.<target-domain>. ffuf's -ac already filters the
    default-host response; as a safety net we also drop the dominant (status,length) baseline, so
    only genuinely-different responses (real vhosts) are recorded."""
    records = _ffuf_records(raw)
    if not records:
        return 0
    baseline = _ffuf_baseline(records)
    subject = _finding_subject(kg, target, port or 80)
    delta = 0
    seen: set = set()
    for r in records:
        status, length = r.get("status"), r.get("length")
        if baseline is not None and length is not None and (status, length) == baseline:
            continue
        inp = r.get("input") if isinstance(r.get("input"), dict) else {}
        word = inp.get("FUZZ") or ""
        if not word:
            continue
        vhost = word if (target and word.endswith(f".{target}")) else (
            f"{word}.{target}" if target else word)
        if vhost in seen:
            continue
        seen.add(vhost)
        bits = [b for b in (f"Status {status}" if status is not None else "",
                            f"Size {length}" if length is not None else "") if b]
        suffix = f" ({', '.join(bits)})" if bits else ""
        delta += kg.observe_finding(subject, vuln_class="virtual_host",
                                    detail=f"vhost: {vhost}{suffix}"[:300], severity="info",
                                    title=f"Virtual host: {vhost}")
    return delta


def _parse_ffuf_login(raw: str, *, target: str, port=None, kg) -> int:
    """login_fuzz / ffuf login output -> candidate usernames (identities) + a finding each, plus a
    context finding for the dynamically-discovered login form. The FUZZ value is a username; a
    response that differs from the invalid-login baseline is a username the app treats differently —
    user enumeration. As a safety net we also drop the dominant (status,length) baseline. Only
    usernames, the form's field layout, and response metadata are recorded — NEVER a password or any
    secret."""
    subject = _finding_subject(kg, target, port or 80)
    delta = 0
    # the dynamic probe reports the discovered form at the top level — record it as context
    try:
        doc = json.loads(raw)
    except json.JSONDecodeError:
        doc = None
    if isinstance(doc, dict) and isinstance(doc.get("form"), dict):
        form = doc["form"]
        login_url = form.get("login_url") or ""
        fields = f"user='{form.get('user_field','')}' pass='{form.get('pass_field','')}'"
        if form.get("hidden"):
            fields += f" hidden={list(form['hidden'].keys())}"
        delta += kg.observe_finding(subject, vuln_class="login_form",
                                    detail=f"login form at {login_url} ({fields})"[:300],
                                    severity="info", title=f"Login form: {login_url}")
    records = _ffuf_records(raw)
    if not records:
        return delta
    baseline = _ffuf_baseline(records)
    seen: set = set()
    for r in records:
        status, length = r.get("status"), r.get("length")
        if baseline is not None and length is not None and (status, length) == baseline:
            continue
        inp = r.get("input") if isinstance(r.get("input"), dict) else {}
        user = inp.get("FUZZ") or ""
        if not user or user in seen:
            continue
        seen.add(user)
        delta += kg.observe_identity(user)
        bits = [b for b in (f"Status {status}" if status is not None else "",
                            f"Size {length}" if length is not None else "") if b]
        suffix = f" ({', '.join(bits)})" if bits else ""
        delta += kg.observe_finding(subject, vuln_class="valid_username",
                                    detail=f"login fuzz: candidate user '{user}'{suffix}"[:300],
                                    severity="low", title=f"Candidate username: {user}")
    return delta


# ---- encoded-data detection (GENERAL; routes opaque values to the transform tool) -----------
# Target-agnostic: flag data in a response/page that LOOKS encoded so the model decodes it (with
# the transform tool) instead of treating ciphertext as a real path. It reacts to an explicit
# encoding DECLARATION (an enctype/encoding/cipher/algorithm field) or to opaque base64/hex blobs —
# never to a specific scheme, path, or target. This is what turns "the server said enctype=X and
# handed back a blob" into the next move (decode it), with no box-specific logic.
_ENC_DECL_RE = re.compile(
    r"(?i)[\"']?(enctype|encoding|encryption|cipher|algorithm|algo|format|type)[\"']?\s*[:=]\s*[\"']?"
    r"([A-Za-z0-9_+\-]{2,24})")
# field names like enctype/encoding/cipher always signal encoding; 'format'/'type' only when their
# VALUE names an encoding (so format:json / type:text are NOT treated as encoded, format:encoded is).
_ENC_KEYS_ALWAYS = {"enctype", "encoding", "encryption", "cipher", "algorithm", "algo"}
_ENC_VALUE_WORDS = {"encoded", "base64", "base64url", "base32", "base85", "ascii85", "hex",
                    "hexadecimal", "rot13", "rot", "url", "urlencoded", "percent", "encrypted",
                    "ciphertext", "gzip", "zlib", "jwt"}
_B64_BLOB = re.compile(r"[A-Za-z0-9+/]{20,}={0,2}")
_HEX_BLOB = re.compile(r"(?i)\b[0-9a-f]{20,}\b")
# A declared scheme that maps to a concrete transform op is surfaced AS that op, so the model
# decodes with (e.g.) op=rot13 instead of guessing via op=auto. Unknown schemes fall back to auto.
_SCHEME_TO_OP = {"rot13": "rot13", "base64": "base64", "base64url": "base64url", "base32": "base32",
                 "ascii85": "ascii85", "base85": "ascii85", "hex": "hex", "hexadecimal": "hex",
                 "url": "url", "urlencoded": "url", "percent": "url", "html": "html",
                 "gzip": "gzip", "zlib": "zlib", "jwt": "jwt"}
# A slash-separated path (api/v1/invite/verify) is NOT ciphertext — but '/' is a base64 char, so the
# blob regex would match it. Reject anything that reads as a path or as natural-language plaintext.
_PATHISH = re.compile(r"^/?[A-Za-z0-9][A-Za-z0-9._~-]*(?:/[A-Za-z0-9._~-]+)+/?$")
_COMMON_WORDS = frozenset((
    "the", "is", "to", "in", "order", "make", "request", "data", "we", "should", "check", "type",
    "and", "of", "a", "an", "your", "this", "for", "with", "that", "it", "be", "are", "on", "you",
    "encrypted", "decrypt", "encryption", "please", "error", "success", "invalid", "not", "found"))


def _looks_decodable(val: str) -> bool:
    """True if a candidate plausibly IS encoded data. False for a plain URL path (slashes are base64
    chars, so paths match the blob regex) and for already-readable natural-language text (the server
    often returns a plaintext hint alongside the real ciphertext). GENERAL: it keys on shape and
    on ordinary English words, never on a specific value. ROT-ciphertext of English passes — its
    'words' (Va, beqre, gb) are not real English words, so the common-word count stays 0."""
    v = (val or "").strip()
    if not v or _PATHISH.match(v):
        return False
    toks = re.findall(r"[A-Za-z]{2,}", v.lower())
    if " " in v and toks:
        common = sum(1 for t in toks if t in _COMMON_WORDS)
        if common >= 2:              # several ordinary English words + spaces => readable plaintext
            return False
    return True


def _json_string_values(obj, out=None):
    """Every string value inside a parsed JSON doc (recursively)."""
    out = [] if out is None else out
    if isinstance(obj, dict):
        for v in obj.values():
            _json_string_values(v, out)
    elif isinstance(obj, list):
        for v in obj:
            _json_string_values(v, out)
    elif isinstance(obj, str):
        out.append(obj)
    return out


def _encoded_candidates(body: str):
    """Return [(value, why, op)] for data that looks encoded and should go through the transform tool
    before any path inside it is trusted. GENERAL — it reacts to an explicit encoding declaration or
    to opaque base64/hex blobs, never to a specific scheme or target. ``op`` is the transform op to
    use: the DECLARED scheme when it maps to one (so the model decodes with op=rot13, not a guess),
    else 'auto'. Conservative (length-bounded, de-duplicated, capped) and it rejects plain URL paths
    and already-readable plaintext, so a plaintext hint sitting beside the real ciphertext, and real
    paths, are not flagged."""
    if not body:
        return []
    cands, seen = [], set()

    def add(val, why, op):
        val = (val or "").strip()
        if len(val) < 8 or val in seen:
            return
        if "DECODE this with the transform tool" in val:
            return      # never re-flag our own guidance text as ciphertext (prevents a decode loop)
        if not _looks_decodable(val):
            return      # a plain path or readable plaintext (e.g. a human-readable 'hint') — not data
        seen.add(val)
        cands.append((val[:400], why, op))

    decl = _ENC_DECL_RE.search(body)
    scheme = None
    if decl:
        key, val = decl.group(1).lower(), decl.group(2)
        # a dedicated encoding field always counts; a generic 'format'/'type' only when its value
        # actually names an encoding (format:encoded yes, format:json no).
        if key in _ENC_KEYS_ALWAYS or val.lower() in _ENC_VALUE_WORDS:
            scheme = val
    try:
        parsed = json.loads(body)
    except (json.JSONDecodeError, TypeError):
        parsed = None

    if scheme:
        op = _SCHEME_TO_OP.get(scheme.lower(), "auto")
        why = f"response declares {decl.group(1).lower()}='{scheme}'"
        if isinstance(parsed, (dict, list)):
            vals = [v for v in _json_string_values(parsed)
                    if v.strip().lower() != scheme.lower() and len(v.strip()) >= 8]
            for v in sorted(vals, key=len, reverse=True)[:3]:   # the decodable string value(s) = payload
                add(v, why, op)
        else:
            add(body, why, op)
    if not cands:                      # no declaration -> look for opaque base64/hex blobs
        for m in list(_B64_BLOB.finditer(body))[:2] + list(_HEX_BLOB.finditer(body))[:2]:
            add(m.group(0), "opaque base64/hex-looking blob", "auto")
    return cands[:3]


def _redirect_retarget_host(location: str, current_target: str):
    """If a 3xx Location points at a DIFFERENT hostname than the one requested, return it so the
    model can re-issue against the hostname (name-based vhosts 301 the bare IP). GENERAL: it only
    compares hosts; it never hardcodes a name. A redirect to a bare IP is not worth retargeting."""
    if not location:
        return None
    import urllib.parse as _up
    try:
        host = _up.urlsplit(location).hostname
    except ValueError:
        return None
    if not host or host == str(current_target) or not re.search(r"[A-Za-z]", host):
        return None
    return host


def _emit_encoded_and_redirect(kg, subject, body: str, location: str, target: str, where: str):
    """Shared tail for the content/action parsers: flag any encoded data as an 'encoded_data' lead
    (so the model decodes it with transform) and any hostname redirect as a 'redirect_retarget'
    lead. Returns the number of findings recorded and the set of ciphertext values, so the caller
    can suppress endpoint 'leads' that are really fragments of ciphertext."""
    delta = 0
    cands = _encoded_candidates(body)
    for val, why, op in cands:
        delta += kg.observe_finding(
            subject, vuln_class="encoded_data",
            # detail LEADS with "value=<blob> || " so the state view can lift the EXACT blob into an
            # @ref; the model then transforms the blob by reference, not this guidance sentence. When
            # the response DECLARED its scheme, op is that scheme (e.g. rot13) so the decode is exact,
            # not a frequency guess that can mis-rank a short string.
            detail=(f"value={val} || {why}. DECODE this with the transform tool (arguments.data = its "
                    f"@ref from assets_you_hold, or this exact value, op={op}), then act on the "
                    f"result. A path inside encoded data is NOT a real endpoint until decoded.")[:600],
            severity="info", title=f"Encoded data ({why})")
    rehost = _redirect_retarget_host(location or "", target)
    if rehost:
        delta += kg.observe_finding(
            subject, vuln_class="redirect_retarget",
            detail=(f"{where} redirects to host '{rehost}'. Re-issue the request targeting '{rehost}'"
                    f" (the hostname), not the IP — a name-based vhost 301s bare-IP requests.")[:300],
            severity="info", title=f"Retarget hostname: {rehost}")
    return delta, " ".join(v for v, _, _ in cands)


# ---- outcome recognition (GENERAL; turns "it worked" into a KG fact the model can act on) ------
# A registration/login that SUCCEEDS must be recognised, or the engagement keeps re-trying a step
# it already completed (seen live: it registered an account twice and never noticed, so it never
# logged in). These heuristics read success/error from any app's response shape — no app-specifics.
_AUTH_HINT = ("register", "signup", "sign-up", "login", "signin", "sign-in", "/auth", "session")
_LOGIN_HINT = ("login", "signin", "sign-in", "/auth")
_ERR_MARK = ("error=", "invalid", "fail", "denied", "incorrect", "required", "fill in", "not found",
             "unauthor", "forbidden", "try again", "wrong", "must ")
_OK_MARK = ('"success":1', '"success": 1', '"success":true', "welcome", "logged in", "signed in",
            "registration successful", "account created", "dashboard")


def _classify_outcome(status, location, body, request_url):
    """GENERAL success/error read of a response. An error marker in the redirect target or body is
    error; a success marker, or a 3xx to a DIFFERENT page with no error marker, is success; else
    unknown. Target-agnostic — it reacts to shape, never to a specific app."""
    import urllib.parse as _up
    loc = (location or "").lower()
    b = (body or "").lower()
    if any(m in loc or m in b for m in _ERR_MARK):
        return "error"
    if any(m in b for m in _OK_MARK):
        return "success"
    if str(status) in ("301", "302", "303", "307", "308") and location:
        try:
            src = _up.urlsplit(request_url).path.rstrip("/")
            dst = _up.urlsplit(location).path.rstrip("/")
        except ValueError:
            return "unknown"
        if dst and dst != src:
            return "success"
    return "unknown"


def _record_auth_outcome(kg, subject, target, method, url, status, location, body) -> int:
    """When an action against an auth-ish endpoint (register/login/…) SUCCEEDS, record the progress:
    an 'auth_success' finding (the recognition cue), and for a LOGIN success an actual authenticated
    'access' node. Non-secret only — the account's own password stays in the model's reasoning, never
    the KG. Returns the fact delta (0 when not an auth success)."""
    low = (url or "").lower()
    if not any(h in low for h in _AUTH_HINT):
        return 0
    if _classify_outcome(status, location, body, url) != "success":
        return 0
    is_login = any(h in low for h in _LOGIN_HINT)
    kind = "login" if is_login else "registration"
    nxt = ("Authenticated session established — reuse it." if is_login
           else "Account created — now LOG IN with the credentials you submitted.")
    delta = kg.observe_finding(subject, vuln_class="auth_success",
                               detail=f"{method} {url} -> {status}: looks SUCCESSFUL ({kind}). {nxt}"[:400],
                               severity="info", title=f"Auth success ({kind}): {url}")
    if is_login:
        try:
            kg.observe_access(str(target), level="user")     # authenticated application access
        except Exception:                                    # noqa: BLE001 — never break parsing
            pass
        # Tag the authenticated phase in the KG as a BREAKTHROUGH — a high-value state change that
        # should open deeper (authenticated) exploration, not end it.
        delta += kg.observe_finding(
            subject, vuln_class="breakthrough",
            detail=("Authenticated session established. This is a breakthrough: re-examine the "
                    "application authenticated — access-controlled endpoints and the path space may "
                    "now reveal data they did not before.")[:400],
            severity="info", title="Breakthrough: authenticated access")
    return delta


def _maybe_access_controlled(kg, subject, status, where) -> int:
    """A 401/403 means the endpoint EXISTS but is gated behind authentication. Record it as an
    'access_controlled' fact, so that once the engagement holds a session the model can see which
    endpoints are worth re-requesting / re-fuzzing authenticated (e.g. /api that was 401 before
    login). GENERAL: it keys only on the status code, never on a specific path."""
    try:
        s = int(status)
    except (TypeError, ValueError):
        return 0
    if s not in (401, 403):
        return 0
    return kg.observe_finding(
        subject, vuln_class="access_controlled",
        detail=(f"{where} -> {s}: access-controlled (requires authentication). Once you hold a "
                f"session, re-request or re-fuzz this endpoint authenticated.")[:300],
        severity="info", title=f"Access-controlled endpoint ({s})")


# Content types whose body is NOT a source of routes: binary blobs, certificates/keys, media, fonts.
# Scraping slash-tokens out of a VPN config or a PEM cert produces hundreds of fake "endpoints" that
# flood the frontier — so endpoint extraction is skipped for these. GENERAL: keyed on the media type.
_BINARY_CT = ("octet-stream", "application/x-", "image/", "font/", "audio/", "video/",
              "application/pkix", "application/x-pem", "application/pgp", "application/zip",
              "application/gzip", "application/pdf")
_PEM_MARKERS = ("-----BEGIN ", "PRIVATE KEY", "CERTIFICATE")
_HTTP_METHODS = frozenset(("GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"))


def _is_binary_body(content_type: str, kind: str, body: str) -> bool:
    """True when the body is binary/credential/media material that should NOT be mined for routes."""
    ct = f"{content_type or ''} {kind or ''}".lower()
    if any(m in ct for m in _BINARY_CT):
        return True
    head = (body or "")[:400]
    return any(m in head for m in _PEM_MARKERS)


def _is_soft_404(status, location: str) -> bool:
    """True for a dead response: a real 404, or the app's soft-404 (a 3xx whose Location is a /404
    page — as this nginx app does). A dead fetch should add NO facts (so a run of them stalls and the
    phase drains) and surface NO endpoint leads (the 404 page's own tags are not routes)."""
    try:
        s = int(status)
    except (TypeError, ValueError):
        return False
    if s == 404:
        return True
    loc = (location or "").strip().lower().split("?")[0].rstrip("/")
    return s in (301, 302, 303, 307, 308) and loc.endswith("/404")


def _emit_route_map(kg, subject, body: str, url: str) -> int:
    """If the body is a JSON ROUTE MAP (an API index like {"user":{"GET":{"/api/...":"desc"},
    "POST":{...}},"admin":{"PUT":{...}}}), surface each route as a method-aware SINK — 'PUT /path —
    desc' — instead of letting the paths flatten into bare endpoint noise. This lets the model reason
    about STATE-CHANGING routes it holds (e.g. an admin settings-update PUT) as actions, not just
    things to GET. GENERAL: it keys on the HTTP-method structure any such API index has, never on a
    specific route."""
    try:
        doc = json.loads(body)
    except (json.JSONDecodeError, TypeError, ValueError):
        return 0, False
    routes: list = []

    def walk(node):
        if not isinstance(node, dict):
            return
        method_keys = [k for k in node if str(k).upper() in _HTTP_METHODS]
        for k in method_keys:
            table = node[k]
            if isinstance(table, dict):
                for path, desc in table.items():
                    routes.append((str(k).upper(), str(path), str(desc)[:80]))
        for k, v in node.items():
            if str(k).upper() not in _HTTP_METHODS:
                walk(v)

    walk(doc)
    delta = 0
    for method, path, desc in routes[:40]:
        # mark state-changing routes (they are the actionable levers) distinctly from read routes
        changing = method in ("POST", "PUT", "DELETE", "PATCH")
        tag = "action route" if changing else "read route"
        delta += kg.observe_finding(
            subject, vuln_class="api_route",
            detail=f"{method} {path} — {desc} [{tag}]"[:300], severity="info",
            title=f"API route: {method} {path}")
    return delta, bool(routes)


def _emit_dead_end(kg, subject) -> None:
    """Record ONCE (idempotent — the detail is fixed, so re-emitting adds 0 facts) that the app
    answers unknown paths with a catch-all dead-end (a real 404, or a 3xx -> /404). This is an
    observed STATE: it tells the model and the frontier ranking that bare, unconfirmed single-path
    guesses will dead-end, so CONFIRMED leads (access-controlled endpoints, declared API routes,
    forms) are the ones worth pursuing. The dead fetch itself still reports 0 new facts (see
    _is_soft_404), so a grind of them stalls and drains the phase."""
    try:
        kg.observe_finding(
            subject, vuln_class="dead_end",
            detail=("The application answers unknown paths with a catch-all dead-end (404 / redirect "
                    "to /404). Unconfirmed single-path guesses dead-end here; pursue CONFIRMED leads "
                    "(access-controlled endpoints, declared API routes, forms) instead.")[:300],
            severity="info", title="Catch-all 404 (dead-end) observed")
    except Exception:                                       # noqa: BLE001 — never break parsing
        pass


_CHANGING_METHODS = frozenset(("POST", "PUT", "DELETE", "PATCH"))
_CORRECTIVE_WORDS = ("missing", "required", "invalid", "must be", "must ", "needs to be", "expected",
                     "parameter", "field", "not allowed", "malformed", "empty", "either 0 or 1")


def _redirect_error(location: str) -> str:
    """A corrective/error message carried in a redirect target's query string (e.g. a form POST that
    302s back to '/register?error=Please+fill+in+all+fields' or '/login?error=User+not+found'). Many
    apps report a rejected submission this way instead of in the body. Returns the decoded message,
    or '' if the redirect carries no error-ish parameter. GENERAL: keys on the SHAPE (an error/message
    query param on a redirect), never on a specific app or message."""
    if not location or "?" not in location:
        return ""
    try:
        import urllib.parse as _up
        params = _up.parse_qs(_up.urlsplit(location).query)
    except (ValueError, TypeError):
        return ""
    for key in ("error", "message", "err", "msg", "reason"):
        if params.get(key):
            return str(params[key][0]).strip()
    return ""


_RESP_LEN_RE = re.compile(r"^([A-Z]+) (\S+) -> \d+ \| len (\d+)")


def _emit_response_variance(kg, subject, method, url, length, body) -> int:
    """Surface the FACT that this endpoint's response CHANGED when the input changed. Compares the
    current response size against earlier responses to the SAME method+path; if it differs
    materially, records a 'response_variance' finding noting the sizes and the differing body. This
    is a general input->output-sensitivity observation (what a human notices when a payload lands) —
    it names no vulnerability class, matches no pattern, and draws no 'RCE' conclusion. The model
    inspects the differing response and decides what it means. Best-effort; never breaks parsing."""
    if length is None:
        return 0
    try:
        length = int(length)
    except (TypeError, ValueError):
        return 0
    m = str(method or "?").upper()
    priors = []
    try:
        for f in kg.findings(subject):
            if (f.vuln_class or "") != "http_response":
                continue
            mm = _RESP_LEN_RE.match(f.detail or "")
            if mm and mm.group(1) == m and mm.group(2) == url:
                priors.append(int(mm.group(3)))
    except Exception:                                        # noqa: BLE001
        return 0
    if not priors:
        return 0                                             # first response to this endpoint — nothing to compare
    # material difference: not within a small tolerance of ANY size seen before for this endpoint
    def _close(a, b):
        return abs(a - b) <= max(32, int(0.25 * max(a, b)))
    if any(_close(length, p) for p in priors):
        return 0                                             # same shape as a response already seen — not new
    seen = sorted(set(priors))
    snippet = (body or "").strip()[:160]
    return kg.observe_finding(
        subject, vuln_class="response_variance",
        detail=(f"{m} {url} returned a DIFFERENT-sized response ({length} bytes) than earlier calls "
                f"to the same endpoint ({seen} bytes). Its output changed with your input — inspect "
                f"what came back and reason about why your input altered it"
                + (f": {snippet}" if snippet else "."))[:300],
        severity="info", title=f"Response changed with input: {m} {url}")


def _emit_action_negotiation(kg, subject, method, url, status, body, location="") -> int:
    """When a STATE-CHANGING request (POST/PUT/DELETE/PATCH) is rejected with a CORRECTIVE message —
    the server accepted the request shape but wants a parameter added/fixed — surface that endpoint
    as an action route 'mid-negotiation'. This is an observed STATE: the server is guiding the
    request. The context manager ranks it ahead of unfetched leads so the model iterates on a live
    lever (adjust exactly what the message names and retry) instead of wandering to bare path
    guesses. The corrective message may arrive in the response BODY (a JSON error) OR in a REDIRECT's
    query string (a form that 302s back with ?error=…) — both are handled. GENERAL — it keys on the
    HTTP method + a generic rejection signal, never on a specific route, and prescribes NO payload."""
    if str(method or "").upper() not in _CHANGING_METHODS:
        return 0
    try:
        s = int(status)
    except (TypeError, ValueError):
        s = 0
    if s in (401, 403):                     # that is access-control, not request-shape negotiation
        return 0
    m = str(method).upper()
    # (1) rejection reported via a redirect back to a form with an ?error=/?message= parameter. This
    # is a REJECTION, not success — surface the server's message so the model fixes the request and
    # retries, rather than treating the 3xx as a win and moving on.
    rmsg = _redirect_error(location)
    if rmsg:
        return kg.observe_finding(
            subject, vuln_class="action_negotiation",
            detail=(f"{m} {url} REJECTED — redirected with error \"{rmsg[:80]}\". Not a success: fix "
                    "what it names and retry the SAME request. Missing/empty-field errors usually mean "
                    "the body was not parsed — send it url-encoded (the form's type), not JSON.")[:300],
            severity="info", title=f"Action route rejected: {m} {url}")
    # (2) rejection reported in a JSON response body.
    try:
        doc = json.loads(body)
    except (json.JSONDecodeError, TypeError, ValueError):
        return 0
    if not isinstance(doc, dict):
        return 0
    msg = doc.get("message")
    if not msg:
        err = doc.get("error")
        msg = (err.get("message") or err.get("msg")) if isinstance(err, dict) else err
    msg = str(msg or "").strip()
    status_field = str(doc.get("status") or "").lower()
    success = doc.get("success")
    rejected = (status_field in ("danger", "error", "fail")
                or success in (0, False, "0")
                or (bool(msg) and any(w in msg.lower() for w in _CORRECTIVE_WORDS)))
    if not rejected or not msg:
        return 0
    m = str(method).upper()
    return kg.observe_finding(
        subject, vuln_class="action_negotiation",
        detail=(f"{m} {url} rejected with corrective feedback: \"{msg[:150]}\". The server accepted "
                f"the request shape but wants the payload adjusted — change exactly what the message "
                f"names and retry this route.")[:300],
        severity="info", title=f"Action route negotiating: {m} {url}")


# a field name that denotes a privilege / role / ownership — when the server echoes one back elevated,
# a state-changing request confirmed a privilege gain. GENERAL: matches the SHAPE of the field name,
# never a specific route or app.
_PRIV_FIELD_RE = re.compile(
    r"(is_?admin|is_?superuser|is_?staff|^admin$|role|owner|privilege|is_?root|access_?level|group|scope)",
    re.I)


def _is_truthy_elevated(v) -> bool:
    """Does an echoed privilege field carry an elevated/affirmative value (1/true/admin/…)?"""
    if v is True:
        return True
    if v is False or v is None:
        return False
    if isinstance(v, (int, float)):
        return v != 0
    if isinstance(v, str):
        t = v.strip().lower()
        return t in ("1", "true", "yes", "admin", "superuser", "root", "owner", "staff") or (
            t.isdigit() and int(t) != 0)
    return False


def _emit_action_result(kg, subject, target, method, url, status, body, sent) -> int:
    """The SYMMETRIC counterpart to _emit_action_negotiation: when a STATE-CHANGING request SUCCEEDS
    (a clean 2xx that is not a corrective rejection), record an 'action_result' fact so the engine
    knows the lever was pulled — the context manager then RETIRES the 'mid-negotiation' sink for that
    route (it stops nagging the model to fix a request that already worked). When the success CONFIRMS
    A STATE WRITE the client asked for — a field it sent is echoed back in the response, especially a
    privilege-ish field returned elevated, or an admin-labelled route accepted the change — treat it
    as a privilege/state-gain BREAKTHROUGH: register an elevated access capability so the auth-epoch
    bumps and the tool set + frontier re-open at the new privilege level. GENERAL — it keys on the
    HTTP method plus a success response that echoes a field the client SET, never on a specific route
    or payload, and it prescribes nothing: the model decides what to do with the new access."""
    m = str(method or "").upper()
    if m not in _CHANGING_METHODS:
        return 0
    try:
        s = int(status)
    except (TypeError, ValueError):
        return 0
    if not (200 <= s < 300):                 # a clean success only; 3xx auth is handled elsewhere
        return 0
    try:
        doc = json.loads(body)
    except (json.JSONDecodeError, TypeError, ValueError):
        doc = None
    if isinstance(doc, dict):                # a corrective rejection is negotiation, not a result
        if str(doc.get("status") or "").lower() in ("danger", "error", "fail") \
                or doc.get("success") in (0, False, "0"):
            return 0
    sent_fields = [str(f) for f in (sent.get("body_fields") or [])] if isinstance(sent, dict) else []
    echoed = {f: doc[f] for f in sent_fields if isinstance(doc, dict) and f in doc}   # confirmed writes
    priv = any(_PRIV_FIELD_RE.search(f) and _is_truthy_elevated(v) for f, v in echoed.items())
    low = (url or "").lower()
    admin_route = "/admin/" in low or low.rstrip("/").endswith("/admin")
    echoed_str = ", ".join(f"{k}={v}" for k, v in list(echoed.items())[:4])
    delta = kg.observe_finding(
        subject, vuln_class="action_result",
        detail=(f"{m} {url} succeeded"
                + (f" — response confirms {echoed_str}" if echoed_str else " (request accepted)")
                + ". This lever is pulled; do not keep re-sending it.")[:300],
        severity="info", title=f"Action route succeeded: {m} {url}")
    if priv or (admin_route and echoed):
        try:
            kg.observe_access(str(target), level="admin")     # elevated capability -> epoch bumps
        except Exception:                                     # noqa: BLE001 — never break parsing
            pass
        delta += kg.observe_finding(
            subject, vuln_class="breakthrough",
            detail=(f"Privilege/state gain confirmed: {m} {url} returned {echoed_str or 'an elevated state'}. "
                    "Breakthrough — admin/elevated routes may now be reachable; re-examine the "
                    "authenticated surface at the new privilege level.")[:400],
            severity="info", title="Breakthrough: elevated access")
        # HONESTY: the capability above was INFERRED from a response echo, not independently verified.
        # Record that it is provisional so the engine confirms it (e.g. via a declared auth/role-check
        # route) before leaning on it — and so a later 401/403 on an elevated route can contradict it.
        # A STATE about our own belief, not an attack step.
        delta += kg.observe_finding(
            subject, vuln_class="provisional_capability",
            detail=(f"Elevated access was inferred from {m} {url} echoing {echoed_str or 'an elevated field'} "
                    "— it is NOT yet independently confirmed. Confirm it with a declared auth/role-check "
                    "route (e.g. a 'check if admin' endpoint the API lists) before relying on it; if an "
                    "elevated route returns 401/403, the escalation did not hold.")[:400],
            severity="info", title="Elevated access (provisional — confirm it)")
    return delta


# ---- auth regression: a route that worked under the session now refuses it --------------------
_RESP_STATUS_RE = re.compile(r"^[A-Z]+ (\S+) -> (\d{3})")        # http_response detail
_CONTENT_STATUS_RE = re.compile(r"^\[\w+ (\d{3})\]")            # web_content detail  "[html 200] ..."
_ELEVATED_LEVELS = ("admin", "root", "superuser", "elevated", "system", "staff")


def _urls_reached_ok(kg, subject) -> set:
    """URLs that returned a 2xx (or a confirmed action/content success) earlier in THIS engagement.
    Scans existing findings regardless of which tool wrote them (http_request, http_fetch), so a 401
    on a URL in this set means the server stopped honouring a session it honoured before — not a
    request-shape problem. Best-effort; never breaks parsing."""
    ok: set = set()
    try:
        for f in kg.findings(subject):
            vc, det, ttl = (f.vuln_class or ""), (f.detail or ""), (f.title or "")
            if vc == "http_response":
                m = _RESP_STATUS_RE.match(det)
                if m and 200 <= int(m.group(2)) < 300:
                    ok.add(m.group(1))
            elif vc == "web_content":
                ms = _CONTENT_STATUS_RE.match(det)
                mu = re.search(r":\s*(\S+)$", ttl)              # "Content <kind>: <url>"
                if ms and mu and 200 <= int(ms.group(1)) < 300:
                    ok.add(mu.group(1))
            elif vc == "action_result":
                mu = re.search(r"(\S+)$", ttl)                 # "Action route succeeded: <m> <url>"
                if mu:
                    ok.add(mu.group(1))
    except Exception:                                           # noqa: BLE001
        pass
    return ok


def _has_elevated_access(kg) -> bool:
    try:
        return any(str(a.level).lower() in _ELEVATED_LEVELS for a in kg.accesses())
    except Exception:                                           # noqa: BLE001
        return False


def _emit_auth_regression(kg, subject, method, url, status, *, elevated=None) -> int:
    """A 401/403 on a URL that previously returned 2xx under this session is a SESSION-LOSS signal,
    not a payload problem: surface it so the model re-authenticates instead of hammering the lever
    with new request bodies. If an elevated capability is recorded and this refusal is on an admin
    route, also flag that the (echo-inferred) elevated access is NOT holding. Pure STATE + general
    guidance — keyed on the HTTP status transition, never on a specific route or app; prescribes no
    payload, only 're-authenticate / re-confirm'."""
    try:
        s = int(status)
    except (TypeError, ValueError):
        return 0
    if s not in (401, 403):
        return 0
    m = str(method or "?").upper()
    delta = 0
    if url in _urls_reached_ok(kg, subject):
        delta += kg.observe_finding(
            subject, vuln_class="session_lost",
            detail=(f"{m} {url} returned {s}, but this route returned 2xx earlier in this engagement — "
                    "the authenticated session has almost certainly dropped (this is a locked-out "
                    "signal, NOT a request-shape problem). Re-authenticate: log in again, then re-apply "
                    "any privilege escalation, and confirm with a declared auth/role-check route before "
                    "retrying this lever.")[:400],
            severity="info", title=f"Session lost: {m} {url} now {s}")
    low = (url or "").lower()
    admin_route = "/admin/" in low or low.rstrip("/").endswith("/admin")
    if (elevated if elevated is not None else _has_elevated_access(kg)) and admin_route:
        delta += kg.observe_finding(
            subject, vuln_class="capability_unconfirmed",
            detail=(f"An elevated/admin capability is recorded, but {m} {url} returned {s}. That access "
                    "was inferred from a response echo and is NOT being honoured by the server — treat it "
                    "as unconfirmed. Re-confirm via a declared auth/role-check route or re-authenticate; "
                    "stop re-sending admin-gated requests until it holds.")[:400],
            severity="info", title=f"Elevated capability not holding at {url}")
    return delta


def _parse_content_json(raw: str, *, target: str, port=None, kg) -> int:
    """Layer 1: http_fetch output -> the endpoint's CONTENT in the KG so the model can reason over it.
    Writes one 'web_content' finding carrying the title, HTML comments, interesting strings and a
    bounded body excerpt (the thing the model reads to decide its next move), plus a 'web_endpoint'
    lead per path/URL referenced inside the body (the chaining seed — e.g. an /api/... named in a JS
    file). The full untruncated body lives in the run's raw store; only a bounded excerpt enters the
    KG so the context stays affordable."""
    try:
        doc = json.loads(raw)
    except json.JSONDecodeError:
        return 0
    if not isinstance(doc, dict) or doc.get("error"):
        return 0
    subject = _finding_subject(kg, target, port or 80)
    url = str(doc.get("url") or "")
    kind = str(doc.get("kind") or "text")
    status = doc.get("status")
    # A dead page (real or soft 404) adds nothing: record no facts so a run of them stalls the phase,
    # and surface no endpoint leads (its only 'paths' are the 404 page's own tags). Record the
    # app's catch-all-404 STATE once (idempotent) so the frontier can deprioritise bare guesses.
    if _is_soft_404(status, doc.get("location") or doc.get("final_url") or ""):
        _emit_dead_end(kg, subject)
        return 0
    hosts = _known_hosts(kg)
    delta = 0
    parts = []
    if doc.get("title"):
        parts.append(f"title: {doc['title']}")
    if doc.get("comments"):
        parts.append("comments: " + " | ".join(str(c) for c in doc["comments"][:5]))
    if doc.get("interesting"):
        parts.append("interesting: " + " | ".join(str(s) for s in doc["interesting"][:8]))
    excerpt = (doc.get("body_excerpt") or "").strip()
    if excerpt:
        parts.append("body: " + excerpt[:1500])
    detail = f"[{kind} {status}] " + " || ".join(parts)
    delta += kg.observe_finding(subject, vuln_class="web_content",
                                detail=detail[:2000], severity="info",
                                title=f"Content {kind}: {url}")
    delta += _maybe_access_controlled(kg, subject, status, url)
    # a read that now 401/403s on a URL we already reached under this session is a session-loss signal
    delta += _emit_auth_regression(kg, subject, "GET", url, status)
    # any form on the page becomes a structured SINK (action + field names) the model can match a
    # held value against — same helper the browser read uses.
    delta += _form_findings(kg, subject, doc.get("forms"), url)
    # Flag encoded data in the page body (-> decode with transform) and any hostname redirect, and
    # suppress endpoint 'leads' that are really fragments of ciphertext.
    d2, enc_blob = _emit_encoded_and_redirect(
        kg, subject, excerpt, doc.get("location") or "", target, f"{kind} {url} -> {status}")
    delta += d2
    # An API route-map (methods -> path -> desc) becomes method-aware sinks, not bare endpoint noise.
    rm_delta, is_route_map = _emit_route_map(kg, subject, excerpt, url)
    delta += rm_delta
    # A route-map already yielded the real routes as sinks; don't also mine its JSON for bare
    # segments (/admin, /settings) that would flood the frontier with noise. Likewise, never mine a
    # binary/credential/media body (a cert or VPN config is not a route list).
    if is_route_map or _is_binary_body(doc.get("content_type") or "", kind, excerpt):
        return delta
    seen: set = set()
    for ep in (doc.get("endpoints") or []):
        ep = str(ep)
        if ep in seen or ep in ("/", url):
            continue
        if enc_blob and ep in enc_blob:          # ciphertext fragment, not a real path
            continue
        if _is_noise_endpoint(ep, hosts):        # HTML/JS artifact, CSS class, or host/URL — not a route
            continue
        seen.add(ep)
        if len(seen) > 30:
            break
        delta += kg.observe_finding(subject, vuln_class="web_endpoint",
                                    detail=f"referenced in {url}: {ep}"[:300], severity="info",
                                    title=f"Endpoint lead: {ep}")
    return delta


def _parse_http_action_json(raw: str, *, target: str, port=None, kg) -> int:
    """Layer 3: http_request output -> the result of an action the model took. Records the response
    (method/url/status + a body excerpt) so the model can read what happened and decide the next
    step, the auth/session state (cookie NAMES only — never values or secrets), and any endpoint the
    response references as a new lead. This closes the loop: read (Layer 1) -> act (Layer 3) -> read
    the result -> act again."""
    try:
        doc = json.loads(raw)
    except json.JSONDecodeError:
        return 0
    if not isinstance(doc, dict) or doc.get("error"):
        return 0
    subject = _finding_subject(kg, target, port or 80)
    method = str(doc.get("method") or "?")
    url = str(doc.get("url") or "")
    status = doc.get("status")
    body = (doc.get("body_excerpt") or "")
    # A dead response (real or soft 404) adds nothing — record no facts so a grind of them stalls and
    # the phase drains, and surface no endpoint leads from a 404 page. Record the catch-all-404 STATE
    # once (idempotent) so the frontier can deprioritise bare guesses.
    if _is_soft_404(status, doc.get("location") or ""):
        _emit_dead_end(kg, subject)
        return 0
    hosts = _known_hosts(kg)
    delta = 0
    resp_len = doc.get("length")
    bits = [f"{method} {url} -> {status}"]
    if resp_len is not None:
        bits.append(f"len {resp_len}")               # response size — lets variance be observed
    if doc.get("content_type"):
        bits.append(f"type {doc['content_type']}")
    if doc.get("location"):
        bits.append(f"redirect {doc['location']}")
    # echo what WE sent, so the model can compare its request against the server's response and fix
    # it (e.g. a 'fill in all fields' error next to 'sent content-type=application/json fields=[...]'
    # tells the model whether the body shape/fields were the problem).
    sent = doc.get("sent") if isinstance(doc.get("sent"), dict) else None
    if sent:
        s = f"SENT {sent.get('method', '')} content-type={sent.get('content_type') or 'none'}"
        if sent.get("body_fields"):
            s += f" fields={sent['body_fields']}"
        elif sent.get("body_bytes"):
            s += f" body_bytes={sent['body_bytes']}"
        bits.append(s)
    # compute response variance against PRIOR responses to this endpoint BEFORE recording the current
    # one (otherwise the current response is its own 'prior' and never looks different).
    variance_delta = _emit_response_variance(kg, subject, method, url, resp_len, body)
    detail = " | ".join(bits) + (f" || body: {body[:1200]}" if body.strip() else "")
    delta += kg.observe_finding(subject, vuln_class="http_response", detail=detail[:2000],
                                severity="info", title=f"{method} {url} [{status}]")
    delta += variance_delta
    # recognise a successful register/login so the engagement moves on instead of re-trying it
    delta += _record_auth_outcome(kg, subject, target, method, url, status, doc.get("location"), body)
    delta += _maybe_access_controlled(kg, subject, status, f"{method} {url}")
    # AUTH REGRESSION: a 401/403 on a URL that already returned 2xx under this session means the
    # session dropped (re-authenticate) — not that the request body is wrong. If an elevated access is
    # recorded and this is an admin route, also flag that the (inferred) elevated access isn't holding.
    delta += _emit_auth_regression(kg, subject, method, url, status)
    # A state-changing request rejected with a corrective message (missing/invalid parameter) is an
    # action route MID-NEGOTIATION — a live lever the server is guiding. Surface it so the model
    # iterates on it instead of wandering to bare path guesses.
    delta += _emit_action_negotiation(kg, subject, method, url, status, body, doc.get("location") or "")
    # the symmetric case: a state-changing request that SUCCEEDED. Records the win (so the negotiation
    # sink can be retired) and, when it confirms a privilege/state write, registers elevated access so
    # the auth-epoch re-opens the surface.
    delta += _emit_action_result(kg, subject, target, method, url, status, body, sent)
    cookies = doc.get("session_cookies") or []
    set_cookie = doc.get("set_cookie") or []
    fp = doc.get("session_fp") or {}                      # name -> one-way fingerprint, never values
    if cookies or set_cookie:                             # NAMES only — values never enter the KG
        fp_bit = ("; fingerprint: " + ", ".join(f"{k}={v}" for k, v in sorted(fp.items()))) if fp else ""
        delta += kg.observe_finding(
            subject, vuln_class="session_state",
            detail=f"session cookies: {cookies}; set this call: {set_cookie}{fp_bit}"[:300],
            severity="info", title=f"Session state after {method} {url}")
    # Flag encoded data (-> decode with transform) and any hostname redirect (-> retarget), and get
    # back the ciphertext so decoy 'endpoints' inside it are not surfaced as real leads.
    d2, enc_blob = _emit_encoded_and_redirect(
        kg, subject, body, doc.get("location") or "", target, f"{method} {url} -> {status}")
    delta += d2
    # An API route-map in the response becomes method-aware sinks, not bare endpoint noise.
    rm_delta, is_route_map = _emit_route_map(kg, subject, body, url)
    delta += rm_delta
    # A route-map already captured the real routes; don't also mine bare segments. And never mine a
    # binary/credential/media body (e.g. a downloaded VPN config / cert).
    if is_route_map or _is_binary_body(doc.get("content_type") or "", doc.get("kind") or "", body):
        return delta
    from capis.tools.content_fetch import _ENDPOINT_RE    # reuse the same lead extraction
    seen: set = set()
    for ep in _ENDPOINT_RE.findall(body):
        ep = ep.strip().rstrip(",;)")
        if not (ep.startswith("/") or ep.startswith("http")) or ep in ("/", url):
            continue
        if ep.lower().endswith((".css", ".png", ".jpg", ".svg", ".gif", ".ico", ".map",
                                ".woff", ".woff2")):
            continue
        if enc_blob and ep in enc_blob:          # a fragment of ciphertext, not a real path
            continue
        if _is_noise_endpoint(ep, hosts):        # HTML/JS artifact, CSS class, or host/URL — not a route
            continue
        if ep in seen:
            continue
        seen.add(ep)
        if len(seen) > 20:
            break
        delta += kg.observe_finding(subject, vuln_class="web_endpoint",
                                    detail=f"referenced in {method} {url} response: {ep}"[:300],
                                    severity="info", title=f"Endpoint lead: {ep}")
    return delta


# ================= Layer 5: post-foothold enumeration & command results =====================
# All GENERAL: the parsers below turn the output of a command run on a gained foothold into FACTS
# (privilege, users, sudo rights, SUID binaries, credential-bearing files, privesc leads). They name
# no box and read no exploit; credential VALUES are held out-of-KG (cred_store) and only a NAME +
# source + vault ref enter the graph. The model decides what to do with the facts.

_UID_RE = re.compile(r"uid=\d+\(([^)]+)\)")
_ROOT_RE = re.compile(r"uid=0\(")
# the privilege-escalation vectors local_enum gathers -> each non-empty one becomes a lead fact.
# GENERAL: this is a reconnaissance checklist (the roads up a host), not box- or exploit-specific.
_PRIVESC_LEADS = {
    "kernel_os": "kernel / OS version",
    "sudo_rights": "sudo rights (what you can run as another user)",
    "sudo_version": "sudo version",
    "groups": "group memberships (e.g. docker/lxd/disk/adm can mean root)",
    "suid_binaries": "SUID binaries",
    "sgid_binaries": "SGID binaries",
    "capabilities": "file capabilities (getcap)",
    "writable_files": "world-writable files",
    "writable_dirs": "world-writable directories",
    "scheduled_jobs": "scheduled jobs (cron)",
    "processes": "running processes",
    "interesting_perms": "permissions on sensitive files (passwd/shadow)",
    "container_hints": "container / docker hints",
    "nfs_exports": "NFS exports",
    "mail_hints": "local mail / notes (possible hint)",
}
# a key/value pair in env output, a .env file, or a JSON/PHP config blob
_KV_RE = re.compile(r"""["']?([A-Za-z_][A-Za-z0-9_\-]{1,40})["']?\s*[:=]\s*["']?([^"'\r\n,}]{1,200})""")
_SECRET_KEY_RE = re.compile(r"(?i)(pass|pwd|secret|token|api[_-]?key|private[_-]?key|credential)")
_USER_KEY_RE = re.compile(r"(?i)(user(name)?|login)\b")
_PLACEHOLDER_VAL_RE = re.compile(r"(?i)^(|null|none|changeme|your[_-].*|xx+|\.\.\.|<.*>)$")


def _note_foothold(kg, subject, target, output_text: str, channel) -> int:
    """A command RAN on the host and returned output -> an execution FOOTHOLD. The trigger is
    STRUCTURAL: the fact that a command executed and produced output, whatever the command was
    (id, whoami, cat, ls, ...). It is NOT a content signature — we never decide 'this output means
    RCE'; the model already judged the command worked by choosing to run it through the foothold
    tool. Privilege (user vs root) is a best-effort LABEL read from an id-style result if one is
    present, and nothing hinges on it. Records access (bumps the auth epoch, re-opening the tool set)
    and a 'foothold' finding the context surfaces."""
    if not (output_text or "").strip():
        return 0                                                  # no output -> nothing ran usefully
    m = _UID_RE.search(output_text or "")
    user = m.group(1).strip() if m else "the current user"
    level = "admin" if _ROOT_RE.search(output_text or "") else "user"   # label only, not the trigger
    delta = 0
    try:
        delta += kg.observe_access(str(target), level=level)      # capability gain -> epoch bumps
    except Exception:                                             # noqa: BLE001
        pass
    delta += kg.observe_finding(
        subject, vuln_class="foothold",
        detail=(f"Execution foothold on {target} as {user}"
                + (" (root)" if level == "admin" else "")
                + f" via {channel}. Commands run here. Enumerate the host for ALL escalation paths "
                  "with local_enum (sudo, SUID, cron, writable files, capabilities, kernel, "
                  "credentials), then act on the one that fits with host_exec.")[:300],
        severity="info", title=f"Foothold: {user}@{target}")
    return delta


def _harvest_credentials(kg, subject, target, text: str, source: str) -> int:
    """Scan command/file output for credential-looking key/value pairs. Each secret VALUE is stashed
    in the out-of-KG cred_store (referenced by @credN); only the NAME + source + vault ref enter the
    KG. The context then exposes the @ref so the model can REUSE the credential on other services —
    the value is substituted at run time and never shown. GENERAL: keys on the SHAPE of a secret-ish
    name, not on any specific file or app."""
    if not text:
        return 0
    pairs = _KV_RE.findall(text)
    if not pairs:
        return 0
    delta = 0
    last_user = ""
    held = cred_store.load(target)
    for key, val in pairs:
        key, val = key.strip(), val.strip()
        if _USER_KEY_RE.search(key) and val and not _PLACEHOLDER_VAL_RE.match(val):
            last_user = val
            continue
        if not _SECRET_KEY_RE.search(key):
            continue
        if not val or _PLACEHOLDER_VAL_RE.match(val):
            continue
        # reuse an existing ref if this exact secret+source is already held (idempotent re-runs)
        ref_id = next((rid for rid, rec in held.items()
                       if isinstance(rec, dict) and rec.get("secret") == val and rec.get("source") == source),
                      None) or cred_store.next_ref_id(target)
        cred_store.save(target, ref_id, username=last_user, secret=val, source=source)
        held = cred_store.load(target)
        try:
            kg.observe_credential(ref=ref_id, identity=(last_user or None), kind="harvested", source=source)
        except Exception:                                        # noqa: BLE001
            pass
        # NAME + source only — never the value
        delta += kg.observe_finding(
            subject, vuln_class="harvested_credential",
            detail=(f"Credential '{key}'"
                    + (f" for user '{last_user}'" if last_user else "")
                    + f" found in {source}; held out-of-KG as @{ref_id}. REUSE candidate: try it on this "
                      "host's other services (e.g. SSH) with host_exec channel=ssh.")[:300],
            severity="info", title=f"Harvested credential @{ref_id}")
    return delta


def _redact_secrets(text: str, target) -> str:
    """Replace any HARVESTED secret value held for this host with its @ref, so raw command/file
    output can be shown to the model WITHOUT the secret entering the KG. Call AFTER harvesting."""
    if not text:
        return text
    for ref_id, rec in (cred_store.load(target) or {}).items():
        s = rec.get("secret") if isinstance(rec, dict) else None
        if s:
            text = text.replace(s, f"@{ref_id}")
    return text


def _parse_host_exec_json(raw: str, *, target: str, port=None, kg) -> int:
    """host_exec output -> the result of a command run on the foothold. Records what the command
    returned (so the model reads it and decides the next step), registers the foothold if the output
    proves execution (an 'id' result), and harvests any credential the output exposed."""
    try:
        doc = json.loads(raw)
    except json.JSONDecodeError:
        return 0
    if not isinstance(doc, dict):
        return 0
    subject = _finding_subject(kg, target, port or 80)
    channel = doc.get("channel") or "?"
    cmd = str(doc.get("command_preview") or "")
    stdout = str(doc.get("stdout") or "")
    if doc.get("error") and not stdout.strip():
        return kg.observe_finding(
            subject, vuln_class="host_exec_note",
            detail=f"host_exec over {channel} could not run: {doc['error']}"[:300],
            severity="info", title=f"host_exec failed ({channel})")
    # harvest credentials FIRST (populates the out-of-KG store), then REDACT those values from the
    # output we store — so a `cat .env` is readable as "DB_PASSWORD=@cred1", with no secret in the KG.
    delta = _harvest_credentials(kg, subject, target, stdout, source=f"command output ({cmd[:60]})")
    delta += _note_foothold(kg, subject, target, stdout, channel)
    safe = _redact_secrets(stdout, target)
    delta += kg.observe_finding(
        subject, vuln_class="command_result",
        detail=(f"[{channel} exit={doc.get('exit')}] $ {cmd}"
                + (f" || {safe[:1500]}" if safe.strip() else " (no output)"))[:2000],
        severity="info", title=f"Command result: {cmd[:60]}")
    return delta


def _parse_local_enum_json(raw: str, *, target: str, port=None, kg) -> int:
    """local_enum output -> host facts in the KG: the foothold's privilege, local users, sudo rights,
    SUID binaries, readable credential files (harvested), local services, and privilege-escalation
    leads (kernel/OS, scheduled jobs, mail). GENERAL host reconnaissance, not a box script."""
    try:
        doc = json.loads(raw)
    except json.JSONDecodeError:
        return 0
    if not isinstance(doc, dict):
        return 0
    subject = _finding_subject(kg, target, port or 80)
    channel = doc.get("channel") or "?"
    if doc.get("status") == "error":
        return kg.observe_finding(
            subject, vuln_class="local_enum_note",
            detail=f"local_enum over {channel} could not run: {doc.get('error')}"[:300],
            severity="info", title=f"local_enum failed ({channel})")
    res = {r.get("label"): str(r.get("stdout") or "") for r in (doc.get("results") or [])
           if isinstance(r, dict)}
    delta = 0
    delta += _note_foothold(kg, subject, target, res.get("identity", ""), channel)
    # harvest credentials FIRST (env vars + readable .env files), so their values can be REDACTED
    # out of every other fact we store below — the secret stays in the out-of-KG store only.
    harvest = "\n".join(res.get(k, "") for k in ("environment", "env_file_contents"))
    delta += _harvest_credentials(kg, subject, target, harvest, source="local_enum (env / .env file)")

    # Each privesc vector the sweep gathered becomes a 'privesc_lead' fact (secrets redacted). These
    # are the ROADS UP — the model reads them and picks the one its foothold supports (a sudo rule, a
    # SUID binary, a writable job, a capability, an old kernel, a harvested credential). No path is
    # privileged over another and none is an attack step; they are facts to reason over.
    for label, prefix in _PRIVESC_LEADS.items():
        text = _redact_secrets(res.get(label, "").strip(), target)
        if text:
            delta += kg.observe_finding(
                subject, vuln_class="privesc_lead",
                detail=f"{prefix}: {text[:260]}"[:300], severity="info", title=prefix)
    # local users -> a finding + observed identities (so credential reuse has targets)
    users_txt = res.get("users", "")
    if users_txt.strip():
        names = [ln.split(":", 1)[0] for ln in users_txt.splitlines() if ":" in ln][:15]
        delta += kg.observe_finding(subject, vuln_class="local_users",
                                    detail=f"local accounts: {', '.join(names)}"[:300],
                                    severity="info", title="Local users")
        for n in names:
            if n and n not in ("root",):
                try:
                    kg.observe_identity(n)
                except Exception:                            # noqa: BLE001
                    pass
    if res.get("local_services", "").strip():
        delta += kg.observe_finding(subject, vuln_class="local_service",
                                    detail=f"local listeners: {_redact_secrets(res['local_services'], target)[:260]}"[:300],
                                    severity="info", title="Local services (pivot candidates)")
    return delta


def _parse_transform_json(raw: str, *, target: str, port=None, kg) -> int:
    """Layer 2: transform/decoder output -> decoded content + leads in the KG. General and
    target-agnostic: whatever op the model chose, this records what the transform produced so the
    model can read and act on it. Three shapes, by op:

      * decode ops (auto/base64/rot*/gzip/jwt/...): a 'decoded_content' finding for the best decode
        (the one the model reads — a CONTENT class, given a larger detail budget by the context
        manager) plus up to a few alternative candidates, AND a 'web_endpoint' lead for every
        path/URL the decoded text references (the chaining seed — a decoded '/api/.../generate'
        becomes the next thing to hit, with no box-specific logic);
      * hashid: a 'hash_identification' finding listing the candidate algorithms (UNCERTAIN by
        nature — several share a length), never asserted as fact;
      * permute-name: a 'username_candidates' finding listing the generated usernames. These are
        GUESSES to test (recorded as a finding, deliberately NOT as confirmed identities).

    A transform error, or unparseable output, records nothing (0), like every other parser."""
    try:
        doc = json.loads(raw)
    except json.JSONDecodeError:
        return 0
    if not isinstance(doc, dict) or doc.get("error"):
        return 0
    subject = _finding_subject(kg, target, port)
    op = str(doc.get("op") or "transform")
    delta = 0

    # --- hash identification -------------------------------------------------
    hid = doc.get("hashid")
    if isinstance(hid, dict):
        cands = ", ".join(str(c) for c in (hid.get("candidates") or []))
        detail = f"hashid[{hid.get('length')} chars]: possibly {cands} ({hid.get('note','')})"
        return kg.observe_finding(subject, vuln_class="hash_identification",
                                  detail=detail[:400], severity="info",
                                  title=f"Hash id: {cands[:60]}")

    # --- username permutations ----------------------------------------------
    names = doc.get("names")
    if isinstance(names, dict):
        perms = [str(p) for p in (names.get("permutations") or [])]
        if not perms:
            return 0
        detail = f"username candidates from '{names.get('input','')}': " + ", ".join(perms[:40])
        return kg.observe_finding(subject, vuln_class="username_candidates",
                                  detail=detail[:400], severity="info",
                                  title=f"{len(perms)} candidate usernames (unconfirmed)")

    # --- decode ops ----------------------------------------------------------
    results = doc.get("results") or []
    best = doc.get("best")
    if not results and not best:
        return 0
    best_out = ""
    if isinstance(best, dict):
        best_out = str(best.get("output") or "")
        bop = str(best.get("op") or op)
        # detail begins "value=<decoded> | via ..." so the state view can lift the EXACT value and
        # offer it as a verbatim reference (the model submits @v<n> instead of retyping a long code).
        delta += kg.observe_finding(
            subject, vuln_class="decoded_content",
            detail=f"value={best_out} | via {op}->{bop}"[:2000], severity="info",
            title=f"Decoded ({bop}): {best_out[:60]}")
    # a few alternative candidates (so the model can see a second-best decode), skipping the best
    for r in results[:4]:
        if not isinstance(r, dict):
            continue
        out = str(r.get("output") or "")
        if not out or out == best_out:
            continue
        delta += kg.observe_finding(
            subject, vuln_class="decoded_content",
            detail=f"value={out} | via {op}->{r.get('op')}"[:1200], severity="info",
            title=f"Decoded ({r.get('op')}): {out[:60]}")
    # endpoints/paths revealed inside the best decode become new leads to pursue (general chaining)
    from capis.tools.content_fetch import _ENDPOINT_RE
    hosts = _known_hosts(kg)
    seen: set = set()
    for ep in _ENDPOINT_RE.findall(best_out):
        ep = ep.strip().rstrip(",;)")
        if not (ep.startswith("/") or ep.startswith("http")) or ep in ("/",):
            continue
        if ep.lower().endswith((".css", ".png", ".jpg", ".svg", ".gif", ".ico", ".map",
                                ".woff", ".woff2")):
            continue
        if _is_noise_endpoint(ep, hosts):        # HTML/JS artifact, CSS class, or host/URL — not a route
            continue
        if ep in seen:
            continue
        seen.add(ep)
        if len(seen) > 20:
            break
        delta += kg.observe_finding(subject, vuln_class="web_endpoint",
                                    detail=f"revealed by decode ({op}): {ep}"[:300],
                                    severity="info", title=f"Endpoint lead: {ep}")
    return delta


def _form_findings(kg, subject, forms, where: str) -> int:
    """One finding per form the browser rendered (login_form when it has a password field, else
    web_form), carrying the action URL + field names — the surface the model drives with
    browser_action. Field NAMES only; no values."""
    delta = 0
    for f in (forms or [])[:10]:
        if not isinstance(f, dict):
            continue
        action = str(f.get("action") or "")
        method = str(f.get("method") or "GET")
        # fields come as dicts {name,type} from the browser read, or as bare name strings from the
        # HTTP read — accept both so a form is a usable sink whichever tool found it.
        fields = []
        for x in (f.get("fields") or []):
            name = x.get("name") if isinstance(x, dict) else x
            if name:
                fields.append(str(name))
        if not (action or fields):
            continue
        is_login = any(n.lower() in ("password", "passwd", "pass") for n in fields)
        vclass = "login_form" if is_login else "web_form"
        delta += kg.observe_finding(
            subject, vuln_class=vclass, detail=f"{method} {action} fields={fields}"[:300],
            severity="info", title=f"{'Login form' if is_login else 'Form'}: {action or where}")
    return delta


def _parse_browser_content_json(raw: str, *, target: str, port=None, kg) -> int:
    """Layer 4 READ: browser_fetch output -> the RENDERED page in the KG. Records the rendered
    title/text as 'web_content' (a CONTENT class the model reads), one finding per rendered form,
    the endpoints/API-calls the page referenced as 'web_endpoint' leads, and flags any encoded data
    (via the shared helper). This is what lets the model reason over a client-rendered app."""
    try:
        doc = json.loads(raw)
    except json.JSONDecodeError:
        return 0
    if not isinstance(doc, dict) or doc.get("error"):
        return 0
    subject = _finding_subject(kg, target, port or 80)
    url = str(doc.get("final_url") or doc.get("url") or "")
    status = doc.get("status")
    text = (doc.get("text_excerpt") or "")
    delta = 0
    parts = []
    if doc.get("title"):
        parts.append(f"title: {doc['title']}")
    if text.strip():
        parts.append("rendered: " + text[:1500])
    detail = f"[rendered {status}] " + " || ".join(parts)
    delta += kg.observe_finding(subject, vuln_class="web_content", detail=detail[:2000],
                                severity="info", title=f"Rendered: {url}")
    delta += _form_findings(kg, subject, doc.get("forms"), url)
    d2, enc_blob = _emit_encoded_and_redirect(kg, subject, text, "", target, f"rendered {url}")
    delta += d2
    hosts = _known_hosts(kg)
    seen: set = set()
    for ep in (doc.get("endpoints") or []):
        ep = str(ep)
        if ep in seen or ep in ("/", url):
            continue
        if enc_blob and ep in enc_blob:
            continue
        if _is_noise_endpoint(ep, hosts):        # HTML/JS artifact, CSS class, or host/URL — not a route
            continue
        seen.add(ep)
        if len(seen) > 40:
            break
        delta += kg.observe_finding(subject, vuln_class="web_endpoint",
                                    detail=f"rendered at {url}: {ep}"[:300], severity="info",
                                    title=f"Endpoint lead: {ep}")
    return delta


def _parse_browser_action_json(raw: str, *, target: str, port=None, kg) -> int:
    """Layer 4 ACT: browser_action output -> the result of a UI interaction. Records the post-action
    rendered page (steps summary + final URL + text) as 'http_response' (a CONTENT class), the
    browser session (cookie NAMES only), any rendered forms, endpoint leads, and encoded-data flags —
    so the read -> act -> read loop works through a real browser just as it does over raw HTTP."""
    try:
        doc = json.loads(raw)
    except json.JSONDecodeError:
        return 0
    if not isinstance(doc, dict) or doc.get("error"):
        return 0
    subject = _finding_subject(kg, target, port or 80)
    url = str(doc.get("final_url") or doc.get("url") or "")
    status = doc.get("status")
    text = (doc.get("text_excerpt") or "")
    steps = doc.get("steps") or []
    summary = ", ".join(f"{s.get('op')}{'' if s.get('ok', True) else '(failed)'}"
                        for s in steps if isinstance(s, dict))
    delta = 0
    bits = [f"browser act -> {url} [{status}]"]
    if summary:
        bits.append(f"steps: {summary}")
    detail = " | ".join(bits) + (f" || rendered: {text[:1200]}" if text.strip() else "")
    delta += kg.observe_finding(subject, vuln_class="http_response", detail=detail[:2000],
                                severity="info", title=f"Browser act: {url} [{status}]")
    # a browser-driven register/login that landed on a success page is real progress — recognise it
    delta += _record_auth_outcome(kg, subject, target, "BROWSER", url, status, url, text)
    cookies = doc.get("cookies") or []
    if cookies:                                           # NAMES only — values never enter the KG
        delta += kg.observe_finding(subject, vuln_class="session_state",
                                    detail=f"browser session cookies: {cookies}"[:300],
                                    severity="info", title=f"Session after browser act on {url}")
    delta += _form_findings(kg, subject, doc.get("forms"), url)
    d2, enc_blob = _emit_encoded_and_redirect(kg, subject, text, "", target, f"browser act {url}")
    delta += d2
    hosts = _known_hosts(kg)
    seen: set = set()
    for ep in (doc.get("endpoints") or []):
        ep = str(ep)
        if ep in seen or ep in ("/", url):
            continue
        if enc_blob and ep in enc_blob:
            continue
        if _is_noise_endpoint(ep, hosts):        # HTML/JS artifact, CSS class, or host/URL — not a route
            continue
        seen.add(ep)
        if len(seen) > 20:
            break
        delta += kg.observe_finding(subject, vuln_class="web_endpoint",
                                    detail=f"browser act at {url}: {ep}"[:300], severity="info",
                                    title=f"Endpoint lead: {ep}")
    return delta


def _parse_katana_jsonl(raw: str, *, target: str, port=None, kg) -> int:
    """katana -jsonl output -> one finding per discovered endpoint. katana nests the URL under
    request.endpoint and the status under response.status_code (older builds put endpoint at the
    top level); both are handled. Each crawled URL is a mapped surface fact, not a vulnerability."""
    if not target:
        return 0
    delta = kg.observe_host(target)
    subject = _finding_subject(kg, target, port)
    seen: set[str] = set()
    for line in raw.splitlines():
        s = line.strip()
        if not s:
            continue
        try:
            obj = json.loads(s)
        except json.JSONDecodeError:
            continue
        if not isinstance(obj, dict):
            continue
        req = obj.get("request") if isinstance(obj.get("request"), dict) else {}
        endpoint = req.get("endpoint") or obj.get("endpoint")
        if not endpoint or endpoint in seen:
            continue
        seen.add(endpoint)
        resp = obj.get("response") if isinstance(obj.get("response"), dict) else {}
        status = resp.get("status_code") or obj.get("status_code")
        detail = f"katana: {endpoint}" + (f" (Status {status})" if status else "")
        delta += kg.observe_finding(subject, vuln_class="web_endpoint",
                                    detail=detail[:300], severity="info")
    return delta


def _parse_httpx_json(raw: str, *, target: str, port=None, kg) -> int:
    """httpx -json output -> a fingerprint finding per line, capturing status, title, web server
    and detected tech stack. One probe per line (httpx writes JSONL)."""
    if not target:
        return 0
    delta = kg.observe_host(target)
    subject = _finding_subject(kg, target, port)
    for line in raw.splitlines():
        s = line.strip()
        if not s:
            continue
        try:
            obj = json.loads(s)
        except json.JSONDecodeError:
            continue
        if not isinstance(obj, dict):
            continue
        url = obj.get("url") or obj.get("input") or ""
        tech = obj.get("tech") or obj.get("technologies") or []
        if isinstance(tech, list):
            tech = ",".join(str(t) for t in tech)
        bits = [b for b in (
            f"status {obj.get('status_code')}" if obj.get("status_code") else "",
            f"title='{obj.get('title')}'" if obj.get("title") else "",
            f"server={obj.get('webserver')}" if obj.get("webserver") else "",
            f"tech=[{tech}]" if tech else "",
        ) if b]
        detail = f"httpx {url}: " + "; ".join(bits) if bits else f"httpx {url}"
        delta += kg.observe_finding(subject, vuln_class="http_fingerprint",
                                    detail=detail[:300], severity="info")
    return delta


def _parse_dalfox_json(raw: str, *, target: str, port=None, kg) -> int:
    """dalfox --format json output -> one XSS finding per injectable parameter, recording the
    param, method and PoC URL. dalfox emits a JSON array (terminated by an empty {} that is not a
    result) or JSONL; both are handled. Severity follows dalfox's type tier: V (verified) -> high,
    A (aggressive) -> medium, otherwise low; an explicit severity field wins when present."""
    if not target:
        return 0
    delta = kg.observe_host(target)
    subject = _finding_subject(kg, target, port)

    objs = []
    rs = raw.strip()
    if rs.startswith("["):
        try:
            objs = json.loads(rs)
        except json.JSONDecodeError:
            objs = []
    if not objs:                                   # fall back to JSONL
        for line in raw.splitlines():
            s = line.strip().rstrip(",")
            if not s or s in ("[", "]"):
                continue
            try:
                objs.append(json.loads(s))
            except json.JSONDecodeError:
                continue

    sev_map = {"critical": "critical", "high": "high", "medium": "medium",
               "low": "low", "info": "info"}
    for obj in objs:
        if not isinstance(obj, dict) or not obj:   # skip dalfox's trailing empty {}
            continue
        param = obj.get("param") or ""
        poc = obj.get("poc") or obj.get("data") or ""
        if not (param or poc):
            continue
        typ = obj.get("type") or ""
        method = obj.get("method") or ""
        sev = sev_map.get(str(obj.get("severity", "")).lower()) or (
            "high" if typ == "V" else "medium" if typ == "A" else "info")
        detail = f"dalfox XSS [{typ}] param '{param}' {method}: {poc}"
        delta += kg.observe_finding(subject, vuln_class="xss", detail=detail[:400], severity=sev)
    return delta


# gobuster dir prints one line per discovered path: "/admin (Status: 301) [Size: 178]".
_GOBUSTER = re.compile(r"^(\S+)\s+\(Status:\s*(\d+)\)(?:\s+\[Size:\s*(\d+)\])?", re.MULTILINE)


def _parse_gobuster_text(raw: str, *, target: str, port=None, kg) -> int:
    """gobuster dir stdout -> one finding per discovered path (path + HTTP status) on the host.

    SPA handling: run with --wildcard, gobuster reports EVERY path on a single-page app because
    it answers 200 with the same body for all of them. That is noise, not surface. So when one
    (status, size) pair dominates the hits (a catch-all baseline), we drop those and keep only the
    paths whose status/size genuinely differ — the real pages. On an ordinary server sizes vary,
    no baseline dominates, and every hit is kept."""
    if not target:
        return 0
    hits = [(m.group(1), m.group(2), m.group(3)) for m in _GOBUSTER.finditer(raw)]
    if not hits:
        return 0

    # detect a wildcard/catch-all baseline: a (status, size) pair covering most of many hits
    baseline = None
    sized = [(st, sz) for (_p, st, sz) in hits if sz]
    if sized:
        (common, count) = Counter(sized).most_common(1)[0]
        if count >= 8 and count >= 0.6 * len(hits):
            baseline = common

    delta = kg.observe_host(target)
    subject = _finding_subject(kg, target, port)
    for path, status, size in hits:
        if baseline is not None and size and (status, size) == baseline:
            continue                                   # SPA catch-all noise, not a real path
        detail = f"gobuster: {path} (Status {status}" + (f", Size {size})" if size else ")")
        delta += kg.observe_finding(subject, vuln_class="web_path", detail=detail, severity="info")
        delta += _maybe_access_controlled(kg, subject, status, f"gobuster {path}")
    return delta


_WAPITI_SEV = {1: "low", 2: "medium", 3: "high", 4: "critical"}


def _parse_wapiti_json(raw: str, *, target: str, port=None, kg) -> int:
    """Wapiti JSON report -> findings on the host. Wapiti's report nests results under
    ``vulnerabilities`` as {category: [ {method, path, info, level, parameter, module, ...} ]}.
    Each entry becomes a finding; Wapiti's numeric level (1..4) maps to low/medium/high/critical.
    These are active-scan results (XSS, SQLi, command injection, path traversal, SSRF, ...)."""
    if not target:
        return 0
    try:
        doc = json.loads(raw)
    except json.JSONDecodeError:
        return 0
    if not isinstance(doc, dict) or not isinstance(doc.get("vulnerabilities"), dict):
        return 0

    delta = kg.observe_host(target)
    subject = _finding_subject(kg, target, port)
    for category, items in doc["vulnerabilities"].items():
        if not isinstance(items, list):
            continue
        for item in items:
            if not isinstance(item, dict):
                continue
            param = item.get("parameter") or ""
            path = item.get("path") or ""
            info = (item.get("info") or "").strip()
            lvl = item.get("level")
            severity = _WAPITI_SEV.get(lvl if isinstance(lvl, int) else 0, "low")
            vclass = "wapiti_" + re.sub(r"[^a-z0-9]+", "_", str(category).lower()).strip("_")[:40]
            detail = f"{category}: {info}".rstrip(": ")
            if param:
                detail += f" (param '{param}')"
            if path:
                detail += f" at {path}"
            delta += kg.observe_finding(subject, vuln_class=vclass,
                                        detail=detail[:400], severity=severity)
    return delta


# sqlmap reports injectable parameters, the injection type/title, and the back-end DBMS.
_SQLMAP_HIT = re.compile(
    r"(Parameter:\s.+|back-end DBMS:\s?.+|is vulnerable|injection point|Type:\s.+|Title:\s.+)",
    re.IGNORECASE)


def _parse_sqlmap_text(raw: str, *, target: str, port=None, kg) -> int:
    """sqlmap stdout -> findings on the host. Captures the lines reporting an injectable
    parameter, the injection type/title, and the detected back-end DBMS. An injectable parameter
    is a high-severity finding; the DBMS banner is informational. If sqlmap found nothing
    injectable there are no such lines and no findings are recorded."""
    if not target:
        return 0
    delta = kg.observe_host(target)
    subject = _finding_subject(kg, target, port)
    for line in raw.splitlines():
        s = line.strip()
        if not s or not _SQLMAP_HIT.search(s):
            continue
        low = s.lower()
        sev = "high" if (low.startswith("parameter:") or "is vulnerable" in low
                         or "injection point" in low) else "info"
        delta += kg.observe_finding(subject, vuln_class="sqli",
                                    detail=f"sqlmap: {s[:300]}", severity=sev)
    return delta


def _parse_nuclei_jsonl(raw: str, *, target: str, port=None, kg) -> int:
    """Nuclei JSONL output -> findings on the host. Each line is one matched template; we
    record its name, template id, severity and matched-at URL. These come from predefined
    templates (a signature engine) — recorded as what the template matched, attributed to
    nuclei, not asserted as independent CAPIS truth."""
    if not target:
        return 0
    delta = kg.observe_host(target)                      # ensure the host node exists
    subject = _finding_subject(kg, target, port)
    for line in raw.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(obj, dict):
            continue
        info = obj.get("info") if isinstance(obj.get("info"), dict) else {}
        tid = str(obj.get("template-id") or obj.get("templateID") or "")
        name = str(info.get("name") or tid or "nuclei finding")
        severity = str(info.get("severity") or "info")
        matched = str(obj.get("matched-at") or obj.get("matched") or obj.get("host") or "")
        vclass = "nuclei_" + re.sub(r"[^a-z0-9]+", "_", (tid or name).lower()).strip("_")[:48]
        detail = f"{name} [nuclei:{tid}] at {matched} (severity {severity})"
        # nuclei's own template name is already human-readable — use it as the finding title.
        delta += kg.observe_finding(subject, vuln_class=vclass, detail=detail,
                                    severity=severity, title=name)
    return delta


def _parse_ldap_users(raw: str, *, target: str, port=None, kg) -> int:
    """LDAP/LDIF-style output -> identities. Extracts account names from uid / sAMAccountName
    / cn lines, de-duplicated. Records identities only — never credentials."""
    delta = 0
    seen: set[str] = set()
    for m in _LDAP_NAME.finditer(raw):
        name = m.group(1).strip()
        if name and name not in seen:
            seen.add(name)
            delta += kg.observe_identity(name)
    return delta


# ---- helpers ----

_LDAP_NAME = re.compile(r"^(?:uid|sAMAccountName|cn):\s*(.+)$", re.IGNORECASE | re.MULTILINE)


def _nmap_address(host) -> Optional[str]:
    for a in host.findall("address"):
        if a.get("addrtype") in ("ipv4", "ipv6"):
            return a.get("addr")
    return None


def _nmap_service_label(svc) -> Optional[str]:
    """A readable service label from nmap's <service> element (product/version, else name)."""
    if svc is None:
        return None
    parts = [svc.get("product"), svc.get("version")]
    label = " ".join(p for p in parts if p)
    return label or svc.get("name")
